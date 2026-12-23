#!/usr/bin/env python3
"""
Watch-only, zero-RPC, RAM-only P2P header & inv probe for BCC / BCCX.
Demonstrates version -> verack -> getheaders -> headers (multi-batch) + ping/pong + inv ring buffer.
"""

from __future__ import annotations

import argparse
from collections import deque
import hashlib
import socket
import struct
import time
from dataclasses import dataclass

HEADER_LEN = 80
HEADER_STRUCT = struct.Struct("<I32s32sIII")
MSG_HDR_STRUCT = struct.Struct("<I12sI4s")  # magic, command, length, checksum


CHAINS = {
    "bcc": {
        "port": 9239,
        "magic": bytes.fromhex("325e6f86"),
        "proto": 60013,
        "user_agent": "/chainConnect-light:0.1/",
    },
    "bccx": {
        "port": 33089,
        "magic": bytes.fromhex("b8087209"),
        "proto": 60013,
        "user_agent": "/chainConnect-light:0.1/",
    },
}


def dsha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def scrypt_digest(data: bytes) -> bytes:
    return hashlib.scrypt(data, salt=data, n=1024, r=1, p=1, dklen=32)


@dataclass(frozen=True)
class BlockHeader:
    version: int
    prev_hash: bytes    # internal byte order (32 bytes)
    merkle_root: bytes  # 32 bytes
    timestamp: int
    bits: int
    nonce: int
    hash_mode: str = "scrypt"

    def pack_raw(self) -> bytes:
        return HEADER_STRUCT.pack(
            self.version,
            self.prev_hash,
            self.merkle_root,
            self.timestamp,
            self.bits,
            self.nonce,
        )

    def compute_digest(self) -> bytes:
        raw = self.pack_raw()
        if self.hash_mode == "scrypt":
            return scrypt_digest(raw)
        return dsha256(raw)

    @property
    def prev_hash_hex(self) -> str:
        return self.prev_hash[::-1].hex()


@dataclass(frozen=True)
class InvItem:
    inv_type: int
    hash_hex: str
    seen_at: float


def encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return struct.pack("<B", n)
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def read_varint(buf: memoryview, offset: int) -> tuple[int, int]:
    first = buf[offset]
    offset += 1
    if first < 0xFD:
        return first, offset
    if first == 0xFD:
        return struct.unpack_from("<H", buf, offset)[0], offset + 2
    if first == 0xFE:
        return struct.unpack_from("<I", buf, offset)[0], offset + 4
    return struct.unpack_from("<Q", buf, offset)[0], offset + 8


def build_message(magic: bytes, command: str, payload: bytes) -> bytes:
    cmd_bytes = command.encode("ascii").ljust(12, b"\x00")[:12]
    checksum = dsha256(payload)[:4]
    return MSG_HDR_STRUCT.pack(
        struct.unpack("<I", magic)[0],
        cmd_bytes,
        len(payload),
        checksum,
    ) + payload


def recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        chunk = sock.recv(n - len(chunks))
        if not chunk:
            raise EOFError("Peer closed connection")
        chunks.extend(chunk)
    return bytes(chunks)


def read_message(sock: socket.socket, expected_magic: bytes) -> tuple[str, bytes]:
    hdr = recv_exact(sock, MSG_HDR_STRUCT.size)
    magic_int, cmd_raw, length, checksum = MSG_HDR_STRUCT.unpack(hdr)
    magic = struct.pack("<I", magic_int)
    if magic != expected_magic:
        raise ValueError(f"Magic mismatch: got {magic.hex()}, expected {expected_magic.hex()}")
    if length > 4 * 1024 * 1024:
        raise ValueError(f"Payload too large for light probe: {length} bytes")
    payload = recv_exact(sock, length) if length else b""
    if dsha256(payload)[:4] != checksum:
        raise ValueError("Wire checksum mismatch")
    command = cmd_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
    return command, payload


def build_version_payload(proto: int, services: int, user_agent: str, start_height: int = 0) -> bytes:
    now = int(time.time())
    empty_netaddr = struct.pack("<Q16sH", 0, b"\x00" * 16, 0)
    ua = user_agent.encode("utf-8")
    return (
        struct.pack("<iQQ", proto, services, now)
        + empty_netaddr
        + empty_netaddr
        + struct.pack("<Q", int.from_bytes(b"CCLIGHT\x00", "little"))
        + encode_varint(len(ua))
        + ua
        + struct.pack("<iB", start_height, 0)
    )


def build_getheaders_payload(proto: int, locator_hashes_hex: list[str], stop_hash_hex: str = "00" * 32) -> bytes:
    locators = [bytes.fromhex(h)[::-1] for h in locator_hashes_hex]
    stop_hash = bytes.fromhex(stop_hash_hex)[::-1]
    body = struct.pack("<I", proto) + encode_varint(len(locators))
    body += b"".join(locators)
    body += stop_hash
    return body


def build_locator_from_ram(
    headers_ram: list[BlockHeader],
    digests_ram: list[bytes],
    limit: int = 16,
) -> list[str]:
    if not headers_ram or not digests_ram or limit <= 0:
        return ["00" * 32]
    indices: list[int] = []
    step = 1
    idx = len(headers_ram) - 1
    while idx >= 0 and len(indices) < limit:
        indices.append(idx)
        idx -= step
        if len(indices) >= 4:
            step *= 2
    return [digests_ram[i][::-1].hex() for i in indices]


def parse_headers_payload(
    payload: bytes,
    hash_mode: str = "scrypt",
    diag: bool = False,
) -> list[tuple[BlockHeader, bytes, int]]:
    view = memoryview(payload)
    count, offset = read_varint(view, 0)
    out: list[tuple[BlockHeader, bytes, int]] = []
    if count == 0:
        return out

    if diag:
        tx0, after_tx0 = read_varint(view, offset + HEADER_LEN)
        if offset + HEADER_LEN + 6 <= len(view):
            print(f"[stride] first_entry_tail={bytes(view[offset + 80:offset + 86]).hex()}")
        print(f"[diag] payload_len={len(payload)} count={count} expected_81={1 + count * 81}")
        print(f"[diag] tx_count_0={tx0} next16={bytes(view[after_tx0:after_tx0 + 16]).hex()}")

    remaining = len(view) - offset
    use_fixed_82 = (remaining % count == 0) and (remaining // count == HEADER_LEN + 2)

    for _ in range(count):
        if offset + HEADER_LEN > len(view):
            break
        entry_start = offset
        version, prev_hash, merkle_root, ts, bits, nonce = HEADER_STRUCT.unpack_from(view, offset)
        offset += HEADER_LEN
        if use_fixed_82:
            tx_count = 0
            offset = entry_start + HEADER_LEN + 2
        else:
            if offset >= len(view):
                break
            tx_count, offset = read_varint(view, offset)
        hdr = BlockHeader(version, prev_hash, merkle_root, ts, bits, nonce, hash_mode=hash_mode)
        out.append((hdr, hdr.compute_digest(), tx_count))

    return out


def parse_inv_payload(payload: bytes, now: float) -> list[InvItem]:
    view = memoryview(payload)
    count, offset = read_varint(view, 0)
    items: list[InvItem] = []
    for _ in range(count):
        if offset + 36 > len(view):
            break
        inv_type = struct.unpack_from("<I", view, offset)[0]
        raw_hash = bytes(view[offset + 4 : offset + 36])
        offset += 36
        items.append(InvItem(inv_type=inv_type, hash_hex=raw_hash[::-1].hex(), seen_at=now))
    return items


def probe_headers(
    host: str,
    chain: str,
    port: int,
    locators: list[str],
    hash_mode: str = "scrypt",
    timeout: float = 8.0,
    max_batches: int = 1,
    locator_limit: int = 16,
    watch_seconds: float = 0.0,
    inv_cap: int = 256,
    diag: bool = False,
) -> None:
    cfg = CHAINS[chain]
    magic = cfg["magic"]

    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)

        # 1. Handshake
        ver_payload = build_version_payload(cfg["proto"], services=0, user_agent=cfg["user_agent"])
        sock.sendall(build_message(magic, "version", ver_payload))

        peer_height = None
        peer_ua = ""
        got_verack = False

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and not (got_verack and peer_height is not None):
            cmd, payload = read_message(sock, magic)
            if cmd == "version":
                if len(payload) >= 84:
                    peer_proto = struct.unpack_from("<i", payload, 0)[0]
                    ua_len, pos = read_varint(memoryview(payload), 80)
                    peer_ua = payload[pos : pos + ua_len].decode("utf-8", errors="replace")
                    if pos + ua_len + 4 <= len(payload):
                        peer_height = struct.unpack_from("<i", payload, pos + ua_len)[0]
                    print(f"[version] proto={peer_proto} height={peer_height} ua={peer_ua!r}")
                sock.sendall(build_message(magic, "verack", b""))
            elif cmd == "verack":
                got_verack = True
                print("[verack] handshake complete")

        # 2. Multi-batch header crawl in RAM
        headers_ram: list[BlockHeader] = []
        digests_ram: list[bytes] = []
        seen_batches: set[tuple[bytes, bytes, int]] = set()
        inv_ring: deque[InvItem] = deque(maxlen=inv_cap)

        active_locators = list(locators)
        batches_done = 0
        stop_reason = "max_batches_reached"

        while batches_done < max(1, max_batches):
            gh_payload = build_getheaders_payload(cfg["proto"], active_locators)
            sock.sendall(build_message(magic, "getheaders", gh_payload))
            if diag:
                print(
                    f"[getheaders] batch={batches_done + 1}/{max_batches} "
                    f"locators={len(active_locators)} head={active_locators[0][:12]}..."
                )

            batch_deadline = time.monotonic() + timeout
            got_batch = False
            while time.monotonic() < batch_deadline:
                try:
                    cmd, payload = read_message(sock, magic)
                except TimeoutError:
                    break
                except EOFError:
                    stop_reason = "peer_closed"
                    print("[info] peer closed connection")
                    break

                if cmd == "ping" and len(payload) >= 8:
                    sock.sendall(build_message(magic, "pong", payload[:8]))
                    if diag:
                        print("[pong] replied to keepalive ping")
                elif cmd == "inv":
                    items = parse_inv_payload(payload, time.monotonic())
                    inv_ring.extend(items)
                    if diag:
                        print(f"[inv] +{len(items)} item(s) (RAM ring: {len(inv_ring)}/{inv_ring.maxlen})")
                elif cmd == "headers":
                    parsed = parse_headers_payload(payload, hash_mode=hash_mode, diag=diag)
                    batches_done += 1
                    got_batch = True

                    if not parsed:
                        stop_reason = "empty_batch"
                        print(f"[headers] batch={batches_done} empty; stopping crawl")
                        break

                    sig = (parsed[0][1], parsed[-1][1], len(parsed))
                    if sig in seen_batches:
                        stop_reason = "duplicate_batch"
                        print(f"[headers] batch={batches_done} duplicate detected; stopping crawl")
                        break
                    seen_batches.add(sig)

                    # Handle overlap if the peer re-sent a header already in RAM
                    existing_idx = {d: i for i, d in enumerate(digests_ram)}
                    appended = 0
                    for hdr, digest, _tx_count in parsed:
                        if digest in existing_idx:
                            continue
                        headers_ram.append(hdr)
                        digests_ram.append(digest)
                        existing_idx[digest] = len(digests_ram) - 1
                        appended += 1

                    print(
                        f"[headers] batch={batches_done} received={len(parsed)} "
                        f"new={appended} (RAM total: {len(headers_ram)})"
                    )
                    active_locators = build_locator_from_ram(headers_ram, digests_ram, limit=locator_limit)
                    break

            if stop_reason in ("peer_closed", "empty_batch", "duplicate_batch"):
                break
            if not got_batch:
                stop_reason = "timeout_waiting_headers"
                break

        # 3. Optional keepalive watch loop for ping/pong + inv
        if watch_seconds > 0 and stop_reason != "peer_closed":
            watch_deadline = time.monotonic() + watch_seconds
            while time.monotonic() < watch_deadline:
                try:
                    cmd, payload = read_message(sock, magic)
                except TimeoutError:
                    continue
                except EOFError:
                    print("[info] peer closed connection")
                    break
                if cmd == "ping" and len(payload) >= 8:
                    sock.sendall(build_message(magic, "pong", payload[:8]))
                    if diag:
                        print("[pong] replied to keepalive ping")
                elif cmd == "inv":
                    items = parse_inv_payload(payload, time.monotonic())
                    inv_ring.extend(items)
                    if diag:
                        print(f"[inv] +{len(items)} item(s) (RAM ring: {len(inv_ring)}/{inv_ring.maxlen})")

        linked = sum(
            1 for i in range(1, len(headers_ram))
            if headers_ram[i].prev_hash == digests_ram[i - 1]
        )
        total_pairs = max(0, len(headers_ram) - 1)
        mismatches = max(0, total_pairs - linked)
        chain_linked = total_pairs > 0 and linked == total_pairs
        print(
            f"[status] hash_mode={hash_mode} batches={batches_done}/{max_batches} "
            f"stop={stop_reason} chain_linked={chain_linked} "
            f"contiguous_links={linked}/{total_pairs} mismatches={mismatches}"
        )

        if diag and len(headers_ram) >= 2:
            h0_hex = digests_ram[0][::-1].hex()
            h1_prev = headers_ram[1].prev_hash_hex
            print(f"[check] h0.hash={h0_hex} h1.prev={h1_prev}")
            print(f"[check] h0.digest_eq_h1_prev={digests_ram[0] == headers_ram[1].prev_hash}")

        for i in range(min(5, len(headers_ram))):
            h = headers_ram[i]
            print(
                f"  #{i}: hash={digests_ram[i][::-1].hex()[:16]}... "
                f"prev={h.prev_hash_hex[:16]}... ts={h.timestamp} bits=0x{h.bits:08x}"
            )

        if inv_ring:
            latest = list(inv_ring)[-3:]
            print(f"[inv-ring] buffered={len(inv_ring)}/{inv_ring.maxlen} latest={[x.hash_hex[:12] for x in latest]}")


def main() -> None:
    parser = argparse.ArgumentParser(description="RAM-only P2P getheaders + inv probe")
    parser.add_argument("--chain", choices=CHAINS.keys(), default="bcc")
    parser.add_argument("--host", default="chainconnect.network")
    parser.add_argument("--port", type=int, default=None, help="Override P2P port")
    parser.add_argument("--locator", action="append", default=[], help="Block hash hex (repeatable)")
    parser.add_argument("--hash-mode", choices=["scrypt", "dsha256"], default="scrypt")
    parser.add_argument("--max-batches", type=int, default=1, help="Number of getheaders batches to crawl")
    parser.add_argument("--locator-limit", type=int, default=16, help="Max locators per stepping request")
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--watch", type=float, default=0.0, help="Seconds to stay connected for ping/inv")
    parser.add_argument("--inv-cap", type=int, default=256, help="RAM ring buffer capacity for inv items")
    parser.add_argument("--diag", action="store_true", help="Print stride, hex, and hash diagnostics")
    args = parser.parse_args()

    port = args.port if args.port is not None else CHAINS[args.chain]["port"]
    locators = args.locator or ["00" * 32]
    probe_headers(
        args.host,
        args.chain,
        port,
        locators,
        hash_mode=args.hash_mode,
        timeout=args.timeout,
        max_batches=args.max_batches,
        locator_limit=args.locator_limit,
        watch_seconds=args.watch,
        inv_cap=args.inv_cap,
        diag=args.diag,
    )


if __name__ == "__main__":
    main()
