#!/usr/bin/env python3
"""Read-only cross-check: compare blk0001.dat headers against a live headers batch."""

from __future__ import annotations

import argparse
import hashlib
import socket
import struct
import time

import light_headers_probe as probe


def iter_blk_headers(blk_path: str, magic: bytes, max_headers: int = 50000):
    magic_int = struct.unpack("<I", magic)[0]
    yielded = 0
    with open(blk_path, "rb") as f:
        buf = bytearray()
        while len(buf) < 64 * 1024 * 1024 and yielded < max_headers:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            buf.extend(chunk)
            pos = 0
            n = len(buf)
            view = memoryview(buf)
            try:
                while pos + 88 <= n and yielded < max_headers:
                    m, size = struct.unpack_from("<II", view, pos)
                    if m != magic_int or size < 80 or size > 4 * 1024 * 1024:
                        pos += 1
                        continue
                    if pos + 8 + size > n:
                        break
                    raw80 = bytes(view[pos + 8 : pos + 88])
                    digest = hashlib.sha256(hashlib.sha256(raw80).digest()).digest()
                    prev_hash = raw80[4:36]
                    yield raw80, digest, prev_hash
                    yielded += 1
                    pos += 8 + size
            finally:
                view.release()
            if pos:
                del buf[:pos]


def fetch_headers_raw(host: str, chain: str, port: int, locators: list[str], timeout: float = 8.0):
    cfg = probe.CHAINS[chain]
    magic = cfg["magic"]
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(probe.build_message(magic, "version", probe.build_version_payload(cfg["proto"], 0, cfg["user_agent"])))
        got_ver = got_ack = False
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and not (got_ver and got_ack):
            cmd, _ = probe.read_message(sock, magic)
            if cmd == "version":
                got_ver = True
                sock.sendall(probe.build_message(magic, "verack", b""))
            elif cmd == "verack":
                got_ack = True

        sock.sendall(probe.build_message(magic, "getheaders", probe.build_getheaders_payload(cfg["proto"], locators)))
        payload = b""
        while time.monotonic() < deadline:
            cmd, msg = probe.read_message(sock, magic)
            if cmd == "ping" and len(msg) >= 8:
                sock.sendall(probe.build_message(magic, "pong", msg[:8]))
            elif cmd == "headers":
                payload = msg
                break

    view = memoryview(payload)
    count, offset = probe.read_varint(view, 0)
    stride = (len(view) - offset) // count if count else 0
    out = []
    cur = offset
    for _ in range(count):
        raw80 = bytes(view[cur : cur + 80])
        out.append((raw80, hashlib.sha256(hashlib.sha256(raw80).digest()).digest(), raw80[4:36]))
        cur += stride
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--blk", required=True, help="Path to blk0001.dat (opened read-only)")
    ap.add_argument("--chain", choices=probe.CHAINS.keys(), default="bcc")
    ap.add_argument("--host", default="chainconnect.network")
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--locator", action="append", default=[])
    args = ap.parse_args()

    port = args.port if args.port is not None else probe.CHAINS[args.chain]["port"]
    locators = args.locator or ["00" * 32]

    blk_rows = list(iter_blk_headers(args.blk, probe.CHAINS[args.chain]["magic"]))
    blk_raw_set = {r for r, _, _ in blk_rows}
    blk_digests = {d: r for r, d, _ in blk_rows}
    blk_links = sum(1 for i in range(1, len(blk_rows)) if blk_rows[i][2] == blk_rows[i - 1][1])
    print(f"[blk] headers={len(blk_rows)} internal_dsha256_links={blk_links}/{max(0, len(blk_rows)-1)}")

    net_rows = fetch_headers_raw(args.host, args.chain, port, locators)
    raw_hits = sum(1 for r, _, _ in net_rows if r in blk_raw_set)
    prev_hits = sum(1 for _, _, p in net_rows if p in blk_digests)
    print(f"[net] headers={len(net_rows)} raw80_in_blk={raw_hits} prev_hash_in_blk_digests={prev_hits}")

    # Grab up to 5 real block hashes from blk to try as locators next
    sample_locators = [d[::-1].hex() for _, d, _ in blk_rows[-5:]][::-1]
    print(f"[next-locators] {sample_locators}")


if __name__ == "__main__":
    main()
