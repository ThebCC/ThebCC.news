#!/usr/bin/env python3
"""Hypothesis sweep for BCC / BCCX headers linkage in RAM."""

from __future__ import annotations

import argparse
import hashlib
import socket
import struct
import time

import light_headers_probe as probe


def candidates_for_raw(raw80: bytes, tail2: bytes) -> dict[str, bytes]:
    sha1_80 = hashlib.sha256(raw80).digest()
    sha2_80 = hashlib.sha256(sha1_80).digest()
    raw82 = raw80 + tail2
    sha1_82 = hashlib.sha256(raw82).digest()
    sha2_82 = hashlib.sha256(sha1_82).digest()
    return {
        "dsha256_80": sha2_80,
        "dsha256_80_rev": sha2_80[::-1],
        "sha256_80": sha1_80,
        "dsha256_82": sha2_82,
        "sha256_82": sha1_82,
    }


def sweep(host: str, chain: str, port: int, timeout: float = 8.0) -> None:
    cfg = probe.CHAINS[chain]
    magic = cfg["magic"]

    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        ver = probe.build_version_payload(cfg["proto"], 0, cfg["user_agent"])
        sock.sendall(probe.build_message(magic, "version", ver))

        got_verack = False
        got_version = False
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and not (got_verack and got_version):
            cmd, payload = probe.read_message(sock, magic)
            if cmd == "version":
                got_version = True
                sock.sendall(probe.build_message(magic, "verack", b""))
            elif cmd == "verack":
                got_verack = True

        gh = probe.build_getheaders_payload(cfg["proto"], ["00" * 32])
        sock.sendall(probe.build_message(magic, "getheaders", gh))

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
    remaining = len(view) - offset
    stride = remaining // count if count else 0

    entries: list[tuple[bytes, bytes, bytes]] = []  # (raw80, tail2, prev_hash)
    tails_seen: set[str] = set()
    cur = offset
    for _ in range(count):
        raw80 = bytes(view[cur : cur + 80])
        tail2 = bytes(view[cur + 80 : cur + stride]) if stride > 80 else b""
        prev_hash = raw80[4:36]
        entries.append((raw80, tail2, prev_hash))
        if len(tails_seen) < 16:
            tails_seen.add(tail2.hex())
        cur += stride

    print(f"[{chain}:{port}] count={count} stride={stride} sample_tails={sorted(tails_seen)}")

    mode_names = list(candidates_for_raw(entries[0][0], entries[0][1]).keys())
    for mode in mode_names:
        digests = [candidates_for_raw(r, t)[mode] for r, t, _ in entries]
        digest_set = set(digests)
        adj = sum(1 for i in range(1, count) if entries[i][2] == digests[i - 1])
        in_set = sum(1 for i in range(count) if entries[i][2] in digest_set)
        print(f"  {mode:15s}: adjacent={adj}/{max(0, count-1)} in_batch_set={in_set}/{count}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", choices=probe.CHAINS.keys(), default="bcc")
    ap.add_argument("--host", default="chainconnect.network")
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--timeout", type=float, default=8.0)
    args = ap.parse_args()
    port = args.port if args.port is not None else probe.CHAINS[args.chain]["port"]
    sweep(args.host, args.chain, port, args.timeout)


if __name__ == "__main__":
    main()
