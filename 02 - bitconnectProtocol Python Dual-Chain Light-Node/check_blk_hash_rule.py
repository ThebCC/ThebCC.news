#!/usr/bin/env python3
"""Read-only check on blk0001.dat to see why internal_dsha256_links=0."""

from __future__ import annotations

import argparse
import hashlib
import struct

import light_headers_probe as probe
from blk_cross_check import iter_blk_headers


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--blk", required=True)
    ap.add_argument("--chain", choices=probe.CHAINS.keys(), default="bcc")
    ap.add_argument("--limit", type=int, default=50000)
    args = ap.parse_args()

    rows = list(iter_blk_headers(args.blk, probe.CHAINS[args.chain]["magic"], max_headers=args.limit))
    print(f"loaded={len(rows)}")
    for i in range(min(3, len(rows))):
        raw80, digest, prev = rows[i]
        ver, _, mr, ts, bits, nonce = struct.unpack("<I32s32sIII", raw80)
        print(
            f"#{i} ver={ver} ts={ts} bits=0x{bits:08x} nonce={nonce} "
            f"dsha256={digest[::-1].hex()[:16]}... prev={prev[::-1].hex()[:16]}..."
        )

    digests = {d for _, d, _ in rows}
    prevs = [p for _, _, p in rows]
    print("prev_in_own_dsha256_set:", sum(1 for p in prevs if p in digests))
    print("unique_prev_count:", len(set(prevs)), "unique_dsha256_count:", len(digests))

    # Check if h1.prev matches any 32-byte slice or sha256 variant of h0.raw80
    if len(rows) >= 2:
        r0, d0, _ = rows[0]
        _, d1, p1 = rows[1]
        variants = {
            "d0": d0,
            "d0_rev": d0[::-1],
            "sha1_r0": hashlib.sha256(r0).digest(),
            "sha1_r0_rev": hashlib.sha256(r0).digest()[::-1],
            "r0_head32": r0[:32],
            "r0_tail32": r0[-32:],
        }
        hits = [k for k, v in variants.items() if v == p1]
        print("h1.prev matches h0 variants:", hits)
        print("h0_dsha256_hex:", d0[::-1].hex())
        print("h1_prev_hex:  ", p1[::-1].hex())


if __name__ == "__main__":
    main()
