# BitConnect (`BCC`) & BitConnectX (`BCCX`) RAM-Only Light Probe Precursor To bitconnectPython Light-Node

Watch-only, zero-RPC, RAM-only Python P2P header and inventory (`inv`) probe for **BCC** and **BCCX**, built without full-chain disk indexers or C++ dependencies.

## Screenshots

| Dashboard Live |
| :---: |
| ![ Dashboard Live](screenshots/dashboard-live.PNG) |

## What Has Been Verified

* **Live P2P Handshake & Framing**
  * Endpoints probed on `chainconnect.network`:
    * `BCC`: port `9239`, magic `325e6f86`, observed height `2429922` (`/Satoshi:1.1.0/`)
    * `BCCX`: port `33089`, magic `b8087209`, observed height `655646` (`/Satoshi:1.0.0/`)
  * `headers` payloads use an **82-byte stride** (80-byte header + 2 trailing zero bytes in observed batches; `payload_len=164003` for `count=2000`).
  * P2P message framing and checksums continue to use standard double-SHA256 (`dsha256`).
* **Header Linkage Discovery (`prev_hash`)**
  * Standard `dsha256` over the 80-byte header produced `0/1999` links on the wire and `0/49999` in `blk0001.dat`.
  * Cross-checking against read-only `blk0001.dat` files in Roaming app data confirmed that block parent linkage uses **Scrypt** (`hashlib.scrypt(raw80, salt=raw80, n=1024, r=1, p=1, dklen=32)` in internal byte order), not `dsha256`.
* **Multi-Batch RAM Crawling**
  * Single-batch (`2000` headers): `contiguous_links=1999/1999`, `mismatches=0`, `chain_linked=True` on both `BCC` (`9239`) and `BCCX` (`33089`) with `--hash-mode scrypt`.
  * Multi-batch (`--max-batches 3` on `BCC`): `6000` headers in RAM, `contiguous_links=5999/5999`, `mismatches=0`, `chain_linked=True`, with exponential locator stepping (`1` -> `14` -> `15`).

## Scope Note

This codebase is currently a **watch-only, read-only P2P header and `inv` probe** (with `ping`/`pong` keepalive and a bounded `deque` ring buffer in RAM). It does **not** run a live Proof-of-Stake consensus engine, stake/mint blocks, or perform full UTXO/state validation.

## Workspace Files

* `light_headers_probe.py` — Main RAM-only probe (`version`/`verack`, `getheaders`, multi-batch locator stepping, `--hash-mode`, `ping`/`pong`, `inv` ring buffer, `--diag`).
* `diag_linkage.py` — Hypothesis sweep for candidate header hash rules on live batches.
* `blk_cross_check.py` — Read-only (`"rb"`) cross-check comparing local `blk*.dat` headers against live `headers` responses.
* `check_blk_hash_rule.py` — Read-only inspection of `blk0001.dat` header fields and digest variants.

## Resume Commands (PowerShell)

```powershell
cd "C:\Users\Work Laptop\Desktop\bitconnectPython light-node"

# Syntax check
python -W error -m py_compile .\light_headers_probe.py

# BCC multi-batch Scrypt check
python .\light_headers_probe.py --chain bcc --host chainconnect.network --port 9239 --hash-mode scrypt --max-batches 3 --timeout 30

# BCCX Scrypt check
python .\light_headers_probe.py --chain bccx --host chainconnect.network --port 33089 --hash-mode scrypt --timeout 30

# Keepalive + inv ring buffer watch
python .\light_headers_probe.py --chain bcc --host chainconnect.network --port 9239 --hash-mode scrypt --watch 15 --diag
```

## Next Steps for Tomorrow

1. Run a multi-batch crawl on `BCCX` (`33089`) to confirm stepping past `2000` headers.
2. Add a `--max-headers` / stop-at-tip guard and tighten duplicate-batch detection beyond endpoint signatures.
3. Expose a structured read-only status summary (peer telemetry, RAM header count, linkage status, stop reason, latest `inv` items) for UI/router integration.