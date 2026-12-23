## ThebCC.info - BCC Mining Telemetry Widget (v1.0) & Technical Whitepaper

Formal **Version 1.0** release of the **`ThebCC.info - BCC Mining Telemetry Widget`**, the inaugural desktop utility in the **ThebCC.info** open-source ecosystem, accompanied by its complete technical whitepaper: *Zero-RPC Passive Binary Telemetry and Deterministic Replay for Proof-of-Stake Blockchains*.

### Architectural & Security Guarantees
* **Zero-RPC & Zero-Socket Operation:** Reads public block history directly from `blk0001.dat` via read-only (`"rb"`) handles—eliminating JSON-RPC credentials (`rpcuser`/`rpcpassword`), open localhost ports, and wallet unlock exposure.
* **Strict Zero-Byte Disk Footprint:** Runs purely in volatile memory (`1.38 MB` peak parser RAM; `0.1 ms` idle polling latency) with zero databases, zero logs, and zero Windows Registry or OS setting changes.
* **Forensic Telemetry & 100-Block Replay:** Tracks Proof-of-Stake split ratios, zero-index `scriptPubKey` staker fingerprints (`SHA256` 6-hex prefix), Gini output dispersion, double-SHA256 leading-zero bit depth, a 50-block interactive tape, and a 100-block chronological replay (`250 ms/block`, shortcut `R` or `Space`).
* **Self-Contained Releases:** Packaged as standalone, double-clickable native builds for **Windows (`.exe`)**, **macOS (`.app` in `.zip`)**, and **Linux / Ubuntu (`.tar.gz`)** requiring no Python setup.

**Repository & Documentation:** <https://github.com/ThebCC/ThebCC.info>
*The complete v1.0 Technical Whitepaper (`.pdf`) is attached alongside this release notice.*
