<div align="center">

# ThebCC.news

**Technical Whitepapers & Off-Chain Protocol Specifications for Original BitconnectCoin (`BCC`) Software**

*Zero Secondary Tokens • Local-First Determinism • User-Activated Community Engineering*

[![Original Software](https://img.shields.io/badge/Core-bitconnectcoin-F7931A?style=flat-square)](https://github.com/bitconnectcoin)
[![Community Hub](https://img.shields.io/badge/Interface-thebcc.app-111111?style=flat-square)](https://thebcc.app)

</div>

---

### Ethos & Scope

`ThebCC.news` is an open-source technical archive of architectural whitepapers, local telemetry specifications, and off-chain design documents built around the original [**`bitconnectcoin`**](https://github.com/bitconnectcoin) reference client.

* **Original Protocol Only:** Every specification in this archive is written exclusively to support and extend utility around the original `bitconnectcoin` codebase and blockchain (`blk0001.dat`).
* **No Secondary Tokens:** None of the architectures, telemetry tools, or off-chain concepts documented here introduce new tokens, sidechains, wrapped assets, or on-chain bloat.
* **Local-First & Self-Sovereign:** Specifications prioritize read-only binary inspection, offline determinism, zero-RPC attack surfaces, and user-activated adoption without reliance on centralized platforms.

---

### Published Whitepapers

| # | Project & Whitepaper | Domain |
| :--- | :--- | :--- |
| **WP-01** | [**Zero-RPC Binary Forensics & Live PoS Telemetry**](./01-zero-rpc-binary-forensics/) | Read-only `blk0001.dat` parsing, `0x325e6f86` magic-header framing, UTXO Gini metrics & live cadence |

---

### Repository Layout

```text
ThebCC.news/
├── README.md
└── 01-zero-rpc-binary-forensics/
    ├── README.md
    └── *.pdf / *.odt / *.txt / *.md
