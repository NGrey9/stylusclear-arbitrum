# StylusClear — Real-Time `USDG` Multi-Party Invoice Netting & B2B Treasury Clearing Engine

> **Built for [Arbitrum Open House São Paulo: Online Buildathon](https://www.hackquest.io/hackathons/Arbitrum-Open-House-Sao-Paulo-Online-Buildathon) (`$100,000 USDG` · HackQuest · Submission Window `2027-02-08 → 2027-03-01 02:59 UTC`)**  
> **Repository:** [https://github.com/NGrey9/stylusclear-arbitrum](https://github.com/NGrey9/stylusclear-arbitrum) · **Live Browser Simulator (GitHub Pages):** [https://ngrey9.github.io/stylusclear-arbitrum/](https://ngrey9.github.io/stylusclear-arbitrum/)  
> **Stack:** Rust 1.99 Stylus-Ready Kernel (`0` external crates) · Solidity `0.8.24` Atomic `USDG` Vault (`Foundry`, `0` external libs) · Node 24 TypeScript + Native Treasury MCP Server (`0` external npm deps) · Zero-Install Offline Browser Simulator (`docs/`, Strict CSP `connect-src 'none'`).

---

## Why StylusClear?

Cross-border B2B supply chains connecting **Brazil / LATAM ↔ US ↔ EU ↔ APAC** hemorrhage working capital and stablecoin liquidity when companies settle gross reciprocal invoices one-by-one. If 5 trading partners owe each other `$1,590,000 USDG` in overlapping freight, customs, packaging, and export invoices, gross settlement forces `$1,590,000 USDG` of on-chain transfers and working-capital lockup—even when the true net residual across all 5 companies is only **`$200,000 USDG`** (`87.42%` liquidity eliminated, with 1 party settling `$720,000` of gross flow with **`$0.000000 USDG`** cash movement).

**StylusClear** combines:
1. **Deterministic Rust 1.99 Stylus-Ready Netting Kernel (`stylus-kernel/`):** Pure `u128`/`i128` 6-decimal Paxos `USDG` math (zero floats, zero external crates). Performs Stage 1 Bilateral Offsetting (`A ↔ B`), Stage 2 Polynomial-Time Canonical BFS Multilateral Directed Cycle Elimination, and Stage 3 Minimum-Cash-Flow Vault Clearing Legs + Peer Transfers, emitting a deterministic **Conservation-of-Value Proof** (`sum(netDebits) == sum(netCredits)`) with both SHA-256 Merkle/seal digests and an Ethereum Keccak-256 `evmSettlementHash`.
2. **Atomic Solidity Clearing Contracts (`contracts/` + `test/StylusClear.t.sol`):** `MockUSDG.sol` (Paxos 6-decimal ERC-20) + `IStylusNettingEngine.sol` (Arbitrum Stylus WASM interop interface) + `USDGNettingVault.sol` (atomic single-transaction multi-party `USDG` clearing with EIP-712 operator signature verification, EIP-2 low-`s` anti-malleability check, `settledBatches` replay guard, custom `ReentrancyGuard`, pause circuit-breaker, strictly sorted disjoint legs check in `O(D+C)` gas, and post-condition `vaultBalanceAfter == vaultBalanceBefore` proving **`0` dust loss**).
3. **Native Treasury MCP Server (`src/mcp-server.ts`):** `stdio` JSON-RPC 2.0 (supporting both **NDJSON** and **`Content-Length`** framing, MCP `2025-11-25`) exposing 3 tools for AI treasury copilots:
   - `stylusclear_compute_netting`
   - `stylusclear_simulate_usdg_batch`
   - `stylusclear_verify_conservation_proof`
4. **Zero-Install Interactive Browser Simulator (`docs/`):** Hosted at [https://ngrey9.github.io/stylusclear-arbitrum/](https://ngrey9.github.io/stylusclear-arbitrum/) — 100% offline Strict CSP (`connect-src 'none'`), zero CDN, zero XSS sinks (`0` `innerHTML`/`outerHTML`/`eval`/inline `on*`/`style=`), interactive SVG Gross vs Netted flow graph, 3 LATAM/Global `USDG` scenarios, and exportable Arbitrum `USDG` Settlement Proof (`.json` and XSS-escaped Printable `.html`).

---

## 4-Way Cryptographic Hash Parity (Rust ↔ Solidity ↔ TypeScript ↔ Browser)

All four independent runtimes compute the **exact same 32-byte Ethereum Keccak-256 `evmSettlementHash`** for the default São Paulo–US–EU 5-Party Supply-Chain Cycle (`ARB-SP-2027-CYCLE-001`, Arbitrum Sepolia `chainId = 421614`):

```text
evmSettlementHash : 0x288f00859297f92e848c69b3039a150d6ede9079aab013507c4ca0333ef594a4
invoiceMerkleRoot : 0x13bb4fd1be9a5cc61ec1dca4168113570dd4bd2f3ba3ab0db3f66f35d73c2cff
settlementDigest  : 0x16f3bdf13058298a9a5548659b412711d22fc914132dc84485db06e55d73b2ff
```

---

## Architecture Overview

```text
  [B2B Invoices (6-dec USDG)]
               │
               ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │  Rust 1.99 Stylus-Ready Netting Kernel (stylus-kernel/, 0 crates)   │
  │  1. Exact Bilateral Compression (A <-> B)                           │
  │  2. Canonical BFS Multilateral Cycle Elimination (O(E·V·(V+E)))     │
  │  3. Exact u128 Net Positions + SHA-256 Merkle + Keccak-256 Hash     │
  └─────────────────────────┬───────────────────────────────────────────┘
                            │ ConservationProof + Sorted Disjoint Legs
               ┌────────────┴────────────────┐
               ▼                             ▼
  ┌──────────────────────────┐  ┌───────────────────────────────────────┐
  │  Solidity Clearing Vault │  │  TypeScript CLI + Treasury MCP Server │
  │  USDGNettingVault.sol    │  │  • stylusclear_compute_netting        │
  │  • EIP-712 + ReplayGuard │  │  • stylusclear_simulate_usdg_batch    │
  │  • IStylusNettingEngine  │  │  • stylusclear_verify_conservation... │
  │  • Reentrancy + Pause    │  └───────────────────────────────────────┘
  │  • Atomic 0-Dust USDG    │
  └──────────────────────────┘
```

---

## Curated B2B `USDG` Scenarios

| Scenario | Entities & Invoices | Gross Volume (`USDG`) | Net Atomic (`USDG`) | Liquidity Saved | Status |
| :--- | :---: | ---: | ---: | ---: | :---: |
| **1. São Paulo–US–EU 5-Party Supply-Chain Cycle** (`latam-cycle`) | 5 entities · 8 invoices | `1,590,000.000000` | `200,000.000000` | **`1,390,000.000000` (`87.42%`)** · 1 party `$0` cash | `VERIFIED` |
| **2. High-Volume Agency Subcontractor Netting** (`agency-netting`) | 6 entities · 10 invoices | `845,000.000000` | `170,000.000000` | **`675,000.000000` (`79.88%`)** · 3 debtors / 3 creditors | `VERIFIED` |
| **3. Unbalanced / Tampered Batch Rejected** (`unbalanced-attack`) | 3 entities · 3 invoices (+25k credit tamper + bad seal + replay) | `350,000.000000` | `60,000` vs `85,000` | Blocked on-chain & off-chain | `REJECTED` |

---

## Repository Structure

```text
stylusclear-arbitrum/
├── .github/workflows/ci.yml        # Rust + Foundry + Node 24 + Playwright CI
├── stylus-kernel/                  # Rust 1.99 Stylus-ready netting kernel (0 crates)
│   ├── Cargo.toml
│   ├── Cargo.lock
│   └── src/
│       ├── lib.rs                  # Public exports + 8 unit & 256-graph fuzz tests
│       ├── main.rs                 # CLI binary (net, scenario, self-test)
│       ├── netting.rs              # Deterministic u128 netting, BFS cycle peeling, gas model
│       ├── keccak256.rs            # Pure-Rust Ethereum Keccak-256 + EVM leg/batch hashing
│       ├── sha256.rs               # Pure-Rust FIPS 180-4 SHA-256
│       └── json.rs                 # Pure-Rust zero-dep JSON parser & serializer
├── contracts/                      # Solidity 0.8.24 Arbitrum USDG contracts (0 external libs)
│   ├── MockUSDG.sol                # Paxos USDG (6-decimal ERC-20 + pause compliance)
│   ├── IStylusNettingEngine.sol    # Arbitrum Stylus WASM verifier interop interface
│   └── USDGNettingVault.sol        # Atomic clearing vault (EIP-712, replay guard, 0 dust)
├── test/
│   └── StylusClear.t.sol           # Foundry test & fuzz suite (9 tests, 2x256 fuzz runs)
├── src/                            # Node 24 TypeScript engine, CLI & MCP server (0 deps)
│   ├── core/crypto.ts              # Pure-TS Keccak-256 + SHA-256 + EVM hash parity
│   ├── core/netting-engine.ts      # Deterministic BigInt netting + vault simulation
│   ├── cli.ts                      # CLI entrypoint
│   └── mcp-server.ts               # Native stdio MCP JSON-RPC 2.0 (NDJSON + Content-Length)
├── tests/
│   ├── netting-parity.test.ts      # Live Rust <-> TS parity + vault simulation tests
│   ├── mcp-server.test.ts          # Live MCP stdio E2E subprocess tests
│   └── playwright-subpath-audit.py # Chromium /stylusclear-arbitrum/ audit (1440x900, 390x844, XSS)
├── docs/                           # Zero-install browser simulator (Strict CSP, 0 CDN)
│   ├── .nojekyll
│   ├── favicon.svg
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── foundry.toml
├── package.json
├── tsconfig.json
├── HACKQUEST_SUBMISSION.md
├── SECURITY.md
├── CONTRIBUTING.md
├── CHANGELOG.md
├── README.md
└── LICENSE
```

---

## Quickstart & Full Verification Commands

### 1. Rust 1.99 Stylus-Ready Kernel (`0` external crates)
```bash
cd stylus-kernel
cargo test
cargo build --release
./target/release/stylusclear-kernel self-test
./target/release/stylusclear-kernel scenario latam-cycle --pretty
```

### 2. Solidity Foundry Suite + Fuzzing (`>= 256` runs per fuzz target)
```bash
forge test -vv
```

### 3. TypeScript Check, Node 24 Parity & Live MCP E2E Tests
```bash
node --check docs/app.js
node --test ./tests/*.test.ts
node ./src/cli.ts scenario latam-cycle
```

### 4. Playwright Chromium Subpath Security & Visual Audit (`/stylusclear-arbitrum/`)
```bash
python ./tests/playwright-subpath-audit.py
```

---

## Security, Contributing & Governance

- **Security Policy:** [SECURITY.md](./SECURITY.md)
- **Contributing Guide:** [CONTRIBUTING.md](./CONTRIBUTING.md)
- **Changelog:** [CHANGELOG.md](./CHANGELOG.md)
- **HackQuest Buildathon Dossier:** [HACKQUEST_SUBMISSION.md](./HACKQUEST_SUBMISSION.md)

---

## License

MIT — Copyright (c) 2026 Nguyen Thanh Nhan / VeriStack Studio. See [LICENSE](./LICENSE).
