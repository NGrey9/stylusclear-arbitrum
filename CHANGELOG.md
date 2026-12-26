# Changelog

All notable changes to **StylusClear (`stylusclear-arbitrum`)** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-26

### Added
- **Rust 1.99 Stylus-Ready Netting Kernel (`stylus-kernel/`):**
  - Zero-dependency (`0` external crates) deterministic `u128`/`i128` 6-decimal Paxos `USDG` engine performing Stage 1 Bilateral Offsetting, Stage 2 Canonical BFS Multilateral Directed Cycle Elimination, and Stage 3 Minimum-Cash-Flow Vault Clearing Legs + Peer Transfers.
  - Pure-Rust FIPS 180-4 SHA-256 (`sha256.rs`), Ethereum Keccak-256 (`keccak256.rs`), and zero-dep JSON parser/serializer (`json.rs`).
  - Deterministic Arbitrum Stylus Ink vs. EVM compute gas benchmark model and `8/8` unit + 256-graph randomized conservation fuzz tests (`0` compiler warnings).
- **Atomic Arbitrum `USDG` Clearing Smart Contracts (`contracts/`, `test/StylusClear.t.sol`):**
  - `MockUSDG.sol`: 6-decimal Paxos `USDG` ERC-20 mock with compliance pause controls.
  - `IStylusNettingEngine.sol`: Arbitrum Stylus WASM verifier interop interface.
  - `USDGNettingVault.sol`: Atomic multi-party clearing vault with EIP-712 `clearingOperator` signature verification, EIP-2 low-`s` anti-malleability checks, Checks-Effects-Interactions `settledBatches` replay guard, custom `ReentrancyGuard`, pause circuit-breaker, `O(D+C)` strictly sorted disjoint leg verification, Stylus verifier hook, and post-condition `vaultBalanceAfter == vaultBalanceBefore` (`0` dust loss).
  - Zero-dependency Foundry suite (`9/9` tests including `2 x 256 = 512` fuzz runs and exact Rust ↔ Solidity `evmSettlementHash` vector parity `0x288f0085...`).
- **Node 24 TypeScript Engine, CLI & Native Treasury MCP Server (`src/`):**
  - Pure-TS Ethereum Keccak-256 & SHA-256 (`src/core/crypto.ts`) and `BigInt` netting/vault simulator (`src/core/netting-engine.ts`) with 100% byte-for-byte parity against the compiled Rust binary across all built-in and custom fractional batches.
  - Native `stdio` JSON-RPC 2.0 MCP server (`src/mcp-server.ts`, MCP `2025-11-25`, NDJSON & `Content-Length` framing) exposing `stylusclear_compute_netting`, `stylusclear_simulate_usdg_batch`, and `stylusclear_verify_conservation_proof`.
- **Zero-Install Offline Browser Simulator (`docs/`):**
  - Strict CSP (`connect-src 'none'`, `script-src 'self'`), zero external CDNs, zero unsafe DOM sinks, interactive SVG Gross vs. Netted flow graph, 3 curated LATAM/Global `USDG` scenarios, 4-way Keccak-256 hash parity verified inside Chromium, and 1-click `.json` + XSS-hardened Printable `.html` Settlement Proof exports.
  - GitHub Pages ready (`docs/.nojekyll`, `docs/favicon.svg`, subpath `/stylusclear-arbitrum/`).
- **Hackathon Submission, OpenSSF Governance & CI:**
  - Complete HackQuest Buildathon dossier (`HACKQUEST_SUBMISSION.md`), `README.md`, MIT `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `.gitignore`, `.gitattributes`, and `.github/workflows/ci.yml` (Rust + Foundry + Node 24 + Playwright Chromium subpath audit).
