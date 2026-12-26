# Contributing to StylusClear

Thank you for contributing to **StylusClear** — a real-time `USDG` multi-party invoice netting and B2B treasury clearing engine built on Arbitrum Stylus (Rust), Solidity `0.8.24`, Node 24 TypeScript, and a Zero-Install Strict-CSP Browser Simulator.

## Prerequisites

- **Rust `>= 1.85` (Edition 2024)** (`cargo` + `rustc`) for `stylus-kernel/`
- **Foundry (`forge`)** with Solidity `0.8.24` (`cancun`, `via_ir`) for smart contract compilation and fuzzing
- **Node.js `>= 24.0.0`** (runs native TypeScript directly with zero runtime dependencies)
- **Git**
- *(For Browser Subpath & XSS Audit)* **Python `>= 3.10`** with **Playwright** (`pip install playwright && python -m playwright install chromium`)

## Core Engineering Principles

1. **Zero External Runtime Dependencies:** Keep `[dependencies]` empty in `stylus-kernel/Cargo.toml`, `libs = []` in `foundry.toml`, and `"dependencies": {}` in `package.json` so every layer remains offline-verifiable and auditable.
2. **Exact 6-Decimal Integer Math (`u128` / `uint256` / `BigInt`):** Never introduce floating-point arithmetic into invoice amounts, net positions, cycle peeling, or liquidity savings calculations.
3. **4-Way Cryptographic Hash Parity:** Any change to batch hashing, leg serialization, or conservation proofs must maintain bit-for-bit identical `evmSettlementHash` across Rust (`stylus-kernel/`), Solidity (`contracts/USDGNettingVault.sol`), TypeScript (`src/core/crypto.ts`), and Browser JS (`docs/app.js`).
4. **Atomic On-Chain Safety (`contracts/`):** Preserve EIP-712 anti-malleability (`s <= SECP256K1_HALF_N`), Checks-Effects-Interactions replay guards, `ReentrancyGuard`, pause circuit-breaker, sorted disjoint leg validation, and zero-dust post-conditions.
5. **Strict CSP & Zero Unsafe DOM Sinks in `docs/`:** Maintain the exact Strict CSP (`connect-src 'none'`), zero external CDNs, zero `innerHTML`/`outerHTML`/`eval`/inline `on*`/`style=`, and relative `./` paths for GitHub Pages subpath compatibility (`/stylusclear-arbitrum/`).
6. **Never Commit Secrets or Private Keys:** Never commit private key PEM blocks, seed phrases, RPC API keys, or live wallet credentials.
7. **AI-Assisted Contributions:** AI-assisted pull requests are welcome provided you have personally audited every line, verified cryptographic and smart-contract invariants, passed all local checks, and noted material AI assistance in the PR description.

## Local Verification Workflow

Run every check locally before opening a pull request:

```bash
# 1. Rust 1.99 Stylus-ready kernel unit/fuzz tests + release build (0 warnings)
cd stylus-kernel && cargo test && cargo build --release && ./target/release/stylusclear-kernel self-test
cd ..

# 2. Solidity 0.8.24 Foundry unit + 512-run fuzz conservation suite
forge test -vv

# 3. Verify browser simulator JS syntax & strict TypeScript typecheck
node --check docs/app.js
tsc -p tsconfig.json --noEmit

# 4. Run Node 24 live Rust <-> TS parity & MCP stdio E2E test suite
node --test ./tests/*.test.ts

# 5. Run Playwright Chromium Subpath Audit (/stylusclear-arbitrum/, 1440x900 + 390x844 + XSS probe)
python ./tests/playwright-subpath-audit.py
```

## Pull Request Process

1. Fork [https://github.com/NGrey9/stylusclear-arbitrum](https://github.com/NGrey9/stylusclear-arbitrum) and create a focused branch from `main`.
2. Add or update Rust (`stylus-kernel/src/lib.rs`), Foundry (`test/`), Node 24 (`tests/`), or Playwright tests for every new netting rule, contract invariant, or UI flow.
3. Confirm GitHub Actions CI passes across Rust, Foundry, Node 24 (`ubuntu-latest`, `windows-latest`), and Playwright Chromium subpath jobs.
4. Update `README.md`, `HACKQUEST_SUBMISSION.md`, or `CHANGELOG.md` for user-visible changes.

## Licensing

By contributing to StylusClear, you agree that your contributions will be licensed under the [MIT License](./LICENSE).

## Security Issues

Please follow [SECURITY.md](./SECURITY.md) for private vulnerability disclosures rather than opening public issues.
