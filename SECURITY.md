# Security Policy

## Supported Versions

Security updates are maintained for the active `1.x` release line:

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities publicly in GitHub Issues, Discussions, or Pull Requests before coordinated triage is complete.

Report vulnerabilities privately through either channel:

1. **GitHub Private Vulnerability Reporting (Preferred):**
   [https://github.com/NGrey9/stylusclear-arbitrum/security/advisories/new](https://github.com/NGrey9/stylusclear-arbitrum/security/advisories/new)
2. **Direct Maintainer Security Email:**
   `nguyennhanqng123@gmail.com` (subject prefix: `[StylusClear Arbitrum Security]`)

Please include:
- Affected component (`stylus-kernel/`, `contracts/`, `src/core/netting-engine.ts`, `src/core/crypto.ts`, `src/cli.ts`, `src/mcp-server.ts`, or `docs/`) and version or commit SHA.
- Minimal sanitized reproduction steps (Rust unit test, Foundry test snippet, JSON invoice batch payload, or MCP JSON-RPC request — never transmit real production private keys or confidential treasury data) and observed vs. expected behavior.
- Potential financial, cryptographic, or protocol impact (e.g., conservation-of-value drift, EIP-712 signature malleability, replay guard bypass, reentrancy/dust loss in `USDGNettingVault.sol`, Keccak-256 hash divergence across Rust/Solidity/TS/Browser, or browser simulator XSS).

## Response & Remediation SLA

We follow coordinated vulnerability disclosure practices aligned with OpenSSF guidelines:

- **Initial Acknowledgement:** Within **48 hours** of report receipt.
- **Triage & Severity Classification:** Within **5 business days**, confirming reproducibility and remediation target.
- **Critical Smart Contract, Cryptographic, or Clearing-Invariant Bugs:** Prioritized for emergency patch and regression test coverage within **24–72 hours** of verification.
- **Standard Coordinated Disclosure Window:** **90 calendar days** from initial report, or earlier by mutual agreement once a verified fix is published.
- **Credit:** Reporters are credited in `CHANGELOG.md` and GitHub Security Advisories unless anonymity is requested.

## Security Architecture & Verified Invariants

StylusClear enforces the following invariants verified across Rust `cargo test`, Foundry `forge test`, Node 24 parity/MCP tests, and Playwright Chromium audits:

1. **Exact Conservation of Value & Zero Dust Loss (`contracts/USDGNettingVault.sol`):** Every atomic clearing transaction enforces `sum(debtorAmounts) == sum(creditorAmounts) == expectedNetVolume > 0` and asserts `usdg.balanceOf(address(this)) == balanceBefore` post-settlement, verified across `512` Foundry fuzz runs.
2. **Canonical Sorted Disjoint Legs (`O(D+C)`):** Rejects duplicate debtors, duplicate creditors, zero addresses, and intersecting debtor/creditor sets without unbounded storage loops.
3. **EIP-712 Anti-Malleability & Replay Protection:** Validates `clearingOperator` EIP-712 typed-data signatures with strict EIP-2 `s <= SECP256K1_HALF_N`, deadline enforcement, and Checks-Effects-Interactions `settledBatches[settlementHash] = true` replay guard.
4. **Defense-in-Depth Clearing Guards:** Custom `ReentrancyGuard`, owner pause circuit-breaker, `maxBatchParticipants` DoS bound, and live `IStylusNettingEngine` verification hook.
5. **4-Way Deterministic Cryptographic Parity:** Pure `u128`/`BigInt`/`uint256` 6-decimal Paxos `USDG` math (zero floats) producing byte-identical Ethereum Keccak-256 `evmSettlementHash` across Rust, Solidity, TypeScript, and Browser JS.
6. **Strict-CSP Offline Browser Simulator (`docs/`):** Enforces `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'self'; object-src 'none';` with zero CDNs, zero unsafe DOM HTML sinks, zero inline handlers/styles, and XSS-escaped printable Settlement Proof HTML exports.
7. **Zero External Dependencies & Zero Committed Secrets:** `0` Rust crates, `0` Foundry libs, `0` npm runtime dependencies, and zero committed private keys or live deployment credentials.
