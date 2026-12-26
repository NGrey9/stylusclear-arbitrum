# HackQuest Submission Dossier — StylusClear

**Hackathon:** [Arbitrum Open House São Paulo: Online Buildathon](https://www.hackquest.io/hackathons/Arbitrum-Open-House-Sao-Paulo-Online-Buildathon) *(Arbitrum Foundation × Robinhood Chain)*  
**Prize Pool:** `$100,000 USDG` *(Overall `$55k`: `$30k/$15k/$10k` · Promising Products `$15k`: `$7k/$5k/$3k` · Milestone Grants `$30k`)*  
**Submission Window:** `2027-02-08 03:01 UTC → 2027-03-01 02:59 UTC` *(Winners announced `2027-03-08 17:00 UTC`)*  
**Project Name:** **StylusClear** — Real-Time `USDG` Multi-Party Invoice Netting & LATAM/Global B2B Treasury Clearing Engine  
**Public Repository:** [https://github.com/NGrey9/stylusclear-arbitrum](https://github.com/NGrey9/stylusclear-arbitrum)  
**Live Interactive Simulator (GitHub Pages):** [https://ngrey9.github.io/stylusclear-arbitrum/](https://ngrey9.github.io/stylusclear-arbitrum/)

---

## 1. Eligibility & Rule Compliance Confirmation

Verified directly from the official Arbitrum Open House São Paulo: Online Buildathon rules on HackQuest:
- **Global Online Eligibility:** Open worldwide to online builders (LATAM residency is not required for online prizes; top 3 overall receive an optional Founder House invitation in São Paulo).
- **Pre-Build Policy:** Explicitly permitted — *"Bring an existing project or start from scratch. No compromises."*
- **AI-Assisted Engineering:** Explicitly welcomed by HackQuest (*"Prepare with AI"*).
- **Technical Alignment:** Targets **Arbitrum One / Arbitrum Sepolia** using **Rust (Arbitrum Stylus WASM architecture)** + **Solidity `0.8.24`** + **Paxos `USDG`** (6-decimal regulated Global Dollar stablecoin rails).
- **Payout Compliance Note:** Maintain complete archival records of hackathon rules, winning confirmation notice, KYC receipt, and on-chain `USDG` settlement transaction hashes through regulated compliant rails.

---

## 2. The Real-World B2B Treasury Problem

Cross-border B2B trade corridors linking **São Paulo / Santos (Brazil) ↔ Miami (US) ↔ Rotterdam (EU) ↔ Singapore (APAC)** suffer from acute stablecoin liquidity fragmentation:
- Exporters, freight forwarders, port terminals, packaging suppliers, and roasters routinely hold **overlapping bilateral and multilateral obligations** across the same monthly settlement epoch.
- Settling gross invoices one-by-one forces each company to pre-fund **100% of gross payables** in stablecoins, burning working capital, FX spread, and L2 transfer gas on money that ultimately loops back to the original sender.
- In our flagship São Paulo coffee-export supply-chain cycle (`ARB-SP-2027-CYCLE-001`), **5 entities owe `$1,590,000.000000 USDG` gross** across 8 invoices, yet **exact multilateral netting clears every single obligation with only `$200,000.000000 USDG` of atomic net cash movement (`87.42%` liquidity eliminated)**—and Paulista Café Exportadora settles `$720,000` of combined payable/receivable flows with **`$0.000000 USDG`** cash outflow.

---

## 3. Arbitrum Stylus (Rust WASM) Gas Benchmark Rationale

Why is **Arbitrum Stylus + Solidity** uniquely suited for real-time multilateral treasury netting?
1. **Compute-Intensive Graph & Cycle Verification in Rust WASM:**
   - Verifying multilateral invoice matrices (`O(V² + E)`), peeling elementary directed cycles via canonical BFS, checking sorted disjoint participant arrays, and computing exact `u128` conservation proofs are heavy loop/memory operations in the EVM interpreter (256-bit stack overhead, memory expansion penalties).
   - Under Arbitrum Stylus's **Ink** metering (`10,000 ink = 1 gas`), Rust compiled to WASM executes tight `u128` loops and cryptographic hashing at roughly **10×–15× lower compute gas** than equivalent pure-Solidity EVM bytecode, while staying 100% deterministic with zero floating-point arithmetic.
2. **Transparent Benchmark Model (No Fabricated Mainnet Claims):**
   - StylusClear exposes a deterministic, auditable gas comparison model (`compute_gas_benchmark` in `stylus-kernel/src/netting.rs` and `src/core/netting-engine.ts`) parameterized by `(K invoices, V participants, L net legs, C eliminated cycles)` with Arbitrum's `10,000 ink/gas` conversion:
     - **Scenario 1 (`latam-cycle`, 8 invoices, 5 parties, 4 atomic legs, 4 cycles):**
       - Naive Gross EVM Settlement (8 separate ERC-20 transfers): **`473,000` gas**
       - Netted Pure-Solidity EVM Verification + Clearing: **`352,450` gas** (`126,450` compute gas)
       - **StylusClear Hybrid (Stylus WASM Verification + `USDGNettingVault`):** **`244,015` gas** (`22,015` WASM compute gas = **`220,150,000` ink**)
       - **Result:** **`82.58%` compute gas reduction** vs pure EVM loops, and **`48.41%` total L2 gas reduction** vs naive gross settlement!
3. **Seamless Solidity Interoperability (`IStylusNettingEngine.sol`):**
   - `USDGNettingVault.sol` directly invokes `IStylusNettingEngine(stylusVerifier).verifyConservation(...)` during atomic settlement, demonstrating Arbitrum's flagship Rust Stylus ↔ Solidity EVM composability.

---

## 4. Paxos `USDG` Integration & Formal Safety Guarantees

- **Exact 6-Decimal Paxos `USDG` Representation:** Every component (Rust `u128`, Solidity `uint256`, TypeScript `BigInt`, Browser JS `BigInt`) operates strictly in 6-decimal atomic micro-USDG (`1 USDG = 1,000,000` units)—eliminating IEEE-754 rounding drift forever.
- **On-Chain Atomic Vault Invariants (`USDGNettingVault.sol`):**
  1. **Zero Dust Loss Post-Condition:** Asserts `usdg.balanceOf(address(this)) == balanceBefore` after all debtor collections and creditor disbursements.
  2. **Exact Conservation Law:** Enforces `sum(debtorAmounts) == sum(creditorAmounts) == expectedNetVolume > 0`.
  3. **Canonical Disjoint Legs in `O(D + C)` Gas:** Enforces strictly ascending debtor and creditor address lists (preventing duplicate participants without storage maps) and runs a two-pointer intersection scan guaranteeing `debtors ∩ creditors = ∅`.
  4. **EIP-712 Signature Authorization & Replay Protection:** Verifies `clearingOperator` EIP-712 signatures with strict EIP-2 `s <= secp256k1n/2` anti-malleability checks, enforces `deadline >= block.timestamp`, and marks `settledBatches[settlementHash] = true` before external ERC-20 calls (Checks-Effects-Interactions).
  5. **Defense-in-Depth:** Custom `ReentrancyGuard` (verified against a live reentrant malicious token attack in Foundry) + owner-controlled emergency `pause()` / `unpause()` circuit-breaker + `maxBatchParticipants` DoS bound.
- **4-Way Cross-Language Hash Parity:** Rust (`stylus-kernel`), Solidity (`USDGNettingVault.sol`), TypeScript (`src/core/crypto.ts`), and Browser JS (`docs/app.js`) all derive the identical Ethereum Keccak-256 settlement hash `0x288f00859297f92e848c69b3039a150d6ede9079aab013507c4ca0333ef594a4` for Scenario 1.

---

## 5. 3-Minute HackQuest Video Demo Script

- **0:00 – 0:30 | The LATAM B2B Liquidity Bottleneck:** Open the Zero-Install Browser Simulator (`https://ngrey9.github.io/stylusclear-arbitrum/`). Highlight Scenario 1 (*São Paulo–US–EU 5-Party Supply-Chain Cycle*): toggle to **Gross Invoices** view showing 8 tangled cross-border arrows totaling `$1,590,000 USDG`.
- **0:30 – 1:15 | Instant Multilateral Netting & Stylus WASM Efficiency:** Toggle to **Netted Vault Flows** view. Point out how 1 bilateral offset (`$280k`) + 3 multilateral cycles (`$830k`) + pass-through compression (`$280k`) cut required `USDG` liquidity from **`$1,590,000` → `$200,000` (`87.42%` saved)**, leaving Paulista Café Exportadora at **`$0.000000` cash outflow** while Stylus WASM cuts verification compute gas by **`82.58%`**. Export the verifiable `.json` and Printable `.html` Settlement Proof.
- **1:15 – 2:00 | Adversarial Security Guardrails & Foundry Fuzzing:** Click **Scenario 3 (*Unbalanced / Tampered Batch Rejected*)** showing instant deterministic rejection (`ERR_CONSERVATION_VIOLATION`, `ERR_PROOF_SEAL_MISMATCH`, `ERR_REPLAY_BATCH_HASH`). Switch to terminal and run `forge test -vv` showing `9/9 PASS` including **512 total Foundry fuzz runs** (`256` conservation + `256` unbalanced revert proofs) and exact Rust ↔ Solidity hash parity (`testSettlementHashMatchesRustStylusKernelVector`).
- **2:00 – 2:40 | Rust 1.99 Stylus Kernel + Native Treasury MCP Server:** Run `stylusclear-kernel self-test` and `node --test ./tests/*.test.ts` proving 100% byte-for-byte Rust ↔ TypeScript parity and live `stdio` MCP agent tool execution (`stylusclear_compute_netting`, `stylusclear_simulate_usdg_batch`, `stylusclear_verify_conservation_proof`).
- **2:40 – 3:00 | Arbitrum Sepolia / One Roadmap:** Highlight next-step Stylus SDK deployment of `stylus-kernel` bytecode to Arbitrum Sepolia/One paired with live Paxos `USDG` contract address and ERC-2612 permit batching for single-click B2B CFO sign-off.

---

## 6. Verified Test & Audit Evidence (Executed Against Public Release `HEAD`)

All checks below were executed directly against this release repository with **0 external crates, 0 external npm dependencies, 0 external Foundry libraries, 0 warnings, and 0 failures**:

| Verification Layer | Command Executed | Actual Result |
| :--- | :--- | :--- |
| **Rust 1.99 Stylus Kernel** | `cargo test && cargo build --release` | **PASS `8/8` tests** (incl. NIST SHA-256, Ethereum Keccak-256, 256-graph randomized conservation fuzzing), release binary built with **`0` warnings** |
| **Solidity 0.8.24 Foundry** | `forge test -vv` | **PASS `9/9` tests (`0` warnings)** — incl. `testSettlementHashMatchesRustStylusKernelVector`, EIP-712 + replay guard, reentrancy block, pause/Stylus hook, **`testFuzz_ConservationOfUSDGValueAndZeroDust` (`256` runs)**, **`testFuzz_UnbalancedBatchAlwaysReverts` (`256` runs)** |
| **TypeScript Strict Typecheck** | `tsc -p tsconfig.json --noEmit` | **EXIT `0` (`0` errors)** |
| **Node 24 Parity & Live MCP E2E** | `node --test ./tests/*.test.ts` | **PASS `7/7` tests** — live Rust binary ↔ TS 100% parity across all scenarios + custom fractional batch; live MCP `stdio` subprocess in both **NDJSON** and **`Content-Length`** framing across all 3 tools |
| **Playwright Chromium Subpath Audit** | `python ./tests/playwright-subpath-audit.py` | **PASS `/stylusclear-arbitrum/`** — Desktop `1440×900` & Mobile `390×844`: `0` console/page/network/overflow errors, 4-way hash parity (`0x288f0085...`) verified inside Chromium, all 3 scenarios verified, active XSS probe passed (`window.__xss === undefined` on both live DOM and Printable HTML report), `0` GH013 secrets, `0` placeholders |
