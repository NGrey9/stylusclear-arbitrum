//! StylusClear Deterministic `u128` Multi-Party USDG Invoice Netting Kernel.
//!
//! Designed for Arbitrum Stylus (Rust -> WASM) interoperability with `USDGNettingVault.sol`:
//! - Strictly deterministic integer math (`u128` / `i128`, 6-decimal Paxos USDG micro-units, 0 floats).
//! - Stage 1: Exact Bilateral Offsetting (`A <-> B`).
//! - Stage 2: Canonical Polynomial-Time Multilateral Directed Cycle Elimination (lexicographic BFS).
//! - Stage 3: Minimum-Cash-Flow Net Vault Clearing Legs + Peer-to-Peer Minimal Transfers.
//! - Cryptographic Conservation-of-Value Proof:
//!     * SHA-256 Binary Invoice Merkle Root
//!     * Ethereum Keccak-256 `evmSettlementHash` (byte-for-byte identical to `USDGNettingVault.sol`)
//!     * Independent `verify_conservation_proof` auditor checking tamper/imbalance/replay invariants.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::json::{JsonValue, escape_json_str, parse_json};
use crate::keccak256::{compute_evm_settlement_hash, decode_hex_fixed, keccak256_hex_prefixed};
use crate::sha256::{sha256, to_hex};

pub const PROTOCOL_VERSION: &str = "StylusClear-USDG-v1";
pub const USDG_DECIMALS: u32 = 6;
pub const USDG_SCALE: u128 = 1_000_000;
pub const ARBITRUM_SEPOLIA_CHAIN_ID: u64 = 421_614;
pub const DEFAULT_VAULT_ADDRESS: &str = "0x57105c1ea200000000000000000000000000a2b1";
pub const DEFAULT_USDG_TOKEN_ADDRESS: &str = "0x9a50505d600000000000000000000000000005d6";
pub const DEFAULT_DEADLINE: u64 = 1_804_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceInput {
    pub invoice_id: String,
    pub payer: String,
    pub payee: String,
    pub payer_address: String,
    pub payee_address: String,
    pub amount_atomic: u128,
    pub corridor: String,
    pub memo: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NettingBatchInput {
    pub batch_id: String,
    pub chain_id: u64,
    pub asset_symbol: String,
    pub epoch: String,
    pub vault_address: String,
    pub usdg_token_address: String,
    pub deadline: u64,
    pub invoices: Vec<InvoiceInput>,
    pub tamper_credit_delta_atomic: u128,
    pub tamper_seal: bool,
    pub simulate_replay: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EliminatedCycle {
    pub kind: String,
    pub hops: usize,
    pub nodes: Vec<String>,
    pub node_labels: Vec<String>,
    pub bottleneck_atomic: u128,
    pub gross_eliminated_atomic: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParticipantPosition {
    pub address: String,
    pub party: String,
    pub gross_payable_atomic: u128,
    pub gross_receivable_atomic: u128,
    pub net_position_atomic: i128,
    pub role: String,
    pub cash_movement_atomic: u128,
    pub liquidity_saved_atomic: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultLeg {
    pub address: String,
    pub party: String,
    pub amount_atomic: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTransfer {
    pub from_address: String,
    pub from_party: String,
    pub to_address: String,
    pub to_party: String,
    pub amount_atomic: u128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GasBenchmark {
    pub ink_per_gas: u64,
    pub naive_gross_evm_gas: u64,
    pub netted_pure_evm_gas: u64,
    pub pure_evm_compute_gas: u64,
    pub stylus_wasm_ink_compute: u64,
    pub stylus_wasm_compute_gas: u64,
    pub stylus_hybrid_total_gas: u64,
    pub gas_saved_vs_naive_gross: u64,
    pub gas_saved_vs_naive_bps: u64,
    pub compute_gas_saved_vs_pure_evm_bps: u64,
    pub reference_l2_gas_price_gwei: String,
    pub reference_eth_usd: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConservationProof {
    pub protocol: String,
    pub batch_id: String,
    pub batch_id_hash: String,
    pub chain_id: u64,
    pub asset_symbol: String,
    pub decimals: u32,
    pub epoch: String,
    pub vault_address: String,
    pub usdg_token_address: String,
    pub deadline: u64,
    pub invoice_count: usize,
    pub participant_count: usize,
    pub active_debtor_count: usize,
    pub active_creditor_count: usize,
    pub zero_net_participant_count: usize,
    pub gross_volume_atomic: u128,
    pub bilateral_offset_atomic: u128,
    pub multilateral_cycle_atomic: u128,
    pub path_compression_atomic: u128,
    pub bilateral_reduced_volume_atomic: u128,
    pub net_settlement_volume_atomic: u128,
    pub liquidity_saved_atomic: u128,
    pub liquidity_savings_bps: u64,
    pub sum_net_debits_atomic: u128,
    pub sum_net_credits_atomic: u128,
    pub conservation_balanced: bool,
    pub invoice_merkle_root: String,
    pub evm_settlement_hash: String,
    pub settlement_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationResult {
    pub valid: bool,
    pub status: String,
    pub violations: Vec<String>,
    pub checks: Vec<(String, bool)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NettingBatchResult {
    pub proof: ConservationProof,
    pub positions: Vec<ParticipantPosition>,
    pub debtor_legs: Vec<VaultLeg>,
    pub creditor_legs: Vec<VaultLeg>,
    pub peer_transfers: Vec<PeerTransfer>,
    pub eliminated_cycles: Vec<EliminatedCycle>,
    pub gas_benchmark: GasBenchmark,
    pub verification: VerificationResult,
}

pub fn normalize_evm_address(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .ok_or_else(|| format!("ERR_INVALID_ADDRESS: missing 0x prefix in '{}'", raw))?;
    if hex_part.len() != 40 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "ERR_INVALID_ADDRESS: expected 20-byte hex address, got '{}'",
            raw
        ));
    }
    let lowered = format!("0x{}", hex_part.to_ascii_lowercase());
    if lowered == "0x0000000000000000000000000000000000000000" {
        return Err("ERR_ZERO_ADDRESS: zero address is forbidden".to_string());
    }
    Ok(lowered)
}

pub fn parse_usdg_atomic(raw: &str) -> Result<u128, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("ERR_INVALID_AMOUNT: empty amount string".to_string());
    }
    if s.starts_with('-') || s.starts_with('+') {
        return Err(format!("ERR_INVALID_AMOUNT: signed amount not allowed '{}'", raw));
    }
    let mut parts = s.split('.');
    let int_part = parts.next().unwrap_or("");
    let frac_part = parts.next();
    if parts.next().is_some() {
        return Err(format!("ERR_INVALID_AMOUNT: multiple decimal points in '{}'", raw));
    }
    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("ERR_INVALID_AMOUNT: invalid integer part in '{}'", raw));
    }
    let mut whole: u128 = 0;
    for b in int_part.bytes() {
        whole = whole
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u128))
            .ok_or_else(|| format!("ERR_AMOUNT_OVERFLOW: integer overflow in '{}'", raw))?;
    }
    let mut frac: u128 = 0;
    if let Some(f) = frac_part {
        if f.is_empty() || f.len() > USDG_DECIMALS as usize || !f.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(format!(
                "ERR_INVALID_AMOUNT: fractional part must have 1..={} digits in '{}'",
                USDG_DECIMALS, raw
            ));
        }
        for b in f.bytes() {
            frac = frac * 10 + (b - b'0') as u128;
        }
        let pad = (USDG_DECIMALS as usize) - f.len();
        for _ in 0..pad {
            frac *= 10;
        }
    }
    whole
        .checked_mul(USDG_SCALE)
        .and_then(|v| v.checked_add(frac))
        .ok_or_else(|| format!("ERR_AMOUNT_OVERFLOW: u128 overflow in '{}'", raw))
}

pub fn format_usdg_atomic(value: u128) -> String {
    let whole = value / USDG_SCALE;
    let frac = value % USDG_SCALE;
    format!("{whole}.{frac:06}")
}

pub fn format_usdg_signed(value: i128) -> String {
    if value < 0 {
        format!("-{}", format_usdg_atomic(value.unsigned_abs()))
    } else {
        format_usdg_atomic(value as u128)
    }
}

pub fn compute_invoice_merkle_root(invoices: &[InvoiceInput]) -> [u8; 32] {
    if invoices.is_empty() {
        return sha256(b"STYLUSCLEAR_EMPTY_MERKLE_V1");
    }
    let mut sorted: Vec<&InvoiceInput> = invoices.iter().collect();
    sorted.sort_by(|a, b| {
        a.invoice_id
            .cmp(&b.invoice_id)
            .then_with(|| a.payer_address.cmp(&b.payer_address))
            .then_with(|| a.payee_address.cmp(&b.payee_address))
            .then_with(|| a.amount_atomic.cmp(&b.amount_atomic))
    });

    let mut level: Vec<[u8; 32]> = sorted
        .iter()
        .map(|inv| {
            let leaf = format!(
                "STYLUSCLEAR_INV_V1|{}|{}|{}|{}",
                inv.invoice_id, inv.payer_address, inv.payee_address, inv.amount_atomic
            );
            sha256(leaf.as_bytes())
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut idx = 0usize;
        while idx < level.len() {
            let left = level[idx];
            let right = if idx + 1 < level.len() {
                level[idx + 1]
            } else {
                left
            };
            let mut node_buf = Vec::with_capacity(19 + 64);
            node_buf.extend_from_slice(b"STYLUSCLEAR_NODE_V1");
            node_buf.extend_from_slice(&left);
            node_buf.extend_from_slice(&right);
            next.push(sha256(&node_buf));
            idx += 2;
        }
        level = next;
    }
    level[0]
}

#[allow(clippy::too_many_arguments)]
pub fn compute_settlement_digest(
    batch_id: &str,
    chain_id: u64,
    vault_address: &str,
    usdg_token_address: &str,
    deadline: u64,
    gross_volume_atomic: u128,
    net_settlement_volume_atomic: u128,
    sum_net_debits_atomic: u128,
    sum_net_credits_atomic: u128,
    invoice_merkle_root: &str,
    evm_settlement_hash: &str,
) -> String {
    let payload = format!(
        "STYLUSCLEAR_PROOF_V1|{batch_id}|{chain_id}|{vault_address}|{usdg_token_address}|{deadline}|{gross_volume_atomic}|{net_settlement_volume_atomic}|{sum_net_debits_atomic}|{sum_net_credits_atomic}|{invoice_merkle_root}|{evm_settlement_hash}"
    );
    format!("0x{}", to_hex(&sha256(payload.as_bytes())))
}

pub fn compute_gas_benchmark(
    invoice_count: usize,
    participant_count: usize,
    clearing_legs_count: usize,
    eliminated_cycles_count: usize,
) -> GasBenchmark {
    let k = invoice_count as u64;
    let v = participant_count as u64;
    let l = clearing_legs_count as u64;
    let c = eliminated_cycles_count as u64;
    let ink_per_gas: u64 = 10_000;

    let naive_gross_evm_gas = 21_000 + k.saturating_mul(56_500);
    let pure_evm_compute_gas = v
        .saturating_mul(v)
        .saturating_mul(1_650)
        .saturating_add(k.saturating_mul(3_400))
        .saturating_add(c.saturating_mul(14_500));
    let netted_pure_evm_gas = 42_000 + pure_evm_compute_gas + l.saturating_mul(46_000);

    let stylus_wasm_ink_compute = v
        .saturating_mul(v)
        .saturating_mul(1_350_000)
        .saturating_add(k.saturating_mul(2_800_000))
        .saturating_add(c.saturating_mul(11_000_000))
        .saturating_add(120_000_000);
    let stylus_wasm_compute_gas = stylus_wasm_ink_compute.div_ceil(ink_per_gas);
    let stylus_hybrid_total_gas = 38_000 + stylus_wasm_compute_gas + l.saturating_mul(46_000);

    let gas_saved_vs_naive_gross = naive_gross_evm_gas.saturating_sub(stylus_hybrid_total_gas);
    let gas_saved_vs_naive_bps = if naive_gross_evm_gas > 0 {
        ((gas_saved_vs_naive_gross as u128 * 10_000) / naive_gross_evm_gas as u128) as u64
    } else {
        0
    };
    let compute_gas_saved_vs_pure_evm_bps = if pure_evm_compute_gas > stylus_wasm_compute_gas {
        (((pure_evm_compute_gas - stylus_wasm_compute_gas) as u128 * 10_000)
            / pure_evm_compute_gas as u128) as u64
    } else {
        0
    };

    GasBenchmark {
        ink_per_gas,
        naive_gross_evm_gas,
        netted_pure_evm_gas,
        pure_evm_compute_gas,
        stylus_wasm_ink_compute,
        stylus_wasm_compute_gas,
        stylus_hybrid_total_gas,
        gas_saved_vs_naive_gross,
        gas_saved_vs_naive_bps,
        compute_gas_saved_vs_pure_evm_bps,
        reference_l2_gas_price_gwei: "0.10".to_string(),
        reference_eth_usd: 3_000,
    }
}

/// Core deterministic multi-party netting engine.
/// Suitable for direct compilation into Arbitrum Stylus WASM (zero external crates, pure integer math).
pub fn compute_netting(input: &NettingBatchInput) -> Result<NettingBatchResult, String> {
    if input.batch_id.trim().is_empty() {
        return Err("ERR_INVALID_BATCH_ID: batchId cannot be empty".to_string());
    }
    if input.invoices.is_empty() {
        return Err("ERR_EMPTY_BATCH: at least 1 invoice is required".to_string());
    }
    let vault_addr = normalize_evm_address(&input.vault_address)?;
    let token_addr = normalize_evm_address(&input.usdg_token_address)?;
    let vault_bytes = decode_hex_fixed::<20>(&vault_addr)?;
    let token_bytes = decode_hex_fixed::<20>(&token_addr)?;

    let mut seen_ids = BTreeSet::new();
    let mut normalized_invoices = Vec::with_capacity(input.invoices.len());
    let mut party_labels: BTreeMap<String, String> = BTreeMap::new();
    let mut gross_volume_atomic: u128 = 0;

    for inv in &input.invoices {
        if inv.invoice_id.trim().is_empty() {
            return Err("ERR_INVALID_INVOICE_ID: invoiceId cannot be empty".to_string());
        }
        if !seen_ids.insert(inv.invoice_id.clone()) {
            return Err(format!("ERR_DUPLICATE_INVOICE_ID: '{}'", inv.invoice_id));
        }
        if inv.amount_atomic == 0 {
            return Err(format!("ERR_ZERO_AMOUNT: invoice '{}' has 0 amount", inv.invoice_id));
        }
        let payer_addr = normalize_evm_address(&inv.payer_address)?;
        let payee_addr = normalize_evm_address(&inv.payee_address)?;
        if payer_addr == payee_addr {
            return Err(format!(
                "ERR_SELF_INVOICE: invoice '{}' has identical payer and payee '{}'",
                inv.invoice_id, payer_addr
            ));
        }
        gross_volume_atomic = gross_volume_atomic
            .checked_add(inv.amount_atomic)
            .ok_or_else(|| "ERR_GROSS_VOLUME_OVERFLOW".to_string())?;

        party_labels
            .entry(payer_addr.clone())
            .or_insert_with(|| inv.payer.clone());
        party_labels
            .entry(payee_addr.clone())
            .or_insert_with(|| inv.payee.clone());

        normalized_invoices.push(InvoiceInput {
            invoice_id: inv.invoice_id.clone(),
            payer: inv.payer.clone(),
            payee: inv.payee.clone(),
            payer_address: payer_addr,
            payee_address: payee_addr,
            amount_atomic: inv.amount_atomic,
            corridor: inv.corridor.clone(),
            memo: inv.memo.clone(),
        });
    }

    let vertices: Vec<String> = party_labels.keys().cloned().collect();
    let n = vertices.len();
    let mut addr_to_idx: BTreeMap<String, usize> = BTreeMap::new();
    for (i, addr) in vertices.iter().enumerate() {
        addr_to_idx.insert(addr.clone(), i);
    }

    let mut edges = vec![vec![0u128; n]; n];
    let mut gross_payable = vec![0u128; n];
    let mut gross_receivable = vec![0u128; n];

    for inv in &normalized_invoices {
        let u = addr_to_idx[&inv.payer_address];
        let v = addr_to_idx[&inv.payee_address];
        edges[u][v] = edges[u][v]
            .checked_add(inv.amount_atomic)
            .ok_or_else(|| "ERR_EDGE_OVERFLOW".to_string())?;
        gross_payable[u] = gross_payable[u]
            .checked_add(inv.amount_atomic)
            .ok_or_else(|| "ERR_PAYABLE_OVERFLOW".to_string())?;
        gross_receivable[v] = gross_receivable[v]
            .checked_add(inv.amount_atomic)
            .ok_or_else(|| "ERR_RECEIVABLE_OVERFLOW".to_string())?;
    }

    let mut eliminated_cycles: Vec<EliminatedCycle> = Vec::new();
    let mut bilateral_offset_atomic: u128 = 0;

    // Stage 1: Exact Bilateral Compression
    for i in 0..n {
        for j in (i + 1)..n {
            if edges[i][j] > 0 && edges[j][i] > 0 {
                let offset = edges[i][j].min(edges[j][i]);
                edges[i][j] -= offset;
                edges[j][i] -= offset;
                let gross_elim = offset
                    .checked_mul(2)
                    .ok_or_else(|| "ERR_CYCLE_OVERFLOW".to_string())?;
                bilateral_offset_atomic = bilateral_offset_atomic
                    .checked_add(gross_elim)
                    .ok_or_else(|| "ERR_BILATERAL_OVERFLOW".to_string())?;
                eliminated_cycles.push(EliminatedCycle {
                    kind: "bilateral".to_string(),
                    hops: 2,
                    nodes: vec![vertices[i].clone(), vertices[j].clone(), vertices[i].clone()],
                    node_labels: vec![
                        party_labels[&vertices[i]].clone(),
                        party_labels[&vertices[j]].clone(),
                        party_labels[&vertices[i]].clone(),
                    ],
                    bottleneck_atomic: offset,
                    gross_eliminated_atomic: gross_elim,
                });
            }
        }
    }

    // Stage 2: Canonical Polynomial-Time Multilateral Directed Cycle Elimination
    let mut multilateral_cycle_atomic: u128 = 0;
    loop {
        let mut found_cycle: Option<Vec<usize>> = None;

        'search_start: for s in 0..n {
            let mut parent: Vec<Option<usize>> = vec![None; n];
            let mut visited = vec![false; n];
            let mut queue = VecDeque::new();

            for v in (s + 1)..n {
                if edges[s][v] > 0 {
                    visited[v] = true;
                    parent[v] = Some(s);
                    queue.push_back(v);
                }
            }

            while let Some(u) = queue.pop_front() {
                if edges[u][s] > 0 {
                    let mut rev_path = vec![s, u];
                    let mut cur = u;
                    while let Some(p) = parent[cur] {
                        rev_path.push(p);
                        if p == s {
                            break;
                        }
                        cur = p;
                    }
                    rev_path.reverse();
                    found_cycle = Some(rev_path);
                    break 'search_start;
                }
                for v in (s + 1)..n {
                    if edges[u][v] > 0 && !visited[v] {
                        visited[v] = true;
                        parent[v] = Some(u);
                        queue.push_back(v);
                    }
                }
            }
        }

        let Some(cycle_idx) = found_cycle else {
            break;
        };

        let hops = cycle_idx.len() - 1;
        let mut bottleneck = u128::MAX;
        for t in 0..hops {
            let w = edges[cycle_idx[t]][cycle_idx[t + 1]];
            if w < bottleneck {
                bottleneck = w;
            }
        }
        for t in 0..hops {
            edges[cycle_idx[t]][cycle_idx[t + 1]] -= bottleneck;
        }
        let gross_elim = bottleneck
            .checked_mul(hops as u128)
            .ok_or_else(|| "ERR_MULTILATERAL_OVERFLOW".to_string())?;
        multilateral_cycle_atomic = multilateral_cycle_atomic
            .checked_add(gross_elim)
            .ok_or_else(|| "ERR_MULTILATERAL_OVERFLOW".to_string())?;

        eliminated_cycles.push(EliminatedCycle {
            kind: "multilateral".to_string(),
            hops,
            nodes: cycle_idx.iter().map(|&idx| vertices[idx].clone()).collect(),
            node_labels: cycle_idx
                .iter()
                .map(|&idx| party_labels[&vertices[idx]].clone())
                .collect(),
            bottleneck_atomic: bottleneck,
            gross_eliminated_atomic: gross_elim,
        });
    }

    // Stage 3: Exact Net Positions & Conservation Proof
    let mut positions = Vec::with_capacity(n);
    let mut debtor_legs = Vec::new();
    let mut creditor_legs = Vec::new();
    let mut zero_net_count = 0usize;
    let mut sum_net_debits_atomic: u128 = 0;
    let mut sum_net_credits_atomic: u128 = 0;

    for i in 0..n {
        let mut dag_out: u128 = 0;
        let mut dag_in: u128 = 0;
        for j in 0..n {
            dag_out += edges[i][j];
            dag_in += edges[j][i];
        }
        let net_from_gross = (gross_receivable[i] as i128) - (gross_payable[i] as i128);
        let net_from_dag = (dag_in as i128) - (dag_out as i128);
        if net_from_gross != net_from_dag {
            return Err("ERR_INTERNAL_CYCLE_INVARIANT_MISMATCH".to_string());
        }

        let total_gross_touch = gross_payable[i] + gross_receivable[i];
        let cash_movement = net_from_gross.unsigned_abs();
        let role = if net_from_gross < 0 {
            debtor_legs.push(VaultLeg {
                address: vertices[i].clone(),
                party: party_labels[&vertices[i]].clone(),
                amount_atomic: cash_movement,
            });
            sum_net_debits_atomic += cash_movement;
            "DEBTOR".to_string()
        } else if net_from_gross > 0 {
            creditor_legs.push(VaultLeg {
                address: vertices[i].clone(),
                party: party_labels[&vertices[i]].clone(),
                amount_atomic: cash_movement,
            });
            sum_net_credits_atomic += cash_movement;
            "CREDITOR".to_string()
        } else {
            zero_net_count += 1;
            "ZERO_NET".to_string()
        };

        // Per-participant outflow liquidity saved (or total gross obligation reduction for zero-net)
        let saved_for_party = if gross_payable[i] >= cash_movement && net_from_gross <= 0 {
            gross_payable[i] - cash_movement
        } else if gross_payable[i] > 0 {
            gross_payable[i]
        } else {
            0
        };
        let _ = total_gross_touch;

        positions.push(ParticipantPosition {
            address: vertices[i].clone(),
            party: party_labels[&vertices[i]].clone(),
            gross_payable_atomic: gross_payable[i],
            gross_receivable_atomic: gross_receivable[i],
            net_position_atomic: net_from_gross,
            role,
            cash_movement_atomic: cash_movement,
            liquidity_saved_atomic: saved_for_party,
        });
    }

    // Deterministic Greedy Minimum-Cash-Flow Peer-to-Peer Transfers
    let mut rem_debtors: Vec<(String, String, u128)> = debtor_legs
        .iter()
        .map(|l| (l.address.clone(), l.party.clone(), l.amount_atomic))
        .collect();
    let mut rem_creditors: Vec<(String, String, u128)> = creditor_legs
        .iter()
        .map(|l| (l.address.clone(), l.party.clone(), l.amount_atomic))
        .collect();
    let mut peer_transfers = Vec::new();
    while !rem_debtors.is_empty() && !rem_creditors.is_empty() {
        rem_debtors.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        rem_creditors.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        let amt = rem_debtors[0].2.min(rem_creditors[0].2);
        peer_transfers.push(PeerTransfer {
            from_address: rem_debtors[0].0.clone(),
            from_party: rem_debtors[0].1.clone(),
            to_address: rem_creditors[0].0.clone(),
            to_party: rem_creditors[0].1.clone(),
            amount_atomic: amt,
        });
        rem_debtors[0].2 -= amt;
        rem_creditors[0].2 -= amt;
        if rem_debtors[0].2 == 0 {
            rem_debtors.remove(0);
        }
        if rem_creditors[0].2 == 0 {
            rem_creditors.remove(0);
        }
    }

    // Apply optional adversarial tamper flags (used by Scenario 3 security drill)
    if input.tamper_credit_delta_atomic > 0 {
        if let Some(first_creditor) = creditor_legs.first_mut() {
            first_creditor.amount_atomic = first_creditor
                .amount_atomic
                .saturating_add(input.tamper_credit_delta_atomic);
            sum_net_credits_atomic = sum_net_credits_atomic
                .saturating_add(input.tamper_credit_delta_atomic);
        }
    }

    let net_settlement_volume_atomic = sum_net_debits_atomic;
    let bilateral_reduced_volume_atomic = gross_volume_atomic - bilateral_offset_atomic;
    let liquidity_saved_atomic = gross_volume_atomic.saturating_sub(net_settlement_volume_atomic);
    let path_compression_atomic = liquidity_saved_atomic
        .saturating_sub(bilateral_offset_atomic)
        .saturating_sub(multilateral_cycle_atomic);
    let liquidity_savings_bps = if gross_volume_atomic > 0 {
        ((liquidity_saved_atomic * 10_000) / gross_volume_atomic) as u64
    } else {
        0
    };

    let invoice_merkle_bytes = compute_invoice_merkle_root(&normalized_invoices);
    let invoice_merkle_root = format!("0x{}", to_hex(&invoice_merkle_bytes));

    let debtor_pairs: Vec<([u8; 20], u128)> = debtor_legs
        .iter()
        .map(|l| Ok((decode_hex_fixed::<20>(&l.address)?, l.amount_atomic)))
        .collect::<Result<_, String>>()?;
    let creditor_pairs: Vec<([u8; 20], u128)> = creditor_legs
        .iter()
        .map(|l| Ok((decode_hex_fixed::<20>(&l.address)?, l.amount_atomic)))
        .collect::<Result<_, String>>()?;

    let evm_hash_bytes = compute_evm_settlement_hash(
        &input.batch_id,
        input.chain_id,
        vault_bytes,
        token_bytes,
        input.deadline,
        invoice_merkle_bytes,
        &debtor_pairs,
        &creditor_pairs,
    );
    let evm_settlement_hash = format!("0x{}", to_hex(&evm_hash_bytes));

    let mut settlement_digest = compute_settlement_digest(
        &input.batch_id,
        input.chain_id,
        &vault_addr,
        &token_addr,
        input.deadline,
        gross_volume_atomic,
        net_settlement_volume_atomic,
        sum_net_debits_atomic,
        sum_net_credits_atomic,
        &invoice_merkle_root,
        &evm_settlement_hash,
    );

    if input.tamper_seal {
        let mut chars: Vec<char> = settlement_digest.chars().collect();
        if let Some(last) = chars.last_mut() {
            *last = if *last == 'f' { '0' } else { 'f' };
        }
        settlement_digest = chars.into_iter().collect();
    }

    let proof = ConservationProof {
        protocol: PROTOCOL_VERSION.to_string(),
        batch_id: input.batch_id.clone(),
        batch_id_hash: keccak256_hex_prefixed(input.batch_id.as_bytes()),
        chain_id: input.chain_id,
        asset_symbol: input.asset_symbol.clone(),
        decimals: USDG_DECIMALS,
        epoch: input.epoch.clone(),
        vault_address: vault_addr,
        usdg_token_address: token_addr,
        deadline: input.deadline,
        invoice_count: normalized_invoices.len(),
        participant_count: n,
        active_debtor_count: debtor_legs.len(),
        active_creditor_count: creditor_legs.len(),
        zero_net_participant_count: zero_net_count,
        gross_volume_atomic,
        bilateral_offset_atomic,
        multilateral_cycle_atomic,
        path_compression_atomic,
        bilateral_reduced_volume_atomic,
        net_settlement_volume_atomic,
        liquidity_saved_atomic,
        liquidity_savings_bps,
        sum_net_debits_atomic,
        sum_net_credits_atomic,
        conservation_balanced: sum_net_debits_atomic == sum_net_credits_atomic,
        invoice_merkle_root,
        evm_settlement_hash,
        settlement_digest,
    };

    let mut seen_batches = BTreeSet::new();
    if input.simulate_replay {
        seen_batches.insert(proof.evm_settlement_hash.clone());
    }

    let verification = verify_conservation_proof(
        &proof,
        &debtor_legs,
        &creditor_legs,
        Some(&normalized_invoices),
        &seen_batches,
    );

    let gas_benchmark = compute_gas_benchmark(
        normalized_invoices.len(),
        n,
        debtor_legs.len() + creditor_legs.len(),
        eliminated_cycles.len(),
    );

    Ok(NettingBatchResult {
        proof,
        positions,
        debtor_legs,
        creditor_legs,
        peer_transfers,
        eliminated_cycles,
        gas_benchmark,
        verification,
    })
}

pub fn verify_conservation_proof(
    proof: &ConservationProof,
    debtor_legs: &[VaultLeg],
    creditor_legs: &[VaultLeg],
    invoices: Option<&[InvoiceInput]>,
    settled_hashes: &BTreeSet<String>,
) -> VerificationResult {
    let mut violations: Vec<String> = Vec::new();
    let mut checks: Vec<(String, bool)> = Vec::new();

    // 1. Strict ascending address order & no overlap
    let mut debtors_sorted = true;
    let mut debtor_set = BTreeSet::new();
    let mut sum_debtors: u128 = 0;
    for (idx, leg) in debtor_legs.iter().enumerate() {
        if leg.amount_atomic == 0 {
            debtors_sorted = false;
        }
        if idx > 0 && leg.address <= debtor_legs[idx - 1].address {
            debtors_sorted = false;
        }
        debtor_set.insert(leg.address.clone());
        sum_debtors = sum_debtors.saturating_add(leg.amount_atomic);
    }

    let mut creditors_sorted = true;
    let mut no_overlap = true;
    let mut sum_creditors: u128 = 0;
    for (idx, leg) in creditor_legs.iter().enumerate() {
        if leg.amount_atomic == 0 {
            creditors_sorted = false;
        }
        if idx > 0 && leg.address <= creditor_legs[idx - 1].address {
            creditors_sorted = false;
        }
        if debtor_set.contains(&leg.address) {
            no_overlap = false;
        }
        sum_creditors = sum_creditors.saturating_add(leg.amount_atomic);
    }

    let ordering_ok = debtors_sorted && creditors_sorted && no_overlap;
    checks.push(("strict_leg_ordering_and_disjoint_sets".to_string(), ordering_ok));
    if !ordering_ok {
        violations.push("ERR_INVALID_LEG_ORDER_OR_OVERLAP".to_string());
    }

    // 2. Conservation of USDG value (0 dust loss)
    let conservation_ok = sum_debtors == sum_creditors
        && sum_debtors == proof.sum_net_debits_atomic
        && sum_creditors == proof.sum_net_credits_atomic
        && sum_debtors == proof.net_settlement_volume_atomic
        && proof.net_settlement_volume_atomic <= proof.gross_volume_atomic;
    checks.push(("usdg_conservation_of_value_zero_dust".to_string(), conservation_ok));
    if !conservation_ok {
        violations.push("ERR_CONSERVATION_VIOLATION".to_string());
    }

    // 3. Recompute EVM Keccak-256 settlement hash
    let evm_hash_ok = (|| -> Result<bool, String> {
        let vault_bytes = decode_hex_fixed::<20>(&proof.vault_address)?;
        let token_bytes = decode_hex_fixed::<20>(&proof.usdg_token_address)?;
        let merkle_bytes = decode_hex_fixed::<32>(&proof.invoice_merkle_root)?;
        let d_pairs: Vec<([u8; 20], u128)> = debtor_legs
            .iter()
            .map(|l| Ok((decode_hex_fixed::<20>(&l.address)?, l.amount_atomic)))
            .collect::<Result<_, String>>()?;
        let c_pairs: Vec<([u8; 20], u128)> = creditor_legs
            .iter()
            .map(|l| Ok((decode_hex_fixed::<20>(&l.address)?, l.amount_atomic)))
            .collect::<Result<_, String>>()?;
        let recomputed = format!(
            "0x{}",
            to_hex(&compute_evm_settlement_hash(
                &proof.batch_id,
                proof.chain_id,
                vault_bytes,
                token_bytes,
                proof.deadline,
                merkle_bytes,
                &d_pairs,
                &c_pairs,
            ))
        );
        Ok(recomputed == proof.evm_settlement_hash)
    })()
    .unwrap_or(false);
    checks.push(("evm_keccak256_settlement_hash".to_string(), evm_hash_ok));
    if !evm_hash_ok {
        violations.push("ERR_EVM_SETTLEMENT_HASH_MISMATCH".to_string());
    }

    // 4. Recompute SHA-256 proof seal digest
    let recomputed_digest = compute_settlement_digest(
        &proof.batch_id,
        proof.chain_id,
        &proof.vault_address,
        &proof.usdg_token_address,
        proof.deadline,
        proof.gross_volume_atomic,
        proof.net_settlement_volume_atomic,
        proof.sum_net_debits_atomic,
        proof.sum_net_credits_atomic,
        &proof.invoice_merkle_root,
        &proof.evm_settlement_hash,
    );
    let seal_ok = recomputed_digest == proof.settlement_digest;
    checks.push(("sha256_proof_seal_integrity".to_string(), seal_ok));
    if !seal_ok {
        violations.push("ERR_PROOF_SEAL_MISMATCH".to_string());
    }

    // 5. Optional invoice Merkle root re-derivation
    if let Some(inv_list) = invoices {
        let recomputed_root = format!("0x{}", to_hex(&compute_invoice_merkle_root(inv_list)));
        let merkle_ok = recomputed_root == proof.invoice_merkle_root;
        checks.push(("invoice_merkle_root_binding".to_string(), merkle_ok));
        if !merkle_ok {
            violations.push("ERR_INVOICE_MERKLE_MISMATCH".to_string());
        }
    }

    // 6. Replay guard check
    let not_replayed = !settled_hashes.contains(&proof.evm_settlement_hash);
    checks.push(("batch_hash_replay_guard".to_string(), not_replayed));
    if !not_replayed {
        violations.push("ERR_REPLAY_BATCH_HASH".to_string());
    }

    let valid = violations.is_empty();
    VerificationResult {
        valid,
        status: if valid {
            "VERIFIED_CONSERVATION_PROOF".to_string()
        } else {
            "REJECTED_INVALID_BATCH".to_string()
        },
        violations,
        checks,
    }
}

pub fn built_in_scenario(name: &str) -> Result<NettingBatchInput, String> {
    match name {
        "latam-cycle" => Ok(NettingBatchInput {
            batch_id: "ARB-SP-2027-CYCLE-001".to_string(),
            chain_id: ARBITRUM_SEPOLIA_CHAIN_ID,
            asset_symbol: "USDG".to_string(),
            epoch: "2027-02".to_string(),
            vault_address: DEFAULT_VAULT_ADDRESS.to_string(),
            usdg_token_address: DEFAULT_USDG_TOKEN_ADDRESS.to_string(),
            deadline: DEFAULT_DEADLINE,
            tamper_credit_delta_atomic: 0,
            tamper_seal: false,
            simulate_replay: false,
            invoices: vec![
                InvoiceInput {
                    invoice_id: "INV-SP-001".to_string(),
                    payer: "Paulista Cafe Exportadora Ltda (BR)".to_string(),
                    payee: "Miami ColdChain Logistics LLC (US)".to_string(),
                    payer_address: "0x1000000000000000000000000000000000000001".to_string(),
                    payee_address: "0x2000000000000000000000000000000000000002".to_string(),
                    amount_atomic: 240_000 * USDG_SCALE,
                    corridor: "BR->US".to_string(),
                    memo: "Reefer ocean freight SP-MIA Q1".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-SP-002".to_string(),
                    payer: "Miami ColdChain Logistics LLC (US)".to_string(),
                    payee: "Rotterdam Roasters B.V. (NL)".to_string(),
                    payer_address: "0x2000000000000000000000000000000000000002".to_string(),
                    payee_address: "0x3000000000000000000000000000000000000003".to_string(),
                    amount_atomic: 260_000 * USDG_SCALE,
                    corridor: "US->NL".to_string(),
                    memo: "EU customs bonded cold storage".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-SP-003".to_string(),
                    payer: "Rotterdam Roasters B.V. (NL)".to_string(),
                    payee: "Singapore AgroPack Pte Ltd (SG)".to_string(),
                    payer_address: "0x3000000000000000000000000000000000000003".to_string(),
                    payee_address: "0x4000000000000000000000000000000000000004".to_string(),
                    amount_atomic: 210_000 * USDG_SCALE,
                    corridor: "NL->SG".to_string(),
                    memo: "Vacuum barrier bags batch 44".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-SP-004".to_string(),
                    payer: "Singapore AgroPack Pte Ltd (SG)".to_string(),
                    payee: "Santos Port Terminal S.A. (BR)".to_string(),
                    payer_address: "0x4000000000000000000000000000000000000004".to_string(),
                    payee_address: "0x5000000000000000000000000000000000000005".to_string(),
                    amount_atomic: 250_000 * USDG_SCALE,
                    corridor: "SG->BR".to_string(),
                    memo: "Santos berth and container unloading".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-SP-005".to_string(),
                    payer: "Santos Port Terminal S.A. (BR)".to_string(),
                    payee: "Paulista Cafe Exportadora Ltda (BR)".to_string(),
                    payer_address: "0x5000000000000000000000000000000000000005".to_string(),
                    payee_address: "0x1000000000000000000000000000000000000001".to_string(),
                    amount_atomic: 220_000 * USDG_SCALE,
                    corridor: "BR->BR".to_string(),
                    memo: "Volume rebate and demurrage settlement".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-SP-006".to_string(),
                    payer: "Miami ColdChain Logistics LLC (US)".to_string(),
                    payee: "Paulista Cafe Exportadora Ltda (BR)".to_string(),
                    payer_address: "0x2000000000000000000000000000000000000002".to_string(),
                    payee_address: "0x1000000000000000000000000000000000000001".to_string(),
                    amount_atomic: 140_000 * USDG_SCALE,
                    corridor: "US->BR".to_string(),
                    memo: "Specialty Arabica green bean lot 19".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-SP-007".to_string(),
                    payer: "Rotterdam Roasters B.V. (NL)".to_string(),
                    payee: "Santos Port Terminal S.A. (BR)".to_string(),
                    payer_address: "0x3000000000000000000000000000000000000003".to_string(),
                    payee_address: "0x5000000000000000000000000000000000000005".to_string(),
                    amount_atomic: 150_000 * USDG_SCALE,
                    corridor: "NL->BR".to_string(),
                    memo: "Priority container slot reservation".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-SP-008".to_string(),
                    payer: "Paulista Cafe Exportadora Ltda (BR)".to_string(),
                    payee: "Rotterdam Roasters B.V. (NL)".to_string(),
                    payer_address: "0x1000000000000000000000000000000000000001".to_string(),
                    payee_address: "0x3000000000000000000000000000000000000003".to_string(),
                    amount_atomic: 120_000 * USDG_SCALE,
                    corridor: "BR->NL".to_string(),
                    memo: "EU roasting toll fee co-share".to_string(),
                },
            ],
        }),
        "agency-netting" => Ok(NettingBatchInput {
            batch_id: "ARB-SP-2027-AGENCY-002".to_string(),
            chain_id: ARBITRUM_SEPOLIA_CHAIN_ID,
            asset_symbol: "USDG".to_string(),
            epoch: "2027-02".to_string(),
            vault_address: DEFAULT_VAULT_ADDRESS.to_string(),
            usdg_token_address: DEFAULT_USDG_TOKEN_ADDRESS.to_string(),
            deadline: DEFAULT_DEADLINE,
            tamper_credit_delta_atomic: 0,
            tamper_seal: false,
            simulate_replay: false,
            invoices: vec![
                InvoiceInput {
                    invoice_id: "INV-AG-101".to_string(),
                    payer: "Austin SaaS Corp (US)".to_string(),
                    payee: "Sao Paulo Digital Hub Ltda (BR)".to_string(),
                    payer_address: "0xa100000000000000000000000000000000000001".to_string(),
                    payee_address: "0xa200000000000000000000000000000000000002".to_string(),
                    amount_atomic: 180_000 * USDG_SCALE,
                    corridor: "US->BR".to_string(),
                    memo: "Core engineering sprint retainer".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-AG-102".to_string(),
                    payer: "Sao Paulo Digital Hub Ltda (BR)".to_string(),
                    payee: "Lisbon DevOps Guild Lda (PT)".to_string(),
                    payer_address: "0xa200000000000000000000000000000000000002".to_string(),
                    payee_address: "0xa300000000000000000000000000000000000003".to_string(),
                    amount_atomic: 120_000 * USDG_SCALE,
                    corridor: "BR->PT".to_string(),
                    memo: "Arbitrum RPC & Stylus CI cluster".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-AG-103".to_string(),
                    payer: "Lisbon DevOps Guild Lda (PT)".to_string(),
                    payee: "London Design Collective Ltd (UK)".to_string(),
                    payer_address: "0xa300000000000000000000000000000000000003".to_string(),
                    payee_address: "0xa400000000000000000000000000000000000004".to_string(),
                    amount_atomic: 95_000 * USDG_SCALE,
                    corridor: "PT->UK".to_string(),
                    memo: "Design system & audit UI overhaul".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-AG-104".to_string(),
                    payer: "London Design Collective Ltd (UK)".to_string(),
                    payee: "Buenos Aires QA Studio S.R.L. (AR)".to_string(),
                    payer_address: "0xa400000000000000000000000000000000000004".to_string(),
                    payee_address: "0xa500000000000000000000000000000000000005".to_string(),
                    amount_atomic: 85_000 * USDG_SCALE,
                    corridor: "UK->AR".to_string(),
                    memo: "Automated Playwright & fuzz QA".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-AG-105".to_string(),
                    payer: "Buenos Aires QA Studio S.R.L. (AR)".to_string(),
                    payee: "Sao Paulo Digital Hub Ltda (BR)".to_string(),
                    payer_address: "0xa500000000000000000000000000000000000005".to_string(),
                    payee_address: "0xa200000000000000000000000000000000000002".to_string(),
                    amount_atomic: 75_000 * USDG_SCALE,
                    corridor: "AR->BR".to_string(),
                    memo: "Shared LATAM compliance bench".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-AG-106".to_string(),
                    payer: "Sao Paulo Digital Hub Ltda (BR)".to_string(),
                    payee: "Tokyo Cloud Infra K.K. (JP)".to_string(),
                    payer_address: "0xa200000000000000000000000000000000000002".to_string(),
                    payee_address: "0xa600000000000000000000000000000000000006".to_string(),
                    amount_atomic: 90_000 * USDG_SCALE,
                    corridor: "BR->JP".to_string(),
                    memo: "APAC archive node & telemetry".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-AG-107".to_string(),
                    payer: "Tokyo Cloud Infra K.K. (JP)".to_string(),
                    payee: "Austin SaaS Corp (US)".to_string(),
                    payer_address: "0xa600000000000000000000000000000000000006".to_string(),
                    payee_address: "0xa100000000000000000000000000000000000001".to_string(),
                    amount_atomic: 70_000 * USDG_SCALE,
                    corridor: "JP->US".to_string(),
                    memo: "Enterprise SDK license annual".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-AG-108".to_string(),
                    payer: "Lisbon DevOps Guild Lda (PT)".to_string(),
                    payee: "Sao Paulo Digital Hub Ltda (BR)".to_string(),
                    payer_address: "0xa300000000000000000000000000000000000003".to_string(),
                    payee_address: "0xa200000000000000000000000000000000000002".to_string(),
                    amount_atomic: 50_000 * USDG_SCALE,
                    corridor: "PT->BR".to_string(),
                    memo: "Bilateral subcontractor offset".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-AG-109".to_string(),
                    payer: "London Design Collective Ltd (UK)".to_string(),
                    payee: "Tokyo Cloud Infra K.K. (JP)".to_string(),
                    payer_address: "0xa400000000000000000000000000000000000004".to_string(),
                    payee_address: "0xa600000000000000000000000000000000000006".to_string(),
                    amount_atomic: 40_000 * USDG_SCALE,
                    corridor: "UK->JP".to_string(),
                    memo: "Edge CDN pass-through billing".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-AG-110".to_string(),
                    payer: "Buenos Aires QA Studio S.R.L. (AR)".to_string(),
                    payee: "Lisbon DevOps Guild Lda (PT)".to_string(),
                    payer_address: "0xa500000000000000000000000000000000000005".to_string(),
                    payee_address: "0xa300000000000000000000000000000000000003".to_string(),
                    amount_atomic: 40_000 * USDG_SCALE,
                    corridor: "AR->PT".to_string(),
                    memo: "Dedicated fuzz runner burst".to_string(),
                },
            ],
        }),
        "unbalanced-attack" => Ok(NettingBatchInput {
            batch_id: "ARB-SP-2027-TAMPER-999".to_string(),
            chain_id: ARBITRUM_SEPOLIA_CHAIN_ID,
            asset_symbol: "USDG".to_string(),
            epoch: "2027-02".to_string(),
            vault_address: DEFAULT_VAULT_ADDRESS.to_string(),
            usdg_token_address: DEFAULT_USDG_TOKEN_ADDRESS.to_string(),
            deadline: DEFAULT_DEADLINE,
            tamper_credit_delta_atomic: 25_000 * USDG_SCALE,
            tamper_seal: true,
            simulate_replay: true,
            invoices: vec![
                InvoiceInput {
                    invoice_id: "INV-ATK-001".to_string(),
                    payer: "Paulista Cafe Exportadora Ltda (BR)".to_string(),
                    payee: "Miami ColdChain Logistics LLC (US)".to_string(),
                    payer_address: "0x1000000000000000000000000000000000000001".to_string(),
                    payee_address: "0x2000000000000000000000000000000000000002".to_string(),
                    amount_atomic: 150_000 * USDG_SCALE,
                    corridor: "BR->US".to_string(),
                    memo: "Ocean freight invoice".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-ATK-002".to_string(),
                    payer: "Miami ColdChain Logistics LLC (US)".to_string(),
                    payee: "Rotterdam Roasters B.V. (NL)".to_string(),
                    payer_address: "0x2000000000000000000000000000000000000002".to_string(),
                    payee_address: "0x3000000000000000000000000000000000000003".to_string(),
                    amount_atomic: 110_000 * USDG_SCALE,
                    corridor: "US->NL".to_string(),
                    memo: "Port customs clearance".to_string(),
                },
                InvoiceInput {
                    invoice_id: "INV-ATK-003".to_string(),
                    payer: "Rotterdam Roasters B.V. (NL)".to_string(),
                    payee: "Paulista Cafe Exportadora Ltda (BR)".to_string(),
                    payer_address: "0x3000000000000000000000000000000000000003".to_string(),
                    payee_address: "0x1000000000000000000000000000000000000001".to_string(),
                    amount_atomic: 90_000 * USDG_SCALE,
                    corridor: "NL->BR".to_string(),
                    memo: "Forward contract offset".to_string(),
                },
            ],
        }),
        _ => Err(format!(
            "Unknown scenario '{}'. Expected one of: latam-cycle, agency-netting, unbalanced-attack",
            name
        )),
    }
}

pub fn parse_batch_input_json(raw: &str) -> Result<NettingBatchInput, String> {
    let val = parse_json(raw)?;
    let obj = val
        .as_object()
        .ok_or_else(|| "Batch input must be a JSON object".to_string())?;

    let batch_id = obj
        .get("batchId")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "Missing string field 'batchId'".to_string())?
        .to_string();
    let chain_id = obj
        .get("chainId")
        .and_then(JsonValue::as_u64)
        .unwrap_or(ARBITRUM_SEPOLIA_CHAIN_ID);
    let asset_symbol = obj
        .get("assetSymbol")
        .and_then(JsonValue::as_str)
        .unwrap_or("USDG")
        .to_string();
    let epoch = obj
        .get("epoch")
        .and_then(JsonValue::as_str)
        .unwrap_or("2027-02")
        .to_string();
    let vault_address = obj
        .get("vaultAddress")
        .and_then(JsonValue::as_str)
        .unwrap_or(DEFAULT_VAULT_ADDRESS)
        .to_string();
    let usdg_token_address = obj
        .get("usdgTokenAddress")
        .and_then(JsonValue::as_str)
        .unwrap_or(DEFAULT_USDG_TOKEN_ADDRESS)
        .to_string();
    let deadline = obj
        .get("deadline")
        .and_then(JsonValue::as_u64)
        .unwrap_or(DEFAULT_DEADLINE);

    let tamper_credit_delta_atomic = match obj.get("tamperCreditDelta") {
        Some(JsonValue::String(s)) if !s.trim().is_empty() && s.trim() != "0" => {
            parse_usdg_atomic(s)?
        }
        Some(JsonValue::Number(n)) if n != "0" => parse_usdg_atomic(n)?,
        _ => 0,
    };
    let tamper_seal = obj
        .get("tamperSeal")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let simulate_replay = obj
        .get("simulateReplay")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);

    let inv_arr = obj
        .get("invoices")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "Missing array field 'invoices'".to_string())?;
    let mut invoices = Vec::with_capacity(inv_arr.len());
    for (idx, item) in inv_arr.iter().enumerate() {
        let iobj = item
            .as_object()
            .ok_or_else(|| format!("Invoice at index {} must be an object", idx))?;
        let invoice_id = iobj
            .get("invoiceId")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Invoice {} missing 'invoiceId'", idx))?
            .to_string();
        let payer = iobj
            .get("payer")
            .and_then(JsonValue::as_str)
            .unwrap_or("Unknown Payer")
            .to_string();
        let payee = iobj
            .get("payee")
            .and_then(JsonValue::as_str)
            .unwrap_or("Unknown Payee")
            .to_string();
        let payer_address = iobj
            .get("payerAddress")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Invoice {} missing 'payerAddress'", idx))?
            .to_string();
        let payee_address = iobj
            .get("payeeAddress")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Invoice {} missing 'payeeAddress'", idx))?
            .to_string();
        let amount_atomic = match iobj.get("amount") {
            Some(JsonValue::String(s)) => parse_usdg_atomic(s)?,
            Some(JsonValue::Number(n)) => parse_usdg_atomic(n)?,
            _ => return Err(format!("Invoice {} missing 'amount'", idx)),
        };
        let corridor = iobj
            .get("corridor")
            .and_then(JsonValue::as_str)
            .unwrap_or("GLOBAL")
            .to_string();
        let memo = iobj
            .get("memo")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();

        invoices.push(InvoiceInput {
            invoice_id,
            payer,
            payee,
            payer_address,
            payee_address,
            amount_atomic,
            corridor,
            memo,
        });
    }

    Ok(NettingBatchInput {
        batch_id,
        chain_id,
        asset_symbol,
        epoch,
        vault_address,
        usdg_token_address,
        deadline,
        invoices,
        tamper_credit_delta_atomic,
        tamper_seal,
        simulate_replay,
    })
}

pub fn serialize_result_json(res: &NettingBatchResult) -> String {
    let p = &res.proof;
    let g = &res.gas_benchmark;
    let v = &res.verification;

    let mut out = String::with_capacity(4096);
    out.push('{');

    // proof
    out.push_str("\"proof\":{");
    out.push_str(&format!("\"protocol\":{},", escape_json_str(&p.protocol)));
    out.push_str(&format!("\"batchId\":{},", escape_json_str(&p.batch_id)));
    out.push_str(&format!("\"batchIdHash\":{},", escape_json_str(&p.batch_id_hash)));
    out.push_str(&format!("\"chainId\":{},", p.chain_id));
    out.push_str(&format!("\"assetSymbol\":{},", escape_json_str(&p.asset_symbol)));
    out.push_str(&format!("\"decimals\":{},", p.decimals));
    out.push_str(&format!("\"epoch\":{},", escape_json_str(&p.epoch)));
    out.push_str(&format!("\"vaultAddress\":{},", escape_json_str(&p.vault_address)));
    out.push_str(&format!(
        "\"usdgTokenAddress\":{},",
        escape_json_str(&p.usdg_token_address)
    ));
    out.push_str(&format!("\"deadline\":{},", p.deadline));
    out.push_str(&format!("\"invoiceCount\":{},", p.invoice_count));
    out.push_str(&format!("\"participantCount\":{},", p.participant_count));
    out.push_str(&format!("\"activeDebtorCount\":{},", p.active_debtor_count));
    out.push_str(&format!("\"activeCreditorCount\":{},", p.active_creditor_count));
    out.push_str(&format!(
        "\"zeroNetParticipantCount\":{},",
        p.zero_net_participant_count
    ));
    out.push_str(&format!(
        "\"grossVolumeAtomic\":{},",
        escape_json_str(&p.gross_volume_atomic.to_string())
    ));
    out.push_str(&format!(
        "\"grossVolume\":{},",
        escape_json_str(&format_usdg_atomic(p.gross_volume_atomic))
    ));
    out.push_str(&format!(
        "\"bilateralOffsetAtomic\":{},",
        escape_json_str(&p.bilateral_offset_atomic.to_string())
    ));
    out.push_str(&format!(
        "\"bilateralOffset\":{},",
        escape_json_str(&format_usdg_atomic(p.bilateral_offset_atomic))
    ));
    out.push_str(&format!(
        "\"multilateralCycleAtomic\":{},",
        escape_json_str(&p.multilateral_cycle_atomic.to_string())
    ));
    out.push_str(&format!(
        "\"multilateralCycle\":{},",
        escape_json_str(&format_usdg_atomic(p.multilateral_cycle_atomic))
    ));
    out.push_str(&format!(
        "\"pathCompressionAtomic\":{},",
        escape_json_str(&p.path_compression_atomic.to_string())
    ));
    out.push_str(&format!(
        "\"pathCompression\":{},",
        escape_json_str(&format_usdg_atomic(p.path_compression_atomic))
    ));
    out.push_str(&format!(
        "\"bilateralReducedVolumeAtomic\":{},",
        escape_json_str(&p.bilateral_reduced_volume_atomic.to_string())
    ));
    out.push_str(&format!(
        "\"netSettlementVolumeAtomic\":{},",
        escape_json_str(&p.net_settlement_volume_atomic.to_string())
    ));
    out.push_str(&format!(
        "\"netSettlementVolume\":{},",
        escape_json_str(&format_usdg_atomic(p.net_settlement_volume_atomic))
    ));
    out.push_str(&format!(
        "\"liquiditySavedAtomic\":{},",
        escape_json_str(&p.liquidity_saved_atomic.to_string())
    ));
    out.push_str(&format!(
        "\"liquiditySaved\":{},",
        escape_json_str(&format_usdg_atomic(p.liquidity_saved_atomic))
    ));
    out.push_str(&format!("\"liquiditySavingsBps\":{},", p.liquidity_savings_bps));
    out.push_str(&format!(
        "\"sumNetDebitsAtomic\":{},",
        escape_json_str(&p.sum_net_debits_atomic.to_string())
    ));
    out.push_str(&format!(
        "\"sumNetCreditsAtomic\":{},",
        escape_json_str(&p.sum_net_credits_atomic.to_string())
    ));
    out.push_str(&format!(
        "\"conservationBalanced\":{},",
        p.conservation_balanced
    ));
    out.push_str(&format!(
        "\"invoiceMerkleRoot\":{},",
        escape_json_str(&p.invoice_merkle_root)
    ));
    out.push_str(&format!(
        "\"evmSettlementHash\":{},",
        escape_json_str(&p.evm_settlement_hash)
    ));
    out.push_str(&format!(
        "\"settlementDigest\":{}",
        escape_json_str(&p.settlement_digest)
    ));
    out.push_str("},");

    // positions
    out.push_str("\"positions\":[");
    for (idx, pos) in res.positions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str(&format!("\"address\":{},", escape_json_str(&pos.address)));
        out.push_str(&format!("\"party\":{},", escape_json_str(&pos.party)));
        out.push_str(&format!(
            "\"grossPayableAtomic\":{},",
            escape_json_str(&pos.gross_payable_atomic.to_string())
        ));
        out.push_str(&format!(
            "\"grossPayable\":{},",
            escape_json_str(&format_usdg_atomic(pos.gross_payable_atomic))
        ));
        out.push_str(&format!(
            "\"grossReceivableAtomic\":{},",
            escape_json_str(&pos.gross_receivable_atomic.to_string())
        ));
        out.push_str(&format!(
            "\"grossReceivable\":{},",
            escape_json_str(&format_usdg_atomic(pos.gross_receivable_atomic))
        ));
        out.push_str(&format!(
            "\"netPositionAtomic\":{},",
            escape_json_str(&pos.net_position_atomic.to_string())
        ));
        out.push_str(&format!(
            "\"netPosition\":{},",
            escape_json_str(&format_usdg_signed(pos.net_position_atomic))
        ));
        out.push_str(&format!("\"role\":{},", escape_json_str(&pos.role)));
        out.push_str(&format!(
            "\"cashMovementAtomic\":{},",
            escape_json_str(&pos.cash_movement_atomic.to_string())
        ));
        out.push_str(&format!(
            "\"liquiditySavedAtomic\":{}",
            escape_json_str(&pos.liquidity_saved_atomic.to_string())
        ));
        out.push('}');
    }
    out.push_str("],");

    // debtorLegs
    out.push_str("\"debtorLegs\":[");
    for (idx, leg) in res.debtor_legs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str(&format!("\"address\":{},", escape_json_str(&leg.address)));
        out.push_str(&format!("\"party\":{},", escape_json_str(&leg.party)));
        out.push_str(&format!(
            "\"amountAtomic\":{},",
            escape_json_str(&leg.amount_atomic.to_string())
        ));
        out.push_str(&format!(
            "\"amount\":{}",
            escape_json_str(&format_usdg_atomic(leg.amount_atomic))
        ));
        out.push('}');
    }
    out.push_str("],");

    // creditorLegs
    out.push_str("\"creditorLegs\":[");
    for (idx, leg) in res.creditor_legs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str(&format!("\"address\":{},", escape_json_str(&leg.address)));
        out.push_str(&format!("\"party\":{},", escape_json_str(&leg.party)));
        out.push_str(&format!(
            "\"amountAtomic\":{},",
            escape_json_str(&leg.amount_atomic.to_string())
        ));
        out.push_str(&format!(
            "\"amount\":{}",
            escape_json_str(&format_usdg_atomic(leg.amount_atomic))
        ));
        out.push('}');
    }
    out.push_str("],");

    // peerTransfers
    out.push_str("\"peerTransfers\":[");
    for (idx, tr) in res.peer_transfers.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str(&format!(
            "\"fromAddress\":{},",
            escape_json_str(&tr.from_address)
        ));
        out.push_str(&format!("\"fromParty\":{},", escape_json_str(&tr.from_party)));
        out.push_str(&format!(
            "\"toAddress\":{},",
            escape_json_str(&tr.to_address)
        ));
        out.push_str(&format!("\"toParty\":{},", escape_json_str(&tr.to_party)));
        out.push_str(&format!(
            "\"amountAtomic\":{},",
            escape_json_str(&tr.amount_atomic.to_string())
        ));
        out.push_str(&format!(
            "\"amount\":{}",
            escape_json_str(&format_usdg_atomic(tr.amount_atomic))
        ));
        out.push('}');
    }
    out.push_str("],");

    // eliminatedCycles
    out.push_str("\"eliminatedCycles\":[");
    for (idx, cyc) in res.eliminated_cycles.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str(&format!("\"kind\":{},", escape_json_str(&cyc.kind)));
        out.push_str(&format!("\"hops\":{},", cyc.hops));
        out.push_str("\"nodes\":[");
        for (ni, nd) in cyc.nodes.iter().enumerate() {
            if ni > 0 {
                out.push(',');
            }
            out.push_str(&escape_json_str(nd));
        }
        out.push_str("],\"nodeLabels\":[");
        for (ni, nl) in cyc.node_labels.iter().enumerate() {
            if ni > 0 {
                out.push(',');
            }
            out.push_str(&escape_json_str(nl));
        }
        out.push_str("],");
        out.push_str(&format!(
            "\"bottleneckAtomic\":{},",
            escape_json_str(&cyc.bottleneck_atomic.to_string())
        ));
        out.push_str(&format!(
            "\"bottleneck\":{},",
            escape_json_str(&format_usdg_atomic(cyc.bottleneck_atomic))
        ));
        out.push_str(&format!(
            "\"grossEliminatedAtomic\":{},",
            escape_json_str(&cyc.gross_eliminated_atomic.to_string())
        ));
        out.push_str(&format!(
            "\"grossEliminated\":{}",
            escape_json_str(&format_usdg_atomic(cyc.gross_eliminated_atomic))
        ));
        out.push('}');
    }
    out.push_str("],");

    // gasBenchmark
    out.push_str("\"gasBenchmark\":{");
    out.push_str(&format!("\"inkPerGas\":{},", g.ink_per_gas));
    out.push_str(&format!("\"naiveGrossEvmGas\":{},", g.naive_gross_evm_gas));
    out.push_str(&format!("\"nettedPureEvmGas\":{},", g.netted_pure_evm_gas));
    out.push_str(&format!("\"pureEvmComputeGas\":{},", g.pure_evm_compute_gas));
    out.push_str(&format!(
        "\"stylusWasmInkCompute\":{},",
        g.stylus_wasm_ink_compute
    ));
    out.push_str(&format!(
        "\"stylusWasmComputeGas\":{},",
        g.stylus_wasm_compute_gas
    ));
    out.push_str(&format!(
        "\"stylusHybridTotalGas\":{},",
        g.stylus_hybrid_total_gas
    ));
    out.push_str(&format!(
        "\"gasSavedVsNaiveGross\":{},",
        g.gas_saved_vs_naive_gross
    ));
    out.push_str(&format!(
        "\"gasSavedVsNaiveBps\":{},",
        g.gas_saved_vs_naive_bps
    ));
    out.push_str(&format!(
        "\"computeGasSavedVsPureEvmBps\":{},",
        g.compute_gas_saved_vs_pure_evm_bps
    ));
    out.push_str(&format!(
        "\"referenceL2GasPriceGwei\":{},",
        escape_json_str(&g.reference_l2_gas_price_gwei)
    ));
    out.push_str(&format!("\"referenceEthUsd\":{}", g.reference_eth_usd));
    out.push_str("},");

    // verification
    out.push_str("\"verification\":{");
    out.push_str(&format!("\"valid\":{},", v.valid));
    out.push_str(&format!("\"status\":{},", escape_json_str(&v.status)));
    out.push_str("\"violations\":[");
    for (idx, code) in v.violations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&escape_json_str(code));
    }
    out.push_str("],\"checks\":{");
    for (idx, (k, pass)) in v.checks.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!("{}:{}", escape_json_str(k), pass));
    }
    out.push_str("}}}");

    out
}
