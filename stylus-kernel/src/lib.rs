pub mod json;
pub mod keccak256;
pub mod netting;
pub mod sha256;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use crate::netting::{
        ARBITRUM_SEPOLIA_CHAIN_ID, DEFAULT_DEADLINE, DEFAULT_USDG_TOKEN_ADDRESS,
        DEFAULT_VAULT_ADDRESS, InvoiceInput, NettingBatchInput, USDG_SCALE, built_in_scenario,
        compute_netting, format_usdg_atomic, parse_batch_input_json, parse_usdg_atomic,
        serialize_result_json, verify_conservation_proof,
    };

    #[test]
    fn latam_five_party_cycle_saves_over_87_percent() {
        let scenario = built_in_scenario("latam-cycle").expect("scenario exists");
        let res = compute_netting(&scenario).expect("netting succeeds");

        assert!(res.verification.valid);
        assert_eq!(res.proof.gross_volume_atomic, 1_590_000 * USDG_SCALE);
        assert_eq!(res.proof.net_settlement_volume_atomic, 200_000 * USDG_SCALE);
        assert_eq!(res.proof.liquidity_saved_atomic, 1_390_000 * USDG_SCALE);
        assert_eq!(res.proof.liquidity_savings_bps, 8_742);
        assert_eq!(res.proof.zero_net_participant_count, 1);
        assert_eq!(res.proof.active_debtor_count, 2);
        assert_eq!(res.proof.active_creditor_count, 2);
        assert_eq!(res.proof.sum_net_debits_atomic, res.proof.sum_net_credits_atomic);
        assert_eq!(
            res.proof.bilateral_offset_atomic
                + res.proof.multilateral_cycle_atomic
                + res.proof.path_compression_atomic,
            res.proof.liquidity_saved_atomic
        );
        assert!(!res.eliminated_cycles.is_empty());
        assert!(res.gas_benchmark.stylus_hybrid_total_gas < res.gas_benchmark.naive_gross_evm_gas);
        assert!(res.gas_benchmark.stylus_wasm_compute_gas < res.gas_benchmark.pure_evm_compute_gas);
    }

    #[test]
    fn agency_subcontractor_netting_conserves_value() {
        let scenario = built_in_scenario("agency-netting").expect("scenario exists");
        let res = compute_netting(&scenario).expect("netting succeeds");

        assert!(res.verification.valid);
        assert_eq!(res.proof.participant_count, 6);
        assert_eq!(res.proof.invoice_count, 10);
        assert_eq!(res.proof.sum_net_debits_atomic, res.proof.sum_net_credits_atomic);
        assert!(res.proof.liquidity_savings_bps >= 7_000);
        let peer_sum: u128 = res.peer_transfers.iter().map(|t| t.amount_atomic).sum();
        assert_eq!(peer_sum, res.proof.net_settlement_volume_atomic);
    }

    #[test]
    fn unbalanced_tampered_batch_is_rejected() {
        let scenario = built_in_scenario("unbalanced-attack").expect("scenario exists");
        let res = compute_netting(&scenario).expect("computes verification report");

        assert!(!res.verification.valid);
        assert_eq!(res.verification.status, "REJECTED_INVALID_BATCH");
        assert!(res.verification.violations.contains(&"ERR_CONSERVATION_VIOLATION".to_string()));
        assert!(res.verification.violations.contains(&"ERR_PROOF_SEAL_MISMATCH".to_string()));
        assert!(res.verification.violations.contains(&"ERR_REPLAY_BATCH_HASH".to_string()));
    }

    #[test]
    fn decimal_parser_strict_bounds() {
        assert_eq!(parse_usdg_atomic("125000.5").unwrap(), 125_000_500_000);
        assert_eq!(parse_usdg_atomic("0.000001").unwrap(), 1);
        assert_eq!(format_usdg_atomic(125_000_500_000), "125000.500000");
        assert!(parse_usdg_atomic("-10.00").is_err());
        assert!(parse_usdg_atomic("1.0000001").is_err());
        assert!(parse_usdg_atomic("1e6").is_err());
    }

    #[test]
    fn json_roundtrip_and_tamper_detection() {
        let raw = r#"{
            "batchId": "JSON-TEST-001",
            "chainId": 421614,
            "invoices": [
                {
                    "invoiceId": "I1",
                    "payer": "Alpha",
                    "payee": "Beta",
                    "payerAddress": "0x1111111111111111111111111111111111111111",
                    "payeeAddress": "0x2222222222222222222222222222222222222222",
                    "amount": "5000.250000"
                },
                {
                    "invoiceId": "I2",
                    "payer": "Beta",
                    "payee": "Alpha",
                    "payerAddress": "0x2222222222222222222222222222222222222222",
                    "payeeAddress": "0x1111111111111111111111111111111111111111",
                    "amount": "3000.125"
                }
            ]
        }"#;
        let parsed = parse_batch_input_json(raw).expect("valid json");
        let res = compute_netting(&parsed).expect("valid netting");
        assert!(res.verification.valid);
        assert_eq!(res.proof.net_settlement_volume_atomic, 2_000_125_000);
        let out_json = serialize_result_json(&res);
        assert!(out_json.contains("\"conservationBalanced\":true"));

        let mut tampered_proof = res.proof.clone();
        tampered_proof.net_settlement_volume_atomic += 1;
        let verify_bad = verify_conservation_proof(
            &tampered_proof,
            &res.debtor_legs,
            &res.creditor_legs,
            None,
            &BTreeSet::new(),
        );
        assert!(!verify_bad.valid);
    }

    #[test]
    fn deterministic_fuzz_256_random_graphs_conserve_usdg_exactly() {
        let mut seed: u64 = 0x5710_5c1e_a202_7001;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let addrs: Vec<String> = (1..=8u8)
            .map(|i| format!("0x{:040x}", i))
            .collect();

        for trial in 0..256usize {
            let num_parties = 3 + (next_u64() as usize % 6); // 3..=8
            let num_invoices = 3 + (next_u64() as usize % 18); // 3..=20
            let mut invoices = Vec::with_capacity(num_invoices);
            for k in 0..num_invoices {
                let u = next_u64() as usize % num_parties;
                let mut v = next_u64() as usize % num_parties;
                if u == v {
                    v = (v + 1) % num_parties;
                }
                let amount = 1 + (next_u64() as u128 % (500_000 * USDG_SCALE));
                invoices.push(InvoiceInput {
                    invoice_id: format!("FUZZ-{trial}-{k}"),
                    payer: format!("Party-{u}"),
                    payee: format!("Party-{v}"),
                    payer_address: addrs[u].clone(),
                    payee_address: addrs[v].clone(),
                    amount_atomic: amount,
                    corridor: "FUZZ".to_string(),
                    memo: "fuzz".to_string(),
                });
            }
            let input = NettingBatchInput {
                batch_id: format!("FUZZ-BATCH-{trial}"),
                chain_id: ARBITRUM_SEPOLIA_CHAIN_ID,
                asset_symbol: "USDG".to_string(),
                epoch: "2027-02".to_string(),
                vault_address: DEFAULT_VAULT_ADDRESS.to_string(),
                usdg_token_address: DEFAULT_USDG_TOKEN_ADDRESS.to_string(),
                deadline: DEFAULT_DEADLINE,
                invoices,
                tamper_credit_delta_atomic: 0,
                tamper_seal: false,
                simulate_replay: false,
            };

            let res = compute_netting(&input).expect("fuzz netting must succeed");
            assert!(res.verification.valid, "trial {trial} failed verification");
            assert_eq!(res.proof.sum_net_debits_atomic, res.proof.sum_net_credits_atomic);
            assert!(res.proof.net_settlement_volume_atomic <= res.proof.gross_volume_atomic);
            assert_eq!(
                res.proof.bilateral_offset_atomic
                    + res.proof.multilateral_cycle_atomic
                    + res.proof.path_compression_atomic,
                res.proof.liquidity_saved_atomic
            );
            let peer_sum: u128 = res.peer_transfers.iter().map(|t| t.amount_atomic).sum();
            assert_eq!(peer_sum, res.proof.net_settlement_volume_atomic);
            let net_sum: i128 = res.positions.iter().map(|p| p.net_position_atomic).sum();
            assert_eq!(net_sum, 0);
        }
    }
}
