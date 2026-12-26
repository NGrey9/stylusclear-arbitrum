use std::env;
use std::fs;
use std::io::{self, Read};
use std::process;

use stylusclear_kernel::json::format_json_pretty;
use stylusclear_kernel::keccak256::keccak256_hex_prefixed;
use stylusclear_kernel::netting::{
    built_in_scenario, compute_netting, parse_batch_input_json, serialize_result_json,
};
use stylusclear_kernel::sha256::sha256_hex;

fn print_usage() {
    eprintln!(
        "StylusClear Rust Netting Kernel CLI (Arbitrum Stylus WASM Ready, 0 external crates)\n\
         Usage:\n\
         \x20 stylusclear-kernel net --input <path|-> [--pretty]\n\
         \x20 stylusclear-kernel scenario <latam-cycle|agency-netting|unbalanced-attack> [--pretty]\n\
         \x20 stylusclear-kernel self-test"
    );
}

fn read_source(source: &str) -> Result<String, String> {
    if source == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("Failed reading stdin: {e}"))?;
        Ok(buf)
    } else {
        fs::read_to_string(source).map_err(|e| format!("Failed reading '{}': {e}", source))
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return Err("Missing subcommand".to_string());
    }
    let pretty = args.iter().any(|a| a == "--pretty");

    match args[1].as_str() {
        "net" => {
            let mut input_path: Option<String> = None;
            let mut idx = 2usize;
            while idx < args.len() {
                if args[idx] == "--input" && idx + 1 < args.len() {
                    input_path = Some(args[idx + 1].clone());
                    idx += 2;
                } else {
                    idx += 1;
                }
            }
            let src = input_path.unwrap_or_else(|| "-".to_string());
            let raw = read_source(&src)?;
            let batch = parse_batch_input_json(&raw)?;
            let result = compute_netting(&batch)?;
            let json = serialize_result_json(&result);
            if pretty {
                println!("{}", format_json_pretty(&json));
            } else {
                println!("{json}");
            }
            Ok(())
        }
        "scenario" => {
            let name = args
                .get(2)
                .ok_or_else(|| "Missing scenario name".to_string())?;
            let batch = built_in_scenario(name)?;
            let result = compute_netting(&batch)?;
            let json = serialize_result_json(&result);
            if pretty {
                println!("{}", format_json_pretty(&json));
            } else {
                println!("{json}");
            }
            Ok(())
        }
        "self-test" => {
            if sha256_hex(b"abc")
                != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            {
                return Err("SHA-256 self-test failed".to_string());
            }
            if keccak256_hex_prefixed(b"abc")
                != "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
            {
                return Err("Keccak-256 self-test failed".to_string());
            }
            let latam = compute_netting(&built_in_scenario("latam-cycle")?)?;
            if !latam.verification.valid || latam.proof.liquidity_savings_bps != 8_742 {
                return Err("latam-cycle invariant check failed".to_string());
            }
            let atk = compute_netting(&built_in_scenario("unbalanced-attack")?)?;
            if atk.verification.valid {
                return Err("unbalanced-attack must be rejected".to_string());
            }
            println!(
                "{{\"selfTest\":\"PASS\",\"sha256\":\"OK\",\"keccak256\":\"OK\",\"latamSavingsBps\":{},\"latamEvmSettlementHash\":\"{}\"}}",
                latam.proof.liquidity_savings_bps, latam.proof.evm_settlement_hash
            );
            Ok(())
        }
        "-h" | "--help" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("Unknown subcommand '{other}'")),
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("stylusclear-kernel error: {err}");
        process::exit(1);
    }
}
