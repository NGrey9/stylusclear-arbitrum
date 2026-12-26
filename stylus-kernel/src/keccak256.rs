//! Pure-Rust, zero-dependency Ethereum Keccak-256 implementation (original Keccak padding 0x01).
//! Matches Solidity `keccak256(...)` byte-for-byte for cross-language Stylus <-> EVM hash parity.

use crate::sha256::to_hex;

const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

const PI: [usize; 25] = [
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    let mut b = [0u64; 25];
    for &rc in &RC {
        // Theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }
        // Rho and Pi
        for i in 0..25 {
            b[PI[i]] = state[i].rotate_left(RHO[i]);
        }
        // Chi
        for y in 0..5 {
            let row = 5 * y;
            for x in 0..5 {
                state[row + x] = b[row + x] ^ ((!b[row + ((x + 1) % 5)]) & b[row + ((x + 2) % 5)]);
            }
        }
        // Iota
        state[0] ^= rc;
    }
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136; // (1600 - 512) / 8
    let mut state = [0u64; 25];

    let mut offset = 0usize;
    while data.len() - offset >= RATE {
        for i in 0..(RATE / 8) {
            let base = offset + i * 8;
            let lane = u64::from_le_bytes([
                data[base],
                data[base + 1],
                data[base + 2],
                data[base + 3],
                data[base + 4],
                data[base + 5],
                data[base + 6],
                data[base + 7],
            ]);
            state[i] ^= lane;
        }
        keccak_f1600(&mut state);
        offset += RATE;
    }

    let mut block = [0u8; RATE];
    let rem = data.len() - offset;
    block[..rem].copy_from_slice(&data[offset..]);
    block[rem] ^= 0x01; // Ethereum Keccak-256 domain separator
    block[RATE - 1] ^= 0x80;

    for i in 0..(RATE / 8) {
        let base = i * 8;
        let lane = u64::from_le_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
            block[base + 4],
            block[base + 5],
            block[base + 6],
            block[base + 7],
        ]);
        state[i] ^= lane;
    }
    keccak_f1600(&mut state);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

pub fn keccak256_hex_prefixed(data: &[u8]) -> String {
    format!("0x{}", to_hex(&keccak256(data)))
}

pub fn decode_hex_fixed<const N: usize>(hex_str: &str) -> Result<[u8; N], String> {
    let stripped = hex_str
        .strip_prefix("0x")
        .or_else(|| hex_str.strip_prefix("0X"))
        .unwrap_or(hex_str);
    if stripped.len() != N * 2 {
        return Err(format!(
            "Invalid hex length: expected {} hex chars, got {}",
            N * 2,
            stripped.len()
        ));
    }
    let bytes = stripped.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("Invalid hex character: {}", b as char)),
    }
}

pub fn u128_to_u256_be(value: u128) -> [u8; 32] {
    let mut buf = [0u8; 32];
    buf[16..32].copy_from_slice(&value.to_be_bytes());
    buf
}

pub fn u64_to_u256_be(value: u64) -> [u8; 32] {
    let mut buf = [0u8; 32];
    buf[24..32].copy_from_slice(&value.to_be_bytes());
    buf
}

/// Exact replica of `USDGNettingVault.hashLegs(address[], uint256[])`.
pub fn hash_legs(legs: &[([u8; 20], u128)]) -> [u8; 32] {
    let mut init_buf = Vec::with_capacity(19 + 32);
    init_buf.extend_from_slice(b"STYLUSCLEAR_LEGS_V1");
    init_buf.extend_from_slice(&u64_to_u256_be(legs.len() as u64));
    let mut acc = keccak256(&init_buf);

    let mut step_buf = [0u8; 84];
    for &(addr, amount) in legs {
        step_buf[0..32].copy_from_slice(&acc);
        step_buf[32..52].copy_from_slice(&addr);
        step_buf[52..84].copy_from_slice(&u128_to_u256_be(amount));
        acc = keccak256(&step_buf);
    }
    acc
}

/// Exact replica of `USDGNettingVault.computeSettlementHash(...)`.
#[allow(clippy::too_many_arguments)]
pub fn compute_evm_settlement_hash(
    batch_id: &str,
    chain_id: u64,
    vault_address: [u8; 20],
    token_address: [u8; 20],
    deadline: u64,
    invoice_merkle_root: [u8; 32],
    debtors: &[([u8; 20], u128)],
    creditors: &[([u8; 20], u128)],
) -> [u8; 32] {
    let batch_spec_tag = keccak256(b"STYLUSCLEAR_USDG_BATCH_V1");
    let batch_id_hash = keccak256(batch_id.as_bytes());
    let debtors_hash = hash_legs(debtors);
    let creditors_hash = hash_legs(creditors);

    let mut packed = [0u8; 240];
    packed[0..32].copy_from_slice(&batch_spec_tag);
    packed[32..64].copy_from_slice(&batch_id_hash);
    packed[64..96].copy_from_slice(&u64_to_u256_be(chain_id));
    packed[96..116].copy_from_slice(&vault_address);
    packed[116..136].copy_from_slice(&token_address);
    packed[136..144].copy_from_slice(&deadline.to_be_bytes());
    packed[144..176].copy_from_slice(&invoice_merkle_root);
    packed[176..208].copy_from_slice(&debtors_hash);
    packed[208..240].copy_from_slice(&creditors_hash);
    keccak256(&packed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ethereum_keccak256_vectors() {
        assert_eq!(
            keccak256_hex_prefixed(b""),
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            keccak256_hex_prefixed(b"abc"),
            "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
        assert_eq!(
            keccak256_hex_prefixed(b"transfer(address,uint256)"),
            "0xa9059cbb2ab09eb219583f4a59a5d0623ade346d962bcd4e46b11da047c9049b"
        );
    }
}
