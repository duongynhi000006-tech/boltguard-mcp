// Synthetic hardened Bitcoin & Lightning L2 protocol calibration fixture.
// Satisfies all 14 static security rules (BLT-01..BLT-14) with 0 findings and score 100.

pub struct HardenedChannelConfig {
    pub sighash_mode: &'static str,
    pub min_final_cltv_expiry_delta: u32,
    pub min_depth: u32,
    pub n_sequence: u32,
    pub max_tx_weight: usize,
    pub normalize_low_s: bool,
    pub enforce_reorg_check: bool,
    pub enforce_script_verify: bool,
    pub max_script_element_bytes: usize,
}

pub fn build_hardened_commitment(amount_sat: u64, preimage_digest_hex: &str, expected_digest_hex: &str) -> u64 {
    let cfg = HardenedChannelConfig {
        sighash_mode: "SIGHASH_DEFAULT",
        min_final_cltv_expiry_delta: 40,
        min_depth: 6,
        n_sequence: 0xfffffffd,
        max_tx_weight: 400000,
        normalize_low_s: true,
        enforce_reorg_check: true,
        enforce_script_verify: true,
        max_script_element_bytes: 520,
    };
    let _rpc_bind = "127.0.0.1:8332";
    let matched = constant_time_eq_hex(preimage_digest_hex, expected_digest_hex);
    if matched && cfg.max_script_element_bytes <= 520 {
        return amount_sat;
    }
    0
}

fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc: u8 = 0;
    for (x, y) in a.bytes().zip(b.bytes()) {
        acc |= x ^ y;
    }
    acc == 0
}
