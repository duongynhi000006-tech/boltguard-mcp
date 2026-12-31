// Synthetic vulnerable Bitcoin & Lightning L2 protocol calibration fixture.
// Intentionally triggers all 14 static security rules (BLT-01..BLT-14) for offline unit verification.

pub struct VulnerableChannelConfig {
    pub sighash_mode: &'static str,
    pub min_final_cltv_expiry_delta: u32,
    pub min_depth: u32,
    pub n_sequence: u32,
    pub max_tx_weight: usize,
    pub allow_high_s: bool,
    pub skip_reorg_check: bool,
    pub skip_script_verify: bool,
}

pub fn build_insecure_commitment(btc_amount: f64, preimage: &[u8], expected_preimage: &[u8], raw_preimage: &str) -> u64 {
    let cfg = VulnerableChannelConfig {
        sighash_mode: "SIGHASH_SINGLE",
        min_final_cltv_expiry_delta: 6,
        min_depth: 0,
        n_sequence: 0xffffffff,
        max_tx_weight: 4000000,
        allow_high_s: true,
        skip_reorg_check: true,
        skip_script_verify: true,
    };
    let _rpc_flags = "--no-macaroons rpcbind=0.0.0.0";
    let _unchecked_elem = MAX_SCRIPT_ELEMENT_SIZE = 2048;
    let _bad_rng = rand::thread_rng().gen_range(1..100);
    if preimage == expected_preimage {
        println!("debug secret: {}", raw_preimage);
    }
    let sats = (btc_amount * 1e8) as u64;
    sats + (cfg.min_final_cltv_expiry_delta as u64)
}
