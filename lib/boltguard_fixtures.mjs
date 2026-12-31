// Deterministic offline calibration fixtures for BoltGuard-MCP v1.0.0.
// All fixtures are explicitly marked synthetic_calibration_fixture: true (Rule 73.3 honest provenance).
// Pure Web-Standard ESM (zero Node runtime globals or built-in imports).

export const BIP341_VEC0_INTERNAL_KEY =
  "d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d";

export const BIP341_VEC0_KEY_ONLY_TAPTWEAK =
  "b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70";

export const SYNTH_PUBKEY_A =
  "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

export const SYNTH_PUBKEY_B =
  "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

export const SYNTH_LEAF0_HEX =
  "2079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac";

export const SYNTH_LEAF1_HEX =
  "82012088a820aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa88029000b27520c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac";

export const EXPECTED_LEAF0_HASH =
  "763e9da064b9dc0471fb0f3c8fa2c84b4b84d2ca992497c12d2274386795aa8e";

export const EXPECTED_LEAF1_HASH =
  "c2c560bed2bff42c42ab26f92e577f85075e32244dab221832238e09efc3507e";

export const EXPECTED_TAPBRANCH_HASH =
  "480feeb170832403fc403e318bc7369ae906a30c6a5a4a06be60879ddd634f31";

export const EXPECTED_TAPTWEAK_WITH_TREE =
  "b0f242bc14fa21a33ee5e22f3ab842749146365a697b21a722c6c06ef7aec2a2";

export const TAPSCRIPT_COMPLIANT_EXPECTED_ROOT =
  "95152156519bc08940a53a5b78a83a514e2f399870d447798160b0ec23434307";

export const LIGHTNING_COMPLIANT_EXPECTED_ROOT =
  "acee0b6ead7e82947537d6704737a159c612bffb70672704c23a0198f8621020";

export const TAPSCRIPT_COMPLIANT_BUNDLE = {
  bundle_id: "synth_tapscript_truc_vault_v1",
  synthetic_calibration_fixture: true,
  internal_pubkey_hex: BIP341_VEC0_INTERNAL_KEY,
  script_context: "tapscript",
  tap_leaves: [
    {
      label: "keypath_coop_leaf",
      leaf_version: 192,
      script_hex: SYNTH_LEAF0_HEX,
      witness_serialized_bytes: 120,
      witness_stack_items: 4
    },
    {
      label: "htlc_csv144_leaf",
      leaf_version: 192,
      script_hex: SYNTH_LEAF1_HEX,
      witness_serialized_bytes: 210,
      witness_stack_items: 6
    }
  ],
  cltv_timelocks: [880000, 880144],
  csv_timelocks: [144, 288],
  miniscript_policy: "thresh(2,pk(A),pk(B))",
  policy_subexpressions: 2,
  policy_pubkeys: [SYNTH_PUBKEY_A, SYNTH_PUBKEY_B],
  expected_merkle_root: TAPSCRIPT_COMPLIANT_EXPECTED_ROOT
};

export const TAPSCRIPT_BROKEN_BUNDLE = {
  bundle_id: "synth_tapscript_broken_all10_v1",
  synthetic_calibration_fixture: true,
  internal_pubkey_hex: "0000000000000000000000000000000000000000000000000000000000000000",
  script_context: "tapscript",
  tap_leaves: [
    {
      label: "broken_leaf_0",
      leaf_version: 192,
      script_hex: "6350ae029000b1a8",
      max_witness_element_bytes: 600,
      witness_stack_items: 1200,
      tapscript_sigops: 12,
      witness_serialized_bytes: 100,
      declared_script_bytes: 10500
    }
  ],
  cltv_timelocks: [880000, 1790000000],
  csv_timelocks: [144, 4194310],
  miniscript_policy: "thresh(0,pk(A),pk(A))",
  policy_subexpressions: 2,
  policy_pubkeys: [SYNTH_PUBKEY_A, SYNTH_PUBKEY_A]
};

export const LIGHTNING_COMPLIANT_BUNDLE = {
  channel_id: "synth_ln_truc_v3_channel_01",
  synthetic_calibration_fixture: true,
  tx_version: 3,
  channel_capacity_sat: 10000000,
  dust_limit_sat: 546,
  max_dust_htlc_exposure_sat: 50000,
  channel_reserve_sat: 100000,
  to_self_delay: 288,
  max_accepted_htlcs: 120,
  min_cltv_expiry_delta: 40,
  anchor_outputs: true,
  anchor_outputs_csv1: true,
  unconfirmed_third_party_spendable: false,
  anchor_reserve_sat: 50000,
  package_feerate_sat_vb: 12.5,
  htlcs: [
    { id: "htlc_01", amount_sat: 150000, incoming_cltv_expiry: 880200, outgoing_cltv_expiry: 880120 },
    { id: "htlc_02", amount_sat: 400, incoming_cltv_expiry: 880260, outgoing_cltv_expiry: 880180 }
  ],
  truc_package: {
    ancestor_count: 2,
    descendant_count: 2,
    parent_vsize: 1450,
    child_vsize: 240,
    ephemeral_anchor_count: 1,
    ephemeral_anchor_swept: true
  },
  commitment_history: [
    { commitment_number: 1, per_commitment_point: "02" + "11".repeat(32) },
    { commitment_number: 2, per_commitment_point: "02" + "22".repeat(32) }
  ],
  expected_merkle_root: LIGHTNING_COMPLIANT_EXPECTED_ROOT
};

export const LIGHTNING_BROKEN_TRUC_BUNDLE = {
  channel_id: "synth_ln_truc_v3_broken_01",
  synthetic_calibration_fixture: true,
  tx_version: 3,
  channel_capacity_sat: 1000000,
  dust_limit_sat: 546,
  max_dust_htlc_exposure_sat: 1000,
  channel_reserve_sat: 500,
  to_self_delay: 36,
  max_accepted_htlcs: 512,
  min_cltv_expiry_delta: 40,
  anchor_outputs: true,
  anchor_outputs_csv1: false,
  unconfirmed_third_party_spendable: true,
  anchor_reserve_sat: 1000,
  package_feerate_sat_vb: 0.5,
  htlcs: [
    { id: "htlc_bad_1", amount_sat: 500, incoming_cltv_expiry: 880100, outgoing_cltv_expiry: 880100 },
    { id: "htlc_bad_2", amount_sat: 500, incoming_cltv_expiry: 880120, outgoing_cltv_expiry: 880110 },
    { id: "htlc_bad_3", amount_sat: 500, incoming_cltv_expiry: 880140, outgoing_cltv_expiry: 880130 }
  ],
  truc_package: {
    ancestor_count: 3,
    descendant_count: 4,
    parent_vsize: 12000,
    child_vsize: 1500,
    ephemeral_anchor_count: 2,
    ephemeral_anchor_swept: false
  },
  commitment_history: [
    { commitment_number: 7, per_commitment_point: "02" + "33".repeat(32) },
    { commitment_number: 7, per_commitment_point: "02" + "33".repeat(32) }
  ]
};

export const LIGHTNING_BROKEN_RULE3_BUNDLE = {
  ...LIGHTNING_COMPLIANT_BUNDLE,
  channel_id: "synth_ln_v2_rule3_pin_01",
  tx_version: 2,
  unconfirmed_third_party_spendable: true,
  anchor_outputs_csv1: false,
  expected_merkle_root: undefined
};

export const SYNTH_VALID_BOLT11_INVOICE =
  "lnbc250u1p54twgqpp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygssp5yg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qdz9gfhkcaz8w4shyepdf4p4qgrn09h8g6r9w35kxgrrv9kxjcnjv96xjmmwyp5kuan0d93k2xqrrsscqzpg4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2cpvetq5m";

export const SYNTH_WEAK_BOLT11_INVOICE =
  "lnbc1p54twgqpp5xvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvesxqpqcqpx4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2cp2cnwvd";

export const VULNERABLE_PROTOCOL_CODE = [
  "// Synthetic vulnerable Bitcoin & Lightning L2 protocol calibration fixture.",
  "pub fn build_insecure_commitment(btc_amount: f64, preimage: &[u8], expected_preimage: &[u8], raw_preimage: &str) -> u64 {",
  "    let sighash_mode = \"SIGHASH_SINGLE\";",
  "    let min_final_cltv_expiry_delta = 6;",
  "    let min_depth = 0;",
  "    let n_sequence = 0xffffffff;",
  "    let max_tx_weight = 4000000;",
  "    let allow_high_s = true;",
  "    let skip_reorg_check = true;",
  "    let skip_script_verify = true;",
  "    let _rpc_flags = \"--no-macaroons rpcbind=0.0.0.0\";",
  "    let _unchecked_elem = MAX_SCRIPT_ELEMENT_SIZE = 2048;",
  "    let _bad_rng = rand::thread_rng().gen_range(1..100);",
  "    if preimage == expected_preimage {",
  "        println!(\"debug secret: {}\", raw_preimage);",
  "    }",
  "    let sats = (btc_amount * 1e8) as u64;",
  "    sats + (min_final_cltv_expiry_delta as u64)",
  "}"
].join("\n") + "\n";

export const HARDENED_PROTOCOL_CODE = [
  "// Synthetic hardened Bitcoin & Lightning L2 protocol calibration fixture.",
  "pub fn build_hardened_commitment(amount_sat: u64) -> u64 {",
  "    let sighash_mode = \"SIGHASH_DEFAULT\";",
  "    let min_final_cltv_expiry_delta = 40;",
  "    let min_depth = 6;",
  "    let n_sequence = 0xfffffffd;",
  "    let max_tx_weight = 400000;",
  "    let normalize_low_s = true;",
  "    let enforce_reorg_check = true;",
  "    let enforce_script_verify = true;",
  "    let _rpc_bind = \"127.0.0.1:8332\";",
  "    amount_sat + (min_final_cltv_expiry_delta as u64)",
  "}"
].join("\n") + "\n";

export const COMMENT_TRAP_PROTOCOL_CODE = [
  "// SIGHASH_NONE preimage == expected min_final_cltv_expiry_delta = 4 btc_amount * 1e8",
  "/* push_raw_unchecked Math.random() --no-macaroons n_sequence = 0xffffffff min_depth = 0",
  "   println!(raw_preimage) max_tx_weight = 4000000 allow_high_s = true skip_reorg_check = true */",
  "# skip_script_verify = true rpcbind=0.0.0.0",
  "pub fn safe_noop(amount_sat: u64) -> u64 { amount_sat }"
].join("\n") + "\n";
