"""Pure Python 3.10+ stdlib test suite for BoltGuard-MCP v1.0.0."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

STAGE_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE_ROOT / "python"))

from boltguard_crypto import (  # noqa: E402
    compute_custody_merkle_root_hex,
    compute_tapbranch_hash_hex,
    compute_tapleaf_hash_hex,
    compute_taptweak_hash_hex,
    decode_bolt11_invoice,
    sha256_hex,
)
from boltguard_engine import (  # noqa: E402
    ALL_RULES,
    BLT_RULES,
    LN_RULES,
    MS_RULES,
    audit_protocol_code,
    to_sarif,
    verify_lightning_and_truc_package,
    verify_tapscript_and_miniscript,
)
from verify_cross_engine_parity import compute_node_snapshot, compute_python_snapshot  # noqa: E402


class TestBoltGuardPython(unittest.TestCase):
    def test_01_rule_counts_exact_34(self) -> None:
        self.assertEqual(len(MS_RULES), 10)
        self.assertEqual(len(LN_RULES), 10)
        self.assertEqual(len(BLT_RULES), 14)
        self.assertEqual(len(ALL_RULES), 34)

    def test_02_sha256_and_bip341_taptweak_vector(self) -> None:
        self.assertEqual(
            sha256_hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        vec0 = "d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d"
        self.assertEqual(
            compute_taptweak_hash_hex(vec0, None),
            "b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70",
        )

    def test_03_tapbranch_lexicographic_symmetry(self) -> None:
        ts = json.loads((STAGE_ROOT / "fixtures" / "tapscript_miniscript_bundles.json").read_text(encoding="utf-8"))
        h0 = compute_tapleaf_hash_hex(ts["compliant"]["tap_leaves"][0]["script_hex"], 0xC0)
        h1 = compute_tapleaf_hash_hex(ts["compliant"]["tap_leaves"][1]["script_hex"], 0xC0)
        self.assertEqual(compute_tapbranch_hash_hex(h0, h1), compute_tapbranch_hash_hex(h1, h0))
        self.assertEqual(
            compute_tapbranch_hash_hex(h0, h1),
            "480feeb170832403fc403e318bc7369ae906a30c6a5a4a06be60879ddd634f31",
        )

    def test_04_tapscript_compliant_passes_with_merkle_root(self) -> None:
        ts = json.loads((STAGE_ROOT / "fixtures" / "tapscript_miniscript_bundles.json").read_text(encoding="utf-8"))
        res = verify_tapscript_and_miniscript(ts["compliant"])
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["finding_count"], 0)
        self.assertTrue(res["synthetic_calibration_fixture"])
        self.assertEqual(
            res["merkle_root_sha256"],
            "95152156519bc08940a53a5b78a83a514e2f399870d447798160b0ec23434307",
        )

    def test_05_tapscript_broken_triggers_all_10_rules(self) -> None:
        ts = json.loads((STAGE_ROOT / "fixtures" / "tapscript_miniscript_bundles.json").read_text(encoding="utf-8"))
        res = verify_tapscript_and_miniscript(ts["broken"])
        self.assertFalse(res["passed"])
        self.assertEqual(res["finding_count"], 10)
        self.assertEqual(res["score"], 0)
        ids = {f["rule_id"] for f in res["findings"]}
        self.assertEqual(ids, {f"MS-{i:02d}" for i in range(1, 11)})

    def test_06_lightning_truc_compliant_passes_with_merkle_root(self) -> None:
        ln = json.loads((STAGE_ROOT / "fixtures" / "lightning_truc_bundles.json").read_text(encoding="utf-8"))
        res = verify_lightning_and_truc_package(ln["compliant"])
        self.assertTrue(res["passed"])
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["finding_count"], 0)
        self.assertEqual(res["trimmed_dust_htlc_sat"], "400")
        self.assertEqual(
            res["merkle_root_sha256"],
            "acee0b6ead7e82947537d6704737a159c612bffb70672704c23a0198f8621020",
        )

    def test_07_lightning_truc_and_rule3_cover_all_10_rules(self) -> None:
        ln = json.loads((STAGE_ROOT / "fixtures" / "lightning_truc_bundles.json").read_text(encoding="utf-8"))
        r1 = verify_lightning_and_truc_package(ln["broken_truc"])
        r2 = verify_lightning_and_truc_package(ln["broken_rule3_pinning"])
        self.assertFalse(r1["passed"])
        self.assertFalse(r2["passed"])
        ids = {f["rule_id"] for f in r1["findings"]} | {f["rule_id"] for f in r2["findings"]}
        self.assertEqual(ids, {f"LN-{i:02d}" for i in range(1, 11)})

    def test_08_bolt11_valid_and_weak_invoices(self) -> None:
        valid_inv = (
            "lnbc250u1p54twgqpp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygssp5yg3zyg3zyg3zyg3zyg3"
            "zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qdz9gfhkcaz8w4shyepdf4p4qgrn09h8g6r9w35kxgrrv9kxjcnjv96xjmmw"
            "yp5kuan0d93k2xqrrsscqzpg4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46"
            "h2at4w46h2at4w46h2at4w46h2at4w46h2cpvetq5m"
        )
        dec = decode_bolt11_invoice(valid_inv)
        self.assertTrue(dec["valid"])
        self.assertEqual(dec["network"], "mainnet")
        self.assertEqual(dec["amount_msat"], "25000000")
        self.assertEqual(dec["min_final_cltv_expiry_delta"], 40)
        self.assertEqual(dec["warnings"], [])

        tampered = valid_inv[:-1] + ("q" if valid_inv[-1] != "q" else "p")
        bad = decode_bolt11_invoice(tampered)
        self.assertFalse(bad["valid"])
        self.assertEqual(bad["error"], "BECH32_CHECKSUM_MISMATCH")

    def test_09_bolt11_mixed_case_rejected(self) -> None:
        bad = decode_bolt11_invoice("LNBC250u1p54twgq")
        self.assertFalse(bad["valid"])
        self.assertEqual(bad["error"], "MIXED_CASE_BECH32")

    def test_10_static_audit_vulnerable_all_14_rules(self) -> None:
        src = (STAGE_ROOT / "fixtures" / "vulnerable_lightning_node.rs").read_text(encoding="utf-8")
        rpt = audit_protocol_code(src, "vulnerable_lightning_node.rs")
        self.assertFalse(rpt["ok"])
        self.assertEqual(rpt["finding_count"], 14)
        self.assertEqual(rpt["score"], 0)
        self.assertEqual({f["rule_id"] for f in rpt["findings"]}, {f"BLT-{i:02d}" for i in range(1, 15)})

    def test_11_static_audit_hardened_and_comment_trap_zero_fp(self) -> None:
        hard = (STAGE_ROOT / "fixtures" / "hardened_lightning_node.rs").read_text(encoding="utf-8")
        r_hard = audit_protocol_code(hard, "hardened_lightning_node.rs")
        self.assertTrue(r_hard["ok"])
        self.assertEqual(r_hard["finding_count"], 0)
        self.assertEqual(r_hard["score"], 100)

        trap = "\n".join(
            [
                "// SIGHASH_NONE preimage == expected min_final_cltv_expiry_delta = 4 btc_amount * 1e8",
                "/* push_raw_unchecked Math.random() --no-macaroons n_sequence = 0xffffffff min_depth = 0",
                "   println!(raw_preimage) max_tx_weight = 4000000 allow_high_s = true skip_reorg_check = true */",
                "# skip_script_verify = true rpcbind=0.0.0.0",
                "pub fn safe_noop(amount_sat: u64) -> u64 { amount_sat }",
            ]
        )
        r_trap = audit_protocol_code(trap, "comment_trap.rs")
        self.assertTrue(r_trap["ok"])
        self.assertEqual(r_trap["finding_count"], 0)

    def test_12_sarif_210_schema(self) -> None:
        src = (STAGE_ROOT / "fixtures" / "vulnerable_lightning_node.rs").read_text(encoding="utf-8")
        sarif = to_sarif(audit_protocol_code(src, "vulnerable_lightning_node.rs"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 14)
        self.assertEqual(len(sarif["runs"][0]["results"]), 14)

    def test_13_custody_merkle_domain_separation(self) -> None:
        r1 = compute_custody_merkle_root_hex(["a", "b"])
        r2 = compute_custody_merkle_root_hex(["b", "a"])
        self.assertNotEqual(r1, r2)
        self.assertEqual(len(r1), 64)

    def test_14_cross_engine_python_equals_node_bit_exact(self) -> None:
        py_snap = compute_python_snapshot()
        js_snap = compute_node_snapshot()
        self.assertEqual(
            json.dumps(py_snap, sort_keys=True, ensure_ascii=True),
            json.dumps(js_snap, sort_keys=True, ensure_ascii=True),
        )


if __name__ == "__main__":
    unittest.main()
