"""Bit-exact cross-engine parity verifier (Python 3.10+ stdlib == Node.js Pure Web-Standard ESM)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

STAGE_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE_ROOT / "python"))

from boltguard_crypto import (  # noqa: E402
    compute_tapbranch_hash_hex,
    compute_tapleaf_hash_hex,
    compute_taptweak_hash_hex,
    decode_bolt11_invoice,
)
from boltguard_engine import (  # noqa: E402
    audit_protocol_code,
    to_sarif,
    verify_lightning_and_truc_package,
    verify_tapscript_and_miniscript,
)


def compute_python_snapshot() -> Dict[str, Any]:
    ts_bundles = json.loads((STAGE_ROOT / "fixtures" / "tapscript_miniscript_bundles.json").read_text(encoding="utf-8"))
    ln_bundles = json.loads((STAGE_ROOT / "fixtures" / "lightning_truc_bundles.json").read_text(encoding="utf-8"))
    vuln_src = (STAGE_ROOT / "fixtures" / "vulnerable_lightning_node.rs").read_text(encoding="utf-8")
    hard_src = (STAGE_ROOT / "fixtures" / "hardened_lightning_node.rs").read_text(encoding="utf-8")

    vec0_key = "d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d"
    leaf0_hex = ts_bundles["compliant"]["tap_leaves"][0]["script_hex"]
    leaf1_hex = ts_bundles["compliant"]["tap_leaves"][1]["script_hex"]
    leaf0_h = compute_tapleaf_hash_hex(leaf0_hex, 0xC0)
    leaf1_h = compute_tapleaf_hash_hex(leaf1_hex, 0xC0)
    branch_h = compute_tapbranch_hash_hex(leaf0_h, leaf1_h)
    tweak_key_only = compute_taptweak_hash_hex(vec0_key, None)
    tweak_tree = compute_taptweak_hash_hex(vec0_key, branch_h)

    valid_bolt11 = (
        "lnbc250u1p54twgqpp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygssp5yg3zyg3zyg3zyg3zyg3"
        "zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qdz9gfhkcaz8w4shyepdf4p4qgrn09h8g6r9w35kxgrrv9kxjcnjv96xjmmw"
        "yp5kuan0d93k2xqrrsscqzpg4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46"
        "h2at4w46h2at4w46h2at4w46h2at4w46h2cpvetq5m"
    )
    weak_bolt11 = (
        "lnbc1p54twgqpp5xvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvesxqpqcqpx4w46h2at4w46h2at4"
        "w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2at4w46h2cp2cnwvd"
    )

    vuln_audit = audit_protocol_code(vuln_src, "vulnerable_lightning_node.rs")
    hard_audit = audit_protocol_code(hard_src, "hardened_lightning_node.rs")

    return {
        "bip341_vec0_taptweak_key_only": tweak_key_only,
        "tapleaf0": leaf0_h,
        "tapleaf1": leaf1_h,
        "tapbranch": branch_h,
        "taptweak_with_tree": tweak_tree,
        "tapscript_compliant": verify_tapscript_and_miniscript(ts_bundles["compliant"]),
        "tapscript_broken": verify_tapscript_and_miniscript(ts_bundles["broken"]),
        "lightning_compliant": verify_lightning_and_truc_package(ln_bundles["compliant"]),
        "lightning_broken_truc": verify_lightning_and_truc_package(ln_bundles["broken_truc"]),
        "lightning_broken_rule3": verify_lightning_and_truc_package(ln_bundles["broken_rule3_pinning"]),
        "bolt11_valid": decode_bolt11_invoice(valid_bolt11),
        "bolt11_weak": decode_bolt11_invoice(weak_bolt11),
        "audit_vulnerable": vuln_audit,
        "audit_vulnerable_sarif": to_sarif(vuln_audit),
        "audit_hardened": hard_audit,
    }


def compute_node_snapshot() -> Dict[str, Any]:
    node_bin = shutil.which("node") or "/usr/bin/node"
    script = r"""
import fs from "node:fs";
import path from "node:path";
import {
  computeTapLeafHashHex,
  computeTapBranchHashHex,
  computeTapTweakHashHex,
  decodeBolt11Invoice
} from "./lib/boltguard_crypto.mjs";
import {
  verifyTapscriptAndMiniscript,
  verifyLightningAndTrucPackage,
  auditProtocolCode,
  toSarif
} from "./lib/boltguard_engine.mjs";
import {
  BIP341_VEC0_INTERNAL_KEY,
  SYNTH_VALID_BOLT11_INVOICE,
  SYNTH_WEAK_BOLT11_INVOICE
} from "./lib/boltguard_fixtures.mjs";

const root = process.cwd();
const tsBundles = JSON.parse(fs.readFileSync(path.join(root, "fixtures/tapscript_miniscript_bundles.json"), "utf8"));
const lnBundles = JSON.parse(fs.readFileSync(path.join(root, "fixtures/lightning_truc_bundles.json"), "utf8"));
const vulnSrc = fs.readFileSync(path.join(root, "fixtures/vulnerable_lightning_node.rs"), "utf8");
const hardSrc = fs.readFileSync(path.join(root, "fixtures/hardened_lightning_node.rs"), "utf8");

const leaf0H = computeTapLeafHashHex(tsBundles.compliant.tap_leaves[0].script_hex, 0xc0);
const leaf1H = computeTapLeafHashHex(tsBundles.compliant.tap_leaves[1].script_hex, 0xc0);
const branchH = computeTapBranchHashHex(leaf0H, leaf1H);
const vulnAudit = auditProtocolCode(vulnSrc, "vulnerable_lightning_node.rs");
const hardAudit = auditProtocolCode(hardSrc, "hardened_lightning_node.rs");

const out = {
  bip341_vec0_taptweak_key_only: computeTapTweakHashHex(BIP341_VEC0_INTERNAL_KEY, null),
  tapleaf0: leaf0H,
  tapleaf1: leaf1H,
  tapbranch: branchH,
  taptweak_with_tree: computeTapTweakHashHex(BIP341_VEC0_INTERNAL_KEY, branchH),
  tapscript_compliant: verifyTapscriptAndMiniscript(tsBundles.compliant),
  tapscript_broken: verifyTapscriptAndMiniscript(tsBundles.broken),
  lightning_compliant: verifyLightningAndTrucPackage(lnBundles.compliant),
  lightning_broken_truc: verifyLightningAndTrucPackage(lnBundles.broken_truc),
  lightning_broken_rule3: verifyLightningAndTrucPackage(lnBundles.broken_rule3_pinning),
  bolt11_valid: decodeBolt11Invoice(SYNTH_VALID_BOLT11_INVOICE),
  bolt11_weak: decodeBolt11Invoice(SYNTH_WEAK_BOLT11_INVOICE),
  audit_vulnerable: vulnAudit,
  audit_vulnerable_sarif: toSarif(vulnAudit),
  audit_hardened: hardAudit
};
process.stdout.write(JSON.stringify(out));
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", script],
        cwd=str(STAGE_ROOT),
        capture_output=True,
        text=True,
        check=False,
        env={k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "SystemRoot", "LANG", "LC_ALL")},
    )
    if proc.returncode != 0:
        raise RuntimeError(f"NODE_EXEC_FAILED:{proc.returncode}:{proc.stderr.strip()}")
    return json.loads(proc.stdout)


def main() -> int:
    py_snap = compute_python_snapshot()
    js_snap = compute_node_snapshot()
    py_canon = json.dumps(py_snap, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    js_canon = json.dumps(js_snap, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    diffs = []
    if py_canon != js_canon:
        for k in sorted(set(py_snap.keys()) | set(js_snap.keys())):
            a = json.dumps(py_snap.get(k), sort_keys=True, ensure_ascii=True)
            b = json.dumps(js_snap.get(k), sort_keys=True, ensure_ascii=True)
            if a != b:
                diffs.append(k)
    res = {
        "ok": len(diffs) == 0,
        "status": "CROSS_ENGINE_PY_EQ_JS: PASS" if len(diffs) == 0 else "CROSS_ENGINE_PY_EQ_JS: FAIL",
        "sections_compared": len(py_snap),
        "mismatched_sections": diffs,
        "tapscript_compliant_merkle_root": py_snap["tapscript_compliant"]["merkle_root_sha256"],
        "lightning_compliant_merkle_root": py_snap["lightning_compliant"]["merkle_root_sha256"],
        "bip341_vec0_taptweak_key_only": py_snap["bip341_vec0_taptweak_key_only"],
    }
    sys.stdout.write(json.dumps(res, indent=2) + "\n")
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
