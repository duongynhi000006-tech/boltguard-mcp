"""Pure Python 3.10+ stdlib verification engine mirroring lib/boltguard_engine.mjs."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from boltguard_crypto import (
    compute_custody_merkle_root_hex,
    compute_tapbranch_hash_hex,
    compute_tapleaf_hash_hex,
    compute_taptweak_hash_hex,
    hex_to_bytes,
)

SEVERITY_PENALTY: Dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 4,
}

TAPSCRIPT_OP_SUCCESS_SET = frozenset(
    [
        0x50,
        0x62,
        0x7E,
        0x7F,
        0x80,
        0x81,
        0x83,
        0x84,
        0x85,
        0x86,
        0x89,
        0x8A,
        0x8D,
        0x8E,
        0x95,
        0x96,
        0x97,
        0x98,
        0x99,
        *range(0xBB, 0xFF),
    ]
)

OPCODE_TO_ASM: Dict[int, str] = {
    0x00: "OP_0",
    0x51: "OP_1",
    0x52: "OP_2",
    0x63: "OP_IF",
    0x64: "OP_NOTIF",
    0x67: "OP_ELSE",
    0x68: "OP_ENDIF",
    0x6A: "OP_RETURN",
    0x75: "OP_DROP",
    0x82: "OP_SIZE",
    0x87: "OP_EQUAL",
    0x88: "OP_EQUALVERIFY",
    0xA8: "OP_SHA256",
    0xA9: "OP_HASH160",
    0xAC: "OP_CHECKSIG",
    0xAD: "OP_CHECKSIGVERIFY",
    0xAE: "OP_CHECKMULTISIG",
    0xAF: "OP_CHECKMULTISIGVERIFY",
    0xB1: "OP_CHECKLOCKTIMEVERIFY",
    0xB2: "OP_CHECKSEQUENCEVERIFY",
    0xBA: "OP_CHECKSIGADD",
}

MS_RULES: List[Dict[str, str]] = [
    {"id": "MS-01", "severity": "critical", "title": "Unbalanced OP_IF/OP_ELSE/OP_ENDIF conditional frame"},
    {"id": "MS-02", "severity": "critical", "title": "Disabled legacy OP_CHECKMULTISIG in BIP-342 Tapscript"},
    {"id": "MS-03", "severity": "critical", "title": "Tapscript OP_SUCCESSx unconditional anyone-can-spend bypass"},
    {"id": "MS-04", "severity": "critical", "title": "BIP-379 timelock unit mixing (height vs timestamp) causing unspendable UTXO"},
    {"id": "MS-05", "severity": "high", "title": "Witness push element exceeds 520-byte consensus cap or stack exceeds 1000 items"},
    {"id": "MS-06", "severity": "high", "title": "Missing OP_DROP after OP_CHECKLOCKTIMEVERIFY or OP_CHECKSEQUENCEVERIFY"},
    {"id": "MS-07", "severity": "high", "title": "BIP-342 Tapscript validation weight sigops budget exceeded"},
    {"id": "MS-08", "severity": "high", "title": "HTLC hashlock missing OP_SIZE 32-byte preimage length guard"},
    {"id": "MS-09", "severity": "medium", "title": "Invalid Miniscript thresh(k,n) bounds or duplicate public keys in policy"},
    {"id": "MS-10", "severity": "medium", "title": "Script exceeds 10000-byte legacy P2WSH limit or invalid Taproot x-only internal key"},
]

LN_RULES: List[Dict[str, str]] = [
    {"id": "LN-01", "severity": "critical", "title": "BOLT #2/#3 cltv_expiry_delta inversion or insufficient HTLC forwarding margin"},
    {"id": "LN-02", "severity": "critical", "title": "Trimmed dust HTLC exposure exceeds safe channel cap (miner-fee siphoning risk)"},
    {"id": "LN-03", "severity": "critical", "title": "Insufficient to_self_delay revocation window (< 144 mainnet blocks)"},
    {"id": "LN-04", "severity": "critical", "title": "BIP-431 TRUC v3 topology or vsize violation breaking 1P1C CPFP fee-bumping"},
    {"id": "LN-05", "severity": "critical", "title": "BIP-125 Rule-3 mempool descendant pinning exposure on unconfirmed commitment output"},
    {"id": "LN-06", "severity": "high", "title": "Under-funded anchor CPFP fee-bump reserve or sub-relay package feerate"},
    {"id": "LN-07", "severity": "high", "title": "BOLT #2 max_accepted_htlcs exceeds 483 commitment standardness weight cap"},
    {"id": "LN-08", "severity": "high", "title": "Reused per-commitment number or point leaking BOLT #3 revocation secret"},
    {"id": "LN-09", "severity": "medium", "title": "Bitcoin Core v29 ephemeral dust (P2A) policy violation (count > 1 or unswept)"},
    {"id": "LN-10", "severity": "medium", "title": "BOLT #2 channel_reserve_satoshis below 1% capacity or dust limit"},
]

BLT_RULES: List[Dict[str, Any]] = [
    {
        "id": "BLT-01",
        "severity": "critical",
        "title": "Unsafe SIGHASH_NONE or unguarded SIGHASH_SINGLE signing mode",
        "remediation": "Use SIGHASH_DEFAULT/SIGHASH_ALL or enforce output-index bounds before SIGHASH_SINGLE.",
        "pattern": re.compile(r"\bSIGHASH_(?:NONE|SINGLE)\b"),
    },
    {
        "id": "BLT-02",
        "severity": "critical",
        "title": "Non-constant-time comparison on HTLC preimage, revocation secret, or macaroon",
        "remediation": "Use constant-time equality (subtle::ConstantTimeEq / hmac.compare_digest / timingSafeEqual).",
        "pattern": re.compile(r"\b(?:preimage|revocation_key|per_commitment_secret|macaroon|shared_secret)\b[^\n;]{0,40}(?:===|==|!=|!==)"),
    },
    {
        "id": "BLT-03",
        "severity": "high",
        "title": "Unsafe Lightning min_final_cltv_expiry_delta (< 18) or zero-expiry invoice",
        "remediation": "Enforce min_final_cltv_expiry_delta >= 18 (recommended 40+) and positive expiry > 0.",
        "pattern": re.compile(r"\b(?:min_final_cltv_expiry(?:_delta)?\s*[:=]\s*(?:0|[1-9]|1[0-7])\b|invoice_expiry_sec\s*[:=]\s*0\b)"),
    },
    {
        "id": "BLT-04",
        "severity": "high",
        "title": "Floating-point BTC to satoshi arithmetic precision loss",
        "remediation": "Represent all Bitcoin and Lightning values strictly as integer satoshis or millisatoshis.",
        "pattern": re.compile(r"\b(?:btc|amount|sat|msat|fee|balance)[a-z0-9_]*\s*(?:\*|/)\s*(?:1e8|1e11|100000000\.0)\b", re.IGNORECASE),
    },
    {
        "id": "BLT-05",
        "severity": "high",
        "title": "Unbounded script push concatenation bypassing 520-byte MAX_SCRIPT_ELEMENT_SIZE",
        "remediation": "Validate witness element length <= 520 bytes before pushing onto script/witness builders.",
        "pattern": re.compile(r"\b(?:push_raw_unchecked|unchecked_script_push|MAX_SCRIPT_ELEMENT_SIZE\s*=\s*(?:1024|2048|4096|9999))"),
    },
    {
        "id": "BLT-06",
        "severity": "critical",
        "title": "Non-cryptographic RNG used for signing nonce or HTLC payment preimage",
        "remediation": "Use OS CSPRNG or RFC 6979 / BIP-340 auxiliary randomness for all nonces and preimages.",
        "pattern": re.compile(r"\b(?:Math\.random\s*\(|random\.randint\s*\(|rand::thread_rng\(\)\.gen_range\(|srand\s*\()"),
    },
    {
        "id": "BLT-07",
        "severity": "critical",
        "title": "Unauthenticated or wildcard-bound Bitcoin Core RPC / LND REST daemon",
        "remediation": "Bind RPC strictly to 127.0.0.1 with cookie/macaroon auth; never disable macaroons or hardcode rpcpassword.",
        "pattern": re.compile(r"(?:--no-macaroons|rpcbind\s*=\s*0\.0\.0\.0|rpcallowip\s*=\s*0\.0\.0\.0/0|rpcpassword\s*=\s*[\"'][^\"']+[\"'])"),
    },
    {
        "id": "BLT-08",
        "severity": "medium",
        "title": "Final nSequence (0xffffffff) disabling RBF and BIP-68 relative timelocks",
        "remediation": "Set nSequence <= 0xfffffffd for BIP-125 RBF fee-bumping and anti-fee-sniping locktimes.",
        "pattern": re.compile(r"\b(?:n_?sequence|sequence)\s*[:=]\s*0x[fF]{8}\b"),
    },
    {
        "id": "BLT-09",
        "severity": "high",
        "title": "Unchecked zero-confirmation (0-conf / min_depth == 0) channel funding acceptance",
        "remediation": "Require >= 3..6 confirmations unless explicitly guarded by a mutually trusted option_zeroconf policy.",
        "pattern": re.compile(r"\b(?:min_depth|funding_confirmations|required_confs)\s*[:=]\s*0\b"),
    },
    {
        "id": "BLT-10",
        "severity": "critical",
        "title": "Sensitive secret (xprv, preimage, revocation secret, macaroon) logged in plaintext",
        "remediation": "Never log private keys, xprv, preimages, or macaroons; log only SHA-256 fingerprints.",
        "pattern": re.compile(r"\b(?:println!|eprintln!|console\.log|logger\.(?:info|debug|warn|error)|print)\s*\([^\n]{0,80}\b(?:xprv|per_commitment_secret|revocation_privkey|raw_preimage|lnd_macaroon)\b"),
    },
    {
        "id": "BLT-11",
        "severity": "medium",
        "title": "Unbounded P2P/mempool transaction weight bypassing 400,000 standardness weight cap",
        "remediation": "Enforce MAX_STANDARD_TX_WEIGHT (400000) and bounded P2P message framing prior to allocation.",
        "pattern": re.compile(r"\b(?:MAX_STANDARD_TX_WEIGHT|max_tx_weight)\s*[:=]\s*(?:1000000|4000000|usize::MAX)\b"),
    },
    {
        "id": "BLT-12",
        "severity": "high",
        "title": "ECDSA signing without low-S normalization (BIP-62) or deterministic RFC 6979 nonce",
        "remediation": "Enforce BIP-62 low-S normalization and RFC 6979 / BIP-340 deterministic nonces.",
        "pattern": re.compile(r"\b(?:allow_high_s\s*[:=]\s*true|disable_rfc6979\s*[:=]\s*true|normalize_low_s\s*[:=]\s*false)\b"),
    },
    {
        "id": "BLT-13",
        "severity": "medium",
        "title": "Missing reorg rollback guard on single-confirmation funding/sweep finality",
        "remediation": "Track block hashes per height and handle chain tip disconnects/reorgs before finalizing payouts.",
        "pattern": re.compile(r"\b(?:skip_reorg_check\s*[:=]\s*true|ignore_block_disconnect\s*[:=]\s*true)\b"),
    },
    {
        "id": "BLT-14",
        "severity": "high",
        "title": "Consensus signature or witness verification bypass flag enabled",
        "remediation": "Never disable script, witness, or signature verification in production node or signer builds.",
        "pattern": re.compile(r"\b(?:skip_script_verify|disable_witness_verify|skip_sig_check)\s*[:=]\s*true\b"),
    },
]

ALL_RULES: List[Dict[str, Any]] = [*MS_RULES, *LN_RULES, *BLT_RULES]


def _score_from_findings(findings: List[Dict[str, Any]]) -> int:
    penalty = sum(SEVERITY_PENALTY.get(f["severity"], 0) for f in findings)
    return max(0, 100 - penalty)


def strip_polyglot_comments(source: Any) -> str:
    s = "" if source is None else str(source)
    out: List[str] = []
    i = 0
    n = len(s)
    in_single = False
    in_double = False
    in_line = False
    in_block = False

    while i < n:
        ch = s[i]
        nxt = s[i + 1] if i + 1 < n else ""

        if in_line:
            if ch == "\n":
                in_line = False
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue

        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        if in_single:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == "'" or ch == "\n":
                in_single = False
            i += 1
            continue

        if in_double:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"' or ch == "\n":
                in_double = False
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line = True
            out.append("  ")
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block = True
            out.append("  ")
            i += 2
            continue
        if ch == "#":
            in_line = True
            out.append(" ")
            i += 1
            continue
        if ch == "'":
            in_single = True
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            out.append(ch)
            i += 1
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def _parse_script_hex_opcodes(script_hex: str) -> Dict[str, Any]:
    raw = hex_to_bytes(script_hex)
    tokens: List[str] = []
    max_push_bytes = 0
    op_success_found: List[str] = []
    pos = 0
    n = len(raw)
    while pos < n:
        op = raw[pos]
        pos += 1
        if 0x01 <= op <= 0x4B:
            length = op
            actual = min(length, n - pos)
            if length > max_push_bytes:
                max_push_bytes = length
            tokens.append(f"PUSH({length})")
            pos += actual
        elif op == 0x4C and pos < n:
            length = raw[pos]
            pos += 1
            if length > max_push_bytes:
                max_push_bytes = length
            tokens.append(f"PUSH({length})")
            pos += min(length, n - pos)
        elif op == 0x4D and pos + 1 < n:
            length = raw[pos] | (raw[pos + 1] << 8)
            pos += 2
            if length > max_push_bytes:
                max_push_bytes = length
            tokens.append(f"PUSH({length})")
            pos += min(length, n - pos)
        elif op == 0x4E and pos + 3 < n:
            length = raw[pos] | (raw[pos + 1] << 8) | (raw[pos + 2] << 16) | (raw[pos + 3] << 24)
            pos += 4
            if length > max_push_bytes:
                max_push_bytes = length
            tokens.append(f"PUSH({length})")
            pos += min(length, n - pos)
        else:
            if op in TAPSCRIPT_OP_SUCCESS_SET:
                op_success_found.append(f"0x{op:02x}")
            tokens.append(OPCODE_TO_ASM.get(op, f"OP_0x{op:02x}"))
    return {
        "byteLength": n,
        "tokens": tokens,
        "maxPushBytes": max_push_bytes,
        "opSuccessFound": op_success_found,
    }


def _fold_taproot_tree(leaf_hashes: List[str]) -> Optional[str]:
    if not leaf_hashes:
        return None
    level = list(leaf_hashes)
    while len(level) > 1:
        nxt: List[str] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(compute_tapbranch_hash_hex(level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
    return level[0]


def verify_tapscript_and_miniscript(bundle: Any) -> Dict[str, Any]:
    b = bundle if isinstance(bundle, dict) else {}
    findings: List[Dict[str, Any]] = []
    rule_map = {r["id"]: r for r in MS_RULES}

    def add_finding(rule_id: str, detail: str) -> None:
        if any(f["rule_id"] == rule_id for f in findings):
            return
        meta = rule_map.get(rule_id, {"severity": "medium", "title": rule_id})
        findings.append(
            {
                "rule_id": rule_id,
                "severity": meta["severity"],
                "title": meta["title"],
                "detail": detail,
            }
        )

    leaves = b.get("tap_leaves") if isinstance(b.get("tap_leaves"), list) else []
    leaf_summaries: List[Dict[str, Any]] = []
    leaf_hashes: List[str] = []
    is_tapscript_context = b.get("script_context") != "p2wsh"

    for idx, lf_raw in enumerate(leaves):
        lf = lf_raw if isinstance(lf_raw, dict) else {}
        label = str(lf.get("label") or f"leaf_{idx}")
        lv_raw = lf.get("leaf_version")
        leaf_ver = lv_raw if isinstance(lv_raw, int) and not isinstance(lv_raw, bool) else 0xC0
        script_hex = lf.get("script_hex", "").strip().lower() if isinstance(lf.get("script_hex"), str) else ""
        script_asm = lf.get("script_asm", "").strip() if isinstance(lf.get("script_asm"), str) else ""
        asm_tokens = script_asm.split() if script_asm else []

        parsed: Dict[str, Any] = {"byteLength": 0, "tokens": [], "maxPushBytes": 0, "opSuccessFound": []}
        if script_hex:
            try:
                parsed = _parse_script_hex_opcodes(script_hex)
                lh = compute_tapleaf_hash_hex(script_hex, leaf_ver)
                leaf_hashes.append(lh)
                leaf_summaries.append(
                    {"label": label, "leaf_version": leaf_ver, "script_bytes": parsed["byteLength"], "tapleaf_hash": lh}
                )
            except ValueError:
                add_finding("MS-10", f"Leaf {label} has invalid script_hex")
                leaf_summaries.append(
                    {"label": label, "leaf_version": leaf_ver, "script_bytes": 0, "tapleaf_hash": None}
                )
        else:
            leaf_summaries.append(
                {"label": label, "leaf_version": leaf_ver, "script_bytes": 0, "tapleaf_hash": None}
            )

        tokens = asm_tokens if asm_tokens else parsed["tokens"]

        if_depth = 0
        else_invalid = False
        for tk in tokens:
            if tk in ("OP_IF", "OP_NOTIF"):
                if_depth += 1
            elif tk == "OP_ELSE":
                if if_depth <= 0:
                    else_invalid = True
            elif tk == "OP_ENDIF":
                if_depth -= 1
                if if_depth < 0:
                    break
        if if_depth != 0 or else_invalid:
            else_str = "true" if else_invalid else "false"
            add_finding("MS-01", f"Unbalanced conditional stack in {label} (final_depth={if_depth}, else_invalid={else_str})")

        if is_tapscript_context and leaf_ver == 0xC0:
            if "OP_CHECKMULTISIG" in tokens or "OP_CHECKMULTISIGVERIFY" in tokens:
                add_finding("MS-02", f"Leaf {label} uses legacy OP_CHECKMULTISIG inside BIP-342 Tapscript; use OP_CHECKSIGADD")

        asm_success = [t for t in tokens if re.fullmatch(r"OP_SUCCESS\d+", t, re.IGNORECASE)]
        if is_tapscript_context and (parsed["opSuccessFound"] or asm_success):
            joined = ",".join(parsed["opSuccessFound"] + asm_success)
            add_finding("MS-03", f"Leaf {label} contains Tapscript OP_SUCCESSx ({joined})")

        witness_max_elem = int(lf.get("max_witness_element_bytes") or parsed["maxPushBytes"] or 0)
        witness_stack_items = int(lf.get("witness_stack_items") or 0)
        if witness_max_elem > 520 or witness_stack_items > 1000:
            add_finding("MS-05", f"Leaf {label} exceeds witness cap (max_elem={witness_max_elem}, stack_items={witness_stack_items})")

        for t_idx, tk in enumerate(tokens):
            if tk in ("OP_CHECKLOCKTIMEVERIFY", "OP_CHECKSEQUENCEVERIFY"):
                next_tk = tokens[t_idx + 1] if t_idx + 1 < len(tokens) else ""
                if next_tk != "OP_DROP":
                    add_finding("MS-06", f"Leaf {label} missing OP_DROP immediately after {tk}")
                    break

        if "tapscript_sigops" in lf and lf["tapscript_sigops"] is not None:
            sigops = int(lf["tapscript_sigops"])
        else:
            sigops = sum(1 for t in tokens if t in ("OP_CHECKSIG", "OP_CHECKSIGVERIFY", "OP_CHECKSIGADD"))
        witness_bytes = int(lf["witness_serialized_bytes"]) if lf.get("witness_serialized_bytes") is not None else None
        if is_tapscript_context and witness_bytes is not None and sigops * 50 > witness_bytes + 50:
            add_finding("MS-07", f"Leaf {label} sigops budget exceeded ({sigops}*50 > {witness_bytes}+50)")

        if "OP_SHA256" in tokens or "OP_HASH160" in tokens:
            has_size_guard = "OP_SIZE" in tokens and ("OP_EQUALVERIFY" in tokens or "OP_EQUAL" in tokens)
            if not has_size_guard:
                add_finding("MS-08", f"Leaf {label} performs hashlock check without OP_SIZE 32-byte preimage guard")

        declared_bytes = max(parsed["byteLength"], int(lf.get("declared_script_bytes") or 0))
        if declared_bytes > 10000:
            add_finding("MS-10", f"Leaf {label} script size {declared_bytes} exceeds 10000-byte consensus limit")

    cltv_vals = [int(v) for v in (b.get("cltv_timelocks") or [])] if isinstance(b.get("cltv_timelocks"), list) else []
    has_cltv_height = any(0 < v < 500000000 for v in cltv_vals)
    has_cltv_time = any(v >= 500000000 for v in cltv_vals)
    csv_vals = [int(v) for v in (b.get("csv_timelocks") or [])] if isinstance(b.get("csv_timelocks"), list) else []
    has_csv_height = any((v & (1 << 22)) == 0 and v > 0 for v in csv_vals)
    has_csv_time = any((v & (1 << 22)) != 0 for v in csv_vals)
    if (has_cltv_height and has_cltv_time) or (has_csv_height and has_csv_time):
        add_finding("MS-04", "Timelock unit mixing detected within single spending branch (height vs time)")

    policy_str = str(b.get("miniscript_policy") or "")
    sub_count = int(b.get("policy_subexpressions") or 0)
    for m in re.finditer(r"thresh\(\s*(-?\d+)\s*,", policy_str):
        k_val = int(m.group(1))
        if k_val <= 0 or (sub_count > 0 and k_val > sub_count):
            add_finding("MS-09", f"Invalid thresh(k={k_val}, n={sub_count}) in Miniscript policy")
    pubkeys = [str(x).lower() for x in (b.get("policy_pubkeys") or [])] if isinstance(b.get("policy_pubkeys"), list) else []
    if len(set(pubkeys)) != len(pubkeys):
        add_finding("MS-09", "Duplicate public key detected in Miniscript policy branch")

    internal_key = str(b.get("internal_pubkey_hex") or "").strip().lower()
    taproot_merkle_root = _fold_taproot_tree(leaf_hashes)
    taptweak_hash: Optional[str] = None
    if internal_key:
        if not re.fullmatch(r"[0-9a-f]{64}", internal_key) or internal_key == "0" * 64:
            add_finding("MS-10", "Invalid or all-zero 32-byte Taproot internal x-only public key")
        else:
            taptweak_hash = compute_taptweak_hash_hex(internal_key, taproot_merkle_root)
    elif is_tapscript_context:
        add_finding("MS-10", "Missing 32-byte Taproot internal x-only public key")

    custody_items = [
        {
            "bundle_id": str(b.get("bundle_id") or "tapscript_bundle"),
            "internal_pubkey_hex": internal_key,
            "taproot_merkle_root": taproot_merkle_root,
            "taptweak_hash": taptweak_hash,
        },
        *leaf_summaries,
    ]
    custody_root = compute_custody_merkle_root_hex(custody_items)
    if b.get("expected_merkle_root") and b.get("expected_merkle_root") != custody_root:
        add_finding("MS-10", f"Custody Merkle root mismatch: expected {b['expected_merkle_root']}, got {custody_root}")

    return {
        "passed": len(findings) == 0,
        "score": _score_from_findings(findings),
        "finding_count": len(findings),
        "bundle_id": str(b.get("bundle_id") or "tapscript_bundle"),
        "synthetic_calibration_fixture": bool(b.get("synthetic_calibration_fixture")),
        "leaf_count": len(leaves),
        "taproot_merkle_root": taproot_merkle_root,
        "taptweak_hash": taptweak_hash,
        "merkle_root_sha256": custody_root,
        "leaves": leaf_summaries,
        "findings": findings,
    }


def verify_lightning_and_truc_package(bundle: Any) -> Dict[str, Any]:
    b = bundle if isinstance(bundle, dict) else {}
    findings: List[Dict[str, Any]] = []
    rule_map = {r["id"]: r for r in LN_RULES}

    def add_finding(rule_id: str, detail: str) -> None:
        if any(f["rule_id"] == rule_id for f in findings):
            return
        meta = rule_map.get(rule_id, {"severity": "medium", "title": rule_id})
        findings.append(
            {
                "rule_id": rule_id,
                "severity": meta["severity"],
                "title": meta["title"],
                "detail": detail,
            }
        )

    capacity_sat = int(b.get("channel_capacity_sat") if b.get("channel_capacity_sat") is not None else 0)
    dust_limit_sat = int(b.get("dust_limit_sat") if b.get("dust_limit_sat") is not None else 546)
    min_cltv_delta = int(b.get("min_cltv_expiry_delta") if b.get("min_cltv_expiry_delta") is not None else 40)
    htlcs = b.get("htlcs") if isinstance(b.get("htlcs"), list) else []

    for h in htlcs:
        inc = int(h.get("incoming_cltv_expiry") or 0)
        out = int(h.get("outgoing_cltv_expiry") or 0)
        delta = inc - out
        if out >= inc or delta < min_cltv_delta:
            add_finding("LN-01", f"HTLC {h.get('id') or 'unknown'} unsafe CLTV delta ({delta} < {min_cltv_delta})")
            break

    trimmed_dust_sat = 0
    for h in htlcs:
        amt = int(h.get("amount_sat") or 0)
        if amt < dust_limit_sat:
            trimmed_dust_sat += amt
    max_dust_cap = int(b.get("max_dust_htlc_exposure_sat") if b.get("max_dust_htlc_exposure_sat") is not None else 50000)
    cap_pct_limit = (capacity_sat * 20) // 100
    if trimmed_dust_sat > max_dust_cap or (capacity_sat > 0 and trimmed_dust_sat > cap_pct_limit):
        add_finding("LN-02", f"Trimmed dust HTLC exposure {trimmed_dust_sat} sat exceeds safe cap")

    to_self_delay = int(b.get("to_self_delay") or 0)
    if to_self_delay < 144:
        add_finding("LN-03", f"to_self_delay={to_self_delay} blocks < 144 minimum mainnet watchtower window")

    tx_ver = int(b.get("tx_version") if b.get("tx_version") is not None else 2)
    pkg = b.get("truc_package") if isinstance(b.get("truc_package"), dict) else {}
    anc_count = int(pkg.get("ancestor_count") if pkg.get("ancestor_count") is not None else 1)
    desc_count = int(pkg.get("descendant_count") if pkg.get("descendant_count") is not None else 1)
    parent_vsize = int(pkg.get("parent_vsize") or 0)
    child_vsize = int(pkg.get("child_vsize") or 0)
    if tx_ver == 3:
        if anc_count > 2 or desc_count > 2 or parent_vsize > 10000 or child_vsize > 1000:
            add_finding(
                "LN-04",
                f"TRUC v3 violation (anc={anc_count}, desc={desc_count}, parent_vb={parent_vsize}, child_vb={child_vsize})",
            )

    has_unconfirmed_third_party = bool(b.get("unconfirmed_third_party_spendable"))
    anchor_csv1 = bool(b.get("anchor_outputs_csv1"))
    if tx_ver != 3 and has_unconfirmed_third_party and not anchor_csv1:
        add_finding("LN-05", "Non-TRUC commitment output spendable unconfirmed by counterparty without 1-CSV anchor guard")

    anchor_outputs = bool(b.get("anchor_outputs"))
    anchor_reserve_sat = int(b.get("anchor_reserve_sat") or 0)
    package_feerate = float(b.get("package_feerate_sat_vb") or 0)
    if anchor_outputs and (anchor_reserve_sat < 25000 or package_feerate < 1.0):
        feerate_str = str(int(package_feerate)) if package_feerate.is_integer() else str(package_feerate)
        add_finding("LN-06", f"Anchor CPFP reserve={anchor_reserve_sat} sat or package_feerate={feerate_str} sat/vB insufficient")

    max_accepted_htlcs = int(b.get("max_accepted_htlcs") or 0)
    if max_accepted_htlcs > 483 or len(htlcs) > 483:
        add_finding("LN-07", f"max_accepted_htlcs={max_accepted_htlcs} (active={len(htlcs)}) exceeds BOLT #2 hard cap 483")

    commits = b.get("commitment_history") if isinstance(b.get("commitment_history"), list) else []
    seen_nums = set()
    seen_points = set()
    for c in commits:
        num = int(c.get("commitment_number"))
        pt = str(c.get("per_commitment_point") or "").lower()
        if num in seen_nums or (pt and pt in seen_points):
            add_finding("LN-08", f"Reused commitment_number={num} or per_commitment_point leaks revocation key")
            break
        seen_nums.add(num)
        if pt:
            seen_points.add(pt)

    ephem_count = int(pkg.get("ephemeral_anchor_count") or 0)
    ephem_swept = bool(pkg["ephemeral_anchor_swept"]) if "ephemeral_anchor_swept" in pkg and pkg["ephemeral_anchor_swept"] is not None else True
    if ephem_count > 1 or (ephem_count == 1 and not ephem_swept):
        swept_str = "true" if ephem_swept else "false"
        add_finding("LN-09", f"Ephemeral dust violation (count={ephem_count}, swept={swept_str})")

    reserve_sat = int(b.get("channel_reserve_sat") or 0)
    one_pct = capacity_sat // 100
    min_required_reserve = one_pct if one_pct > dust_limit_sat else dust_limit_sat
    if capacity_sat > 0 and reserve_sat < min_required_reserve:
        add_finding("LN-10", f"channel_reserve_sat={reserve_sat} < required {min_required_reserve}")

    custody_items = [
        {
            "channel_id": str(b.get("channel_id") or "channel_bundle"),
            "tx_version": tx_ver,
            "capacity_sat": str(capacity_sat),
            "to_self_delay": to_self_delay,
            "max_accepted_htlcs": max_accepted_htlcs,
            "trimmed_dust_sat": str(trimmed_dust_sat),
        },
        *[
            {
                "id": str(h.get("id") or ""),
                "amount_sat": str(h.get("amount_sat") if h.get("amount_sat") is not None else 0),
                "incoming_cltv_expiry": int(h.get("incoming_cltv_expiry") or 0),
                "outgoing_cltv_expiry": int(h.get("outgoing_cltv_expiry") or 0),
            }
            for h in htlcs
        ],
    ]
    custody_root = compute_custody_merkle_root_hex(custody_items)
    if b.get("expected_merkle_root") and b.get("expected_merkle_root") != custody_root:
        add_finding("LN-08", f"Custody Merkle root mismatch: expected {b['expected_merkle_root']}, got {custody_root}")

    return {
        "passed": len(findings) == 0,
        "score": _score_from_findings(findings),
        "finding_count": len(findings),
        "channel_id": str(b.get("channel_id") or "channel_bundle"),
        "synthetic_calibration_fixture": bool(b.get("synthetic_calibration_fixture")),
        "tx_version": tx_ver,
        "trimmed_dust_htlc_sat": str(trimmed_dust_sat),
        "min_required_reserve_sat": str(min_required_reserve),
        "merkle_root_sha256": custody_root,
        "findings": findings,
    }


def audit_protocol_code(source: Any, filename: str = "node.rs") -> Dict[str, Any]:
    cleaned = strip_polyglot_comments(source)
    lines = cleaned.split("\n")
    findings: List[Dict[str, Any]] = []
    for rule in BLT_RULES:
        for idx, line in enumerate(lines):
            if rule["pattern"].search(line):
                findings.append(
                    {
                        "rule_id": rule["id"],
                        "severity": rule["severity"],
                        "title": rule["title"],
                        "line": idx + 1,
                        "snippet": line.strip()[:140],
                        "remediation": rule["remediation"],
                    }
                )
                break
    return {
        "ok": len(findings) == 0,
        "filename": filename,
        "rules_checked": len(BLT_RULES),
        "finding_count": len(findings),
        "score": _score_from_findings(findings),
        "findings": findings,
    }


def to_sarif(audit_report: Any) -> Dict[str, Any]:
    rpt = audit_report if isinstance(audit_report, dict) else {"filename": "node.rs", "findings": []}
    level_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
    }
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "BoltGuard-MCP",
                        "version": "1.0.0",
                        "informationUri": "https://boltguard-mcp.pages.dev",
                        "rules": [
                            {
                                "id": r["id"],
                                "shortDescription": {"text": r["title"]},
                                "help": {"text": r["remediation"]},
                                "defaultConfiguration": {"level": level_map.get(r["severity"], "warning")},
                            }
                            for r in BLT_RULES
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f["rule_id"],
                        "level": level_map.get(f["severity"], "warning"),
                        "message": {"text": f"{f['title']}: {f['remediation']}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": rpt.get("filename") or "node.rs"},
                                    "region": {"startLine": int(f.get("line") or 1)},
                                }
                            }
                        ],
                    }
                    for f in (rpt.get("findings") or [])
                ],
            }
        ],
    }
