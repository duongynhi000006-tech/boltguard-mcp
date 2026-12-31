// Pure Web-Standard Bitcoin Tapscript/Miniscript, Lightning BOLT #2/#3/#11, TRUC v3 (BIP-431),
// and Static Protocol Security Engine for BoltGuard-MCP v1.0.0.
// Compatible with Cloudflare Pages Workers and standard ESM runtimes (zero third-party deps).

import {
  computeTapLeafHashHex,
  computeTapBranchHashHex,
  computeTapTweakHashHex,
  computeCustodyMerkleRootHex,
  hexToBytes
} from "./boltguard_crypto.mjs";

const SEVERITY_PENALTY = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 4
};

const TAPSCRIPT_OP_SUCCESS_SET = new Set([
  0x50, 0x62,
  0x7e, 0x7f, 0x80, 0x81,
  0x83, 0x84, 0x85, 0x86,
  0x89, 0x8a,
  0x8d, 0x8e,
  0x95, 0x96, 0x97, 0x98, 0x99
]);
for (let op = 0xbb; op <= 0xfe; op += 1) {
  TAPSCRIPT_OP_SUCCESS_SET.add(op);
}

const OPCODE_TO_ASM = {
  0x00: "OP_0",
  0x51: "OP_1",
  0x52: "OP_2",
  0x63: "OP_IF",
  0x64: "OP_NOTIF",
  0x67: "OP_ELSE",
  0x68: "OP_ENDIF",
  0x6a: "OP_RETURN",
  0x75: "OP_DROP",
  0x82: "OP_SIZE",
  0x87: "OP_EQUAL",
  0x88: "OP_EQUALVERIFY",
  0xa8: "OP_SHA256",
  0xa9: "OP_HASH160",
  0xac: "OP_CHECKSIG",
  0xad: "OP_CHECKSIGVERIFY",
  0xae: "OP_CHECKMULTISIG",
  0xaf: "OP_CHECKMULTISIGVERIFY",
  0xb1: "OP_CHECKLOCKTIMEVERIFY",
  0xb2: "OP_CHECKSEQUENCEVERIFY",
  0xba: "OP_CHECKSIGADD"
};

export const MS_RULES = [
  { id: "MS-01", severity: "critical", title: "Unbalanced OP_IF/OP_ELSE/OP_ENDIF conditional frame" },
  { id: "MS-02", severity: "critical", title: "Disabled legacy OP_CHECKMULTISIG in BIP-342 Tapscript" },
  { id: "MS-03", severity: "critical", title: "Tapscript OP_SUCCESSx unconditional anyone-can-spend bypass" },
  { id: "MS-04", severity: "critical", title: "BIP-379 timelock unit mixing (height vs timestamp) causing unspendable UTXO" },
  { id: "MS-05", severity: "high", title: "Witness push element exceeds 520-byte consensus cap or stack exceeds 1000 items" },
  { id: "MS-06", severity: "high", title: "Missing OP_DROP after OP_CHECKLOCKTIMEVERIFY or OP_CHECKSEQUENCEVERIFY" },
  { id: "MS-07", severity: "high", title: "BIP-342 Tapscript validation weight sigops budget exceeded" },
  { id: "MS-08", severity: "high", title: "HTLC hashlock missing OP_SIZE 32-byte preimage length guard" },
  { id: "MS-09", severity: "medium", title: "Invalid Miniscript thresh(k,n) bounds or duplicate public keys in policy" },
  { id: "MS-10", severity: "medium", title: "Script exceeds 10000-byte legacy P2WSH limit or invalid Taproot x-only internal key" }
];

export const LN_RULES = [
  { id: "LN-01", severity: "critical", title: "BOLT #2/#3 cltv_expiry_delta inversion or insufficient HTLC forwarding margin" },
  { id: "LN-02", severity: "critical", title: "Trimmed dust HTLC exposure exceeds safe channel cap (miner-fee siphoning risk)" },
  { id: "LN-03", severity: "critical", title: "Insufficient to_self_delay revocation window (< 144 mainnet blocks)" },
  { id: "LN-04", severity: "critical", title: "BIP-431 TRUC v3 topology or vsize violation breaking 1P1C CPFP fee-bumping" },
  { id: "LN-05", severity: "critical", title: "BIP-125 Rule-3 mempool descendant pinning exposure on unconfirmed commitment output" },
  { id: "LN-06", severity: "high", title: "Under-funded anchor CPFP fee-bump reserve or sub-relay package feerate" },
  { id: "LN-07", severity: "high", title: "BOLT #2 max_accepted_htlcs exceeds 483 commitment standardness weight cap" },
  { id: "LN-08", severity: "high", title: "Reused per-commitment number or point leaking BOLT #3 revocation secret" },
  { id: "LN-09", severity: "medium", title: "Bitcoin Core v29 ephemeral dust (P2A) policy violation (count > 1 or unswept)" },
  { id: "LN-10", severity: "medium", title: "BOLT #2 channel_reserve_satoshis below 1% capacity or dust limit" }
];

export const BLT_RULES = [
  {
    id: "BLT-01",
    severity: "critical",
    title: "Unsafe SIGHASH_NONE or unguarded SIGHASH_SINGLE signing mode",
    remediation: "Use SIGHASH_DEFAULT/SIGHASH_ALL or enforce output-index bounds before SIGHASH_SINGLE.",
    pattern: /\bSIGHASH_(?:NONE|SINGLE)\b/
  },
  {
    id: "BLT-02",
    severity: "critical",
    title: "Non-constant-time comparison on HTLC preimage, revocation secret, or macaroon",
    remediation: "Use constant-time equality (subtle::ConstantTimeEq / hmac.compare_digest / timingSafeEqual).",
    pattern: /\b(?:preimage|revocation_key|per_commitment_secret|macaroon|shared_secret)\b[^\n;]{0,40}(?:===|==|!=|!==)/
  },
  {
    id: "BLT-03",
    severity: "high",
    title: "Unsafe Lightning min_final_cltv_expiry_delta (< 18) or zero-expiry invoice",
    remediation: "Enforce min_final_cltv_expiry_delta >= 18 (recommended 40+) and positive expiry > 0.",
    pattern: /\b(?:min_final_cltv_expiry(?:_delta)?\s*[:=]\s*(?:0|[1-9]|1[0-7])\b|invoice_expiry_sec\s*[:=]\s*0\b)/
  },
  {
    id: "BLT-04",
    severity: "high",
    title: "Floating-point BTC to satoshi arithmetic precision loss",
    remediation: "Represent all Bitcoin and Lightning values strictly as integer satoshis or millisatoshis.",
    pattern: /\b(?:btc|amount|sat|msat|fee|balance)[a-z0-9_]*\s*(?:\*|\/)\s*(?:1e8|1e11|100000000\.0)\b/i
  },
  {
    id: "BLT-05",
    severity: "high",
    title: "Unbounded script push concatenation bypassing 520-byte MAX_SCRIPT_ELEMENT_SIZE",
    remediation: "Validate witness element length <= 520 bytes before pushing onto script/witness builders.",
    pattern: /\b(?:push_raw_unchecked|unchecked_script_push|MAX_SCRIPT_ELEMENT_SIZE\s*=\s*(?:1024|2048|4096|9999))/
  },
  {
    id: "BLT-06",
    severity: "critical",
    title: "Non-cryptographic RNG used for signing nonce or HTLC payment preimage",
    remediation: "Use OS CSPRNG or RFC 6979 / BIP-340 auxiliary randomness for all nonces and preimages.",
    pattern: /\b(?:Math\.random\s*\(|random\.randint\s*\(|rand::thread_rng\(\)\.gen_range\(|srand\s*\()/
  },
  {
    id: "BLT-07",
    severity: "critical",
    title: "Unauthenticated or wildcard-bound Bitcoin Core RPC / LND REST daemon",
    remediation: "Bind RPC strictly to 127.0.0.1 with cookie/macaroon auth; never disable macaroons or hardcode rpcpassword.",
    pattern: /(?:--no-macaroons|rpcbind\s*=\s*0\.0\.0\.0|rpcallowip\s*=\s*0\.0\.0\.0\/0|rpcpassword\s*=\s*["'][^"']+["'])/
  },
  {
    id: "BLT-08",
    severity: "medium",
    title: "Final nSequence (0xffffffff) disabling RBF and BIP-68 relative timelocks",
    remediation: "Set nSequence <= 0xfffffffd for BIP-125 RBF fee-bumping and anti-fee-sniping locktimes.",
    pattern: /\b(?:n_?sequence|sequence)\s*[:=]\s*0x[fF]{8}\b/
  },
  {
    id: "BLT-09",
    severity: "high",
    title: "Unchecked zero-confirmation (0-conf / min_depth == 0) channel funding acceptance",
    remediation: "Require >= 3..6 confirmations unless explicitly guarded by a mutually trusted option_zeroconf policy.",
    pattern: /\b(?:min_depth|funding_confirmations|required_confs)\s*[:=]\s*0\b/
  },
  {
    id: "BLT-10",
    severity: "critical",
    title: "Sensitive secret (xprv, preimage, revocation secret, macaroon) logged in plaintext",
    remediation: "Never log private keys, xprv, preimages, or macaroons; log only SHA-256 fingerprints.",
    pattern: /\b(?:println!|eprintln!|console\.log|logger\.(?:info|debug|warn|error)|print)\s*\([^\n]{0,80}\b(?:xprv|per_commitment_secret|revocation_privkey|raw_preimage|lnd_macaroon)\b/
  },
  {
    id: "BLT-11",
    severity: "medium",
    title: "Unbounded P2P/mempool transaction weight bypassing 400,000 standardness weight cap",
    remediation: "Enforce MAX_STANDARD_TX_WEIGHT (400000) and bounded P2P message framing prior to allocation.",
    pattern: /\b(?:MAX_STANDARD_TX_WEIGHT|max_tx_weight)\s*[:=]\s*(?:1000000|4000000|usize::MAX)\b/
  },
  {
    id: "BLT-12",
    severity: "high",
    title: "ECDSA signing without low-S normalization (BIP-62) or deterministic RFC 6979 nonce",
    remediation: "Enforce BIP-62 low-S normalization and RFC 6979 / BIP-340 deterministic nonces.",
    pattern: /\b(?:allow_high_s\s*[:=]\s*true|disable_rfc6979\s*[:=]\s*true|normalize_low_s\s*[:=]\s*false)\b/
  },
  {
    id: "BLT-13",
    severity: "medium",
    title: "Missing reorg rollback guard on single-confirmation funding/sweep finality",
    remediation: "Track block hashes per height and handle chain tip disconnects/reorgs before finalizing payouts.",
    pattern: /\b(?:skip_reorg_check\s*[:=]\s*true|ignore_block_disconnect\s*[:=]\s*true)\b/
  },
  {
    id: "BLT-14",
    severity: "high",
    title: "Consensus signature or witness verification bypass flag enabled",
    remediation: "Never disable script, witness, or signature verification in production node or signer builds.",
    pattern: /\b(?:skip_script_verify|disable_witness_verify|skip_sig_check)\s*[:=]\s*true\b/
  }
];

export const ALL_RULES = [...MS_RULES, ...LN_RULES, ...BLT_RULES];

function scoreFromFindings(findings) {
  let penalty = 0;
  for (const f of findings) {
    penalty += SEVERITY_PENALTY[f.severity] || 0;
  }
  return Math.max(0, 100 - penalty);
}

export function stripPolyglotComments(source) {
  const s = String(source ?? "");
  let out = "";
  let i = 0;
  let inSingle = false;
  let inDouble = false;
  let inLineComment = false;
  let inBlockComment = false;

  while (i < s.length) {
    const ch = s[i];
    const nxt = i + 1 < s.length ? s[i + 1] : "";

    if (inLineComment) {
      if (ch === "\n") {
        inLineComment = false;
        out += "\n";
      } else {
        out += " ";
      }
      i += 1;
      continue;
    }

    if (inBlockComment) {
      if (ch === "*" && nxt === "/") {
        inBlockComment = false;
        out += "  ";
        i += 2;
      } else if (ch === "\n") {
        out += "\n";
        i += 1;
      } else {
        out += " ";
        i += 1;
      }
      continue;
    }

    if (inSingle) {
      out += ch;
      if (ch === "\\" && i + 1 < s.length) {
        out += nxt;
        i += 2;
        continue;
      }
      if (ch === "'" || ch === "\n") inSingle = false;
      i += 1;
      continue;
    }

    if (inDouble) {
      out += ch;
      if (ch === "\\" && i + 1 < s.length) {
        out += nxt;
        i += 2;
        continue;
      }
      if (ch === '"' || ch === "\n") inDouble = false;
      i += 1;
      continue;
    }

    if (ch === "/" && nxt === "/") {
      inLineComment = true;
      out += "  ";
      i += 2;
      continue;
    }
    if (ch === "/" && nxt === "*") {
      inBlockComment = true;
      out += "  ";
      i += 2;
      continue;
    }
    if (ch === "#") {
      inLineComment = true;
      out += " ";
      i += 1;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      out += ch;
      i += 1;
      continue;
    }

    out += ch;
    i += 1;
  }
  return out;
}

function parseScriptHexOpcodes(scriptHex) {
  const bytes = hexToBytes(scriptHex);
  const tokens = [];
  let maxPushBytes = 0;
  let opSuccessFound = [];
  let pos = 0;
  while (pos < bytes.length) {
    const op = bytes[pos];
    pos += 1;
    if (op >= 0x01 && op <= 0x4b) {
      const len = op;
      const actual = Math.min(len, bytes.length - pos);
      if (len > maxPushBytes) maxPushBytes = len;
      tokens.push(`PUSH(${len})`);
      pos += actual;
    } else if (op === 0x4c && pos < bytes.length) {
      const len = bytes[pos];
      pos += 1;
      if (len > maxPushBytes) maxPushBytes = len;
      tokens.push(`PUSH(${len})`);
      pos += Math.min(len, bytes.length - pos);
    } else if (op === 0x4d && pos + 1 < bytes.length) {
      const len = bytes[pos] | (bytes[pos + 1] << 8);
      pos += 2;
      if (len > maxPushBytes) maxPushBytes = len;
      tokens.push(`PUSH(${len})`);
      pos += Math.min(len, bytes.length - pos);
    } else if (op === 0x4e && pos + 3 < bytes.length) {
      const len = (bytes[pos] | (bytes[pos + 1] << 8) | (bytes[pos + 2] << 16) | (bytes[pos + 3] << 24)) >>> 0;
      pos += 4;
      if (len > maxPushBytes) maxPushBytes = len;
      tokens.push(`PUSH(${len})`);
      pos += Math.min(len, bytes.length - pos);
    } else {
      if (TAPSCRIPT_OP_SUCCESS_SET.has(op)) {
        opSuccessFound.push("0x" + op.toString(16).padStart(2, "0"));
      }
      tokens.push(OPCODE_TO_ASM[op] || ("OP_0x" + op.toString(16).padStart(2, "0")));
    }
  }
  return { byteLength: bytes.length, tokens, maxPushBytes, opSuccessFound };
}

function foldTaprootTree(leafHashes) {
  if (leafHashes.length === 0) return null;
  let level = leafHashes.slice();
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(computeTapBranchHashHex(level[i], level[i + 1]));
      } else {
        next.push(level[i]);
      }
    }
    level = next;
  }
  return level[0];
}

export function verifyTapscriptAndMiniscript(bundle) {
  const b = bundle && typeof bundle === "object" ? bundle : {};
  const findings = [];
  const addFinding = (ruleId, detail) => {
    const meta = MS_RULES.find((r) => r.id === ruleId);
    if (!findings.some((f) => f.rule_id === ruleId)) {
      findings.push({
        rule_id: ruleId,
        severity: meta ? meta.severity : "medium",
        title: meta ? meta.title : ruleId,
        detail
      });
    }
  };

  const leaves = Array.isArray(b.tap_leaves) ? b.tap_leaves : [];
  const leafSummaries = [];
  const leafHashes = [];
  const isTapscriptContext = b.script_context !== "p2wsh";

  for (let idx = 0; idx < leaves.length; idx += 1) {
    const lf = leaves[idx] && typeof leaves[idx] === "object" ? leaves[idx] : {};
    const label = String(lf.label || `leaf_${idx}`);
    const leafVer = Number.isInteger(lf.leaf_version) ? lf.leaf_version : 0xc0;
    const scriptHex = typeof lf.script_hex === "string" ? lf.script_hex.trim().toLowerCase() : "";
    const asmTokens = typeof lf.script_asm === "string" && lf.script_asm.trim()
      ? lf.script_asm.trim().split(/\s+/)
      : [];

    let parsed = { byteLength: 0, tokens: [], maxPushBytes: 0, opSuccessFound: [] };
    if (scriptHex) {
      try {
        parsed = parseScriptHexOpcodes(scriptHex);
        const lh = computeTapLeafHashHex(scriptHex, leafVer);
        leafHashes.push(lh);
        leafSummaries.push({ label, leaf_version: leafVer, script_bytes: parsed.byteLength, tapleaf_hash: lh });
      } catch (_err) {
        addFinding("MS-10", `Leaf ${label} has invalid script_hex`);
        leafSummaries.push({ label, leaf_version: leafVer, script_bytes: 0, tapleaf_hash: null });
      }
    } else {
      leafSummaries.push({ label, leaf_version: leafVer, script_bytes: 0, tapleaf_hash: null });
    }

    const tokens = asmTokens.length > 0 ? asmTokens : parsed.tokens;

    // MS-01: Conditional OP_IF/OP_NOTIF/OP_ELSE/OP_ENDIF balance
    let ifDepth = 0;
    let elseInvalid = false;
    for (const tk of tokens) {
      if (tk === "OP_IF" || tk === "OP_NOTIF") ifDepth += 1;
      else if (tk === "OP_ELSE") {
        if (ifDepth <= 0) elseInvalid = true;
      } else if (tk === "OP_ENDIF") {
        ifDepth -= 1;
        if (ifDepth < 0) break;
      }
    }
    if (ifDepth !== 0 || elseInvalid) {
      addFinding("MS-01", `Unbalanced conditional stack in ${label} (final_depth=${ifDepth}, else_invalid=${elseInvalid})`);
    }

    // MS-02: Disabled OP_CHECKMULTISIG in Tapscript
    if (isTapscriptContext && leafVer === 0xc0) {
      if (tokens.includes("OP_CHECKMULTISIG") || tokens.includes("OP_CHECKMULTISIGVERIFY")) {
        addFinding("MS-02", `Leaf ${label} uses legacy OP_CHECKMULTISIG inside BIP-342 Tapscript; use OP_CHECKSIGADD`);
      }
    }

    // MS-03: OP_SUCCESSx bypass in Tapscript
    const asmSuccess = tokens.filter((t) => /^OP_SUCCESS\d+$/i.test(t));
    if (isTapscriptContext && (parsed.opSuccessFound.length > 0 || asmSuccess.length > 0)) {
      addFinding("MS-03", `Leaf ${label} contains Tapscript OP_SUCCESSx (${parsed.opSuccessFound.concat(asmSuccess).join(",")})`);
    }

    // MS-05: Witness push > 520 bytes or stack > 1000
    const witnessMaxElem = Number(lf.max_witness_element_bytes || parsed.maxPushBytes || 0);
    const witnessStackItems = Number(lf.witness_stack_items || 0);
    if (witnessMaxElem > 520 || witnessStackItems > 1000) {
      addFinding("MS-05", `Leaf ${label} exceeds witness cap (max_elem=${witnessMaxElem}, stack_items=${witnessStackItems})`);
    }

    // MS-06: Missing OP_DROP after CLTV/CSV
    for (let t = 0; t < tokens.length; t += 1) {
      if (tokens[t] === "OP_CHECKLOCKTIMEVERIFY" || tokens[t] === "OP_CHECKSEQUENCEVERIFY") {
        const nextTk = t + 1 < tokens.length ? tokens[t + 1] : "";
        if (nextTk !== "OP_DROP") {
          addFinding("MS-06", `Leaf ${label} missing OP_DROP immediately after ${tokens[t]}`);
          break;
        }
      }
    }

    // MS-07: BIP-342 validation weight sigops budget
    const sigops = Number(
      lf.tapscript_sigops !== undefined
        ? lf.tapscript_sigops
        : tokens.filter((t) => t === "OP_CHECKSIG" || t === "OP_CHECKSIGVERIFY" || t === "OP_CHECKSIGADD").length
    );
    const witnessBytes = lf.witness_serialized_bytes !== undefined ? Number(lf.witness_serialized_bytes) : null;
    if (isTapscriptContext && witnessBytes !== null && sigops * 50 > witnessBytes + 50) {
      addFinding("MS-07", `Leaf ${label} sigops budget exceeded (${sigops}*50 > ${witnessBytes}+50)`);
    }

    // MS-08: HTLC hashlock missing OP_SIZE 32-byte guard
    if (tokens.includes("OP_SHA256") || tokens.includes("OP_HASH160")) {
      const hasSizeGuard = tokens.includes("OP_SIZE") && (tokens.includes("OP_EQUALVERIFY") || tokens.includes("OP_EQUAL"));
      if (!hasSizeGuard) {
        addFinding("MS-08", `Leaf ${label} performs hashlock check without OP_SIZE 32-byte preimage guard`);
      }
    }

    // MS-10: Legacy P2WSH script size limit
    const declaredBytes = Math.max(parsed.byteLength, Number(lf.declared_script_bytes || 0));
    if (declaredBytes > 10000) {
      addFinding("MS-10", `Leaf ${label} script size ${declaredBytes} exceeds 10000-byte consensus limit`);
    }
  }

  // MS-04: Timelock unit mixing (CLTV height < 500000000 vs timestamp >= 500000000; CSV bit 22)
  const cltvVals = Array.isArray(b.cltv_timelocks) ? b.cltv_timelocks.map(Number) : [];
  const hasCltvHeight = cltvVals.some((v) => v > 0 && v < 500000000);
  const hasCltvTime = cltvVals.some((v) => v >= 500000000);
  const csvVals = Array.isArray(b.csv_timelocks) ? b.csv_timelocks.map(Number) : [];
  const hasCsvHeight = csvVals.some((v) => (v & (1 << 22)) === 0 && v > 0);
  const hasCsvTime = csvVals.some((v) => (v & (1 << 22)) !== 0);
  if ((hasCltvHeight && hasCltvTime) || (hasCsvHeight && hasCsvTime)) {
    addFinding("MS-04", "Timelock unit mixing detected within single spending branch (height vs time)");
  }

  // MS-09: Miniscript thresh(k, n) bounds & duplicate pubkeys
  const policyStr = String(b.miniscript_policy || "");
  const threshRe = /thresh\(\s*(-?\d+)\s*,/g;
  let tm = threshRe.exec(policyStr);
  while (tm !== null) {
    const kVal = parseInt(tm[1], 10);
    const subCount = Number(b.policy_subexpressions || 0);
    if (kVal <= 0 || (subCount > 0 && kVal > subCount)) {
      addFinding("MS-09", `Invalid thresh(k=${kVal}, n=${subCount}) in Miniscript policy`);
    }
    tm = threshRe.exec(policyStr);
  }
  const pubkeys = Array.isArray(b.policy_pubkeys) ? b.policy_pubkeys.map((x) => String(x).toLowerCase()) : [];
  if (new Set(pubkeys).size !== pubkeys.length) {
    addFinding("MS-09", "Duplicate public key detected in Miniscript policy branch");
  }

  // MS-10: Taproot internal x-only pubkey validation + TapTweak derivation
  const internalKey = String(b.internal_pubkey_hex || "").trim().toLowerCase();
  const taprootMerkleRoot = foldTaprootTree(leafHashes);
  let taptweakHash = null;
  if (internalKey) {
    if (!/^[0-9a-f]{64}$/.test(internalKey) || /^0{64}$/.test(internalKey)) {
      addFinding("MS-10", "Invalid or all-zero 32-byte Taproot internal x-only public key");
    } else {
      taptweakHash = computeTapTweakHashHex(internalKey, taprootMerkleRoot);
    }
  } else if (isTapscriptContext) {
    addFinding("MS-10", "Missing 32-byte Taproot internal x-only public key");
  }

  const custodyItems = [
    {
      bundle_id: String(b.bundle_id || "tapscript_bundle"),
      internal_pubkey_hex: internalKey,
      taproot_merkle_root: taprootMerkleRoot,
      taptweak_hash: taptweakHash
    },
    ...leafSummaries
  ];
  const custodyRoot = computeCustodyMerkleRootHex(custodyItems);
  if (b.expected_merkle_root && b.expected_merkle_root !== custodyRoot) {
    addFinding("MS-10", `Custody Merkle root mismatch: expected ${b.expected_merkle_root}, got ${custodyRoot}`);
  }

  const score = scoreFromFindings(findings);
  return {
    passed: findings.length === 0,
    score,
    finding_count: findings.length,
    bundle_id: String(b.bundle_id || "tapscript_bundle"),
    synthetic_calibration_fixture: Boolean(b.synthetic_calibration_fixture),
    leaf_count: leaves.length,
    taproot_merkle_root: taprootMerkleRoot,
    taptweak_hash: taptweakHash,
    merkle_root_sha256: custodyRoot,
    leaves: leafSummaries,
    findings
  };
}

export function verifyLightningAndTrucPackage(bundle) {
  const b = bundle && typeof bundle === "object" ? bundle : {};
  const findings = [];
  const addFinding = (ruleId, detail) => {
    const meta = LN_RULES.find((r) => r.id === ruleId);
    if (!findings.some((f) => f.rule_id === ruleId)) {
      findings.push({
        rule_id: ruleId,
        severity: meta ? meta.severity : "medium",
        title: meta ? meta.title : ruleId,
        detail
      });
    }
  };

  const capacitySat = BigInt(b.channel_capacity_sat ?? 0);
  const dustLimitSat = BigInt(b.dust_limit_sat ?? 546);
  const minCltvDelta = Number(b.min_cltv_expiry_delta ?? 40);
  const htlcs = Array.isArray(b.htlcs) ? b.htlcs : [];

  // LN-01: CLTV expiry delta inversion or < minCltvDelta
  for (const h of htlcs) {
    const inc = Number(h.incoming_cltv_expiry ?? 0);
    const out = Number(h.outgoing_cltv_expiry ?? 0);
    const delta = inc - out;
    if (out >= inc || delta < minCltvDelta) {
      addFinding("LN-01", `HTLC ${h.id || "unknown"} unsafe CLTV delta (${delta} < ${minCltvDelta})`);
      break;
    }
  }

  // LN-02: Trimmed dust HTLC exposure
  let trimmedDustSat = 0n;
  for (const h of htlcs) {
    const amt = BigInt(h.amount_sat ?? 0);
    if (amt < dustLimitSat) {
      trimmedDustSat += amt;
    }
  }
  const maxDustCap = BigInt(b.max_dust_htlc_exposure_sat ?? 50000);
  const capPctLimit = (capacitySat * 20n) / 100n;
  if (trimmedDustSat > maxDustCap || (capacitySat > 0n && trimmedDustSat > capPctLimit)) {
    addFinding("LN-02", `Trimmed dust HTLC exposure ${trimmedDustSat.toString()} sat exceeds safe cap`);
  }

  // LN-03: to_self_delay revocation window
  const toSelfDelay = Number(b.to_self_delay ?? 0);
  if (toSelfDelay < 144) {
    addFinding("LN-03", `to_self_delay=${toSelfDelay} blocks < 144 minimum mainnet watchtower window`);
  }

  // LN-04: BIP-431 TRUC v3 topology & vsize caps
  const txVer = Number(b.tx_version ?? 2);
  const pkg = b.truc_package && typeof b.truc_package === "object" ? b.truc_package : {};
  const ancCount = Number(pkg.ancestor_count ?? 1);
  const descCount = Number(pkg.descendant_count ?? 1);
  const parentVsize = Number(pkg.parent_vsize ?? 0);
  const childVsize = Number(pkg.child_vsize ?? 0);
  if (txVer === 3) {
    if (ancCount > 2 || descCount > 2 || parentVsize > 10000 || childVsize > 1000) {
      addFinding(
        "LN-04",
        `TRUC v3 violation (anc=${ancCount}, desc=${descCount}, parent_vb=${parentVsize}, child_vb=${childVsize})`
      );
    }
  }

  // LN-05: BIP-125 Rule-3 mempool descendant pinning exposure
  const hasUnconfirmedThirdPartySpend = Boolean(b.unconfirmed_third_party_spendable);
  const anchorCsv1 = Boolean(b.anchor_outputs_csv1);
  if (txVer !== 3 && hasUnconfirmedThirdPartySpend && !anchorCsv1) {
    addFinding("LN-05", "Non-TRUC commitment output spendable unconfirmed by counterparty without 1-CSV anchor guard");
  }

  // LN-06: Under-funded anchor reserve or sub-relay package feerate
  const anchorOutputs = Boolean(b.anchor_outputs);
  const anchorReserveSat = BigInt(b.anchor_reserve_sat ?? 0);
  const packageFeerate = Number(b.package_feerate_sat_vb ?? 0);
  if (anchorOutputs && (anchorReserveSat < 25000n || packageFeerate < 1.0)) {
    addFinding("LN-06", `Anchor CPFP reserve=${anchorReserveSat.toString()} sat or package_feerate=${packageFeerate} sat/vB insufficient`);
  }

  // LN-07: BOLT #2 max_accepted_htlcs <= 483
  const maxAcceptedHtlcs = Number(b.max_accepted_htlcs ?? 0);
  if (maxAcceptedHtlcs > 483 || htlcs.length > 483) {
    addFinding("LN-07", `max_accepted_htlcs=${maxAcceptedHtlcs} (active=${htlcs.length}) exceeds BOLT #2 hard cap 483`);
  }

  // LN-08: Reused commitment number or per_commitment_point
  const commits = Array.isArray(b.commitment_history) ? b.commitment_history : [];
  const seenNums = new Set();
  const seenPoints = new Set();
  for (const c of commits) {
    const num = Number(c.commitment_number);
    const pt = String(c.per_commitment_point || "").toLowerCase();
    if (seenNums.has(num) || (pt && seenPoints.has(pt))) {
      addFinding("LN-08", `Reused commitment_number=${num} or per_commitment_point leaks revocation key`);
      break;
    }
    seenNums.add(num);
    if (pt) seenPoints.add(pt);
  }

  // LN-09: Ephemeral dust (P2A / OP_TRUE) Bitcoin Core v29 policy
  const ephemCount = Number(pkg.ephemeral_anchor_count ?? 0);
  const ephemSwept = pkg.ephemeral_anchor_swept !== undefined ? Boolean(pkg.ephemeral_anchor_swept) : true;
  if (ephemCount > 1 || (ephemCount === 1 && !ephemSwept)) {
    addFinding("LN-09", `Ephemeral dust violation (count=${ephemCount}, swept=${ephemSwept})`);
  }

  // LN-10: BOLT #2 channel reserve >= max(dust_limit, floor(capacity / 100))
  const reserveSat = BigInt(b.channel_reserve_sat ?? 0);
  const onePct = capacitySat / 100n;
  const minRequiredReserve = onePct > dustLimitSat ? onePct : dustLimitSat;
  if (capacitySat > 0n && reserveSat < minRequiredReserve) {
    addFinding("LN-10", `channel_reserve_sat=${reserveSat.toString()} < required ${minRequiredReserve.toString()}`);
  }

  const custodyItems = [
    {
      channel_id: String(b.channel_id || "channel_bundle"),
      tx_version: txVer,
      capacity_sat: capacitySat.toString(),
      to_self_delay: toSelfDelay,
      max_accepted_htlcs: maxAcceptedHtlcs,
      trimmed_dust_sat: trimmedDustSat.toString()
    },
    ...htlcs.map((h) => ({
      id: String(h.id || ""),
      amount_sat: String(h.amount_sat ?? 0),
      incoming_cltv_expiry: Number(h.incoming_cltv_expiry ?? 0),
      outgoing_cltv_expiry: Number(h.outgoing_cltv_expiry ?? 0)
    }))
  ];
  const custodyRoot = computeCustodyMerkleRootHex(custodyItems);
  if (b.expected_merkle_root && b.expected_merkle_root !== custodyRoot) {
    addFinding("LN-08", `Custody Merkle root mismatch: expected ${b.expected_merkle_root}, got ${custodyRoot}`);
  }

  const score = scoreFromFindings(findings);
  return {
    passed: findings.length === 0,
    score,
    finding_count: findings.length,
    channel_id: String(b.channel_id || "channel_bundle"),
    synthetic_calibration_fixture: Boolean(b.synthetic_calibration_fixture),
    tx_version: txVer,
    trimmed_dust_htlc_sat: trimmedDustSat.toString(),
    min_required_reserve_sat: minRequiredReserve.toString(),
    merkle_root_sha256: custodyRoot,
    findings
  };
}

export function auditProtocolCode(source, filename = "node.rs") {
  const cleaned = stripPolyglotComments(source);
  const lines = cleaned.split("\n");
  const findings = [];

  for (const rule of BLT_RULES) {
    for (let i = 0; i < lines.length; i += 1) {
      if (rule.pattern.test(lines[i])) {
        findings.push({
          rule_id: rule.id,
          severity: rule.severity,
          title: rule.title,
          line: i + 1,
          snippet: lines[i].trim().slice(0, 140),
          remediation: rule.remediation
        });
        break;
      }
    }
  }

  const score = scoreFromFindings(findings);
  return {
    ok: findings.length === 0,
    filename,
    rules_checked: BLT_RULES.length,
    finding_count: findings.length,
    score,
    findings
  };
}

export function toSarif(auditReport) {
  const rpt = auditReport && typeof auditReport === "object" ? auditReport : { filename: "node.rs", findings: [] };
  const levelMap = {
    critical: "error",
    high: "error",
    medium: "warning",
    low: "note"
  };
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "BoltGuard-MCP",
            version: "1.0.0",
            informationUri: "https://boltguard-mcp.pages.dev",
            rules: BLT_RULES.map((r) => ({
              id: r.id,
              shortDescription: { text: r.title },
              help: { text: r.remediation },
              defaultConfiguration: { level: levelMap[r.severity] || "warning" }
            }))
          }
        },
        results: (rpt.findings || []).map((f) => ({
          ruleId: f.rule_id,
          level: levelMap[f.severity] || "warning",
          message: { text: `${f.title}: ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: rpt.filename || "node.rs" },
                region: { startLine: Number(f.line || 1) }
              }
            }
          ]
        }))
      }
    ]
  };
}
