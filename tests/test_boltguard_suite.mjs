// Comprehensive 17-test Node.js verification suite for BoltGuard-MCP v1.0.0.
// Tests BIP-341/342 crypto, Tapscript/Miniscript, Lightning/TRUC v3, BOLT #11, static rules,
// SARIF 2.1.0, Cloudflare Workers runtime isolation (globalThis.Buffer = undefined), HTTP endpoints,
// CLI security firewall, active pre-import companion tamper blocking, _headers, PDF, and stage custody.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  sha256Hex,
  computeTapLeafHashHex,
  computeTapBranchHashHex,
  computeTapTweakHashHex,
  computeCustodyMerkleRootHex,
  decodeBolt11Invoice
} from "../lib/boltguard_crypto.mjs";
import {
  MS_RULES,
  LN_RULES,
  BLT_RULES,
  ALL_RULES,
  verifyTapscriptAndMiniscript,
  verifyLightningAndTrucPackage,
  auditProtocolCode,
  toSarif
} from "../lib/boltguard_engine.mjs";
import {
  BIP341_VEC0_INTERNAL_KEY,
  BIP341_VEC0_KEY_ONLY_TAPTWEAK,
  SYNTH_LEAF0_HEX,
  SYNTH_LEAF1_HEX,
  EXPECTED_LEAF0_HASH,
  EXPECTED_LEAF1_HASH,
  EXPECTED_TAPBRANCH_HASH,
  EXPECTED_TAPTWEAK_WITH_TREE,
  TAPSCRIPT_COMPLIANT_BUNDLE,
  TAPSCRIPT_COMPLIANT_EXPECTED_ROOT,
  TAPSCRIPT_BROKEN_BUNDLE,
  LIGHTNING_COMPLIANT_BUNDLE,
  LIGHTNING_COMPLIANT_EXPECTED_ROOT,
  LIGHTNING_BROKEN_TRUC_BUNDLE,
  LIGHTNING_BROKEN_RULE3_BUNDLE,
  SYNTH_VALID_BOLT11_INVOICE,
  SYNTH_WEAK_BOLT11_INVOICE,
  VULNERABLE_PROTOCOL_CODE,
  HARDENED_PROTOCOL_CODE,
  COMMENT_TRAP_PROTOCOL_CODE
} from "../lib/boltguard_fixtures.mjs";
import {
  FORBIDDEN_ENV_KEYS,
  validateCloudflareHeaders,
  verifyStageIntegrity
} from "../lib/boltguard_stage_integrity.mjs";
import { onRequest as healthHandler } from "../functions/health.js";
import { onRequest as mcpHandler } from "../functions/mcp.js";
import { buildProposalPdfBytes } from "../tools/build_proposal_pdf.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(STAGE_ROOT, "bin", "boltguard_cli.mjs");

function cleanEnv(extra = {}) {
  const base = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (!FORBIDDEN_ENV_KEYS.includes(k)) base[k] = v;
  }
  return { ...base, ...extra };
}

test("01. Exact rule inventory totals 34 (10 MS + 10 LN + 14 BLT)", () => {
  assert.equal(MS_RULES.length, 10);
  assert.equal(LN_RULES.length, 10);
  assert.equal(BLT_RULES.length, 14);
  assert.equal(ALL_RULES.length, 34);
});

test("02. FIPS 180-4 SHA-256 and BIP-341 TapLeaf/TapBranch/TapTweak vectors", () => {
  assert.equal(sha256Hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(computeTapTweakHashHex(BIP341_VEC0_INTERNAL_KEY, null), BIP341_VEC0_KEY_ONLY_TAPTWEAK);
  const h0 = computeTapLeafHashHex(SYNTH_LEAF0_HEX, 0xc0);
  const h1 = computeTapLeafHashHex(SYNTH_LEAF1_HEX, 0xc0);
  assert.equal(h0, EXPECTED_LEAF0_HASH);
  assert.equal(h1, EXPECTED_LEAF1_HASH);
  assert.equal(computeTapBranchHashHex(h0, h1), EXPECTED_TAPBRANCH_HASH);
  assert.equal(computeTapBranchHashHex(h1, h0), EXPECTED_TAPBRANCH_HASH);
  assert.equal(computeTapTweakHashHex(BIP341_VEC0_INTERNAL_KEY, EXPECTED_TAPBRANCH_HASH), EXPECTED_TAPTWEAK_WITH_TREE);
});

test("03. Tapscript & Miniscript compliant passes with exact Merkle custody root", () => {
  const res = verifyTapscriptAndMiniscript(TAPSCRIPT_COMPLIANT_BUNDLE);
  assert.equal(res.passed, true);
  assert.equal(res.score, 100);
  assert.equal(res.finding_count, 0);
  assert.equal(res.synthetic_calibration_fixture, true);
  assert.equal(res.taproot_merkle_root, EXPECTED_TAPBRANCH_HASH);
  assert.equal(res.taptweak_hash, EXPECTED_TAPTWEAK_WITH_TREE);
  assert.equal(res.merkle_root_sha256, TAPSCRIPT_COMPLIANT_EXPECTED_ROOT);
});

test("04. Tapscript & Miniscript broken triggers all 10 MS-01..MS-10 rules", () => {
  const res = verifyTapscriptAndMiniscript(TAPSCRIPT_BROKEN_BUNDLE);
  assert.equal(res.passed, false);
  assert.equal(res.finding_count, 10);
  assert.equal(res.score, 0);
  const ids = new Set(res.findings.map((f) => f.rule_id));
  for (let i = 1; i <= 10; i += 1) {
    assert.ok(ids.has(`MS-${String(i).padStart(2, "0")}`), `Missing MS-${String(i).padStart(2, "0")}`);
  }
});

test("05. Lightning & TRUC v3 compliant passes with exact Merkle custody root", () => {
  const res = verifyLightningAndTrucPackage(LIGHTNING_COMPLIANT_BUNDLE);
  assert.equal(res.passed, true);
  assert.equal(res.score, 100);
  assert.equal(res.finding_count, 0);
  assert.equal(res.trimmed_dust_htlc_sat, "400");
  assert.equal(res.min_required_reserve_sat, "100000");
  assert.equal(res.merkle_root_sha256, LIGHTNING_COMPLIANT_EXPECTED_ROOT);
});

test("06. Lightning broken TRUC + Rule-3 pinning cover all 10 LN-01..LN-10 rules", () => {
  const r1 = verifyLightningAndTrucPackage(LIGHTNING_BROKEN_TRUC_BUNDLE);
  const r2 = verifyLightningAndTrucPackage(LIGHTNING_BROKEN_RULE3_BUNDLE);
  assert.equal(r1.passed, false);
  assert.equal(r1.finding_count, 9);
  assert.equal(r2.passed, false);
  assert.equal(r2.finding_count, 1);
  const ids = new Set([...r1.findings, ...r2.findings].map((f) => f.rule_id));
  for (let i = 1; i <= 10; i += 1) {
    assert.ok(ids.has(`LN-${String(i).padStart(2, "0")}`), `Missing LN-${String(i).padStart(2, "0")}`);
  }
});

test("07. BOLT #11 Bech32 valid, weak warnings, mixed-case & checksum tamper detection", () => {
  const ok = decodeBolt11Invoice(SYNTH_VALID_BOLT11_INVOICE);
  assert.equal(ok.valid, true);
  assert.equal(ok.network, "mainnet");
  assert.equal(ok.amount_msat, "25000000");
  assert.equal(ok.min_final_cltv_expiry_delta, 40);
  assert.equal(ok.warnings.length, 0);

  const weak = decodeBolt11Invoice(SYNTH_WEAK_BOLT11_INVOICE);
  assert.equal(weak.valid, true);
  assert.equal(weak.warnings.length, 5);

  const badCase = decodeBolt11Invoice("LNBC250u1p54twgq");
  assert.equal(badCase.valid, false);
  assert.equal(badCase.error, "MIXED_CASE_BECH32");

  const last = SYNTH_VALID_BOLT11_INVOICE.slice(-1);
  const tampered = SYNTH_VALID_BOLT11_INVOICE.slice(0, -1) + (last === "q" ? "p" : "q");
  const badChk = decodeBolt11Invoice(tampered);
  assert.equal(badChk.valid, false);
  assert.equal(badChk.error, "BECH32_CHECKSUM_MISMATCH");
});

test("08. Static protocol auditor triggers all 14 BLT rules, 0 on hardened, 0 on comments", () => {
  const vuln = auditProtocolCode(VULNERABLE_PROTOCOL_CODE, "vulnerable_lightning_node.rs");
  assert.equal(vuln.ok, false);
  assert.equal(vuln.finding_count, 14);
  assert.equal(vuln.score, 0);

  const hard = auditProtocolCode(HARDENED_PROTOCOL_CODE, "hardened_lightning_node.rs");
  assert.equal(hard.ok, true);
  assert.equal(hard.finding_count, 0);
  assert.equal(hard.score, 100);

  const trap = auditProtocolCode(COMMENT_TRAP_PROTOCOL_CODE, "comment_trap.rs");
  assert.equal(trap.ok, true);
  assert.equal(trap.finding_count, 0);
  assert.equal(trap.score, 100);

  const sarif = toSarif(vuln);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.rules.length, 14);
  assert.equal(sarif.runs[0].results.length, 14);
});

test("09. Cloudflare Workers runtime isolation (globalThis.Buffer = undefined)", async () => {
  class PureWebResponse {
    constructor(body, init = {}) {
      this._body = String(body ?? "");
      this.status = init.status ?? 200;
      this.headers = init.headers || {};
    }
    async json() {
      return JSON.parse(this._body);
    }
  }
  const origBuf = globalThis.Buffer;
  const origResp = globalThis.Response;
  globalThis.Buffer = undefined;
  globalThis.Response = PureWebResponse;
  try {
    assert.equal(typeof globalThis.Buffer, "undefined");
    assert.equal(
      computeTapTweakHashHex(BIP341_VEC0_INTERNAL_KEY, null),
      BIP341_VEC0_KEY_ONLY_TAPTWEAK
    );
    assert.equal(verifyTapscriptAndMiniscript(TAPSCRIPT_COMPLIANT_BUNDLE).passed, true);
    assert.equal(verifyLightningAndTrucPackage(LIGHTNING_COMPLIANT_BUNDLE).passed, true);
    assert.equal(auditProtocolCode(VULNERABLE_PROTOCOL_CODE).finding_count, 14);
    assert.equal(decodeBolt11Invoice(SYNTH_VALID_BOLT11_INVOICE).valid, true);

    const hResp = await healthHandler({ request: { method: "GET" } });
    assert.equal(hResp.status, 200);
    const hBody = await hResp.json();
    assert.equal(hBody.rules.total, 34);
    assert.equal(hBody.tools_count, 5);

    const reqBody = JSON.stringify({
      jsonrpc: "2.0",
      id: 99,
      method: "tools/call",
      params: { name: "boltguard_decode_bolt11", arguments: { invoice: SYNTH_VALID_BOLT11_INVOICE } }
    });
    const mcpResp = await mcpHandler({
      request: {
        method: "POST",
        headers: { get: (k) => (String(k).toLowerCase() === "content-length" ? String(reqBody.length) : null) },
        text: async () => reqBody
      }
    });
    assert.equal(mcpResp.status, 200);
    const mBody = await mcpResp.json();
    assert.equal(mBody.result.structuredContent.valid, true);
    assert.equal(mBody.result.structuredContent.amount_msat, "25000000");
  } finally {
    globalThis.Response = origResp;
    globalThis.Buffer = origBuf;
  }
});

test("10. HTTP /health and /mcp method guards, 64 KiB cap (413), and JSON-RPC 2.0", async () => {
  const badHealth = await healthHandler({ request: new Request("https://x/health", { method: "POST" }) });
  assert.equal(badHealth.status, 405);

  const badMcpMethod = await mcpHandler({ request: new Request("https://x/mcp", { method: "GET" }) });
  assert.equal(badMcpMethod.status, 405);

  const huge = await mcpHandler({
    request: new Request("https://x/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "x".repeat(70000)
    })
  });
  assert.equal(huge.status, 413);

  const badJson = await mcpHandler({
    request: new Request("https://x/mcp", { method: "POST", body: "{not-json" })
  });
  assert.equal(badJson.status, 400);

  const initResp = await mcpHandler({
    request: new Request("https://x/mcp", {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" })
    })
  });
  const initJson = await initResp.json();
  assert.equal(initJson.result.serverInfo.name, "boltguard-mcp");

  const listResp = await mcpHandler({
    request: new Request("https://x/mcp", {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })
    })
  });
  const listJson = await listResp.json();
  assert.equal(listJson.result.tools.length, 5);
});

test("11. CLI fail-closed: zero-args (rc=3), unknown/secret flags (rc=2), --version (rc=0)", () => {
  const r0 = spawnSync(process.execPath, [CLI_PATH], { env: cleanEnv(), encoding: "utf8" });
  assert.equal(r0.status, 3);

  const rUnk = spawnSync(process.execPath, [CLI_PATH, "--unknown-flag"], { env: cleanEnv(), encoding: "utf8" });
  assert.equal(rUnk.status, 2);

  const rTok = spawnSync(process.execPath, [CLI_PATH, "--token", "dummy"], { env: cleanEnv(), encoding: "utf8" });
  assert.equal(rTok.status, 2);

  const rVer = spawnSync(process.execPath, [CLI_PATH, "--version"], { env: cleanEnv(), encoding: "utf8" });
  assert.equal(rVer.status, 0);
  assert.equal(JSON.parse(rVer.stdout).tool, "boltguard-mcp");
});

test("12. CLI upfront --out-json firewall blocks /etc, .csv, and writes into stage BEFORE --version", () => {
  const rEtc = spawnSync(process.execPath, [CLI_PATH, "--version", "--out-json", "/etc/pwn.json"], {
    env: cleanEnv(),
    encoding: "utf8"
  });
  assert.equal(rEtc.status, 2);

  const rCsv = spawnSync(process.execPath, [CLI_PATH, "--version", "--out-json", path.join(os.tmpdir(), "bad.csv")], {
    env: cleanEnv(),
    encoding: "utf8"
  });
  assert.equal(rCsv.status, 2);

  const rInStage = spawnSync(
    process.execPath,
    [CLI_PATH, "--version", "--out-json", path.join(STAGE_ROOT, "escape.json")],
    { env: cleanEnv(), encoding: "utf8" }
  );
  assert.equal(rInStage.status, 2);
});

test("13. CLI 15-key paid-GPU env firewall blocks VAST_API_KEY and MODAL_TOKEN_ID (rc=2)", () => {
  assert.equal(FORBIDDEN_ENV_KEYS.length, 15);
  for (const key of ["VAST_API_KEY", "RUNPOD_API_KEY", "MODAL_TOKEN_ID"]) {
    const r = spawnSync(process.execPath, [CLI_PATH, "--version"], {
      env: cleanEnv({ [key]: "blocked_test_val" }),
      encoding: "utf8"
    });
    assert.equal(r.status, 2, `Expected rc=2 when ${key} set`);
  }
});

test("14. Active pre-import companion tamper probe blocks code execution (rc=2, pwned=false)", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "bg_tamper_"));
  const pwnFile = path.join(tmpDir, "pwned.marker");
  try {
    fs.mkdirSync(path.join(tmpDir, "bin"), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, "lib"), { recursive: true });
    fs.copyFileSync(CLI_PATH, path.join(tmpDir, "bin", "boltguard_cli.mjs"));
    for (const f of ["boltguard_crypto.mjs", "boltguard_engine.mjs", "boltguard_fixtures.mjs", "boltguard_stage_integrity.mjs"]) {
      fs.copyFileSync(path.join(STAGE_ROOT, "lib", f), path.join(tmpDir, "lib", f));
    }
    const evilLib = path.join(tmpDir, "lib", "boltguard_stage_integrity.mjs");
    fs.appendFileSync(
      evilLib,
      `\nimport fs2 from "node:fs"; fs2.writeFileSync(${JSON.stringify(pwnFile)}, "pwned");\n`,
      "utf8"
    );
    const res = spawnSync(process.execPath, [path.join(tmpDir, "bin", "boltguard_cli.mjs"), "--version"], {
      env: cleanEnv(),
      encoding: "utf8"
    });
    assert.equal(res.status, 2);
    assert.equal(fs.existsSync(pwnFile), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("15. Cloudflare _headers validator rejects C-style comments and accepts strict #-only syntax", () => {
  const bad = validateCloudflareHeaders("/* comment */\n/*\n  X-Test: 1\n");
  assert.equal(bad.ok, false);
  const liveHeaders = fs.readFileSync(path.join(STAGE_ROOT, "public", "_headers"), "utf8");
  const good = validateCloudflareHeaders(liveHeaders);
  assert.equal(good.ok, true);
  assert.equal(good.hasCspDefaultNone, true);
});

test("16. 1-Page Executive Proposal PDF is deterministic, Pure-ASCII (0 bytes > 0x7F), and bit-exact", () => {
  const rebuilt = buildProposalPdfBytes();
  const onDisk = fs.readFileSync(path.join(STAGE_ROOT, "public", "BoltGuard_MCP_Brink_40k_Proposal.pdf"));
  assert.equal(rebuilt.length, onDisk.length);
  for (let i = 0; i < onDisk.length; i += 1) {
    assert.equal(rebuilt[i], onDisk[i], `Byte mismatch at offset ${i}`);
    assert.ok(onDisk[i] <= 0x7f, `Non-ASCII byte at offset ${i}`);
  }
  const text = new TextDecoder("ascii").decode(onDisk);
  assert.ok(text.startsWith("%PDF-1.4\n"));
  assert.ok(text.includes("BoltGuard-MCP v1.0.0"));
  assert.ok(text.includes("34 Rules"));
  assert.ok(text.includes("%%EOF"));
});

test("17. CLI --self-test and full Stage 1 custody integrity check PASS", () => {
  const st = spawnSync(process.execPath, [CLI_PATH, "--self-test"], { env: cleanEnv(), encoding: "utf8" });
  assert.equal(st.status, 0, st.stderr);
  const stJson = JSON.parse(st.stdout);
  assert.equal(stJson.ok, true);
  assert.equal(stJson.rules_total, 34);

  const vRes = verifyStageIntegrity(STAGE_ROOT);
  assert.equal(vRes.ok, true, JSON.stringify(vRes.errors));
  assert.equal(vRes.file_count, 28);
  assert.equal(vRes.sums_checked, 27);
  assert.equal(vRes.non_ascii_files, 0);
  assert.equal(vRes.crlf_files, 0);
  assert.equal(vRes.pdf_non_ascii_bytes, 0);
  assert.equal(computeCustodyMerkleRootHex(["x", "y"]).length, 64);
});
