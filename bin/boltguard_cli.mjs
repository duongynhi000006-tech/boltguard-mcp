#!/usr/bin/env node
// BoltGuard-MCP v1.0.0 CLI - Pre-Import Hardcoded Companion SHA-256 Pin Gate & Fail-Closed Interface.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");

// Hardcoded pre-import SHA-256 pins verified with O_NOFOLLOW & POSIX non-WW BEFORE importing any companion module.
export const COMPANION_SHA256_PINS = Object.freeze({
  "lib/boltguard_crypto.mjs": "c6f4a91d27b2f9923cbe41ca7257f571db7dccb79edfbba5eb3d37fefc01dfb1",
  "lib/boltguard_engine.mjs": "159812e4b0a96a61acde43ee7ba6e12a89e5931fdc24e3fc9c1349a77259991f",
  "lib/boltguard_fixtures.mjs": "f6ce7c6abd4128cf06dbc9be20dea5a78316a47824ec5bad0848799ca6a2cc5c",
  "lib/boltguard_stage_integrity.mjs": "feb45a7e2af096c773db85bb15a96a988dffd8d4d34dd13eb96310fd086d7654"
});

const PRE_IMPORT_FORBIDDEN_ENV = [
  "VAST_API_KEY",
  "VASTAI_API_KEY",
  "VAST_API_TOKEN",
  "RUNPOD_API_KEY",
  "LAMBDA_API_KEY",
  "LAMBDA_LABS_API_KEY",
  "PAPERSPACE_API_KEY",
  "COREWEAVE_API_KEY",
  "PRIME_INTELLECT_API_KEY",
  "TENSORDOCK_API_KEY",
  "FLUIDSTACK_API_KEY",
  "GENESIS_CLOUD_API_KEY",
  "SFCOMPUTE_API_KEY",
  "MODAL_TOKEN_ID",
  "MODAL_TOKEN_SECRET"
];

function preImportHashNoFollow(filePath) {
  const lst = fs.lstatSync(filePath);
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`SECURITY_ERROR:COMPANION_SYMLINK_OR_NON_FILE:${filePath}`);
  }
  if (process.platform !== "win32" && (lst.mode & 0o002) !== 0) {
    throw new Error(`SECURITY_ERROR:COMPANION_WORLD_WRITABLE:${filePath}`);
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    return crypto.createHash("sha256").update(fs.readFileSync(fd)).digest("hex");
  } finally {
    fs.closeSync(fd);
  }
}

function verifyPreImportCompanions() {
  for (const [rel, expected] of Object.entries(COMPANION_SHA256_PINS)) {
    const actual = preImportHashNoFollow(path.join(STAGE_ROOT, rel));
    if (actual !== expected) {
      throw new Error(`SECURITY_ERROR:COMPANION_PIN_MISMATCH:${rel}`);
    }
  }
}

function checkPreImportEnv() {
  for (const key of PRE_IMPORT_FORBIDDEN_ENV) {
    if (process.env[key] !== undefined && String(process.env[key]).trim() !== "") {
      throw new Error(`SECURITY_ERROR:FORBIDDEN_ENV_PRESENT:${key}`);
    }
  }
}

function parseArgs(argv) {
  const knownFlags = new Set([
    "--version",
    "--self-test",
    "--verify-stage",
    "--audit-code",
    "--verify-tapscript",
    "--verify-lightning",
    "--decode-bolt11",
    "--sarif",
    "--out-json"
  ]);
  const opts = {
    version: false,
    selfTest: false,
    verifyStage: false,
    auditCode: null,
    verifyTapscript: null,
    verifyLightning: null,
    decodeBolt11: null,
    sarif: false,
    outJson: null
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (!knownFlags.has(a)) {
      throw new Error(`SECURITY_ERROR:UNKNOWN_OR_FORBIDDEN_FLAG:${a}`);
    }
    if (a === "--version") opts.version = true;
    else if (a === "--self-test") opts.selfTest = true;
    else if (a === "--verify-stage") opts.verifyStage = true;
    else if (a === "--sarif") opts.sarif = true;
    else if (a === "--audit-code") {
      opts.auditCode = argv[++i];
      if (!opts.auditCode) throw new Error("SECURITY_ERROR:MISSING_VALUE:--audit-code");
    } else if (a === "--verify-tapscript") {
      opts.verifyTapscript = argv[++i];
      if (!opts.verifyTapscript) throw new Error("SECURITY_ERROR:MISSING_VALUE:--verify-tapscript");
    } else if (a === "--verify-lightning") {
      opts.verifyLightning = argv[++i];
      if (!opts.verifyLightning) throw new Error("SECURITY_ERROR:MISSING_VALUE:--verify-lightning");
    } else if (a === "--decode-bolt11") {
      opts.decodeBolt11 = argv[++i];
      if (!opts.decodeBolt11) throw new Error("SECURITY_ERROR:MISSING_VALUE:--decode-bolt11");
    } else if (a === "--out-json") {
      opts.outJson = argv[++i];
      if (!opts.outJson) throw new Error("SECURITY_ERROR:MISSING_VALUE:--out-json");
    }
  }
  return opts;
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 0) {
    process.stderr.write(
      "HOLD: provide --version, --self-test, --verify-stage, --audit-code <file>, --verify-tapscript <json>, --verify-lightning <json>, or --decode-bolt11 <invoice>\n"
    );
    return 3;
  }

  let opts;
  try {
    checkPreImportEnv();
    opts = parseArgs(argv);
    verifyPreImportCompanions();
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    return 2;
  }

  const integrity = await import("../lib/boltguard_stage_integrity.mjs");
  const bgCrypto = await import("../lib/boltguard_crypto.mjs");
  const bgEngine = await import("../lib/boltguard_engine.mjs");
  const fixtures = await import("../lib/boltguard_fixtures.mjs");

  let safeOutJson = null;
  if (opts.outJson !== null) {
    try {
      safeOutJson = integrity.validateSafeOutJsonPath(opts.outJson, STAGE_ROOT);
    } catch (err) {
      process.stderr.write(`${err.message}\n`);
      return 2;
    }
  }

  const emit = (payload) => {
    const serialized = JSON.stringify(payload, null, 2) + "\n";
    if (safeOutJson) {
      fs.mkdirSync(path.dirname(safeOutJson), { recursive: true });
      fs.writeFileSync(safeOutJson, serialized, "utf8");
    }
    process.stdout.write(serialized);
  };

  if (opts.version) {
    emit({ ok: true, tool: "boltguard-mcp", version: "1.0.0", license: "MIT" });
    return 0;
  }

  if (opts.verifyStage) {
    const res = integrity.verifyStageIntegrity(STAGE_ROOT);
    emit(res);
    return res.ok ? 0 : 1;
  }

  if (opts.selfTest) {
    const vuln = bgEngine.auditProtocolCode(fixtures.VULNERABLE_PROTOCOL_CODE, "vulnerable_lightning_node.rs");
    const hard = bgEngine.auditProtocolCode(fixtures.HARDENED_PROTOCOL_CODE, "hardened_lightning_node.rs");
    const trap = bgEngine.auditProtocolCode(fixtures.COMMENT_TRAP_PROTOCOL_CODE, "comment_trap.rs");
    const tsOk = bgEngine.verifyTapscriptAndMiniscript(fixtures.TAPSCRIPT_COMPLIANT_BUNDLE);
    const tsBad = bgEngine.verifyTapscriptAndMiniscript(fixtures.TAPSCRIPT_BROKEN_BUNDLE);
    const lnOk = bgEngine.verifyLightningAndTrucPackage(fixtures.LIGHTNING_COMPLIANT_BUNDLE);
    const lnBad = bgEngine.verifyLightningAndTrucPackage(fixtures.LIGHTNING_BROKEN_TRUC_BUNDLE);
    const lnRule3 = bgEngine.verifyLightningAndTrucPackage(fixtures.LIGHTNING_BROKEN_RULE3_BUNDLE);
    const invOk = bgCrypto.decodeBolt11Invoice(fixtures.SYNTH_VALID_BOLT11_INVOICE);
    const invWeak = bgCrypto.decodeBolt11Invoice(fixtures.SYNTH_WEAK_BOLT11_INVOICE);
    const vec0Tweak = bgCrypto.computeTapTweakHashHex(fixtures.BIP341_VEC0_INTERNAL_KEY, null);

    const ok =
      vuln.finding_count === 14 &&
      vuln.score === 0 &&
      hard.finding_count === 0 &&
      hard.score === 100 &&
      trap.finding_count === 0 &&
      trap.score === 100 &&
      tsOk.passed === true &&
      tsOk.score === 100 &&
      tsOk.merkle_root_sha256 === fixtures.TAPSCRIPT_COMPLIANT_EXPECTED_ROOT &&
      tsBad.passed === false &&
      tsBad.finding_count === 10 &&
      lnOk.passed === true &&
      lnOk.score === 100 &&
      lnOk.merkle_root_sha256 === fixtures.LIGHTNING_COMPLIANT_EXPECTED_ROOT &&
      lnBad.passed === false &&
      lnBad.finding_count === 9 &&
      lnRule3.passed === false &&
      lnRule3.finding_count === 1 &&
      invOk.valid === true &&
      invOk.amount_msat === "25000000" &&
      invOk.warnings.length === 0 &&
      invWeak.valid === true &&
      invWeak.warnings.length === 5 &&
      vec0Tweak === fixtures.BIP341_VEC0_KEY_ONLY_TAPTWEAK;

    emit({
      ok,
      companion_pins_verified: Object.keys(COMPANION_SHA256_PINS).length,
      rules_total: bgEngine.ALL_RULES.length,
      code_vulnerable_findings: vuln.finding_count,
      code_hardened_findings: hard.finding_count,
      comment_trap_findings: trap.finding_count,
      tapscript_compliant_merkle_root: tsOk.merkle_root_sha256,
      tapscript_broken_findings: tsBad.finding_count,
      lightning_compliant_merkle_root: lnOk.merkle_root_sha256,
      lightning_broken_truc_findings: lnBad.finding_count,
      lightning_broken_rule3_findings: lnRule3.finding_count,
      bolt11_valid_amount_msat: invOk.amount_msat,
      bolt11_weak_warnings: invWeak.warnings.length,
      bip341_vec0_taptweak: vec0Tweak
    });
    return ok ? 0 : 1;
  }

  if (opts.auditCode) {
    const abs = path.resolve(opts.auditCode);
    const src = fs.readFileSync(abs, "utf8");
    const report = bgEngine.auditProtocolCode(src, path.basename(abs));
    emit(opts.sarif ? bgEngine.toSarif(report) : report);
    return 0;
  }

  if (opts.verifyTapscript) {
    const raw = JSON.parse(fs.readFileSync(path.resolve(opts.verifyTapscript), "utf8"));
    const target = raw.compliant ? raw.compliant : raw;
    emit(bgEngine.verifyTapscriptAndMiniscript(target));
    return 0;
  }

  if (opts.verifyLightning) {
    const raw = JSON.parse(fs.readFileSync(path.resolve(opts.verifyLightning), "utf8"));
    const target = raw.compliant ? raw.compliant : raw;
    emit(bgEngine.verifyLightningAndTrucPackage(target));
    return 0;
  }

  if (opts.decodeBolt11) {
    emit(bgCrypto.decodeBolt11Invoice(opts.decodeBolt11));
    return 0;
  }

  process.stderr.write("HOLD: no action flag specified\n");
  return 3;
}

main().then((code) => {
  process.exitCode = code;
});
