#!/usr/bin/env node
// Deterministic Pure-ASCII (0 bytes > 0x7F) 1-Page Letter PDF Builder for BoltGuard-MCP.
// Programmatic anti-footer-overlap guard (y < 58 throws immediately).

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");
const DEFAULT_PDF_OUT = path.join(STAGE_ROOT, "public", "BoltGuard_MCP_Brink_40k_Proposal.pdf");

function escapePdfText(str) {
  const s = String(str);
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) {
      throw new Error(`Non-ASCII or control byte detected in PDF text: U+${code.toString(16)}`);
    }
  }
  return s.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

function wrapLines(text, maxChars) {
  const words = String(text).trim().split(/\s+/);
  const lines = [];
  let cur = "";
  for (const w of words) {
    if (!cur) {
      cur = w;
    } else if (cur.length + 1 + w.length <= maxChars) {
      cur += " " + w;
    } else {
      lines.push(cur);
      cur = w;
    }
  }
  if (cur) lines.push(cur);
  return lines;
}

export function buildProposalPdfBytes() {
  const cmds = [];
  const PAGE_W = 612;
  const PAGE_H = 792;
  const MARGIN_X = 44;
  const FOOTER_Y = 34;
  const SAFE_MIN_Y = 58;

  // Header Deep Obsidian-Navy Banner
  cmds.push("0.05 0.07 0.11 rg");
  cmds.push(`0 ${PAGE_H - 96} ${PAGE_W} 96 re f`);
  // Accent Bitcoin-Orange Bar
  cmds.push("0.97 0.58 0.10 rg");
  cmds.push(`0 ${PAGE_H - 100} ${PAGE_W} 4 re f`);

  // Header Text
  cmds.push("1 1 1 rg");
  cmds.push(`BT /F2 17 Tf ${MARGIN_X} ${PAGE_H - 38} Td (${escapePdfText("BoltGuard-MCP v1.0.0")}) Tj ET`);
  cmds.push("0.98 0.78 0.42 rg");
  cmds.push(
    `BT /F2 9.4 Tf ${MARGIN_X} ${PAGE_H - 55} Td (${escapePdfText("Offline Bitcoin Tapscript (BIP-342), Miniscript (BIP-379), Lightning BOLT #2/#3/#11 & TRUC v3 Verifier")}) Tj ET`
  );
  cmds.push("0.90 0.92 0.96 rg");
  cmds.push(
    `BT /F1 8.2 Tf ${MARGIN_X} ${PAGE_H - 72} Td (${escapePdfText("Proposal for Brink Grant Program  |  $40,000 USD / 6 Months ($20,000 USD 3-Month Pilot Option)  |  0% Equity")}) Tj ET`
  );
  cmds.push(
    `BT /F1 8.0 Tf ${MARGIN_X} ${PAGE_H - 85} Td (${escapePdfText("Applicant: Nguyen Quang Huy (Vietnam, Independent)  |  MIT License  |  github.com/duongynhi000006-tech/boltguard-mcp")}) Tj ET`
  );

  // Summary Pill Strip
  cmds.push("0.99 0.96 0.91 rg");
  cmds.push(`${MARGIN_X} ${PAGE_H - 134} ${PAGE_W - 2 * MARGIN_X} 24 re f`);
  cmds.push("0.91 0.62 0.22 RG 0.6 w");
  cmds.push(`${MARGIN_X} ${PAGE_H - 134} ${PAGE_W - 2 * MARGIN_X} 24 re S`);
  cmds.push("0.22 0.12 0.02 rg");
  cmds.push(
    `BT /F2 8.0 Tf ${MARGIN_X + 9} ${PAGE_H - 125} Td (${escapePdfText("Live Prototype: https://boltguard-mcp.pages.dev (/health, /mcp)  |  34 Rules (MS-01..10, LN-01..10, BLT-01..14)  |  0 Deps")}) Tj ET`
  );

  let y = PAGE_H - 154;

  const drawSection = (numTitle, paragraphs, bullets = []) => {
    cmds.push("0.64 0.34 0.04 rg");
    cmds.push(`BT /F2 10.2 Tf ${MARGIN_X} ${y} Td (${escapePdfText(numTitle)}) Tj ET`);
    y -= 4;
    cmds.push("0.90 0.78 0.62 RG 0.6 w");
    cmds.push(`${MARGIN_X} ${y} m ${PAGE_W - MARGIN_X} ${y} l S`);
    y -= 12;

    cmds.push("0.12 0.15 0.20 rg");
    for (const p of paragraphs) {
      for (const line of wrapLines(p, 102)) {
        if (y < SAFE_MIN_Y) {
          throw new Error(`PDF vertical overflow at y=${y} (< ${SAFE_MIN_Y}) near: ${line}`);
        }
        cmds.push(`BT /F1 8.5 Tf ${MARGIN_X} ${y} Td (${escapePdfText(line)}) Tj ET`);
        y -= 11.0;
      }
      y -= 2.8;
    }

    for (const b of bullets) {
      const wrapped = wrapLines(b, 98);
      for (let i = 0; i < wrapped.length; i += 1) {
        if (y < SAFE_MIN_Y) {
          throw new Error(`PDF vertical overflow at y=${y} (< ${SAFE_MIN_Y}) near bullet: ${wrapped[i]}`);
        }
        const prefix = i === 0 ? "- " : "  ";
        cmds.push(`BT /F1 8.3 Tf ${MARGIN_X + 6} ${y} Td (${escapePdfText(prefix + wrapped[i])}) Tj ET`);
        y -= 10.6;
      }
      y -= 1.6;
    }
    y -= 5;
  };

  drawSection(
    "1. Problem Statement & Alignment with Brink's Bitcoin & Layer 2 Security Mission",
    [
      "Bitcoin's base-layer script expressiveness (BIP-341/342 Tapscript and BIP-379 Miniscript) and Lightning Layer 2 commitment protocols (BOLT #2/#3/#11, BIP-431 TRUC v3 package relay, and Bitcoin Core v29 ephemeral dust P2A) rely on strict consensus and mempool-policy invariants. General-purpose static linters miss OP_SUCCESSx bypasses, CLTV/CSV timelock-unit mixing, trimmed dust HTLC siphoning, Rule-3 mempool pinning, and TRUC v3 1P1C topology violations.",
      "BoltGuard-MCP provides an MIT-licensed, zero-dependency, offline-first security verifier, GitHub Actions OASIS SARIF 2.1.0 CI engine, and stateless MCP server focused directly on Bitcoin Core and Lightning L2 stability."
    ]
  );

  drawSection(
    "2. Working v1.0.0 Architecture (Already Built & Reproducible Offline)",
    [
      "BoltGuard-MCP ships dual-runtime bit-exact verification (pure Web-Standard ESM Cloudflare Pages Workers + pure Python 3.10+ stdlib mirror, 0 runtime dependencies, 0 telemetry) validated across 34 rules on explicitly labeled synthetic calibration fixtures (not live Bitcoin mainnet broadcasts):"
    ],
    [
      "Tapscript & Miniscript Engine (MS-01..10): Real FIPS 180-4 SHA-256 and BIP-340/341 TapLeaf/TapBranch/TapTweak tagged hashes; catches unbalanced OP_IF, disabled OP_CHECKMULTISIG, OP_SUCCESSx, timelock mixing, >520B pushes, missing OP_DROP, BIP-342 sigops budget overflow, missing OP_SIZE HTLC guard, and thresh/key defects.",
      "Lightning & TRUC v3 Pinning Engine (LN-01..10): Exact integer/BigInt verifier for CLTV expiry inversion, trimmed dust HTLC caps, to_self_delay (<144 blocks), BIP-431 TRUC v3 1P1C topology/vsize limits, BIP-125 Rule-3 pinning, anchor reserves, BOLT #2 483-HTLC cap, commitment secret reuse, v29 ephemeral dust (P2A), and 1% reserves.",
      "BOLT #11 Decoder & Static Protocol CI (BLT-01..14): GF(32) Bech32 invoice decoder plus 14 polyglot comment-stripped (//, /* */, #, 0 FP) rules exporting OASIS SARIF 2.1.0 and 0x00/0x01 Merkle custody receipts."
    ]
  );

  drawSection(
    "3. 6-Month Milestone Roadmap & Budget ($40,000 USD | $20,000 3-Month Pilot Option)",
    [
      "Requested funding: $40,000 USD over 6 months (modular $20,000 / 3-month Phase-1 pilot option; 100% MIT open source, public monthly progress updates, $0 upfront):"
    ],
    [
      "M1 (Months 1-2, $13,000): Full zero-dependency BIP-342 Tapscript & BIP-379 Miniscript AST/descriptor verifier (MS-11..18), Taproot control-block Merkle proof checker, and reusable GitHub Actions OASIS SARIF 2.1.0 workflow.",
      "M2 (Months 3-4, $14,000): Deterministic Bitcoin Core v28/v29 TRUC v3 (BIP-431) & Ephemeral Dust (P2A) regtest package-pinning replay harness plus empirical security audit of 30 public Bitcoin/Lightning repos with benchmark & PRs.",
      "M3 (Months 5-6, $13,000): BOLT #12 Offer and blinded-path static checks, bolt-proof.json deterministic CI custody receipt specification, zero-telemetry npm/PyPI CLI releases, and public developer security documentation."
    ]
  );

  drawSection(
    "4. Quantitative Acceptance Criteria & Sustainability ($0/mo Ops)",
    [],
    [
      "Accuracy & Cross-Engine Rigor: >= 95% recall and < 2% false-positive rate across 30 public Bitcoin/Lightning repos; 0-bit drift between JS and Python across BIP-341/342, BOLT #2/#3/#11, and BIP-431 TRUC v3 test vectors.",
      "Zero-Cost Maintenance: Zero runtime dependencies and stateless Cloudflare Pages hosting keep ongoing ops at $0/mo, sustained via automated CI checks against Bitcoin Core / LDK / LND / CLN releases and 12+ months of maintainer updates."
    ]
  );

  if (y < SAFE_MIN_Y) {
    throw new Error(`Final y=${y} violated safe footer margin (${SAFE_MIN_Y})`);
  }

  // Footer rule + footer text
  cmds.push("0.88 0.78 0.64 RG 0.6 w");
  cmds.push(`${MARGIN_X} ${FOOTER_Y + 14} m ${PAGE_W - MARGIN_X} ${FOOTER_Y + 14} l S`);
  cmds.push("0.35 0.40 0.48 rg");
  cmds.push(
    `BT /F1 7.8 Tf ${MARGIN_X} ${FOOTER_Y} Td (${escapePdfText("BoltGuard-MCP v1.0.0  |  Nguyen Quang Huy (duongynhi000005@gmail.com)  |  https://boltguard-mcp.pages.dev  |  Page 1 of 1")}) Tj ET`
  );

  const stream = cmds.join("\n") + "\n";
  const objects = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    `3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n`,
    "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n",
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n",
    `6 0 obj\n<< /Length ${stream.length} >>\nstream\n${stream}endstream\nendobj\n`
  ];

  let pdf = "%PDF-1.4\n%BoltGuard-MCP-Pure-ASCII\n";
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(pdf.length);
    pdf += obj;
  }
  const xrefPos = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let i = 1; i < offsets.length; i += 1) {
    pdf += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;

  const bytes = new TextEncoder().encode(pdf);
  for (let i = 0; i < bytes.length; i += 1) {
    if (bytes[i] > 0x7f) {
      throw new Error(`Non-ASCII byte 0x${bytes[i].toString(16)} at offset ${i}`);
    }
  }
  return bytes;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const outIdx = process.argv.indexOf("--out");
  const outPath = outIdx !== -1 && process.argv[outIdx + 1] ? path.resolve(process.argv[outIdx + 1]) : DEFAULT_PDF_OUT;
  const pdfBytes = buildProposalPdfBytes();
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, pdfBytes);
  process.stdout.write(JSON.stringify({ ok: true, path: outPath, bytes: pdfBytes.length }) + "\n");
}
