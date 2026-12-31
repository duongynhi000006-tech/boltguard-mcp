// Cloudflare Pages Function - POST /mcp (JSON-RPC 2.0 Stateless MCP Server)
// Pure Web-Standard Workers ESM (zero Node runtime globals or built-in imports).

import { decodeBolt11Invoice, utf8ByteLength } from "../lib/boltguard_crypto.mjs";
import {
  verifyTapscriptAndMiniscript,
  verifyLightningAndTrucPackage,
  auditProtocolCode,
  toSarif,
  MS_RULES,
  LN_RULES,
  BLT_RULES,
  ALL_RULES
} from "../lib/boltguard_engine.mjs";

const MAX_BODY_BYTES = 65536;

const HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff"
};

export const MCP_TOOLS = [
  {
    name: "boltguard_audit_protocol_code",
    description: "Static security audit of Bitcoin/Lightning protocol and node source code across 14 rules (BLT-01..14) with polyglot comment stripping and optional OASIS SARIF 2.1.0 output.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "Protocol/node source code (max 64 KiB)" },
        filename: { type: "string" },
        format: { type: "string", enum: ["json", "sarif"] }
      },
      required: ["source"]
    }
  },
  {
    name: "boltguard_verify_tapscript_miniscript",
    description: "Verify BIP-341/342 Tapscript leaves, TapLeaf/TapBranch/TapTweak tagged hashes, BIP-379 Miniscript timelock & threshold bounds, OP_SUCCESSx bypasses, 520-byte push caps, sigops budgets, and 0x00/0x01 custody Merkle root (MS-01..10).",
    inputSchema: {
      type: "object",
      properties: {
        bundle_id: { type: "string" },
        internal_pubkey_hex: { type: "string" },
        script_context: { type: "string", enum: ["tapscript", "p2wsh"] },
        tap_leaves: { type: "array" },
        cltv_timelocks: { type: "array" },
        csv_timelocks: { type: "array" },
        miniscript_policy: { type: "string" },
        policy_subexpressions: { type: "integer" },
        policy_pubkeys: { type: "array" },
        expected_merkle_root: { type: "string" }
      },
      required: ["tap_leaves"]
    }
  },
  {
    name: "boltguard_verify_lightning_truc",
    description: "Verify BOLT #2/#3 channel commitments, HTLC CLTV margins, dust exposure caps, 483 HTLC standardness limit, revocation secret uniqueness, BIP-431 TRUC v3 1P1C topology, Rule-3 pinning safety, and Bitcoin Core v29 ephemeral dust policy (LN-01..10).",
    inputSchema: {
      type: "object",
      properties: {
        channel_id: { type: "string" },
        tx_version: { type: "integer" },
        channel_capacity_sat: { type: "integer" },
        dust_limit_sat: { type: "integer" },
        channel_reserve_sat: { type: "integer" },
        to_self_delay: { type: "integer" },
        max_accepted_htlcs: { type: "integer" },
        min_cltv_expiry_delta: { type: "integer" },
        anchor_outputs: { type: "boolean" },
        anchor_outputs_csv1: { type: "boolean" },
        anchor_reserve_sat: { type: "integer" },
        package_feerate_sat_vb: { type: "number" },
        htlcs: { type: "array" },
        truc_package: { type: "object" },
        commitment_history: { type: "array" },
        expected_merkle_root: { type: "string" }
      },
      required: ["channel_capacity_sat"]
    }
  },
  {
    name: "boltguard_decode_bolt11",
    description: "Verify GF(32) Bech32 checksum and decode BOLT #11 Lightning invoices (network, exact BigInt amount_msat, timestamp, expiry, min_final_cltv_expiry_delta, payment_hash, payment_secret, description, and safety warnings).",
    inputSchema: {
      type: "object",
      properties: {
        invoice: { type: "string", description: "BOLT #11 Lightning invoice string" }
      },
      required: ["invoice"]
    }
  },
  {
    name: "boltguard_list_rules",
    description: "List all 34 BoltGuard-MCP security rules across Tapscript/Miniscript (MS-01..10), Lightning/TRUC v3 (LN-01..10), and static protocol code analysis (BLT-01..14).",
    inputSchema: {
      type: "object",
      properties: {}
    }
  }
];

function jsonRpcOk(id, result) {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: id ?? null, result }), {
    status: 200,
    headers: HEADERS
  });
}

function jsonRpcErr(id, code, message, httpStatus = 200) {
  return new Response(
    JSON.stringify({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }),
    { status: httpStatus, headers: HEADERS }
  );
}

function executeTool(name, args) {
  const a = args && typeof args === "object" ? args : {};
  if (name === "boltguard_audit_protocol_code") {
    const report = auditProtocolCode(a.source ?? "", a.filename || "node.rs");
    return a.format === "sarif" ? toSarif(report) : report;
  }
  if (name === "boltguard_verify_tapscript_miniscript") {
    return verifyTapscriptAndMiniscript(a);
  }
  if (name === "boltguard_verify_lightning_truc") {
    return verifyLightningAndTrucPackage(a);
  }
  if (name === "boltguard_decode_bolt11") {
    return decodeBolt11Invoice(a.invoice ?? "");
  }
  if (name === "boltguard_list_rules") {
    return {
      total: ALL_RULES.length,
      tapscript_miniscript_rules: MS_RULES,
      lightning_truc_rules: LN_RULES,
      protocol_static_rules: BLT_RULES.map(({ id, severity, title, remediation }) => ({
        id,
        severity,
        title,
        remediation
      }))
    };
  }
  return null;
}

export async function onRequest(context) {
  const request = context?.request;
  if (!request || request.method !== "POST") {
    return new Response(
      JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Method Not Allowed; use POST" } }),
      { status: 405, headers: { ...HEADERS, allow: "POST" } }
    );
  }

  const contentLength = Number(request.headers?.get?.("content-length") || 0);
  if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
    return jsonRpcErr(null, -32600, "Payload Too Large (max 64 KiB)", 413);
  }

  let rawText = "";
  try {
    rawText = await request.text();
  } catch (_err) {
    return jsonRpcErr(null, -32700, "Failed to read request body", 400);
  }

  if (utf8ByteLength(rawText) > MAX_BODY_BYTES) {
    return jsonRpcErr(null, -32600, "Payload Too Large (max 64 KiB)", 413);
  }

  let msg;
  try {
    msg = JSON.parse(rawText);
  } catch (_err) {
    return jsonRpcErr(null, -32700, "Parse error: invalid JSON", 400);
  }

  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return jsonRpcErr(msg?.id ?? null, -32600, "Invalid JSON-RPC 2.0 request", 400);
  }

  if (msg.method === "initialize") {
    return jsonRpcOk(msg.id, {
      protocolVersion: "2024-11-05",
      serverInfo: { name: "boltguard-mcp", version: "1.0.0" },
      capabilities: { tools: {} }
    });
  }

  if (msg.method === "notifications/initialized") {
    return jsonRpcOk(msg.id, { acknowledged: true });
  }

  if (msg.method === "tools/list") {
    return jsonRpcOk(msg.id, { tools: MCP_TOOLS });
  }

  if (msg.method === "tools/call") {
    const toolName = msg.params?.name;
    const toolArgs = msg.params?.arguments;
    const output = executeTool(toolName, toolArgs);
    if (output === null) {
      return jsonRpcErr(msg.id, -32601, `Unknown tool: ${String(toolName)}`, 200);
    }
    return jsonRpcOk(msg.id, {
      content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
      structuredContent: output,
      isError: false
    });
  }

  return jsonRpcErr(msg.id, -32601, `Method not found: ${msg.method}`, 200);
}
