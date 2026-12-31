// Cloudflare Pages Function - GET /health
// Pure Web-Standard Workers ESM (zero Node runtime globals or built-in imports).

import { ALL_RULES, MS_RULES, LN_RULES, BLT_RULES } from "../lib/boltguard_engine.mjs";

const HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff"
};

export async function onRequest(context) {
  const method = context?.request?.method || "GET";
  if (method !== "GET") {
    return new Response(
      JSON.stringify({ ok: false, error: "Method Not Allowed; use GET" }),
      { status: 405, headers: { ...HEADERS, allow: "GET" } }
    );
  }
  return new Response(
    JSON.stringify(
      {
        ok: true,
        service: "boltguard-mcp",
        version: "1.0.0",
        license: "MIT",
        ecosystem: "Bitcoin Core / Tapscript (BIP-342) / Miniscript (BIP-379) / Lightning (BOLT #2/#3/#11) / TRUC v3 (BIP-431)",
        stateless: true,
        telemetry: false,
        tools_count: 5,
        rules: {
          total: ALL_RULES.length,
          tapscript_miniscript: MS_RULES.length,
          lightning_truc: LN_RULES.length,
          protocol_static: BLT_RULES.length
        }
      },
      null,
      2
    ),
    { status: 200, headers: HEADERS }
  );
}
