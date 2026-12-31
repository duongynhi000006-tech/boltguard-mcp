# BoltGuard-MCP v1.0.0

**Offline Bitcoin Tapscript (BIP-342), Miniscript (BIP-379), Lightning BOLT #2/#3/#11, and TRUC v3 (BIP-431) Package-Pinning Security Verifier & Stateless MCP Server.**

Prepared for the **Brink Grant Program** (`https://brink.dev/programs`).

- **Live Stateless MCP & Docs**: `https://boltguard-mcp.pages.dev` (`POST /mcp`, `GET /health`, `GET /.well-known/mcp/server-card.json`)
- **1-Page Technical Proposal PDF**: `https://boltguard-mcp.pages.dev/BoltGuard_MCP_Brink_40k_Proposal.pdf`
- **License**: MIT (`Copyright (c) 2027 Nguyen Quang Huy`)
- **Dependencies**: `0` external runtime dependencies, `0` telemetry, `0` outbound network calls (`100%` pure Web-Standard JS ESM for Cloudflare Pages Workers & Node.js `>=20`, plus a bit-exact pure Python 3.10+ stdlib mirror).

## Core Verification Capabilities (`34` Deterministic Security Rules)

1. **BIP-341/342 Tapscript & BIP-379 Miniscript Verifier (`MS-01..MS-10`)**:
   - Exact FIPS 180-4 **SHA-256** and **BIP-340/341 Tagged Hashes** (`TapLeaf`, canonical lexicographic `TapBranch`, and `TapTweak`) plus `0x00/0x01` domain-separated custody Merkle roots.
   - Detects unbalanced `OP_IF`/`OP_ELSE`/`OP_ENDIF` frames, disabled `OP_CHECKMULTISIG` in Tapscript, `OP_SUCCESSx` anyone-can-spend bypasses, CLTV/CSV height-vs-time timelock unit mixing, witness elements `> 520` bytes, missing `OP_DROP` after timelocks, `BIP-342` sigops validation-weight overflows, HTLC hashlocks missing `OP_SIZE` 32-byte preimage checks, invalid `thresh(k,n)` / duplicate pubkeys, and P2WSH `10,000`-byte / invalid internal x-only pubkey errors.
2. **Lightning `BOLT #2/#3` & `BIP-431` TRUC v3 Package-Pinning Verifier (`LN-01..LN-10`)**:
   - Exact integer/BigInt verifier for `cltv_expiry_delta` inversion/margins, trimmed dust HTLC exposure caps, `to_self_delay >= 144` revocation watchtower windows, `BIP-431` TRUC v3 1P1C topology/vsize limits (`ancestor <= 2`, `descendant <= 2`, `parent <= 10,000 vB`, `child <= 1,000 vB`), `BIP-125` Rule-3 descendant pinning exposure, anchor CPFP fee-bump reserves, `BOLT #2` `483` HTLC standardness limit, reused per-commitment secrets, Bitcoin Core v29 ephemeral dust (`P2A`) sweep compliance, and `1%` channel reserves.
3. **Pure-JS/Python `BOLT #11` Bech32 Invoice Decoder & `14` Static Protocol CI Rules (`BLT-01..BLT-14`)**:
   - GF(32) Bech32 checksum verification, exact BigInt `amount_msat` multiplier decoding (`m`/`u`/`n`/`p`), tagged field extraction (`p`, `s`, `d`, `h`, `n`, `x`, `c`, `9`), and safety warnings.
   - Polyglot string-aware comment stripping (`//`, `/* */`, `#` -> `0` comment false positives) with **OASIS SARIF 2.1.0** report generation for CI pipelines.

## Quick Start

```bash
# Run full JS/Workers/security/HTTP/PDF test suite (17 tests)
npm test

# Run pre-import companion pin check & self-test
npm run self-test

# Run stage custody, Pure-ASCII LF, _headers & Workers purity verification
npm run verify

# Run Python 3.10+ stdlib test suite & cross-engine parity verification
python3 -m unittest discover -s tests -p "test_boltguard_python.py" -v
python3 python/verify_cross_engine_parity.py
```

## Stateless MCP Tools (`POST /mcp`)

| Tool | Description |
| :--- | :--- |
| `boltguard_audit_protocol_code` | Audits Bitcoin/Lightning source against `BLT-01..14` with JSON or OASIS SARIF `2.1.0` output |
| `boltguard_verify_tapscript_miniscript` | Verifies BIP-341/342 Tapscript/Miniscript bundles across `MS-01..10` and derives TapLeaf/TapBranch/TapTweak |
| `boltguard_verify_lightning_truc` | Verifies BOLT #2/#3 commitment & BIP-431 TRUC v3 package safety across `LN-01..10` |
| `boltguard_decode_bolt11` | Verifies GF(32) Bech32 checksum & decodes BOLT #11 Lightning invoices |
| `boltguard_list_rules` | Lists all `34` BoltGuard-MCP rules (`MS-01..10`, `LN-01..10`, `BLT-01..14`) |

## Provenance Notice

All built-in Tapscript, Lightning TRUC v3, BOLT #11, and protocol source fixtures in v1.0.0 are **explicitly labeled synthetic calibration fixtures (`synthetic_calibration_fixture: true`)** for deterministic offline verification -- not live Bitcoin mainnet broadcasts or third-party audits.
