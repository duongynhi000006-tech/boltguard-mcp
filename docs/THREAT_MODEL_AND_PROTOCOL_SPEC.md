# BoltGuard-MCP v1.0.0 Threat Model & Protocol Specification

## 1. Mission & Threat Landscape

Bitcoin's base-layer script expressiveness (`BIP-341/342` Tapscript and `BIP-379` Miniscript) and Layer 2 channel protocols (`BOLT #2/#3/#11`, `BIP-431` TRUC v3 package relay, Bitcoin Core v29 ephemeral dust `P2A`) expose developers to subtle consensus, policy, and mempool-pinning hazards that generic code linters do not understand:

1. **Tapscript & Miniscript Consensus/Funds-Loss Hazards (`MS-01..MS-10`)**:
   - Disabled legacy `OP_CHECKMULTISIG` inside Tapscript (`leaf_version = 0xc0`), accidental `OP_SUCCESSx` opcodes creating anyone-can-spend outputs, unbalanced `OP_IF/OP_ELSE/OP_ENDIF` frames, CLTV/CSV timelock unit mixing (block height vs UNIX time) locking UTXOs forever, missing `OP_DROP` breaking `CLEANSTACK`, witness pushes over `520` bytes, `BIP-342` validation weight sigops overflows (`sigops * 50 > witness_bytes + 50`), and HTLC hashlocks omitting `OP_SIZE <32> OP_EQUALVERIFY`.
2. **Lightning Commitment & Mempool-Pinning Hazards (`LN-01..LN-10`)**:
   - `cltv_expiry_delta` inversion or tight forwarding margins (`< 40` blocks), trimmed dust HTLC exposure enabling miner-fee siphoning, short `to_self_delay` (`< 144` blocks) undermining watchtowers, `BIP-431` TRUC v3 topology/vsize violations (`ancestor > 2`, `descendant > 2`, `parent > 10,000 vB`, `child > 1,000 vB`), `BIP-125` Rule-3 descendant pinning on unconfirmed third-party spendable outputs without `1-CSV` anchors, under-funded CPFP anchor reserves (`< 25,000` sat), `BOLT #2` `max_accepted_htlcs > 483` weight overflow, per-commitment secret reuse, Bitcoin Core v29 ephemeral dust (`P2A`) leaks, and sub-1% channel reserves.
3. **BOLT #11 Invoice & Protocol Implementation Hazards (`BLT-01..BLT-14`)**:
   - Unsafe `SIGHASH_NONE`/`SIGHASH_SINGLE`, non-constant-time secret comparisons, low `min_final_cltv_expiry_delta` (`< 18`), floating-point BTC arithmetic, non-CSPRNG nonces/preimages, wildcard/unauthenticated RPC binds, final `nSequence = 0xffffffff` blocking RBF, unchecked `0-conf` funding, plaintext secret logging, missing low-S normalization, and consensus verification bypass flags.

## 2. Cryptographic & Custody Design

- **FIPS 180-4 SHA-256 & BIP-340/341 Tagged Hashes**: `TapLeaf`, `TapBranch` (canonical lexicographic sort of 32-byte child digests), and `TapTweak` implemented identically in pure Web-Standard JS ESM and pure Python 3.10+ stdlib (`0` third-party runtime dependencies).
- **GF(32) Bech32 `BOLT #11` Decoder**: Validates strict case uniformity, exact GF(32) polymod checksum (`=== 1`), exact integer/BigInt `amount_msat` multipliers (`m`, `u`, `n`, `p`), 35-bit timestamp, tagged fields (`p`, `s`, `d`, `h`, `n`, `x`, `c`, `9`), and signature recovery ID (`0..3`).
- **0x00/0x01 Domain-Separated Custody Merkle Root**: Every verification run emits a deterministic `merkle_root_sha256` across canonical leaf (`0x00`) and internal (`0x01`) nodes for reproducible CI attestations.

## 3. Security & Supply-Chain Boundaries

- **Zero External Runtime Dependencies & Zero Telemetry**: Workers edge modules (`functions/*`, `lib/boltguard_{crypto,engine,fixtures}.mjs`) contain zero Node runtime globals (`Buffer`) or `node:` imports.
- **Pre-Import Hardcoded Companion SHA-256 Pins**: `bin/boltguard_cli.mjs` verifies all companion library hashes using `O_NOFOLLOW` and POSIX non-world-writable checks before importing any companion module.
- **Fail-Closed CLI & Upfront Output Path Firewall**: Rejects unknown/secret flags (`rc=2`), paid-GPU provider environment variables (`rc=2`), and unsafe `--out-json` paths (`/etc`, `/usr`, `.csv`, drive roots, symlinks, writes into stage) BEFORE executing `--version`.
- **Honest Fixture Provenance**: All built-in v1.0.0 test bundles are explicitly flagged `synthetic_calibration_fixture: true` until M2 Bitcoin Core regtest validation.
