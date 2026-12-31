// Pure Web-Standard Bitcoin & Lightning Cryptographic Primitives for BoltGuard-MCP v1.0.0.
// Compatible with Cloudflare Pages Workers and standard ESM runtimes (zero third-party deps).

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: false });

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

export function utf8Bytes(str) {
  return TEXT_ENCODER.encode(String(str ?? ""));
}

export function utf8ByteLength(str) {
  return TEXT_ENCODER.encode(String(str ?? "")).length;
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hexStr) {
  const s = String(hexStr ?? "").trim().toLowerCase();
  if (s.length % 2 !== 0 || !/^[0-9a-f]*$/.test(s)) {
    throw new Error("INVALID_HEX_STRING");
  }
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

export function sha256Bytes(data) {
  const msg = data instanceof Uint8Array ? data : utf8Bytes(data);
  const bitLenHi = Math.floor((msg.length * 8) / 0x100000000);
  const bitLenLo = (msg.length * 8) >>> 0;
  const paddedLen = (((msg.length + 9 + 63) >> 6) << 6);
  const padded = new Uint8Array(paddedLen);
  padded.set(msg, 0);
  padded[msg.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(paddedLen - 8, bitLenHi, false);
  dv.setUint32(paddedLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = dv.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outDv = new DataView(out.buffer);
  outDv.setUint32(0, h0, false);
  outDv.setUint32(4, h1, false);
  outDv.setUint32(8, h2, false);
  outDv.setUint32(12, h3, false);
  outDv.setUint32(16, h4, false);
  outDv.setUint32(20, h5, false);
  outDv.setUint32(24, h6, false);
  outDv.setUint32(28, h7, false);
  return out;
}

export function sha256Hex(data) {
  return bytesToHex(sha256Bytes(data));
}

export function taggedHashBytes(tag, msgBytes) {
  const tagHash = sha256Bytes(utf8Bytes(tag));
  const payload = msgBytes instanceof Uint8Array ? msgBytes : utf8Bytes(msgBytes);
  return sha256Bytes(concatBytes(tagHash, tagHash, payload));
}

export function taggedHashHex(tag, msgBytes) {
  return bytesToHex(taggedHashBytes(tag, msgBytes));
}

export function encodeCompactSize(n) {
  if (!Number.isInteger(n) || n < 0) {
    throw new Error("INVALID_COMPACT_SIZE");
  }
  if (n < 0xfd) {
    return new Uint8Array([n]);
  }
  if (n <= 0xffff) {
    return new Uint8Array([0xfd, n & 0xff, (n >>> 8) & 0xff]);
  }
  if (n <= 0xffffffff) {
    return new Uint8Array([0xfe, n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]);
  }
  throw new Error("COMPACT_SIZE_EXCEEDS_UINT32");
}

export function computeTapLeafHashHex(scriptBytes, leafVersion = 0xc0) {
  const sBytes = scriptBytes instanceof Uint8Array ? scriptBytes : hexToBytes(scriptBytes);
  const ver = new Uint8Array([leafVersion & 0xfe]);
  const size = encodeCompactSize(sBytes.length);
  return taggedHashHex("TapLeaf", concatBytes(ver, size, sBytes));
}

export function computeTapBranchHashHex(hashAHex, hashBHex) {
  const a = hexToBytes(hashAHex);
  const b = hexToBytes(hashBHex);
  if (a.length !== 32 || b.length !== 32) {
    throw new Error("TAPBRANCH_REQUIRES_32_BYTE_HASHES");
  }
  let cmp = 0;
  for (let i = 0; i < 32; i += 1) {
    if (a[i] !== b[i]) {
      cmp = a[i] < b[i] ? -1 : 1;
      break;
    }
  }
  const combined = cmp <= 0 ? concatBytes(a, b) : concatBytes(b, a);
  return taggedHashHex("TapBranch", combined);
}

export function computeTapTweakHashHex(internalKeyHex, merkleRootHex = null) {
  const key = hexToBytes(internalKeyHex);
  if (key.length !== 32) {
    throw new Error("TAPTWEAK_REQUIRES_32_BYTE_XONLY_KEY");
  }
  if (merkleRootHex === null || merkleRootHex === undefined || merkleRootHex === "") {
    return taggedHashHex("TapTweak", key);
  }
  const root = hexToBytes(merkleRootHex);
  if (root.length !== 32) {
    throw new Error("TAPTWEAK_REQUIRES_32_BYTE_MERKLE_ROOT");
  }
  return taggedHashHex("TapTweak", concatBytes(key, root));
}

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  }
  const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

export function computeCustodyMerkleRootHex(items) {
  if (!Array.isArray(items) || items.length === 0) {
    return sha256Hex(new Uint8Array([0x00]));
  }
  let level = items.map((item) => {
    const raw = typeof item === "string" ? utf8Bytes(item) : utf8Bytes(canonicalJson(item));
    return sha256Bytes(concatBytes(new Uint8Array([0x00]), raw));
  });
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i];
      next.push(sha256Bytes(concatBytes(new Uint8Array([0x01]), left, right)));
    }
    level = next;
  }
  return bytesToHex(level[0]);
}

function bech32Polymod(values) {
  let chk = 1;
  for (let i = 0; i < values.length; i += 1) {
    const top = chk >>> 25;
    chk = (((chk & 0x1ffffff) << 5) ^ values[i]) >>> 0;
    for (let j = 0; j < 5; j += 1) {
      if ((top >>> j) & 1) {
        chk = (chk ^ BECH32_GEN[j]) >>> 0;
      }
    }
  }
  return chk >>> 0;
}

function bech32HrpExpand(hrp) {
  const ret = [];
  for (let i = 0; i < hrp.length; i += 1) ret.push(hrp.charCodeAt(i) >>> 5);
  ret.push(0);
  for (let i = 0; i < hrp.length; i += 1) ret.push(hrp.charCodeAt(i) & 31);
  return ret;
}

export function bech32CreateChecksum(hrp, data5) {
  const values = bech32HrpExpand(hrp).concat(data5, [0, 0, 0, 0, 0, 0]);
  const polymod = (bech32Polymod(values) ^ 1) >>> 0;
  const ret = [];
  for (let i = 0; i < 6; i += 1) {
    ret.push((polymod >>> (5 * (5 - i))) & 31);
  }
  return ret;
}

export function encodeBech32NoLimit(hrp, data5) {
  const lowerHrp = String(hrp).toLowerCase();
  const checksum = bech32CreateChecksum(lowerHrp, data5);
  let out = lowerHrp + "1";
  for (const v of data5) out += BECH32_CHARSET[v];
  for (const v of checksum) out += BECH32_CHARSET[v];
  return out;
}

export function convertBits5To8(data5, pad = false) {
  let acc = 0;
  let bits = 0;
  const out = [];
  for (let i = 0; i < data5.length; i += 1) {
    const val = data5[i];
    if (val < 0 || val > 31) return null;
    acc = (acc << 5) | val;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      out.push((acc >>> bits) & 0xff);
    }
  }
  if (pad && bits > 0) {
    out.push((acc << (8 - bits)) & 0xff);
  }
  return new Uint8Array(out);
}

export function convertBits8To5(bytes) {
  let acc = 0;
  let bits = 0;
  const out = [];
  for (let i = 0; i < bytes.length; i += 1) {
    acc = (acc << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.push((acc >>> bits) & 31);
    }
  }
  if (bits > 0) {
    out.push((acc << (5 - bits)) & 31);
  }
  return out;
}

function wordsToBigInt(words) {
  let acc = 0n;
  for (let i = 0; i < words.length; i += 1) {
    acc = (acc << 5n) | BigInt(words[i]);
  }
  return acc;
}

function parseBolt11AmountMsat(amountStr) {
  if (!amountStr) return { amount_msat: null, valid: true };
  const m = /^(\d+)([munp])?$/.exec(amountStr);
  if (!m) return { amount_msat: null, valid: false };
  const base = BigInt(m[1]);
  if (base <= 0n) return { amount_msat: null, valid: false };
  const mult = m[2] || "";
  if (mult === "") return { amount_msat: (base * 100000000000n).toString(), valid: true };
  if (mult === "m") return { amount_msat: (base * 100000000n).toString(), valid: true };
  if (mult === "u") return { amount_msat: (base * 100000n).toString(), valid: true };
  if (mult === "n") return { amount_msat: (base * 100n).toString(), valid: true };
  if (mult === "p") {
    if (base % 10n !== 0n) return { amount_msat: null, valid: false };
    return { amount_msat: (base / 10n).toString(), valid: true };
  }
  return { amount_msat: null, valid: false };
}

export function decodeBolt11Invoice(invoiceStr) {
  const raw = String(invoiceStr ?? "").trim();
  const warnings = [];
  if (!raw) {
    return { valid: false, error: "EMPTY_INVOICE", warnings };
  }
  const hasLower = /[a-z]/.test(raw);
  const hasUpper = /[A-Z]/.test(raw);
  if (hasLower && hasUpper) {
    return { valid: false, error: "MIXED_CASE_BECH32", warnings };
  }
  const lower = raw.toLowerCase();
  const sepIdx = lower.lastIndexOf("1");
  if (sepIdx < 4 || sepIdx + 7 > lower.length) {
    return { valid: false, error: "INVALID_BECH32_SEPARATOR", warnings };
  }
  const hrp = lower.slice(0, sepIdx);
  const dataPart = lower.slice(sepIdx + 1);
  const data5 = [];
  for (let i = 0; i < dataPart.length; i += 1) {
    const idx = BECH32_CHARSET.indexOf(dataPart[i]);
    if (idx === -1) {
      return { valid: false, error: "INVALID_BECH32_CHARACTER", warnings };
    }
    data5.push(idx);
  }
  if (bech32Polymod(bech32HrpExpand(hrp).concat(data5)) !== 1) {
    return { valid: false, error: "BECH32_CHECKSUM_MISMATCH", warnings };
  }

  let network = null;
  let amountPart = "";
  const prefixes = [
    ["lnbcrt", "regtest"],
    ["lntbs", "signet"],
    ["lnbc", "mainnet"],
    ["lntb", "testnet"]
  ];
  for (const [pref, netName] of prefixes) {
    if (hrp.startsWith(pref)) {
      network = netName;
      amountPart = hrp.slice(pref.length);
      break;
    }
  }
  if (!network) {
    return { valid: false, error: "UNSUPPORTED_BOLT11_PREFIX", warnings };
  }

  const parsedAmount = parseBolt11AmountMsat(amountPart);
  if (!parsedAmount.valid) {
    return { valid: false, error: "INVALID_BOLT11_AMOUNT", warnings };
  }
  if (parsedAmount.amount_msat === null) {
    warnings.push("ZERO_AMOUNT_INVOICE");
  }

  const payload5 = data5.slice(0, data5.length - 6);
  if (payload5.length < 7 + 104) {
    return { valid: false, error: "TRUNCATED_BOLT11_PAYLOAD", warnings };
  }
  const timestamp = Number(wordsToBigInt(payload5.slice(0, 7)));
  const sigWords = payload5.slice(payload5.length - 104);
  const tagWords = payload5.slice(7, payload5.length - 104);
  const sigBytes = convertBits5To8(sigWords.slice(0, 103), false);
  const recoveryId = sigWords[103];
  if (recoveryId < 0 || recoveryId > 3) {
    return { valid: false, error: "INVALID_SIGNATURE_RECOVERY_ID", warnings };
  }

  let paymentHash = null;
  let paymentSecret = null;
  let description = null;
  let descriptionHash = null;
  let payeePubkey = null;
  let expirySec = 3600;
  let minFinalCltvExpiry = 18;
  let hasExplicitExpiry = false;
  let hasExplicitMinCltv = false;
  let featureBitsHex = null;
  const tagCodes = [];

  let pos = 0;
  while (pos < tagWords.length) {
    if (pos + 3 > tagWords.length) {
      return { valid: false, error: "TRUNCATED_TAGGED_FIELD_HEADER", warnings };
    }
    const tagType = BECH32_CHARSET[tagWords[pos]];
    const dataLen = (tagWords[pos + 1] << 5) | tagWords[pos + 2];
    pos += 3;
    if (pos + dataLen > tagWords.length) {
      return { valid: false, error: "TRUNCATED_TAGGED_FIELD_BODY", warnings };
    }
    const body = tagWords.slice(pos, pos + dataLen);
    pos += dataLen;
    tagCodes.push(tagType);

    if (tagType === "p" && dataLen === 52) {
      paymentHash = bytesToHex(convertBits5To8(body, false).slice(0, 32));
    } else if (tagType === "s" && dataLen === 52) {
      paymentSecret = bytesToHex(convertBits5To8(body, false).slice(0, 32));
    } else if (tagType === "d") {
      description = TEXT_DECODER.decode(convertBits5To8(body, false));
    } else if (tagType === "h" && dataLen === 52) {
      descriptionHash = bytesToHex(convertBits5To8(body, false).slice(0, 32));
    } else if (tagType === "n" && dataLen === 53) {
      payeePubkey = bytesToHex(convertBits5To8(body, false).slice(0, 33));
    } else if (tagType === "x") {
      expirySec = Number(wordsToBigInt(body));
      hasExplicitExpiry = true;
    } else if (tagType === "c") {
      minFinalCltvExpiry = Number(wordsToBigInt(body));
      hasExplicitMinCltv = true;
    } else if (tagType === "9") {
      featureBitsHex = bytesToHex(convertBits5To8(body, true));
    }
  }

  if (!paymentHash) {
    return { valid: false, error: "MISSING_PAYMENT_HASH_TAG_P", warnings };
  }
  if (description === null && descriptionHash === null) {
    warnings.push("MISSING_DESCRIPTION_OR_HASH");
  }
  if (!paymentSecret) {
    warnings.push("MISSING_PAYMENT_SECRET_TAG_S");
  }
  if (minFinalCltvExpiry < 18) {
    warnings.push("UNSAFE_MIN_FINAL_CLTV_EXPIRY_LT_18");
  }
  if (expirySec <= 0) {
    warnings.push("NON_POSITIVE_EXPIRY_SECONDS");
  }

  return {
    valid: true,
    error: null,
    network,
    hrp,
    amount_msat: parsedAmount.amount_msat,
    timestamp,
    expiry_sec: expirySec,
    has_explicit_expiry: hasExplicitExpiry,
    min_final_cltv_expiry_delta: minFinalCltvExpiry,
    has_explicit_min_cltv: hasExplicitMinCltv,
    payment_hash: paymentHash,
    payment_secret: paymentSecret,
    description,
    description_hash: descriptionHash,
    payee_pubkey: payeePubkey,
    feature_bits_hex: featureBitsHex,
    signature_hex: bytesToHex(sigBytes.slice(0, 64)),
    recovery_id: recoveryId,
    tag_codes: tagCodes,
    warnings
  };
}
