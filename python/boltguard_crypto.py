"""Pure Python 3.10+ stdlib cryptographic primitives mirroring lib/boltguard_crypto.mjs."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Sequence

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def utf8_bytes(text: Any) -> bytes:
    if text is None:
        return b""
    return str(text).encode("utf-8")


def utf8_byte_length(text: Any) -> int:
    return len(utf8_bytes(text))


def bytes_to_hex(data: bytes) -> str:
    return data.hex()


def hex_to_bytes(hex_str: Any) -> bytes:
    s = str("" if hex_str is None else hex_str).strip().lower()
    if len(s) % 2 != 0 or not re.fullmatch(r"[0-9a-f]*", s):
        raise ValueError("INVALID_HEX_STRING")
    return bytes.fromhex(s)


def sha256_bytes(data: bytes | str) -> bytes:
    raw = data if isinstance(data, (bytes, bytearray)) else utf8_bytes(data)
    return hashlib.sha256(raw).digest()


def sha256_hex(data: bytes | str) -> str:
    return sha256_bytes(data).hex()


def tagged_hash_bytes(tag: str, msg_bytes: bytes | str) -> bytes:
    tag_hash = sha256_bytes(utf8_bytes(tag))
    payload = msg_bytes if isinstance(msg_bytes, (bytes, bytearray)) else utf8_bytes(msg_bytes)
    return sha256_bytes(tag_hash + tag_hash + bytes(payload))


def tagged_hash_hex(tag: str, msg_bytes: bytes | str) -> str:
    return tagged_hash_bytes(tag, msg_bytes).hex()


def encode_compact_size(n: int) -> bytes:
    if isinstance(n, bool) or not isinstance(n, int) or n < 0:
        raise ValueError("INVALID_COMPACT_SIZE")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return bytes([0xFD, n & 0xFF, (n >> 8) & 0xFF])
    if n <= 0xFFFFFFFF:
        return bytes([0xFE, n & 0xFF, (n >> 8) & 0xFF, (n >> 16) & 0xFF, (n >> 24) & 0xFF])
    raise ValueError("COMPACT_SIZE_EXCEEDS_UINT32")


def compute_tapleaf_hash_hex(script_bytes: bytes | str, leaf_version: int = 0xC0) -> str:
    s_bytes = bytes(script_bytes) if isinstance(script_bytes, (bytes, bytearray)) else hex_to_bytes(script_bytes)
    ver = bytes([leaf_version & 0xFE])
    size = encode_compact_size(len(s_bytes))
    return tagged_hash_hex("TapLeaf", ver + size + s_bytes)


def compute_tapbranch_hash_hex(hash_a_hex: str, hash_b_hex: str) -> str:
    a = hex_to_bytes(hash_a_hex)
    b = hex_to_bytes(hash_b_hex)
    if len(a) != 32 or len(b) != 32:
        raise ValueError("TAPBRANCH_REQUIRES_32_BYTE_HASHES")
    combined = (a + b) if a <= b else (b + a)
    return tagged_hash_hex("TapBranch", combined)


def compute_taptweak_hash_hex(internal_key_hex: str, merkle_root_hex: Optional[str] = None) -> str:
    key = hex_to_bytes(internal_key_hex)
    if len(key) != 32:
        raise ValueError("TAPTWEAK_REQUIRES_32_BYTE_XONLY_KEY")
    if merkle_root_hex is None or merkle_root_hex == "":
        return tagged_hash_hex("TapTweak", key)
    root = hex_to_bytes(merkle_root_hex)
    if len(root) != 32:
        raise ValueError("TAPTWEAK_REQUIRES_32_BYTE_MERKLE_ROOT")
    return tagged_hash_hex("TapTweak", key + root)


def canonical_json(value: Any) -> str:
    if value is None or not isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    if isinstance(value, list):
        return "[" + ",".join(canonical_json(v) for v in value) + "]"
    keys = sorted(value.keys())
    return "{" + ",".join(
        json.dumps(k, ensure_ascii=True) + ":" + canonical_json(value[k]) for k in keys
    ) + "}"


def compute_custody_merkle_root_hex(items: Sequence[Any]) -> str:
    if not isinstance(items, (list, tuple)) or len(items) == 0:
        return sha256_hex(b"\x00")
    level: List[bytes] = []
    for item in items:
        raw = utf8_bytes(item) if isinstance(item, str) else utf8_bytes(canonical_json(item))
        level.append(sha256_bytes(b"\x00" + raw))
    while len(level) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else level[i]
            nxt.append(sha256_bytes(b"\x01" + left + right))
        level = nxt
    return level[0].hex()


def _bech32_polymod(values: Sequence[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for j in range(5):
            if (top >> j) & 1:
                chk ^= BECH32_GEN[j]
    return chk & 0xFFFFFFFF


def _bech32_hrp_expand(hrp: str) -> List[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def bech32_create_checksum(hrp: str, data5: Sequence[int]) -> List[int]:
    values = _bech32_hrp_expand(hrp) + list(data5) + [0, 0, 0, 0, 0, 0]
    polymod = _bech32_polymod(values) ^ 1
    return [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]


def encode_bech32_no_limit(hrp: str, data5: Sequence[int]) -> str:
    lower_hrp = str(hrp).lower()
    checksum = bech32_create_checksum(lower_hrp, data5)
    return lower_hrp + "1" + "".join(BECH32_CHARSET[v] for v in list(data5) + checksum)


def convert_bits_5_to_8(data5: Sequence[int], pad: bool = False) -> Optional[bytes]:
    acc = 0
    bits = 0
    out: List[int] = []
    for val in data5:
        if val < 0 or val > 31:
            return None
        acc = (acc << 5) | val
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if pad and bits > 0:
        out.append((acc << (8 - bits)) & 0xFF)
    return bytes(out)


def convert_bits_8_to_5(data: bytes) -> List[int]:
    acc = 0
    bits = 0
    out: List[int] = []
    for b in data:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append((acc >> bits) & 31)
    if bits > 0:
        out.append((acc << (5 - bits)) & 31)
    return out


def _words_to_int(words: Sequence[int]) -> int:
    acc = 0
    for w in words:
        acc = (acc << 5) | w
    return acc


def _parse_bolt11_amount_msat(amount_str: str) -> Dict[str, Any]:
    if not amount_str:
        return {"amount_msat": None, "valid": True}
    m = re.fullmatch(r"(\d+)([munp])?", amount_str)
    if not m:
        return {"amount_msat": None, "valid": False}
    base = int(m.group(1))
    if base <= 0:
        return {"amount_msat": None, "valid": False}
    mult = m.group(2) or ""
    if mult == "":
        return {"amount_msat": str(base * 100000000000), "valid": True}
    if mult == "m":
        return {"amount_msat": str(base * 100000000), "valid": True}
    if mult == "u":
        return {"amount_msat": str(base * 100000), "valid": True}
    if mult == "n":
        return {"amount_msat": str(base * 100), "valid": True}
    if mult == "p":
        if base % 10 != 0:
            return {"amount_msat": None, "valid": False}
        return {"amount_msat": str(base // 10), "valid": True}
    return {"amount_msat": None, "valid": False}


def decode_bolt11_invoice(invoice_str: Any) -> Dict[str, Any]:
    raw = str("" if invoice_str is None else invoice_str).strip()
    warnings: List[str] = []
    if not raw:
        return {"valid": False, "error": "EMPTY_INVOICE", "warnings": warnings}
    has_lower = any("a" <= ch <= "z" for ch in raw)
    has_upper = any("A" <= ch <= "Z" for ch in raw)
    if has_lower and has_upper:
        return {"valid": False, "error": "MIXED_CASE_BECH32", "warnings": warnings}
    lower = raw.lower()
    sep_idx = lower.rfind("1")
    if sep_idx < 4 or sep_idx + 7 > len(lower):
        return {"valid": False, "error": "INVALID_BECH32_SEPARATOR", "warnings": warnings}
    hrp = lower[:sep_idx]
    data_part = lower[sep_idx + 1 :]
    data5: List[int] = []
    for ch in data_part:
        idx = BECH32_CHARSET.find(ch)
        if idx == -1:
            return {"valid": False, "error": "INVALID_BECH32_CHARACTER", "warnings": warnings}
        data5.append(idx)
    if _bech32_polymod(_bech32_hrp_expand(hrp) + data5) != 1:
        return {"valid": False, "error": "BECH32_CHECKSUM_MISMATCH", "warnings": warnings}

    network: Optional[str] = None
    amount_part = ""
    for pref, net_name in (
        ("lnbcrt", "regtest"),
        ("lntbs", "signet"),
        ("lnbc", "mainnet"),
        ("lntb", "testnet"),
    ):
        if hrp.startswith(pref):
            network = net_name
            amount_part = hrp[len(pref) :]
            break
    if network is None:
        return {"valid": False, "error": "UNSUPPORTED_BOLT11_PREFIX", "warnings": warnings}

    parsed_amount = _parse_bolt11_amount_msat(amount_part)
    if not parsed_amount["valid"]:
        return {"valid": False, "error": "INVALID_BOLT11_AMOUNT", "warnings": warnings}
    if parsed_amount["amount_msat"] is None:
        warnings.append("ZERO_AMOUNT_INVOICE")

    payload5 = data5[:-6]
    if len(payload5) < 7 + 104:
        return {"valid": False, "error": "TRUNCATED_BOLT11_PAYLOAD", "warnings": warnings}
    timestamp = _words_to_int(payload5[:7])
    sig_words = payload5[-104:]
    tag_words = payload5[7:-104]
    sig_bytes = convert_bits_5_to_8(sig_words[:103], False)
    if sig_bytes is None:
        return {"valid": False, "error": "INVALID_SIGNATURE_BITS", "warnings": warnings}
    recovery_id = sig_words[103]
    if recovery_id < 0 or recovery_id > 3:
        return {"valid": False, "error": "INVALID_SIGNATURE_RECOVERY_ID", "warnings": warnings}

    payment_hash: Optional[str] = None
    payment_secret: Optional[str] = None
    description: Optional[str] = None
    description_hash: Optional[str] = None
    payee_pubkey: Optional[str] = None
    expiry_sec = 3600
    min_final_cltv_expiry = 18
    has_explicit_expiry = False
    has_explicit_min_cltv = False
    feature_bits_hex: Optional[str] = None
    tag_codes: List[str] = []

    pos = 0
    while pos < len(tag_words):
        if pos + 3 > len(tag_words):
            return {"valid": False, "error": "TRUNCATED_TAGGED_FIELD_HEADER", "warnings": warnings}
        tag_type = BECH32_CHARSET[tag_words[pos]]
        data_len = (tag_words[pos + 1] << 5) | tag_words[pos + 2]
        pos += 3
        if pos + data_len > len(tag_words):
            return {"valid": False, "error": "TRUNCATED_TAGGED_FIELD_BODY", "warnings": warnings}
        body = tag_words[pos : pos + data_len]
        pos += data_len
        tag_codes.append(tag_type)

        if tag_type == "p" and data_len == 52:
            raw_p = convert_bits_5_to_8(body, False)
            if raw_p is not None:
                payment_hash = raw_p[:32].hex()
        elif tag_type == "s" and data_len == 52:
            raw_s = convert_bits_5_to_8(body, False)
            if raw_s is not None:
                payment_secret = raw_s[:32].hex()
        elif tag_type == "d":
            raw_d = convert_bits_5_to_8(body, False)
            if raw_d is not None:
                description = raw_d.decode("utf-8", errors="replace")
        elif tag_type == "h" and data_len == 52:
            raw_h = convert_bits_5_to_8(body, False)
            if raw_h is not None:
                description_hash = raw_h[:32].hex()
        elif tag_type == "n" and data_len == 53:
            raw_n = convert_bits_5_to_8(body, False)
            if raw_n is not None:
                payee_pubkey = raw_n[:33].hex()
        elif tag_type == "x":
            expiry_sec = _words_to_int(body)
            has_explicit_expiry = True
        elif tag_type == "c":
            min_final_cltv_expiry = _words_to_int(body)
            has_explicit_min_cltv = True
        elif tag_type == "9":
            raw_f = convert_bits_5_to_8(body, True)
            if raw_f is not None:
                feature_bits_hex = raw_f.hex()

    if payment_hash is None:
        return {"valid": False, "error": "MISSING_PAYMENT_HASH_TAG_P", "warnings": warnings}
    if description is None and description_hash is None:
        warnings.append("MISSING_DESCRIPTION_OR_HASH")
    if payment_secret is None:
        warnings.append("MISSING_PAYMENT_SECRET_TAG_S")
    if min_final_cltv_expiry < 18:
        warnings.append("UNSAFE_MIN_FINAL_CLTV_EXPIRY_LT_18")
    if expiry_sec <= 0:
        warnings.append("NON_POSITIVE_EXPIRY_SECONDS")

    return {
        "valid": True,
        "error": None,
        "network": network,
        "hrp": hrp,
        "amount_msat": parsed_amount["amount_msat"],
        "timestamp": timestamp,
        "expiry_sec": expiry_sec,
        "has_explicit_expiry": has_explicit_expiry,
        "min_final_cltv_expiry_delta": min_final_cltv_expiry,
        "has_explicit_min_cltv": has_explicit_min_cltv,
        "payment_hash": payment_hash,
        "payment_secret": payment_secret,
        "description": description,
        "description_hash": description_hash,
        "payee_pubkey": payee_pubkey,
        "feature_bits_hex": feature_bits_hex,
        "signature_hex": sig_bytes[:64].hex(),
        "recovery_id": recovery_id,
        "tag_codes": tag_codes,
        "warnings": warnings,
    }
