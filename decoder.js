// Pure address decoders. No DOM, no UI dependencies.
// - Bitcoin Base58Check (P2PKH, P2SH, mainnet/testnet)
// - Ethereum hex address with EIP-55 mixed-case checksum verification
// - Bitcoin Bech32 / Bech32m (SegWit native: bc1, tb1)
//
// All inputs are raw strings as a user would paste. Each decoder returns
// a structured object describing what was found (or null if the format
// doesn't apply) so the UI can show a per-format breakdown.

import { keccak256 } from "./keccak256.js";

// --- Bytes / hex helpers ---

export function bytesToHex(b) {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  if (hex.length % 2 !== 0) throw new Error("hex string must have even length");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  }
  return out;
}

async function sha256(bytes) {
  const buf = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(buf);
}

async function dsha256(bytes) {
  return sha256(await sha256(bytes));
}

// --- Base58 (Bitcoin alphabet) ---

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = (() => {
  const m = new Map();
  for (let i = 0; i < B58.length; i++) m.set(B58[i], i);
  return m;
})();

export function base58Decode(s) {
  // Bitcoin's Base58: leading '1's encode leading 0x00 bytes.
  let leadingZeros = 0;
  while (leadingZeros < s.length && s[leadingZeros] === "1") leadingZeros++;

  // Big-endian base-58 → big-endian base-256.
  const bytes = [];
  for (let i = leadingZeros; i < s.length; i++) {
    const v = B58_MAP.get(s[i]);
    if (v === undefined) throw new Error(`invalid base58 character: ${s[i]}`);
    let carry = v;
    for (let j = 0; j < bytes.length; j++) {
      const x = bytes[j] * 58 + carry;
      bytes[j] = x & 0xff;
      carry = x >>> 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>>= 8;
    }
  }
  bytes.reverse();
  return new Uint8Array([...new Array(leadingZeros).fill(0), ...bytes]);
}

// --- Bitcoin Base58Check ---

const BTC_VERSION_BYTES = {
  0x00: { network: "mainnet",  type: "P2PKH (legacy)",     prefix: "1" },
  0x05: { network: "mainnet",  type: "P2SH",               prefix: "3" },
  0x6f: { network: "testnet",  type: "P2PKH (legacy)",     prefix: "m or n" },
  0xc4: { network: "testnet",  type: "P2SH",               prefix: "2" },
  0x80: { network: "mainnet",  type: "WIF private key",    prefix: "5/K/L" },
  0x30: { network: "litecoin", type: "P2PKH (legacy)",     prefix: "L" },
};

export async function decodeBitcoinAddress(raw) {
  const s = raw.trim();
  if (!s) return null;
  // Heuristic: starts with [1-9A-Za-z], no '0', 'O', 'I', 'l', and length 26-35.
  if (!/^[1-9A-HJ-NP-Za-km-z]+$/.test(s)) return null;

  let decoded;
  try { decoded = base58Decode(s); }
  catch (err) { return { format: "btc-base58check", valid: false, error: err.message }; }

  if (decoded.length < 5) {
    return { format: "btc-base58check", valid: false, error: "decoded payload too short" };
  }

  const versionByte = decoded[0];
  const payload = decoded.slice(1, decoded.length - 4);
  const checksum = decoded.slice(-4);

  const versionedPayload = decoded.slice(0, decoded.length - 4);
  const expected = (await dsha256(versionedPayload)).slice(0, 4);

  const checksumValid = bytesEqual(checksum, expected);
  const meta = BTC_VERSION_BYTES[versionByte] || {
    network: "unknown", type: `version byte 0x${versionByte.toString(16).padStart(2, "0")}`,
    prefix: "?",
  };

  return {
    format: "btc-base58check",
    input: s,
    length_chars: s.length,
    decoded_bytes: decoded.length,
    version_byte: `0x${versionByte.toString(16).padStart(2, "0")}`,
    network: meta.network,
    type: meta.type,
    expected_prefix: meta.prefix,
    payload_hex: bytesToHex(payload),
    payload_bytes: payload.length,
    checksum_hex: bytesToHex(checksum),
    expected_checksum_hex: bytesToHex(expected),
    valid: checksumValid,
  };
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

// --- Ethereum (hex + EIP-55 mixed-case checksum) ---

export function decodeEthereumAddress(raw) {
  const s = raw.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(s)) return null;

  const hex = s.slice(2);
  const lower = hex.toLowerCase();
  const upper = hex.toUpperCase();
  const isAllLower = hex === lower;
  const isAllUpper = hex === upper;
  const isMixedCase = !isAllLower && !isAllUpper;

  // EIP-55: keccak256 of the *lowercase hex string* (as ASCII bytes).
  // For each nibble in the lowercase address, look at the corresponding
  // nibble in the keccak digest. If that nibble >= 8, the address letter
  // should be uppercase; otherwise lowercase. Digits are unaffected.
  const lowerAscii = new TextEncoder().encode(lower);
  const hash = keccak256(lowerAscii);
  // hash has 32 bytes → 64 hex nibbles, exactly one per character of the address.
  const checksumed = checksumHex(lower, hash);

  const checksumMatches = hex === checksumed;
  return {
    format: "eth-address",
    input: s,
    length_chars: s.length,
    payload_hex: lower,
    case: isAllLower ? "all-lowercase" : isAllUpper ? "all-uppercase" : "mixed",
    eip55_checksum: "0x" + checksumed,
    eip55_status:
      isMixedCase
        ? (checksumMatches ? "valid (mixed-case checksum matches)" : "INVALID (mixed-case but checksum wrong)")
        : "no checksum (all-lower or all-upper — accepted but no integrity check)",
    valid: !isMixedCase || checksumMatches,
  };
}

function checksumHex(lowerHex, hashBytes) {
  // Nibble-aligned: each address character corresponds to one nibble of the
  // hash. nibble index i → hashBytes[i >>> 1], either high (i even) or low.
  let out = "";
  for (let i = 0; i < lowerHex.length; i++) {
    const c = lowerHex[i];
    if (c >= "0" && c <= "9") { out += c; continue; }
    const byte = hashBytes[i >>> 1];
    const nibble = (i % 2 === 0) ? (byte >>> 4) : (byte & 0x0f);
    out += nibble >= 8 ? c.toUpperCase() : c;
  }
  return out;
}

// --- Bech32 / Bech32m (SegWit native, BIP-0173 / BIP-0350) ---

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_MAP = (() => {
  const m = new Map();
  for (let i = 0; i < BECH32_CHARSET.length; i++) m.set(BECH32_CHARSET[i], i);
  return m;
})();

const BECH32_CONST  = 1;          // BIP-0173 (witness v0)
const BECH32M_CONST = 0x2bc830a3; // BIP-0350 (witness v1+)

function bech32Polymod(values) {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= GEN[i];
    }
  }
  return chk >>> 0;
}

function hrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

export function decodeBech32(raw) {
  const s = raw.trim();
  if (!/^[\x21-\x7e]{8,90}$/.test(s)) return null;
  const lc = s.toLowerCase();
  const idx = lc.lastIndexOf("1");
  if (idx < 1 || idx + 7 > lc.length) return null;
  const hrp = lc.slice(0, idx);
  // Real-world bech32 HRPs are short lowercase letters only
  // (bc, tb, bcrt, ltc, tltc, etc.). Reject hrps with digits or symbols
  // so a Bitcoin legacy address like "1A1zP1eP5..." doesn't false-trigger
  // this decoder via its embedded '1' separator candidates.
  if (!/^[a-z]+$/.test(hrp)) return null;
  // Bech32 forbids mixed case across the whole string. We only enforce
  // this once we're sure the input is plausibly bech32.
  const uc = s.toUpperCase();
  if (s !== s.toLowerCase() && s !== uc) {
    return { format: "bech32", valid: false, error: "mixed case is forbidden" };
  }
  const dataPart = lc.slice(idx + 1);

  const data = [];
  for (const c of dataPart) {
    const v = BECH32_MAP.get(c);
    if (v === undefined) {
      return { format: "bech32", valid: false, error: `invalid bech32 character: ${c}` };
    }
    data.push(v);
  }

  const poly = bech32Polymod([...hrpExpand(hrp), ...data]);
  const variant = poly === BECH32_CONST ? "bech32" : poly === BECH32M_CONST ? "bech32m" : null;

  const witnessVersion = data[0];
  const program5 = data.slice(1, data.length - 6);
  let programBytes;
  try { programBytes = convertBits(program5, 5, 8, false); }
  catch { programBytes = null; }

  let segwitType = "?";
  if (programBytes) {
    if (witnessVersion === 0 && programBytes.length === 20) segwitType = "P2WPKH (SegWit v0, 20-byte hash)";
    else if (witnessVersion === 0 && programBytes.length === 32) segwitType = "P2WSH (SegWit v0, 32-byte hash)";
    else if (witnessVersion === 1 && programBytes.length === 32) segwitType = "P2TR (Taproot, SegWit v1)";
    else segwitType = `witness v${witnessVersion}, ${programBytes.length}-byte program`;
  }

  // Per BIP-0350: witness v0 must use bech32; v1+ must use bech32m.
  const variantOk =
    (witnessVersion === 0 && variant === "bech32") ||
    (witnessVersion >= 1 && variant === "bech32m");

  return {
    format: "bech32",
    input: s,
    hrp,
    network: hrp === "bc" ? "mainnet" : hrp === "tb" ? "testnet" : hrp,
    variant: variant || "INVALID checksum",
    witness_version: witnessVersion,
    program_hex: programBytes ? bytesToHex(programBytes) : null,
    program_bytes: programBytes ? programBytes.length : null,
    type: segwitType,
    valid: variant !== null && variantOk,
  };
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << toBits) - 1;
  for (const v of data) {
    if (v < 0 || (v >>> fromBits) !== 0) throw new Error("invalid value for convertBits");
    acc = (acc << fromBits) | v;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv)) {
    throw new Error("excess bits in convertBits");
  }
  return new Uint8Array(out);
}

// --- Top-level dispatcher ---

export async function decodeAddress(raw) {
  const s = raw.trim();
  if (!s) return [];

  const results = [];

  // Try every decoder; collect non-null results so the UI can show a
  // breakdown for whichever format actually applied.
  const eth = decodeEthereumAddress(s);
  if (eth) results.push(eth);

  const bech = decodeBech32(s);
  if (bech) results.push(bech);

  const btc = await decodeBitcoinAddress(s);
  if (btc) results.push(btc);

  return results;
}
