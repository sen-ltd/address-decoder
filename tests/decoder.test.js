import { test } from "node:test";
import assert from "node:assert/strict";
import {
  base58Decode,
  decodeBitcoinAddress,
  decodeEthereumAddress,
  decodeBech32,
  decodeAddress,
  bytesToHex,
} from "../decoder.js";

// --- Base58 decode ---

test("base58Decode: leading '1' → leading 0x00", () => {
  // '1' alone decodes to a single 0x00.
  assert.equal(bytesToHex(base58Decode("1")), "00");
  assert.equal(bytesToHex(base58Decode("11")), "0000");
});

test("base58Decode: 'z' = 57", () => {
  assert.equal(bytesToHex(base58Decode("z")), "39"); // 57 = 0x39
});

// --- Bitcoin Base58Check addresses ---

test("decodes Bitcoin Genesis P2PKH 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", async () => {
  const r = await decodeBitcoinAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
  assert.equal(r.format, "btc-base58check");
  assert.equal(r.valid, true);
  assert.equal(r.network, "mainnet");
  assert.equal(r.type, "P2PKH (legacy)");
  assert.equal(r.version_byte, "0x00");
  assert.equal(r.payload_bytes, 20);
});

test("decodes Bitcoin P2SH 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", async () => {
  const r = await decodeBitcoinAddress("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy");
  assert.equal(r.valid, true);
  assert.equal(r.type, "P2SH");
  assert.equal(r.version_byte, "0x05");
});

test("invalid Bitcoin checksum is detected", async () => {
  // Mutate the last character.
  const r = await decodeBitcoinAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7Divfaa");
  assert.equal(r.format, "btc-base58check");
  assert.equal(r.valid, false);
});

test("Bitcoin testnet P2PKH starts with m or n", async () => {
  // mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn (testnet faucet style, version 0x6f)
  const r = await decodeBitcoinAddress("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn");
  assert.equal(r.valid, true);
  assert.equal(r.network, "testnet");
  assert.equal(r.version_byte, "0x6f");
});

test("non-base58 character returns null (string doesn't match BTC pattern)", async () => {
  const r = await decodeBitcoinAddress("0x52908400098527886E0F7030069857D2E4169EE7");
  assert.equal(r, null); // contains '0' which is not in base58 alphabet
});

// --- Ethereum / EIP-55 ---

// Official EIP-55 test vectors:
// https://eips.ethereum.org/EIPS/eip-55
const EIP55_VECTORS = [
  "0x52908400098527886E0F7030069857D2E4169EE7",
  "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
  "0xde709f2102306220921060314715629080e2fb77",
  "0x27b1fdb04752bbc536007a920d24acb045561c26",
  "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
  "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
  "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
  "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
];

for (const addr of EIP55_VECTORS) {
  test(`EIP-55: ${addr.slice(0, 12)}…`, () => {
    const r = decodeEthereumAddress(addr);
    assert.equal(r.format, "eth-address");
    assert.equal(r.valid, true);
    assert.equal(r.eip55_checksum, addr); // checksum recomputes to the same string
  });
}

test("Ethereum lowercase: no checksum, accepted with note", () => {
  const r = decodeEthereumAddress("0xde709f2102306220921060314715629080e2fb77");
  assert.equal(r.valid, true);
  assert.equal(r.case, "all-lowercase");
  assert.match(r.eip55_status, /no checksum/);
});

test("Ethereum mixed case with WRONG checksum is rejected", () => {
  // Take a valid one and flip one nibble case.
  const r = decodeEthereumAddress("0x5AAeb6053F3E94C9b9A09f33669435E7Ef1BeAed");
  // ↑ flipped 'a' to 'A' at index 3
  assert.equal(r.valid, false);
  assert.match(r.eip55_status, /INVALID/);
});

test("Ethereum: not a hex address returns null", () => {
  assert.equal(decodeEthereumAddress("hello"), null);
  assert.equal(decodeEthereumAddress("0xZZZ"), null);
  assert.equal(decodeEthereumAddress("0x1234"), null); // too short
});

// --- Bech32 (SegWit native) ---

test("decodes BC1 P2WPKH (BIP-0173 reference vector)", () => {
  const r = decodeBech32("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4");
  assert.equal(r.format, "bech32");
  assert.equal(r.valid, true);
  assert.equal(r.variant, "bech32");
  assert.equal(r.witness_version, 0);
  assert.equal(r.program_bytes, 20);
  assert.equal(r.network, "mainnet");
});

test("decodes Taproot P2TR (BIP-0350 reference vector)", () => {
  // bc1p... witness v1 must use bech32m.
  const r = decodeBech32(
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
  );
  assert.equal(r.valid, true);
  assert.equal(r.variant, "bech32m");
  assert.equal(r.witness_version, 1);
  assert.equal(r.program_bytes, 32);
});

test("Bech32 mixed case is rejected", () => {
  const r = decodeBech32("bc1qw508d6qejxtdg4y5r3zarvary0C5XW7KV8F3T4"); // mixed
  assert.equal(r.valid, false);
});

// --- decodeAddress dispatcher ---

test("dispatcher: Ethereum address picks ETH decoder only", async () => {
  const r = await decodeAddress("0xde709f2102306220921060314715629080e2fb77");
  assert.equal(r.length, 1);
  assert.equal(r[0].format, "eth-address");
});

test("dispatcher: BC1 picks bech32 only", async () => {
  const r = await decodeAddress("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4");
  assert.equal(r.length, 1);
  assert.equal(r[0].format, "bech32");
});

test("dispatcher: Bitcoin Genesis picks Base58Check", async () => {
  const r = await decodeAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
  assert.equal(r.length, 1);
  assert.equal(r[0].format, "btc-base58check");
  assert.equal(r[0].valid, true);
});

test("dispatcher: empty input → []", async () => {
  assert.deepEqual(await decodeAddress(""), []);
  assert.deepEqual(await decodeAddress("   "), []);
});

test("dispatcher: garbage input → []", async () => {
  // 'O' is not in base58, no '0x', not bech32 → no decoder applies
  assert.deepEqual(await decodeAddress("OOOOO"), []);
});
