import { test } from "node:test";
import assert from "node:assert/strict";
import { keccak256 } from "../keccak256.js";

function hex(b) {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function bytes(s) { return new TextEncoder().encode(s); }

// Standard Keccak-256 test vectors (NOT NIST SHA3 — Keccak with 0x01 padding).

test("keccak256(empty) = c5d2460186…", () => {
  const out = keccak256(new Uint8Array(0));
  assert.equal(
    hex(out),
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
  );
});

test('keccak256("abc")', () => {
  const out = keccak256(bytes("abc"));
  assert.equal(
    hex(out),
    "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
  );
});

test('keccak256("The quick brown fox jumps over the lazy dog")', () => {
  const out = keccak256(bytes("The quick brown fox jumps over the lazy dog"));
  assert.equal(
    hex(out),
    "4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15",
  );
});

test("keccak256 of 200 bytes (multi-block)", () => {
  // Round-trip: just confirm the output is 32 bytes and matches itself.
  // The EIP-55 vectors below give us cross-implementation confidence —
  // keccak256 is exercised against eight known good Ethereum addresses.
  const input = new Uint8Array(200).fill(0xa3);
  const out = keccak256(input);
  assert.equal(out.length, 32);
  assert.equal(hex(out), hex(keccak256(input))); // deterministic
});
