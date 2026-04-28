// Minimal Keccak-256 (Ethereum's hash; NOT NIST SHA3-256 — they differ in
// the padding byte: Keccak uses 0x01, SHA3 uses 0x06).
//
// Implementation is the textbook Keccak-f[1600] sponge construction over
// 64-bit lanes. We split each 64-bit lane into two 32-bit halves (hi/lo)
// because JavaScript bitwise ops cap at 32 bits and BigInt would dominate
// the hot loop. Round count = 24, capacity = 512 bits, rate = 1088 bits
// (block size = 136 bytes).
//
// Public API:
//   keccak256(bytes: Uint8Array) → Uint8Array (32 bytes)

const KECCAK_ROUND_CONSTANTS = [
  0x00000001, 0x00000000, 0x00008082, 0x00000000,
  0x0000808a, 0x80000000, 0x80008000, 0x80000000,
  0x0000808b, 0x00000000, 0x80000001, 0x00000000,
  0x80008081, 0x80000000, 0x00008009, 0x80000000,
  0x0000008a, 0x00000000, 0x00000088, 0x00000000,
  0x80008009, 0x00000000, 0x8000000a, 0x00000000,
  0x8000808b, 0x00000000, 0x0000008b, 0x80000000,
  0x00008089, 0x80000000, 0x00008003, 0x80000000,
  0x00008002, 0x80000000, 0x00000080, 0x80000000,
  0x0000800a, 0x00000000, 0x8000000a, 0x80000000,
  0x80008081, 0x80000000, 0x00008080, 0x80000000,
  0x80000001, 0x00000000, 0x80008008, 0x80000000,
];

const PI = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

const RHO = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
  27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

function keccakF(state) {
  const C = new Uint32Array(10);
  const D = new Uint32Array(10);

  for (let round = 0; round < 24; round++) {
    // θ
    for (let x = 0; x < 5; x++) {
      C[2 * x] = state[2 * x] ^ state[2 * (x + 5)] ^ state[2 * (x + 10)] ^ state[2 * (x + 15)] ^ state[2 * (x + 20)];
      C[2 * x + 1] = state[2 * x + 1] ^ state[2 * (x + 5) + 1] ^ state[2 * (x + 10) + 1] ^ state[2 * (x + 15) + 1] ^ state[2 * (x + 20) + 1];
    }
    for (let x = 0; x < 5; x++) {
      const c1Hi = C[2 * ((x + 1) % 5) + 1];
      const c1Lo = C[2 * ((x + 1) % 5)];
      D[2 * x] = C[2 * ((x + 4) % 5)] ^ ((c1Lo << 1) | (c1Hi >>> 31));
      D[2 * x + 1] = C[2 * ((x + 4) % 5) + 1] ^ ((c1Hi << 1) | (c1Lo >>> 31));
    }
    for (let i = 0; i < 25; i++) {
      const x = i % 5;
      state[2 * i] ^= D[2 * x];
      state[2 * i + 1] ^= D[2 * x + 1];
    }

    // ρ + π
    let lastLo = state[2];
    let lastHi = state[3];
    for (let i = 0; i < 24; i++) {
      const j = PI[i];
      const tmpLo = state[2 * j];
      const tmpHi = state[2 * j + 1];
      const r = RHO[i];
      let newLo, newHi;
      if (r < 32) {
        newLo = (lastLo << r) | (lastHi >>> (32 - r));
        newHi = (lastHi << r) | (lastLo >>> (32 - r));
        if (r === 0) { newLo = lastLo; newHi = lastHi; }
      } else {
        const r2 = r - 32;
        if (r2 === 0) { newLo = lastHi; newHi = lastLo; }
        else {
          newLo = (lastHi << r2) | (lastLo >>> (32 - r2));
          newHi = (lastLo << r2) | (lastHi >>> (32 - r2));
        }
      }
      state[2 * j] = newLo >>> 0;
      state[2 * j + 1] = newHi >>> 0;
      lastLo = tmpLo;
      lastHi = tmpHi;
    }

    // χ
    for (let y = 0; y < 25; y += 5) {
      const a0Lo = state[2 * y],     a0Hi = state[2 * y + 1];
      const a1Lo = state[2 * (y+1)], a1Hi = state[2 * (y+1) + 1];
      const a2Lo = state[2 * (y+2)], a2Hi = state[2 * (y+2) + 1];
      const a3Lo = state[2 * (y+3)], a3Hi = state[2 * (y+3) + 1];
      const a4Lo = state[2 * (y+4)], a4Hi = state[2 * (y+4) + 1];
      state[2 * y]       = (a0Lo ^ ((~a1Lo) & a2Lo)) >>> 0;
      state[2 * y + 1]   = (a0Hi ^ ((~a1Hi) & a2Hi)) >>> 0;
      state[2 * (y+1)]   = (a1Lo ^ ((~a2Lo) & a3Lo)) >>> 0;
      state[2 * (y+1)+1] = (a1Hi ^ ((~a2Hi) & a3Hi)) >>> 0;
      state[2 * (y+2)]   = (a2Lo ^ ((~a3Lo) & a4Lo)) >>> 0;
      state[2 * (y+2)+1] = (a2Hi ^ ((~a3Hi) & a4Hi)) >>> 0;
      state[2 * (y+3)]   = (a3Lo ^ ((~a4Lo) & a0Lo)) >>> 0;
      state[2 * (y+3)+1] = (a3Hi ^ ((~a4Hi) & a0Hi)) >>> 0;
      state[2 * (y+4)]   = (a4Lo ^ ((~a0Lo) & a1Lo)) >>> 0;
      state[2 * (y+4)+1] = (a4Hi ^ ((~a0Hi) & a1Hi)) >>> 0;
    }

    // ι
    state[0] ^= KECCAK_ROUND_CONSTANTS[2 * round];
    state[1] ^= KECCAK_ROUND_CONSTANTS[2 * round + 1];
  }
}

export function keccak256(input) {
  const RATE = 136; // bytes (1088 bits)
  const OUTPUT_LEN = 32;

  // state is 25 lanes × 64 bits, stored as 50 × 32-bit words (lo, hi pairs).
  const state = new Uint32Array(50);

  // Pad: append 0x01 (Keccak — NOT 0x06 like SHA3-256), then zero pad,
  // then OR last byte of block with 0x80.
  const padded = new Uint8Array(Math.ceil((input.length + 1) / RATE) * RATE);
  padded.set(input);
  padded[input.length] = 0x01;
  padded[padded.length - 1] |= 0x80;

  // Absorb each block.
  for (let off = 0; off < padded.length; off += RATE) {
    for (let i = 0; i < RATE / 8; i++) {
      const base = off + i * 8;
      const lo = padded[base] | (padded[base + 1] << 8) | (padded[base + 2] << 16) | (padded[base + 3] << 24);
      const hi = padded[base + 4] | (padded[base + 5] << 8) | (padded[base + 6] << 16) | (padded[base + 7] << 24);
      state[2 * i] ^= lo >>> 0;
      state[2 * i + 1] ^= hi >>> 0;
    }
    keccakF(state);
  }

  // Squeeze 32 bytes from the rate portion.
  const out = new Uint8Array(OUTPUT_LEN);
  for (let i = 0; i < OUTPUT_LEN / 8; i++) {
    const lo = state[2 * i];
    const hi = state[2 * i + 1];
    const base = i * 8;
    out[base]     = lo & 0xff;
    out[base + 1] = (lo >>> 8) & 0xff;
    out[base + 2] = (lo >>> 16) & 0xff;
    out[base + 3] = (lo >>> 24) & 0xff;
    out[base + 4] = hi & 0xff;
    out[base + 5] = (hi >>> 8) & 0xff;
    out[base + 6] = (hi >>> 16) & 0xff;
    out[base + 7] = (hi >>> 24) & 0xff;
  }
  return out;
}
