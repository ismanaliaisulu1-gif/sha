/**
 * Pure TypeScript implementations of SHA-1, SHA-256, SHA-384, SHA-512 (NIST FIPS 180-4)
 * and SHA-3-256, SHA-3-512 (NIST FIPS 202 / Keccak-f[1600]), plus Web Crypto wrappers
 * and internal round-by-round trace extractors for structural analysis.
 */

export type ShaAlgorithmId =
  | 'SHA-1'
  | 'SHA-256'
  | 'SHA-384'
  | 'SHA-512'
  | 'SHA3-256'
  | 'SHA3-512';

export interface AlgorithmSpec {
  id: ShaAlgorithmId;
  name: string;
  family: 'SHA-1' | 'SHA-2' | 'SHA-3';
  standard: string;
  year: number;
  construction: string;
  digestBits: number;
  blockOrRateBits: number;
  capacityBits: number | null;
  internalStateBits: number;
  wordBits: number;
  rounds: number;
  collisionSecurityBits: string;
  status: 'Ескірген (әлсіз)' | 'Стандартты (қауіпсіз)' | 'Заманауи (төзімді)';
  summaryKk: string;
}

export const ALGO_SPECS: Record<ShaAlgorithmId, AlgorithmSpec> = {
  'SHA-1': {
    id: 'SHA-1',
    name: 'SHA-1',
    family: 'SHA-1',
    standard: 'FIPS 180-4',
    year: 1995,
    construction: 'Merkle–Damgård',
    digestBits: 160,
    blockOrRateBits: 512,
    capacityBits: null,
    internalStateBits: 160,
    wordBits: 32,
    rounds: 80,
    collisionSecurityBits: '< 63 бит (бұзылған)',
    status: 'Ескірген (әлсіз)',
    summaryKk: '5 дана 32-биттік тіркеуіші бар 80 раундты Merkle–Damgård сұлбасы. Практикалық коллизиялық шабуылдар (SHAttered) табылған.',
  },
  'SHA-256': {
    id: 'SHA-256',
    name: 'SHA-256',
    family: 'SHA-2',
    standard: 'FIPS 180-4',
    year: 2001,
    construction: 'Merkle–Damgård (Davies–Meyer)',
    digestBits: 256,
    blockOrRateBits: 512,
    capacityBits: null,
    internalStateBits: 256,
    wordBits: 32,
    rounds: 64,
    collisionSecurityBits: '128 бит',
    status: 'Стандартты (қауіпсіз)',
    summaryKk: '8 дана 32-биттік буфер, 64 раунд және хабарлама кестесін кеңейту (σ0, σ1) негізіндегі негізгі салалық стандарт.',
  },
  'SHA-384': {
    id: 'SHA-384',
    name: 'SHA-384',
    family: 'SHA-2',
    standard: 'FIPS 180-4',
    year: 2001,
    construction: 'Merkle–Damgård (қысқартылған SHA-512)',
    digestBits: 384,
    blockOrRateBits: 1024,
    capacityBits: null,
    internalStateBits: 512,
    wordBits: 64,
    rounds: 80,
    collisionSecurityBits: '192 бит',
    status: 'Стандартты (қауіпсіз)',
    summaryKk: 'SHA-512 ядросын пайдаланып, арнайы бастапқы вектормен 384 битке дейін қысқартылған нұсқа (ұзындықты кеңейту шабуылына төзімдірек).',
  },
  'SHA-512': {
    id: 'SHA-512',
    name: 'SHA-512',
    family: 'SHA-2',
    standard: 'FIPS 180-4',
    year: 2001,
    construction: 'Merkle–Damgård (Davies–Meyer)',
    digestBits: 512,
    blockOrRateBits: 1024,
    capacityBits: null,
    internalStateBits: 512,
    wordBits: 64,
    rounds: 80,
    collisionSecurityBits: '256 бит',
    status: 'Стандартты (қауіпсіз)',
    summaryKk: '64-биттік сөздермен жұмыс істейтін 80 раундты модель; 64-разрядты процессорларда SHA-256-дан жылдамырақ орындалады.',
  },
  'SHA3-256': {
    id: 'SHA3-256',
    name: 'SHA-3-256',
    family: 'SHA-3',
    standard: 'FIPS 202',
    year: 2015,
    construction: 'Губка (Sponge · Keccak-f[1600])',
    digestBits: 256,
    blockOrRateBits: 1088,
    capacityBits: 512,
    internalStateBits: 1600,
    wordBits: 64,
    rounds: 24,
    collisionSecurityBits: '128 бит',
    status: 'Заманауи (төзімді)',
    summaryKk: '5×5×64 биттік 1600-биттік күй матрицасы, θ, ρ, π, χ, ι түрлендірулері және ұзындықты кеңейту шабуылына абсолютті төзімділік.',
  },
  'SHA3-512': {
    id: 'SHA3-512',
    name: 'SHA-3-512',
    family: 'SHA-3',
    standard: 'FIPS 202',
    year: 2015,
    construction: 'Губка (Sponge · Keccak-f[1600])',
    digestBits: 512,
    blockOrRateBits: 576,
    capacityBits: 1024,
    internalStateBits: 1600,
    wordBits: 64,
    rounds: 24,
    collisionSecurityBits: '256 бит',
    status: 'Заманауи (төзімді)',
    summaryKk: 'Жоғары сыйымдылықты (c = 1024 бит) губка конструкциясы; максималды криптографиялық қор деңгейі.',
  },
};

export const ALGO_ORDER: ShaAlgorithmId[] = [
  'SHA-1',
  'SHA-256',
  'SHA-384',
  'SHA-512',
  'SHA3-256',
  'SHA3-512',
];

const textEncoder = new TextEncoder();

export function utf8ToBytes(str: string): Uint8Array {
  return textEncoder.encode(str);
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function bytesToBits(bytes: Uint8Array): number[] {
  const bits: number[] = new Array(bytes.length * 8);
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    for (let j = 0; j < 8; j++) {
      bits[i * 8 + j] = (b >> (7 - j)) & 1;
    }
  }
  return bits;
}

export function flipBitInBytes(source: Uint8Array, bitIndex: number): Uint8Array {
  const copy = new Uint8Array(source);
  if (copy.length === 0) return copy;
  const clamped = Math.max(0, Math.min(bitIndex, copy.length * 8 - 1));
  const bytePos = Math.floor(clamped / 8);
  const bitPos = 7 - (clamped % 8);
  copy[bytePos] ^= 1 << bitPos;
  return copy;
}

export function computeHammingDistance(a: Uint8Array, b: Uint8Array): {
  flippedBits: number;
  totalBits: number;
  avalanchePercent: number;
  diffMask: number[];
} {
  const len = Math.min(a.length, b.length);
  const totalBits = len * 8;
  const diffMask: number[] = new Array(totalBits);
  let flippedBits = 0;

  for (let i = 0; i < len; i++) {
    const xor = a[i] ^ b[i];
    for (let j = 0; j < 8; j++) {
      const bit = (xor >> (7 - j)) & 1;
      diffMask[i * 8 + j] = bit;
      flippedBits += bit;
    }
  }

  return {
    flippedBits,
    totalBits,
    avalanchePercent: totalBits > 0 ? (flippedBits / totalBits) * 100 : 0,
    diffMask,
  };
}

// ============================================================================
// SHA-1 (FIPS 180-4)
// ============================================================================

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function rotl32(x: number, n: number): number {
  return (x << n) | (x >>> (32 - n));
}

export function sha1Bytes(data: Uint8Array): Uint8Array {
  const msgLen = data.length;
  const bitLen = msgLen * 8;
  const padLen = ((msgLen + 8) % 64 === 0 ? 0 : 64 - ((msgLen + 8) % 64)) + 8;
  const totalLen = Math.ceil((msgLen + 9) / 64) * 64;
  const padded = new Uint8Array(totalLen);
  padded.set(data, 0);
  padded[msgLen] = 0x80;

  const view = new DataView(padded.buffer);
  const highBits = Math.floor(bitLen / 0x100000000);
  const lowBits = bitLen >>> 0;
  view.setUint32(totalLen - 8, highBits, false);
  view.setUint32(totalLen - 4, lowBits, false);
  void padLen;

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;

  const w = new Int32Array(80);

  for (let offset = 0; offset < totalLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getInt32(offset + i * 4, false);
    }
    for (let i = 16; i < 80; i++) {
      w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;

    for (let i = 0; i < 80; i++) {
      let f = 0;
      let k = 0;
      if (i < 20) {
        f = (b & c) | (~b & d);
        k = 0x5a827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }
      const temp = (rotl32(a, 5) + f + e + k + w[i]) | 0;
      e = d;
      d = c;
      c = rotl32(b, 30);
      b = a;
      a = temp;
    }

    h0 = (h0 + a) | 0;
    h1 = (h1 + b) | 0;
    h2 = (h2 + c) | 0;
    h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0;
  }

  const out = new Uint8Array(20);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0 >>> 0, false);
  outView.setUint32(4, h1 >>> 0, false);
  outView.setUint32(8, h2 >>> 0, false);
  outView.setUint32(12, h3 >>> 0, false);
  outView.setUint32(16, h4 >>> 0, false);
  return out;
}

// ============================================================================
// SHA-256 (FIPS 180-4) + Step-by-Step Trace
// ============================================================================

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA256_H0 = [
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

export interface Sha256RoundSnapshot {
  round: number;
  w: number;
  k: number;
  s0: number;
  s1: number;
  ch: number;
  maj: number;
  t1: number;
  t2: number;
  regsBefore: [number, number, number, number, number, number, number, number];
  regsAfter: [number, number, number, number, number, number, number, number];
}

export interface Sha256Trace {
  inputByteLength: number;
  inputBitLength: number;
  zeroPadBytes: number;
  blockCount: number;
  firstBlockBytes: Uint8Array;
  rounds: Sha256RoundSnapshot[];
  finalHashState: number[];
  digest: Uint8Array;
}

export function sha256Bytes(data: Uint8Array): Uint8Array {
  const msgLen = data.length;
  const bitLen = msgLen * 8;
  const totalLen = Math.ceil((msgLen + 9) / 64) * 64;
  const padded = new Uint8Array(totalLen);
  padded.set(data, 0);
  padded[msgLen] = 0x80;

  const view = new DataView(padded.buffer);
  view.setUint32(totalLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(totalLen - 4, bitLen >>> 0, false);

  let [h0, h1, h2, h3, h4, h5, h6, h7] = SHA256_H0;
  const w = new Uint32Array(64);

  for (let offset = 0; offset < totalLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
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

    for (let i = 0; i < 64; i++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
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
  const outView = new DataView(out.buffer);
  const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < 8; i++) {
    outView.setUint32(i * 4, hs[i], false);
  }
  return out;
}

export function sha256WithTrace(data: Uint8Array): Sha256Trace {
  const msgLen = data.length;
  const bitLen = msgLen * 8;
  const totalLen = Math.ceil((msgLen + 9) / 64) * 64;
  const zeroPadBytes = totalLen - msgLen - 9;
  const padded = new Uint8Array(totalLen);
  padded.set(data, 0);
  padded[msgLen] = 0x80;

  const view = new DataView(padded.buffer);
  view.setUint32(totalLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(totalLen - 4, bitLen >>> 0, false);

  let [h0, h1, h2, h3, h4, h5, h6, h7] = SHA256_H0;
  const w = new Uint32Array(64);
  const rounds: Sha256RoundSnapshot[] = [];

  for (let offset = 0; offset < totalLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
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

    for (let i = 0; i < 64; i++) {
      const regsBefore: [number, number, number, number, number, number, number, number] = [
        a, b, c, d, e, f, g, h,
      ];
      const S1 = (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;

      if (offset === 0) {
        rounds.push({
          round: i,
          w: w[i],
          k: SHA256_K[i],
          s0: S0,
          s1: S1,
          ch,
          maj,
          t1: temp1,
          t2: temp2,
          regsBefore,
          regsAfter: [a, b, c, d, e, f, g, h],
        });
      }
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
  const outView = new DataView(out.buffer);
  const finalHashState = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < 8; i++) {
    outView.setUint32(i * 4, finalHashState[i], false);
  }

  return {
    inputByteLength: msgLen,
    inputBitLength: bitLen,
    zeroPadBytes,
    blockCount: totalLen / 64,
    firstBlockBytes: padded.slice(0, 64),
    rounds,
    finalHashState,
    digest: out,
  };
}

// ============================================================================
// SHA-512 & SHA-384 (FIPS 180-4, 64-bit BigInt)
// ============================================================================

const MASK64 = 0xffffffffffffffffn;

function rotr64(x: bigint, n: bigint): bigint {
  return ((x >> n) | (x << (64n - n))) & MASK64;
}

const SHA512_K: bigint[] = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
];

const SHA512_H0: bigint[] = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];

const SHA384_H0: bigint[] = [
  0xcbbb9d5dc1059ed8n, 0x629a292a367cd507n, 0x9159015a3070dd17n, 0x152fecd8f70e5939n,
  0x67332667ffc00b31n, 0x8eb44a8768581511n, 0xdb0c2e0d64f98fa7n, 0x47b5481dbefa4fa4n,
];

function sha2_64Core(data: Uint8Array, is384: boolean): Uint8Array {
  const msgLen = data.length;
  const bitLen = BigInt(msgLen) * 8n;
  const totalLen = Math.ceil((msgLen + 17) / 128) * 128;
  const padded = new Uint8Array(totalLen);
  padded.set(data, 0);
  padded[msgLen] = 0x80;

  const view = new DataView(padded.buffer);
  view.setBigUint64(totalLen - 16, bitLen >> 64n, false);
  view.setBigUint64(totalLen - 8, bitLen & MASK64, false);

  const init = is384 ? SHA384_H0 : SHA512_H0;
  let [h0, h1, h2, h3, h4, h5, h6, h7] = init;
  const w = new Array<bigint>(80).fill(0n);

  for (let offset = 0; offset < totalLen; offset += 128) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getBigUint64(offset + i * 8, false);
    }
    for (let i = 16; i < 80; i++) {
      const s0 = rotr64(w[i - 15], 1n) ^ rotr64(w[i - 15], 8n) ^ (w[i - 15] >> 7n);
      const s1 = rotr64(w[i - 2], 19n) ^ rotr64(w[i - 2], 61n) ^ (w[i - 2] >> 6n);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK64;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 80; i++) {
      const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
      const ch = (e & f) ^ ((~e & MASK64) & g);
      const temp1 = (h + S1 + ch + SHA512_K[i] + w[i]) & MASK64;
      const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) & MASK64;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) & MASK64;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) & MASK64;
    }

    h0 = (h0 + a) & MASK64;
    h1 = (h1 + b) & MASK64;
    h2 = (h2 + c) & MASK64;
    h3 = (h3 + d) & MASK64;
    h4 = (h4 + e) & MASK64;
    h5 = (h5 + f) & MASK64;
    h6 = (h6 + g) & MASK64;
    h7 = (h7 + h) & MASK64;
  }

  const outBytes = is384 ? 48 : 64;
  const full = new Uint8Array(64);
  const outView = new DataView(full.buffer);
  const hs = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (let i = 0; i < 8; i++) {
    outView.setBigUint64(i * 8, hs[i], false);
  }
  return full.slice(0, outBytes);
}

export function sha384Bytes(data: Uint8Array): Uint8Array {
  return sha2_64Core(data, true);
}

export function sha512Bytes(data: Uint8Array): Uint8Array {
  return sha2_64Core(data, false);
}

// ============================================================================
// SHA-3 (FIPS 202 · Keccak-f[1600]) + Sponge Trace
// ============================================================================

const KECCAK_RC: bigint[] = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

// Rotation offsets r[x + 5*y]
const KECCAK_ROT: number[] = [
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14,
];

function rotl64(x: bigint, n: number): bigint {
  if (n === 0) return x;
  const bn = BigInt(n);
  return ((x << bn) | (x >> (64n - bn))) & MASK64;
}

export interface Sha3RoundSnapshot {
  round: number;
  rc: bigint;
  stateLanes: bigint[]; // length 25, indexed x + 5*y
}

export interface Sha3Trace {
  rateBytes: number;
  capacityBytes: number;
  blockCount: number;
  rounds: Sha3RoundSnapshot[];
  digest: Uint8Array;
}

function keccakF1600(state: bigint[], collectTrace = false): Sha3RoundSnapshot[] {
  const trace: Sha3RoundSnapshot[] = [];
  const C = new Array<bigint>(5);
  const D = new Array<bigint>(5);
  const B = new Array<bigint>(25);

  for (let round = 0; round < 24; round++) {
    // Theta
    for (let x = 0; x < 5; x++) {
      C[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        state[x + 5 * y] ^= D[x];
      }
    }

    // Rho & Pi
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const idx = x + 5 * y;
        const newX = y;
        const newY = (2 * x + 3 * y) % 5;
        B[newX + 5 * newY] = rotl64(state[idx], KECCAK_ROT[idx]);
      }
    }

    // Chi
    for (let y = 0; y < 5; y++) {
      for (let x = 0; x < 5; x++) {
        const idx = x + 5 * y;
        state[idx] = B[idx] ^ ((~B[((x + 1) % 5) + 5 * y] & MASK64) & B[((x + 2) % 5) + 5 * y]);
      }
    }

    // Iota
    state[0] ^= KECCAK_RC[round];

    if (collectTrace) {
      trace.push({
        round,
        rc: KECCAK_RC[round],
        stateLanes: state.slice(),
      });
    }
  }

  return trace;
}

function sha3Core(data: Uint8Array, digestBytes: number, collectTrace = false): {
  digest: Uint8Array;
  trace: Sha3Trace;
} {
  const rateBytes = 200 - 2 * digestBytes; // 136 for SHA3-256, 72 for SHA3-512
  const capacityBytes = 200 - rateBytes;
  const blockCount = Math.floor(data.length / rateBytes) + 1;

  // Pad with 0x06 ... 0x80
  const padded = new Uint8Array(blockCount * rateBytes);
  padded.set(data, 0);
  padded[data.length] ^= 0x06;
  padded[padded.length - 1] ^= 0x80;

  const state = new Array<bigint>(25).fill(0n);
  const view = new DataView(padded.buffer);
  let capturedRounds: Sha3RoundSnapshot[] = [];

  const lanesPerBlock = rateBytes / 8;
  for (let b = 0; b < blockCount; b++) {
    const offset = b * rateBytes;
    for (let i = 0; i < lanesPerBlock; i++) {
      const lane = view.getBigUint64(offset + i * 8, true); // Little-endian
      state[i] ^= lane;
    }
    const r = keccakF1600(state, collectTrace && b === 0);
    if (collectTrace && b === 0) {
      capturedRounds = r;
    }
  }

  // Squeeze
  const out = new Uint8Array(digestBytes);
  const outView = new DataView(out.buffer);
  const outLanes = digestBytes / 8;
  for (let i = 0; i < outLanes; i++) {
    outView.setBigUint64(i * 8, state[i], true);
  }

  return {
    digest: out,
    trace: {
      rateBytes,
      capacityBytes,
      blockCount,
      rounds: capturedRounds,
      digest: out,
    },
  };
}

export function sha3_256Bytes(data: Uint8Array): Uint8Array {
  return sha3Core(data, 32, false).digest;
}

export function sha3_512Bytes(data: Uint8Array): Uint8Array {
  return sha3Core(data, 64, false).digest;
}

export function sha3_256WithTrace(data: Uint8Array): Sha3Trace {
  return sha3Core(data, 32, true).trace;
}

// ============================================================================
// Unified Dispatch & Web Crypto API
// ============================================================================

export function digestPureSync(algo: ShaAlgorithmId, data: Uint8Array): Uint8Array {
  switch (algo) {
    case 'SHA-1':
      return sha1Bytes(data);
    case 'SHA-256':
      return sha256Bytes(data);
    case 'SHA-384':
      return sha384Bytes(data);
    case 'SHA-512':
      return sha512Bytes(data);
    case 'SHA3-256':
      return sha3_256Bytes(data);
    case 'SHA3-512':
      return sha3_512Bytes(data);
  }
}

export async function digestNativeAsync(
  algo: 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512',
  data: Uint8Array
): Promise<Uint8Array> {
  const buf = new Uint8Array(data).buffer;
  const res = await crypto.subtle.digest(algo, buf);
  return new Uint8Array(res);
}

export interface NistVerificationResult {
  algo: ShaAlgorithmId;
  input: string;
  expected: string;
  actual: string;
  passed: boolean;
}

export function verifyNistVectors(): NistVerificationResult[] {
  const abc = utf8ToBytes('abc');
  const checks: { algo: ShaAlgorithmId; inputLabel: string; bytes: Uint8Array; expected: string }[] = [
    {
      algo: 'SHA-1',
      inputLabel: '"abc"',
      bytes: abc,
      expected: 'a9993e364706816aba3e25717850c26c9cd0d89d',
    },
    {
      algo: 'SHA-256',
      inputLabel: '"abc"',
      bytes: abc,
      expected: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    },
    {
      algo: 'SHA-384',
      inputLabel: '"abc"',
      bytes: abc,
      expected: 'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7',
    },
    {
      algo: 'SHA-512',
      inputLabel: '"abc"',
      bytes: abc,
      expected: 'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
    },
    {
      algo: 'SHA3-256',
      inputLabel: '"abc"',
      bytes: abc,
      expected: '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532',
    },
    {
      algo: 'SHA3-512',
      inputLabel: '"abc"',
      bytes: abc,
      expected: 'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0',
    },
  ];

  return checks.map((c) => {
    const actual = bytesToHex(digestPureSync(c.algo, c.bytes));
    return {
      algo: c.algo,
      input: c.inputLabel,
      expected: c.expected,
      actual,
      passed: actual === c.expected,
    };
  });
}
