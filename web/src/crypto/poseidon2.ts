import { concat, keccak256, pad, toBytes, toHex, type Address, type Hex } from 'viem';

/**
 * Exact Wave 2A Plonky3 Poseidon2-KoalaBear16 implementation matching `prover-zk/src/poseidon2.rs`,
 * `prover-wasm/src/lib.rs`, and `contracts/src/pool/Poseidon2KoalaBear16.sol` bit-for-bit.
 *
 * Base field: KoalaBear p = 2^31 - 2^24 + 1 = 0x7f000001 = 2,130,706,433.
 *
 * Audit C-01 / C-04 primitives:
 * - Merkle & nullifier compression (`poseidon2Compress`): Davies-Meyer feed-forward
 *   `compress(L, R)[i] = (P(L || R)[i] + L[i] + R[i]) mod p`
 * - Note commitment (`poseidon2CommitNote`): domain-separated 2-permutation sponge with `IV_COMMIT`
 *   `s1 = P(secret || IV_COMMIT)`, `commitment = P((s1[0..8] + nullifier) || s1[8..16])[0..8]`
 * - Empty leaf (`ZERO_LEAF`): nothing-up-my-sleeve `keccak256("STARK-ETH-POOL-ZERO-LEAF-V0.1")` masked `& 0x3fffffff`
 */
export const KOALABEAR_MODULUS = 0x7f000001;
const MOD_BIG = BigInt(KOALABEAR_MODULUS);
const INV_TWO = 1065353217; // (MODULUS + 1) / 2
export const MERKLE_DEPTH = 20;

/**
 * Canonical 240-bit commitment sponge capacity IV derived from
 * `keccak256("STARK-ETH-POOL-COMMITMENT-V0.1")` with 30-bit masked big-endian limbs.
 */
export const IV_COMMIT: readonly number[] = [
  0x1ee08a2c, 0x14c4972a, 0x38791a0c, 0x29de3aa1,
  0x1db90dca, 0x0fff8683, 0x1729a312, 0x1d9ef107,
];

/**
 * Nothing-up-my-sleeve canonical empty-leaf digest derived from
 * `keccak256("STARK-ETH-POOL-ZERO-LEAF-V0.1")` with 30-bit masked big-endian limbs.
 */
export const ZERO_LEAF: readonly number[] = [
  0x3169f040, 0x37254152, 0x3d06101e, 0x1fb511d2,
  0x2a8be642, 0x09d0ece1, 0x1a36b571, 0x2c816858,
];

export const ZERO_LEAF_HEX: Hex =
  '0x3169f040372541523d06101e1fb511d22a8be64209d0ece11a36b5712c816858';
export const EMPTY_TREE_ROOT_HEX: Hex =
  '0x2612446c621ea39f594b1db8096010342e5949594f7cfc1978fc5f8f1a1dacf0';

const RC_INIT: readonly (readonly number[])[] = [
  [
    0x7ee56a48, 0x11367045, 0x12e41941, 0x7ebbc12b, 0x1970b7d5, 0x662b60e8, 0x3e4990c6,
    0x679f91f5, 0x350813bb, 0x00874ad4, 0x28a0081a, 0x18fa5872, 0x5f25b071, 0x5e5d5998,
    0x5e6fd3e7, 0x5b2e2660,
  ],
  [
    0x6f1837bf, 0x3fe6182b, 0x1edd7ac5, 0x57470d00, 0x43d486d5, 0x1982c70f, 0x0ea53af9,
    0x61d6165b, 0x51639c00, 0x2dec352c, 0x2950e531, 0x2d2cb947, 0x08256cef, 0x1a0109f6,
    0x1f51faf3, 0x5cef1c62,
  ],
  [
    0x3d65e50e, 0x33d91626, 0x133d5a1e, 0x0ff49b0d, 0x38900cd1, 0x2c22cc3f, 0x28852bb2,
    0x06c65a02, 0x7b2cf7bc, 0x68016e1a, 0x15e16bc0, 0x5248149a, 0x6dd212a0, 0x18d6830a,
    0x5001be82, 0x64dac34e,
  ],
  [
    0x5902b287, 0x426583a0, 0x0c921632, 0x3fe028a5, 0x245f8e49, 0x43bb297e, 0x7873dbd9,
    0x3cc987df, 0x286bb4ce, 0x640a8dcd, 0x512a8e36, 0x03a4cf55, 0x481837a2, 0x03d6da84,
    0x73726ac7, 0x760e7fdf,
  ],
];

const RC_FINAL: readonly (readonly number[])[] = [
  [
    0x43e7dc24, 0x259a5d61, 0x27e85a3b, 0x1b9133fa, 0x343e5628, 0x485cd4c2, 0x16e269f5,
    0x165b60c6, 0x25f683d9, 0x124f81f9, 0x174331f9, 0x77344dc5, 0x5a821dba, 0x5fc4177f,
    0x54153bf5, 0x5e3f1194,
  ],
  [
    0x3bdbf191, 0x088c84a3, 0x68256c9b, 0x3c90bbc6, 0x6846166a, 0x03f4238d, 0x463335fb,
    0x5e3d3551, 0x6e59ae6f, 0x32d06cc0, 0x596293f3, 0x6c87edb2, 0x08fc60b5, 0x34bcca80,
    0x24f007f3, 0x62731c6f,
  ],
  [
    0x1e1db6c6, 0x0ca409bb, 0x585c1e78, 0x56e94edc, 0x16d22734, 0x18e11467, 0x7b2c3730,
    0x770075e4, 0x35d1b18c, 0x22be3db5, 0x4fb1fbb7, 0x477cb3ed, 0x7d5311c6, 0x5b62ae7d,
    0x559c5fa8, 0x77f15048,
  ],
  [
    0x3211570b, 0x490fef6a, 0x77ec311f, 0x2247171b, 0x4e0ac711, 0x2edf69c9, 0x3b5a8850,
    0x65809421, 0x5619b4aa, 0x362019a7, 0x6bf9d4ed, 0x5b413dff, 0x617e181e, 0x5e7ab57b,
    0x33ad7833, 0x3466c7ca,
  ],
];

const RC_INT: readonly number[] = [
  0x54dfeb5d, 0x7d40afd6, 0x722cb316, 0x106a4573, 0x45a7ccdb, 0x44061375, 0x154077a5, 0x45744faa,
  0x4eb5e5ee, 0x3794e83f, 0x47c7093c, 0x5694903c, 0x69cb6299, 0x373df84c, 0x46a0df58, 0x46b8758a,
  0x3241ebcb, 0x0b09d233, 0x1af42357, 0x1e66cec2,
];

const INTERNAL_DIAG: readonly number[] = [
  KOALABEAR_MODULUS - 2,
  1,
  2,
  INV_TWO,
  3,
  4,
  KOALABEAR_MODULUS - INV_TWO,
  KOALABEAR_MODULUS - 3,
  KOALABEAR_MODULUS - 4,
  2_122_383_361,
  1_864_368_129,
  2_130_706_306,
  8_323_072,
  266_338_304,
  133_169_152,
  127,
];

function addMod(a: number, b: number): number {
  const s = a + b;
  return s >= KOALABEAR_MODULUS ? s - KOALABEAR_MODULUS : s;
}

function mulMod(a: number, b: number): number {
  return Number((BigInt(a) * BigInt(b)) % MOD_BIG);
}

function cubeMod(a: number): number {
  const b = BigInt(a);
  const sq = (b * b) % MOD_BIG;
  return Number((sq * b) % MOD_BIG);
}

function mds4(x0: number, x1: number, x2: number, x3: number): [number, number, number, number] {
  const t01 = addMod(x0, x1);
  const t23 = addMod(x2, x3);
  const t0123 = addMod(t01, t23);
  const t01123 = addMod(t0123, x1);
  const t01233 = addMod(t0123, x3);
  return [
    addMod(t01123, t01),
    addMod(t01123, addMod(x2, x2)),
    addMod(t01233, t23),
    addMod(t01233, addMod(x0, x0)),
  ];
}

function mdsLight16(s: Uint32Array): Uint32Array {
  const out = new Uint32Array(16);
  const sums = new Uint32Array(4);
  for (let c = 0; c < 4; c++) {
    const b = c * 4;
    const [y0, y1, y2, y3] = mds4(s[b], s[b + 1], s[b + 2], s[b + 3]);
    out[b] = y0;
    out[b + 1] = y1;
    out[b + 2] = y2;
    out[b + 3] = y3;
    sums[0] = addMod(sums[0], y0);
    sums[1] = addMod(sums[1], y1);
    sums[2] = addMod(sums[2], y2);
    sums[3] = addMod(sums[3], y3);
  }
  for (let c = 0; c < 4; c++) {
    const b = c * 4;
    for (let i = 0; i < 4; i++) {
      out[b + i] = addMod(out[b + i], sums[i]);
    }
  }
  return out;
}

function externalRound(s: Uint32Array, rc: readonly number[]): Uint32Array {
  const t = new Uint32Array(16);
  for (let i = 0; i < 16; i++) {
    t[i] = cubeMod(addMod(s[i], rc[i]));
  }
  return mdsLight16(t);
}

function internalRound(s: Uint32Array, rc0: number): Uint32Array {
  const t = new Uint32Array(s);
  t[0] = cubeMod(addMod(t[0], rc0));
  let sum = 0;
  for (let i = 0; i < 16; i++) {
    sum = addMod(sum, t[i]);
  }
  const out = new Uint32Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = addMod(sum, mulMod(t[i], INTERNAL_DIAG[i]));
  }
  return out;
}

export function poseidon2Permute(input: Uint32Array): Uint32Array {
  let s = mdsLight16(input);
  for (let r = 0; r < 4; r++) {
    s = externalRound(s, RC_INIT[r]);
  }
  for (let r = 0; r < 20; r++) {
    s = internalRound(s, RC_INT[r]);
  }
  for (let r = 0; r < 4; r++) {
    s = externalRound(s, RC_FINAL[r]);
  }
  return s;
}

/**
 * Davies-Meyer feed-forward 2-to-1 Poseidon2 compression (Audit C-01):
 * `compress(left, right)[i] = (P(left || right)[i] + left[i] + right[i]) mod p`.
 */
export function poseidon2Compress(left: Uint32Array, right: Uint32Array): Uint32Array {
  const state = new Uint32Array(16);
  state.set(left.subarray(0, 8), 0);
  state.set(right.subarray(0, 8), 8);
  const permuted = poseidon2Permute(state);
  const digest = new Uint32Array(8);
  for (let i = 0; i < 8; i++) {
    digest[i] = addMod(addMod(permuted[i], left[i]), right[i]);
  }
  return digest;
}

/**
 * Domain-separated 2-permutation Poseidon2 sponge for note commitments (Audit C-01 + C-04):
 *   s1 = P(secret || IV_COMMIT)
 *   commitment = P((s1[0..8] + nullifier) || s1[8..16])[0..8]
 */
export function poseidon2CommitNote(secret: Uint32Array, nullifier: Uint32Array): Uint32Array {
  const in1 = new Uint32Array(16);
  in1.set(secret.subarray(0, 8), 0);
  for (let i = 0; i < 8; i++) {
    in1[8 + i] = IV_COMMIT[i];
  }
  const s1 = poseidon2Permute(in1);

  const in2 = new Uint32Array(16);
  for (let i = 0; i < 8; i++) {
    in2[i] = addMod(s1[i], nullifier[i]);
    in2[8 + i] = s1[8 + i];
  }
  const s2 = poseidon2Permute(in2);
  return new Uint32Array(s2.subarray(0, 8));
}

export function packDigest(limbs: Uint32Array): Hex {
  const bytes = new Uint8Array(32);
  const view = new DataView(bytes.buffer);
  for (let i = 0; i < 8; i++) {
    view.setUint32(i * 4, limbs[i], false);
  }
  return toHex(bytes);
}

export function unpackDigest(hex: Hex): Uint32Array | null {
  const bytes = toBytes(hex);
  if (bytes.length !== 32) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const limbs = new Uint32Array(8);
  for (let i = 0; i < 8; i++) {
    const v = view.getUint32(i * 4, false);
    if (v >= KOALABEAR_MODULUS) return null;
    limbs[i] = v;
  }
  return limbs;
}

export function isCanonicalDigestHex(hex: Hex): boolean {
  return unpackDigest(hex) !== null;
}

/**
 * Derive canonical 8-limb KoalaBear domain tag matching `Poseidon2Air.domainTagExt6`
 * and `prover-zk/src/poseidon2.rs::domain_tag`.
 */
export function computeDomainTag(chainId: number | bigint, poolAddress: Address): Uint32Array {
  const prefix = new TextEncoder().encode('STARK-ETH-POOL-NULLIFIER-V0.1');
  const cidHex = pad(toHex(BigInt(chainId)), { size: 32 });
  const rawHash = keccak256(concat([toHex(prefix), cidHex, poolAddress]));
  const rawBytes = toBytes(rawHash);
  const view = new DataView(rawBytes.buffer, rawBytes.byteOffset, rawBytes.byteLength);
  const tag = new Uint32Array(8);
  for (let i = 0; i < 8; i++) {
    tag[i] = view.getUint32(i * 4, false) & 0x3fffffff;
  }
  return tag;
}

export function computeCommitment(secretHex: Hex, nullifierHex: Hex): Hex {
  const s = unpackDigest(secretHex);
  const n = unpackDigest(nullifierHex);
  if (!s || !n) {
    throw new Error('Secret or nullifier contains non-canonical KoalaBear limb (>= 0x7f000001)');
  }
  return packDigest(poseidon2CommitNote(s, n));
}

export function computeNullifierHash(
  nullifierHex: Hex,
  chainId: number | bigint,
  poolAddress: Address,
): Hex {
  const n = unpackDigest(nullifierHex);
  if (!n) {
    throw new Error('Nullifier contains non-canonical KoalaBear limb (>= 0x7f000001)');
  }
  const tag = computeDomainTag(chainId, poolAddress);
  return packDigest(poseidon2Compress(n, tag));
}

let cachedZeros: Uint32Array[] | null = null;

export function getMerkleZeros(depth = MERKLE_DEPTH): Uint32Array[] {
  if (cachedZeros && cachedZeros.length > depth) {
    return cachedZeros;
  }
  const zeros: Uint32Array[] = [new Uint32Array(ZERO_LEAF)];
  for (let i = 0; i < depth; i++) {
    zeros.push(poseidon2Compress(zeros[i], zeros[i]));
  }
  cachedZeros = zeros;
  return zeros;
}

export interface MerklePathResult {
  root: Hex;
  siblings: Hex[];
}

/**
 * Reconstruct the exact depth-20 IncrementalMerkleTree root and sibling path
 * from ordered on-chain Deposit commitment logs.
 */
export function buildMerklePath(
  commitments: Hex[],
  targetIndex: number,
  depth = MERKLE_DEPTH,
): MerklePathResult {
  if (targetIndex < 0 || targetIndex >= commitments.length) {
    throw new Error(`Leaf index ${targetIndex} out of bounds for ${commitments.length} leaves`);
  }
  const zeros = getMerkleZeros(depth);
  let level: Uint32Array[] = commitments.map((c, idx) => {
    const limbs = unpackDigest(c);
    if (!limbs) {
      throw new Error(`Non-canonical commitment at leaf index ${idx}`);
    }
    return limbs;
  });

  const siblings: Hex[] = [];
  let idx = targetIndex;

  for (let d = 0; d < depth; d++) {
    const sibIdx = idx ^ 1;
    const sibling = sibIdx < level.length ? level[sibIdx] : zeros[d];
    siblings.push(packDigest(sibling));

    const nextLen = Math.ceil(level.length / 2);
    const next: Uint32Array[] = new Array(nextLen);
    for (let pair = 0; pair < nextLen; pair++) {
      const l = level[2 * pair];
      const r = 2 * pair + 1 < level.length ? level[2 * pair + 1] : zeros[d];
      next[pair] = poseidon2Compress(l, r);
    }
    level = next;
    idx >>= 1;
  }

  return {
    root: packDigest(level[0]),
    siblings,
  };
}

/**
 * Compute exact conjectured capacity union-bound security bits over F_{p^6}
 * matching `ProverConfig::conjectured_security_bits_f64()` in `prover-zk/src/prover.rs`.
 */
export function computeConjecturedSecurityBits(
  logBlowup: number,
  friRounds: number,
  friQueries: number,
  friPowBits: number,
): number {
  const fExt = Math.pow(KOALABEAR_MODULUS, 6);
  const rho = Math.pow(2, -logBlowup);
  const epsAirOod = (175.0 + 5084.0) / fExt;
  const epsCommit = (59.0 + friRounds) / fExt;
  const epsQuery = Math.pow(2, -friPowBits) * Math.pow(rho, friQueries);
  return Math.floor(-Math.log2(epsAirOod + epsCommit + epsQuery));
}

/**
 * Compute strict proven BCIKS20 parameterized-curve Johnson union-bound security bits over F_{p^6}
 * matching `ProverConfig::bciks20_proven_security_bits_f64()` in `prover-zk/src/prover.rs`.
 */
export function computeBciks20ProvenSecurityBits(
  logBlowup: number,
  friRounds: number,
  friQueries: number,
  friPowBits: number,
  logTraceLen = 10,
): number {
  const fExt = Math.pow(KOALABEAR_MODULUS, 6);
  const rho = Math.pow(2, -logBlowup);
  const traceLen = 1 << logTraceLen;
  const d0 = traceLen * Math.pow(2, logBlowup);
  let sumDSq = 0;
  for (let r = 0; r < friRounds; r++) {
    const dr = d0 / Math.pow(2, r);
    sumDSq += dr * dr;
  }
  const lDeep = 59.0; // 2 * 27 + 6 - 1
  const sqrtRho = Math.sqrt(rho);
  const rho15 = Math.pow(rho, 1.5);
  let best = 0;
  for (let m = 3; m < 300; m++) {
    const omd = sqrtRho * (1.0 + 1.0 / (2.0 * m));
    if (omd >= 1.0) continue;
    const c = Math.pow(m + 0.5, 7) / (3.0 * rho15);
    const epsCommit = (lDeep * c * d0 * d0 + c * sumDSq) / fExt;
    const epsOod = (((m + 0.5) / sqrtRho) * 5084.0 + 175.0) / fExt;
    const epsQuery = Math.pow(2, -friPowBits) * Math.pow(omd, friQueries);
    const tot = epsCommit + epsOod + epsQuery;
    if (tot < 1.0) {
      const bits = -Math.log2(tot);
      if (bits > best) best = bits;
    }
  }
  return best;
}

/**
 * Sample 8 cryptographically uniform canonical KoalaBear limbs using Web Crypto CSPRNG
 * with rejection sampling (zero modulo bias).
 */
export function randomCanonicalField8(): Hex {
  const limbs = new Uint32Array(8);
  const buf = new Uint32Array(16);
  for (let i = 0; i < 8; i++) {
    let accepted = false;
    while (!accepted) {
      crypto.getRandomValues(buf);
      for (let j = 0; j < buf.length; j++) {
        const candidate = buf[j] & 0x7fffffff;
        if (candidate < KOALABEAR_MODULUS) {
          limbs[i] = candidate;
          accepted = true;
          break;
        }
      }
    }
  }
  return packDigest(limbs);
}
