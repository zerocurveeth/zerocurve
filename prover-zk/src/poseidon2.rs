//! Exact Plonky3 `default_koalabear_poseidon2_16()` permutation, Davies-Meyer feed-forward
//! 2-to-1 Merkle compression, domain-separated 2-permutation commitment sponge,
//! Depth-20 incremental Merkle tree (matching `IncrementalMerkleTree.sol` bit-for-bit),
//! and domain-separated nullifier hash derivation.

use crate::field::{F, INV_TWO, MODULUS};
use tiny_keccak::{Hasher, Keccak};

pub const WIDTH: usize = 16;
pub const DIGEST_LEN: usize = 8;
pub const MERKLE_DEPTH: usize = 20;

/// Canonical 240-bit commitment sponge capacity IV derived from
/// `keccak256("STARK-ETH-POOL-COMMITMENT-V0.1")` with 30-bit masked big-endian limbs.
pub const IV_COMMIT: [u32; 8] = [
    0x1ee0_8a2c,
    0x14c4_972a,
    0x3879_1a0c,
    0x29de_3aa1,
    0x1db9_0dca,
    0x0fff_8683,
    0x1729_a312,
    0x1d9e_f107,
];

/// Nothing-up-my-sleeve canonical empty-leaf digest derived from
/// `keccak256("STARK-ETH-POOL-ZERO-LEAF-V0.1")` with 30-bit masked big-endian limbs.
pub const ZERO_LEAF: [u32; 8] = [
    0x3169_f040,
    0x3725_4152,
    0x3d06_101e,
    0x1fb5_11d2,
    0x2a8b_e642,
    0x09d0_ece1,
    0x1a36_b571,
    0x2c81_6858,
];

/// Exact Plonky3 Grain LFSR external initial round constants (4 rounds x 16 lanes).
pub const RC_INIT: [[u32; 16]; 4] = [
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

/// Exact Plonky3 Grain LFSR external final round constants (4 rounds x 16 lanes).
pub const RC_FINAL: [[u32; 16]; 4] = [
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

/// Exact Plonky3 Grain LFSR internal round constants (20 rounds, lane 0 only).
pub const RC_INT: [u32; 20] = [
    0x54dfeb5d, 0x7d40afd6, 0x722cb316, 0x106a4573, 0x45a7ccdb, 0x44061375, 0x154077a5, 0x45744faa,
    0x4eb5e5ee, 0x3794e83f, 0x47c7093c, 0x5694903c, 0x69cb6299, 0x373df84c, 0x46a0df58, 0x46b8758a,
    0x3241ebcb, 0x0b09d233, 0x1af42357, 0x1e66cec2,
];

/// Plonky3 KoalaBear width-16 internal diagonal matrix V.
pub const INTERNAL_DIAG: [u32; 16] = [
    MODULUS - 2,
    1,
    2,
    INV_TWO,
    3,
    4,
    MODULUS - INV_TWO,
    MODULUS - 3,
    MODULUS - 4,
    2_122_383_361,
    1_864_368_129,
    2_130_706_306,
    8_323_072,
    266_338_304,
    133_169_152,
    127,
];

#[inline]
pub fn mds4(x: [F; 4]) -> [F; 4] {
    let t01 = x[0].add(x[1]);
    let t23 = x[2].add(x[3]);
    let t0123 = t01.add(t23);
    let t01123 = t0123.add(x[1]);
    let t01233 = t0123.add(x[3]);
    [
        t01123.add(t01),
        t01123.add(x[2].add(x[2])),
        t01233.add(t23),
        t01233.add(x[0].add(x[0])),
    ]
}

pub fn mds_light_16(s: [F; 16]) -> [F; 16] {
    let mut out = [F::ZERO; 16];
    let mut sums = [F::ZERO; 4];
    for c in 0..4 {
        let b = c * 4;
        let y = mds4([s[b], s[b + 1], s[b + 2], s[b + 3]]);
        for i in 0..4 {
            out[b + i] = y[i];
            sums[i] = sums[i].add(y[i]);
        }
    }
    for c in 0..4 {
        let b = c * 4;
        for i in 0..4 {
            out[b + i] = out[b + i].add(sums[i]);
        }
    }
    out
}

pub fn external_round_step(s: [F; 16], rc: &[u32; 16]) -> [F; 16] {
    let mut t = [F::ZERO; 16];
    for i in 0..16 {
        t[i] = s[i].add(F::from_canonical(rc[i])).cube();
    }
    mds_light_16(t)
}

pub fn internal_round_step(s: [F; 16], rc0: u32) -> [F; 16] {
    let mut t = s;
    t[0] = t[0].add(F::from_canonical(rc0)).cube();
    let mut sum = F::ZERO;
    for x in &t {
        sum = sum.add(*x);
    }
    let mut out = [F::ZERO; 16];
    for i in 0..16 {
        out[i] = sum.add(t[i].mul(F::from_canonical(INTERNAL_DIAG[i])));
    }
    out
}

pub fn permute(input: [F; 16]) -> [F; 16] {
    let mut s = mds_light_16(input);
    for rc in &RC_INIT {
        s = external_round_step(s, rc);
    }
    for &rc0 in &RC_INT {
        s = internal_round_step(s, rc0);
    }
    for rc in &RC_FINAL {
        s = external_round_step(s, rc);
    }
    s
}

/// Produce all 30 intermediate states of a single Poseidon2_16 permutation:
/// `states[0] = input`, `states[1] = mds_light(input)`, ..., `states[29] = permute(input)`.
pub fn permute_trace(input: [F; 16]) -> [[F; 16]; 30] {
    let mut states = [[F::ZERO; 16]; 30];
    states[0] = input;
    states[1] = mds_light_16(states[0]);
    for r in 0..4 {
        states[2 + r] = external_round_step(states[1 + r], &RC_INIT[r]);
    }
    for r in 0..20 {
        states[6 + r] = internal_round_step(states[5 + r], RC_INT[r]);
    }
    for r in 0..4 {
        states[26 + r] = external_round_step(states[25 + r], &RC_FINAL[r]);
    }
    states
}

/// Davies-Meyer feed-forward 2-to-1 Poseidon2 compression for Merkle tree internal nodes:
/// `compress(left, right)[i] = (P(left || right)[i] + left[i] + right[i]) mod p`.
/// Eliminates raw-permutation preimage inversion (Audit C-01).
pub fn compress(left: [F; 8], right: [F; 8]) -> [F; 8] {
    let mut input = [F::ZERO; 16];
    input[0..8].copy_from_slice(&left);
    input[8..16].copy_from_slice(&right);
    let out = permute(input);
    let mut digest = [F::ZERO; 8];
    for i in 0..8 {
        digest[i] = out[i].add(left[i]).add(right[i]);
    }
    digest
}

/// Domain-separated 2-permutation Poseidon2 sponge for note commitments (Audit C-01 + C-04):
///   s1 = P(secret || IV_COMMIT)
///   commitment = P((s1[0..8] + nullifier) || s1[8..16])[0..8]
pub fn commit_note(secret: [F; 8], nullifier: [F; 8]) -> [F; 8] {
    let mut in1 = [F::ZERO; 16];
    in1[0..8].copy_from_slice(&secret);
    for i in 0..8 {
        in1[8 + i] = F::from_canonical(IV_COMMIT[i]);
    }
    let s1 = permute(in1);

    let mut in2 = [F::ZERO; 16];
    for i in 0..8 {
        in2[i] = s1[i].add(nullifier[i]);
        in2[8 + i] = s1[8 + i];
    }
    let s2 = permute(in2);

    let mut digest = [F::ZERO; 8];
    digest.copy_from_slice(&s2[0..8]);
    digest
}

/// Domain-separated Davies-Meyer feed-forward nullifier hash:
///   nullifierHash = compress(nullifier, domain_tag(chain_id, pool_address))
pub fn hash_nullifier(nullifier: [F; 8], chain_id: u64, pool_address: [u8; 20]) -> [F; 8] {
    let tag = domain_tag(chain_id, pool_address);
    compress(nullifier, tag)
}

/// Canonical empty-leaf value matching `IncrementalMerkleTree.ZERO_VALUE`.
pub fn zero_leaf() -> [F; 8] {
    let mut out = [F::ZERO; 8];
    for i in 0..8 {
        out[i] = F::from_canonical(ZERO_LEAF[i]);
    }
    out
}

pub fn pack_digest(digest: [F; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&digest[i].0.to_be_bytes());
    }
    out
}

pub fn unpack_digest(bytes: &[u8; 32]) -> Option<[F; 8]> {
    let mut out = [F::ZERO; 8];
    for i in 0..8 {
        let v = u32::from_be_bytes([
            bytes[4 * i],
            bytes[4 * i + 1],
            bytes[4 * i + 2],
            bytes[4 * i + 3],
        ]);
        if v >= MODULUS {
            return None;
        }
        out[i] = F::from_canonical(v);
    }
    Some(out)
}

/// Derive canonical 8-element KoalaBear domain tag matching `Poseidon2Air.domainTagExt6`.
pub fn domain_tag(chain_id: u64, pool_address: [u8; 20]) -> [F; 8] {
    let mut hasher = Keccak::v256();
    hasher.update(b"STARK-ETH-POOL-NULLIFIER-V0.1");
    let mut cid_be = [0u8; 32];
    cid_be[24..32].copy_from_slice(&chain_id.to_be_bytes());
    hasher.update(&cid_be);
    hasher.update(&pool_address);
    let mut raw = [0u8; 32];
    hasher.finalize(&mut raw);

    let mut tag = [F::ZERO; 8];
    for i in 0..8 {
        let lane = u32::from_be_bytes([
            raw[4 * i],
            raw[4 * i + 1],
            raw[4 * i + 2],
            raw[4 * i + 3],
        ]) & 0x3fff_ffff;
        tag[i] = F::from_canonical(lane);
    }
    tag
}

/// Precompute empty-subtree zero hashes `zeros[0..=depth]` matching `IncrementalMerkleTree.sol`.
pub fn merkle_zeros(depth: usize) -> Vec<[F; 8]> {
    let mut z = Vec::with_capacity(depth + 1);
    z.push(zero_leaf());
    for i in 0..depth {
        z.push(compress(z[i], z[i]));
    }
    z
}

/// Compute Merkle root & depth-20 authentication path for inserting a single leaf at index 0
/// into an empty tree (or after inserting `prior_leaves` before `leaf`).
pub fn build_incremental_tree_path(
    leaves: &[[F; 8]],
    target_index: usize,
    depth: usize,
) -> ([F; 8], Vec<[F; 8]>) {
    assert!(target_index < leaves.len());
    let zeros = merkle_zeros(depth);
    let mut level: Vec<[F; 8]> = leaves.to_vec();
    let mut path = Vec::with_capacity(depth);
    let mut idx = target_index;

    for d in 0..depth {
        let sib_idx = idx ^ 1;
        let sibling = if sib_idx < level.len() {
            level[sib_idx]
        } else {
            zeros[d]
        };
        path.push(sibling);

        let next_len = (level.len() + 1) / 2;
        let mut next = Vec::with_capacity(next_len);
        for pair in 0..next_len {
            let l = level[2 * pair];
            let r = if 2 * pair + 1 < level.len() {
                level[2 * pair + 1]
            } else {
                zeros[d]
            };
            next.push(compress(l, r));
        }
        level = next;
        idx >>= 1;
    }

    (level[0], path)
}
