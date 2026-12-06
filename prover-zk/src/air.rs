//! Depth-20 Privacy Pool Poseidon2-KoalaBear16 AIR (Audit-Hardened Alpha):
//! - Domain-separated 2-permutation Poseidon2 sponge commitment (`IV_COMMIT`)
//! - Davies-Meyer feed-forward 2-to-1 Merkle compression (`P(L || R)[0..8] + L + R`)
//! - Davies-Meyer feed-forward domain-separated nullifier hash
//! - 288 CSPRNG Zero-Knowledge trace blinding rows (`rows 736..1023`) + randomized unused `path_bit` rows
//! - Exact constraint evaluator over EF4 matching `contracts/src/verifier/Poseidon2Air.sol` bit-for-bit.

use crate::field::{batch_inv_ef4, EF4, F, MODULUS};
use crate::poseidon2::{
    commit_note, compress, domain_tag, hash_nullifier, permute_trace, INTERNAL_DIAG, IV_COMMIT,
    MERKLE_DEPTH, RC_FINAL, RC_INIT, RC_INT,
};
use rand::Rng;

pub const LOG_TRACE_LEN: usize = 10;
pub const TRACE_LEN: usize = 1024;
pub const TRACE_WIDTH: usize = 27;

/// 5 overlapping quotient chunks of stride 896 (overlap = 128 EF4 coeffs) + 1 dedicated
/// uniform random FRI/DEEP masking polynomial M(X) of degree < 1024 = 6 Ext4 columns total.
pub const QUOTIENT_CHUNKS: usize = 5;
pub const QUOTIENT_STRIDE: usize = 896;
pub const QUOTIENT_OVERLAP: usize = TRACE_LEN - QUOTIENT_STRIDE; // 128
pub const QUOTIENT_COLS: usize = QUOTIENT_CHUNKS + 1; // 6 (Q_0..Q_4 + M)

pub const ACTIVE_ROWS: usize = 736; // 23 blocks x 32 rows (Block 0..22)
pub const ZK_BLINDING_ROWS: usize = TRACE_LEN - ACTIVE_ROWS; // 288 rows (736..1023)

pub const COL_AUX_START: usize = 16;
pub const COL_PATH_BIT: usize = 24;
pub const COL_ACTIVE: usize = 25;
pub const COL_IS_MERKLE: usize = 26;

pub const G_TRACE: F = F(0x334d_48c7); // twoAdicGenerator(10)
pub const OMEGA_32: F = F(0x0a28_f031); // g^32 = twoAdicGenerator(5)
pub const G_29: F = F(0x3b59_316c);
pub const G_31: F = F(0x3f78_50c6);
pub const G_32: F = F(0x0a28_f031);
pub const G_61: F = F(0x6388_43af);
pub const G_62: F = F(0x6364_07e8);
pub const G_63: F = F(0x7e9d_3b2f);
pub const G_95: F = F(0x1acb_5a93);
pub const G_96: F = F(0x5af0_e6ec);
pub const G_734: F = F(0x1477_25c3);
pub const G_735: F = F(0x2c9f_d580);
pub const G_736: F = F(0x3bc4_488e);
pub const G_1023: F = F(0x274e_1d35);
pub const INV_32: F = F(2_064_121_857);
pub const INV_1024: F = F(2_128_625_665);

#[derive(Clone, Debug)]
pub struct WithdrawWitness {
    pub secret: [F; 8],
    pub nullifier: [F; 8],
    pub leaf_index: u32,
    pub merkle_siblings: Vec<[F; 8]>, // length 20
}

#[derive(Clone, Debug)]
pub struct AirPublicContext {
    pub root: [F; 8],
    pub nullifier_hash: [F; 8],
    pub chain_id: u64,
    pub pool_address: [u8; 20],
}

/// Build the full 27 x 1024 blinded ZK-STARK execution trace for a Depth-20 StarkPool withdrawal.
/// Returns `columns[col][row]` and the computed `(commitment, nullifier_hash, root)`.
pub fn build_blinded_trace(
    witness: &WithdrawWitness,
    chain_id: u64,
    pool_address: [u8; 20],
    rng: &mut impl Rng,
) -> (Vec<Vec<F>>, [F; 8], [F; 8], [F; 8]) {
    assert_eq!(witness.merkle_siblings.len(), MERKLE_DEPTH);

    let mut cols = vec![vec![F::ZERO; TRACE_LEN]; TRACE_WIDTH];

    // Public control columns:
    // - active:    1 on rows 0..735, 0 on ZK blinding rows 736..1023
    // - is_merkle: 1 on rows 96..735 (Blocks 3..22), 0 elsewhere
    for r in 0..ACTIVE_ROWS {
        cols[COL_ACTIVE][r] = F::ONE;
    }
    for r in 96..ACTIVE_ROWS {
        cols[COL_IS_MERKLE][r] = F::ONE;
    }

    // Randomize ALL active rows of path_bit with uniform CSPRNG bits in {0, 1} first (Audit C-03),
    // then overwrite the 20 Merkle chaining rows (95, 127, ..., 703) with real leaf_index bits.
    for r in 0..ACTIVE_ROWS {
        cols[COL_PATH_BIT][r] = F::from_canonical(rng.random_range(0..2));
    }

    let mut rand_f = || F::from_canonical(rng.random_range(0..MODULUS));

    // Aux[0..7] on Blocks 0 & 1 (rows 0..63): carries private `nullifier` from Row 0 to Row 63
    for r in 0..64 {
        for i in 0..8 {
            cols[COL_AUX_START + i][r] = witness.nullifier[i];
        }
    }
    // Aux[0..7] on Block 2 (rows 64..95): constant random CSPRNG vector (free of nullifier!)
    let mut b2_aux = [F::ZERO; 8];
    for x in &mut b2_aux {
        *x = rand_f();
    }
    for r in 64..96 {
        for i in 0..8 {
            cols[COL_AUX_START + i][r] = b2_aux[i];
        }
    }

    // Block 0 (rows 0..31): nullifierHash = compress_ff(nullifier, domainTag(chainId, poolAddress))
    let tag = domain_tag(chain_id, pool_address);
    let mut nul_in = [F::ZERO; 16];
    nul_in[0..8].copy_from_slice(&witness.nullifier);
    nul_in[8..16].copy_from_slice(&tag);
    let nul_raw = write_poseidon2_block(&mut cols, 0, nul_in, false, false, &mut rand_f);
    let mut nullifier_hash = [F::ZERO; 8];
    for i in 0..8 {
        nullifier_hash[i] = nul_raw[i].add(witness.nullifier[i]).add(tag[i]);
    }
    assert_eq!(nullifier_hash, hash_nullifier(witness.nullifier, chain_id, pool_address));

    // Block 1 (rows 32..63): Commitment sponge perm 1: s1 = P(secret || IV_COMMIT)
    // Carry full 16-lane state across steps 29..31 so capacity s1[8..15] reaches Row 63!
    let mut comm1_in = [F::ZERO; 16];
    comm1_in[0..8].copy_from_slice(&witness.secret);
    for i in 0..8 {
        comm1_in[8 + i] = F::from_canonical(IV_COMMIT[i]);
    }
    write_poseidon2_block(&mut cols, 1, comm1_in, false, true, &mut rand_f);

    // Block 2 (rows 64..95): Commitment sponge perm 2:
    // Row 64 input = (s1[0..8] + nullifier) || s1[8..16], squeeze s2[0..8] = commitment
    let mut comm2_in = [F::ZERO; 16];
    for i in 0..8 {
        comm2_in[i] = cols[i][63].add(witness.nullifier[i]);
        comm2_in[8 + i] = cols[8 + i][63];
    }
    let commitment = write_poseidon2_block(&mut cols, 2, comm2_in, false, false, &mut rand_f);
    assert_eq!(commitment, commit_note(witness.secret, witness.nullifier));

    // Blocks 3..22 (rows 96..735): 20-level Davies-Meyer feed-forward Merkle path from commitment to root
    let mut cur_hash = commitment;
    for level in 0..MERKLE_DEPTH {
        let bit = ((witness.leaf_index >> level) & 1) as u32;
        // Set path_bit at Step 31 of preceding block (block `2 + level`, row `(2 + level)*32 + 31`)
        let chain_row = (2 + level) * 32 + 31;
        cols[COL_PATH_BIT][chain_row] = F::from_canonical(bit);

        let sib = witness.merkle_siblings[level];
        let mut input = [F::ZERO; 16];
        if bit == 0 {
            input[0..8].copy_from_slice(&cur_hash);
            input[8..16].copy_from_slice(&sib);
        } else {
            input[0..8].copy_from_slice(&sib);
            input[8..16].copy_from_slice(&cur_hash);
        }
        cur_hash = write_poseidon2_block(&mut cols, 3 + level, input, true, false, &mut rand_f);
    }

    // Verify computed root matches direct feed-forward compression
    let mut check_cur = commitment;
    for level in 0..MERKLE_DEPTH {
        let bit = (witness.leaf_index >> level) & 1;
        check_cur = if bit == 0 {
            compress(check_cur, witness.merkle_siblings[level])
        } else {
            compress(witness.merkle_siblings[level], check_cur)
        };
    }
    assert_eq!(cur_hash, check_cur);

    // Zero-Knowledge Blinding (Layer 1): fill ALL 288 unconstrained rows (736..1023) of all 25
    // secret-bearing columns (state[0..15], aux[0..7], path_bit) with uniform CSPRNG elements!
    for r in ACTIVE_ROWS..TRACE_LEN {
        for c in 0..25 {
            cols[c][r] = rand_f();
        }
    }

    (cols, commitment, nullifier_hash, cur_hash)
}

fn write_poseidon2_block(
    cols: &mut [Vec<F>],
    block_idx: usize,
    input: [F; 16],
    is_merkle_ff: bool,
    carry_capacity: bool,
    rand_f: &mut impl FnMut() -> F,
) -> [F; 8] {
    let base = block_idx * 32;
    let states = permute_trace(input);
    for s in 0..30 {
        for j in 0..16 {
            cols[j][base + s] = states[s][j];
        }
    }

    let mut digest = [F::ZERO; 8];
    if is_merkle_ff {
        // Carry aux[0..7] = L + R across steps 0..29; randomize aux on steps 30..31
        let mut lr_sum = [F::ZERO; 8];
        for i in 0..8 {
            lr_sum[i] = input[i].add(input[8 + i]);
            digest[i] = states[29][i].add(lr_sum[i]);
        }
        for s in 0..30 {
            for i in 0..8 {
                cols[COL_AUX_START + i][base + s] = lr_sum[i];
            }
        }
        for s in 30..32 {
            for i in 0..8 {
                cols[COL_AUX_START + i][base + s] = rand_f();
            }
        }
    } else {
        digest.copy_from_slice(&states[29][0..8]);
    }

    for s in 30..32 {
        for j in 0..8 {
            cols[j][base + s] = digest[j];
        }
        for j in 8..16 {
            cols[j][base + s] = if carry_capacity {
                states[29][j]
            } else {
                rand_f()
            };
        }
    }

    digest
}

#[inline]
fn fold(acc: EF4, alpha: EF4, c: EF4) -> EF4 {
    acc.mul(alpha).add(c)
}

fn mds4_ef4(x: [EF4; 4]) -> [EF4; 4] {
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

fn mds_light_16_ef4(s: [EF4; 16]) -> [EF4; 16] {
    let mut out = [EF4::ZERO; 16];
    let mut sums = [EF4::ZERO; 4];
    for c in 0..4 {
        let b = c * 4;
        let y = mds4_ef4([s[b], s[b + 1], s[b + 2], s[b + 3]]);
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

/// Evaluate the exact Depth-20 Privacy Pool AIR combined constraint numerator `C(z)`,
/// `z^QUOTIENT_STRIDE` (`z^896`), and `Z_H(z)` at any point `z` in `EF4 \ H`.
/// Bit-for-bit identical to `Poseidon2Air.evaluateConstraintsAtOod`.
pub fn evaluate_constraints_at_point(
    tc: &[EF4; TRACE_WIDTH],
    tn: &[EF4; TRACE_WIDTH],
    ctx: &AirPublicContext,
    z: EF4,
    alpha: EF4,
) -> (EF4, EF4, EF4) {
    // zeta = z^32 (5 squarings), z128 = zeta^4, z256 = z128^2, z512 = z256^2,
    // z_pow_stride = z^896 = z512 * z256 * z128, z_pow_n = z^1024 = z512^2
    let mut zeta = z;
    for _ in 0..5 {
        zeta = zeta.square();
    }
    let z128 = zeta.square().square();
    let z256 = z128.square();
    let z512 = z256.square();
    let z_pow_stride = z512.mul(z256).mul(z128);
    let z_pow_n = z512.square();
    let z_h = z_pow_n.sub(EF4::ONE);

    // Collect 41 denominators (32 periodic + 9 boundary) for ONE batch inversion
    let mut denoms = [EF4::ZERO; 41];
    let mut omega_pows = [F::ZERO; 32];
    let mut w_pow = F::ONE;
    for s in 0..32 {
        omega_pows[s] = w_pow;
        denoms[s] = zeta.sub(EF4::from_base(w_pow));
        w_pow = w_pow.mul(OMEGA_32);
    }
    denoms[32] = z.sub(EF4::ONE); // L_0
    denoms[33] = z.sub(EF4::from_base(G_29)); // L_29
    denoms[34] = z.sub(EF4::from_base(G_32)); // L_32
    denoms[35] = z.sub(EF4::from_base(G_61)); // L_61
    denoms[36] = z.sub(EF4::from_base(G_62)); // L_62
    denoms[37] = z.sub(EF4::from_base(G_63)); // L_63
    denoms[38] = z.sub(EF4::from_base(G_96)); // L_96
    denoms[39] = z.sub(EF4::from_base(G_734)); // L_734
    denoms[40] = z.sub(EF4::from_base(G_736)); // L_736

    let invs = batch_inv_ef4(&denoms);
    let zh_inv32 = z_h.mul_base(INV_32);
    let mut p = [EF4::ZERO; 32];
    for s in 0..32 {
        p[s] = invs[s].mul_base(omega_pows[s]).mul(zh_inv32);
    }

    let zh_invn = z_h.mul_base(INV_1024);
    let l0 = invs[32].mul(zh_invn);
    let l29 = invs[33].mul_base(G_29).mul(zh_invn);
    let l32 = invs[34].mul_base(G_32).mul(zh_invn);
    let l61 = invs[35].mul_base(G_61).mul(zh_invn);
    let l62 = invs[36].mul_base(G_62).mul(zh_invn);
    let l63 = invs[37].mul_base(G_63).mul(zh_invn);
    let l96 = invs[38].mul_base(G_96).mul(zh_invn);
    let l734 = invs[39].mul_base(G_734).mul(zh_invn);
    let l736 = invs[40].mul_base(G_736).mul(zh_invn);

    let active = tc[COL_ACTIVE];
    let is_merkle = tc[COL_IS_MERKLE];
    let one_minus_merkle = EF4::ONE.sub(is_merkle);
    let path_bit = tc[COL_PATH_BIT];
    let mut acc = EF4::ZERO;

    // 1. Control booleanity: active, is_merkle, active * path_bit
    acc = fold(acc, alpha, active.mul(EF4::ONE.sub(active)));
    acc = fold(acc, alpha, is_merkle.mul(one_minus_merkle));
    acc = fold(acc, alpha, active.mul(path_bit.mul(EF4::ONE.sub(path_bit))));

    // 2. active schedule: 1 on rows 0..735, 0 on rows 736..1023
    acc = fold(acc, alpha, l0.mul(active.sub(EF4::ONE)));
    acc = fold(acc, alpha, l736.mul(active));
    let z_minus_g735 = z.sub(EF4::from_base(G_735));
    let z_minus_g1023 = z.sub(EF4::from_base(G_1023));
    acc = fold(
        acc,
        alpha,
        z_minus_g735
            .mul(z_minus_g1023)
            .mul(tn[COL_ACTIVE].sub(active)),
    );

    // 3. is_merkle schedule: 0 on rows 0..95 & 736..1023, 1 on rows 96..735
    acc = fold(acc, alpha, l0.mul(is_merkle));
    acc = fold(acc, alpha, l96.mul(is_merkle.sub(EF4::ONE)));
    acc = fold(acc, alpha, l736.mul(is_merkle));
    let z_minus_g95 = z.sub(EF4::from_base(G_95));
    acc = fold(
        acc,
        alpha,
        z_minus_g95
            .mul(z_minus_g735)
            .mul(tn[COL_IS_MERKLE].sub(is_merkle)),
    );

    // 4. Block 0 (Nullifier hash with Davies-Meyer feed-forward):
    //    Row 0: state[8..15] == domainTag, aux[0..7] == state[0..7] (nullifier)
    //    Row 29: state[0..7] + aux[0..7] + domainTag == publicInputs.nullifierHash
    let tag = domain_tag(ctx.chain_id, ctx.pool_address);
    for i in 0..8 {
        acc = fold(acc, alpha, l0.mul(tc[8 + i].sub(EF4::from_base(tag[i]))));
    }
    for i in 0..8 {
        acc = fold(acc, alpha, l0.mul(tc[COL_AUX_START + i].sub(tc[i])));
    }
    for i in 0..8 {
        let ff_out = tc[i]
            .add(tc[COL_AUX_START + i])
            .add(EF4::from_base(tag[i]));
        acc = fold(
            acc,
            alpha,
            l29.mul(ff_out.sub(EF4::from_base(ctx.nullifier_hash[i]))),
        );
    }

    // 5. Aux carry on non-Merkle active rows (0..62 and 64..94):
    //    active * (1 - is_merkle) * (z - g^63) * (z - g^95) * (aux_next - aux) == 0
    let z_minus_g63 = z.sub(EF4::from_base(G_63));
    let nul_carry_sel = active
        .mul(one_minus_merkle)
        .mul(z_minus_g63.mul(z_minus_g95));
    for i in 0..8 {
        acc = fold(
            acc,
            alpha,
            nul_carry_sel.mul(tn[COL_AUX_START + i].sub(tc[COL_AUX_START + i])),
        );
    }

    // 6. Commitment Sponge Block 1 -> Block 2:
    //    Row 32: state[8..15] == IV_COMMIT
    //    Rows 61, 62: carry capacity state[8..15] -> next row
    //    Row 63: absorb nullifier (aux) into rate tn[0..7] = tc[0..7] + aux[0..7], preserve capacity tn[8..15] = tc[8..15]
    for i in 0..8 {
        acc = fold(
            acc,
            alpha,
            l32.mul(tc[8 + i].sub(EF4::from_base(F::from_canonical(IV_COMMIT[i])))),
        );
    }
    let cap_carry_sel = l61.add(l62);
    for i in 0..8 {
        acc = fold(acc, alpha, cap_carry_sel.mul(tn[8 + i].sub(tc[8 + i])));
    }
    for i in 0..8 {
        acc = fold(
            acc,
            alpha,
            l63.mul(tn[i].sub(tc[i].add(tc[COL_AUX_START + i]))),
        );
    }
    for i in 0..8 {
        acc = fold(acc, alpha, l63.mul(tn[8 + i].sub(tc[8 + i])));
    }

    // 7. Merkle Davies-Meyer feed-forward aux capture (Step 0) & carry (Steps 0..28):
    //    is_merkle * P[0] * (aux[i] - state[i] - state[8+i]) == 0
    //    is_merkle * (1 - P[29] - P[30] - P[31]) * (aux_next[i] - aux[i]) == 0
    let merkle_cap_sel = is_merkle.mul(p[0]);
    for i in 0..8 {
        acc = fold(
            acc,
            alpha,
            merkle_cap_sel.mul(tc[COL_AUX_START + i].sub(tc[i].add(tc[8 + i]))),
        );
    }
    let merkle_aux_carry_sel = is_merkle.mul(EF4::ONE.sub(p[29].add(p[30]).add(p[31])));
    for i in 0..8 {
        acc = fold(
            acc,
            alpha,
            merkle_aux_carry_sel.mul(tn[COL_AUX_START + i].sub(tc[COL_AUX_START + i])),
        );
    }

    // 8. Poseidon2 Step 0: initial MDS light layer
    let mut init_in = [EF4::ZERO; 16];
    init_in.copy_from_slice(&tc[0..16]);
    let init_out = mds_light_16_ef4(init_in);
    let init_sel = active.mul(p[0]);
    for j in 0..16 {
        acc = fold(acc, alpha, init_sel.mul(tn[j].sub(init_out[j])));
    }

    // 9. Poseidon2 External rounds (steps 1..4, 25..28)
    let is_ext = p[1]
        .add(p[2])
        .add(p[3])
        .add(p[4])
        .add(p[25])
        .add(p[26])
        .add(p[27])
        .add(p[28]);
    let mut ext_rc = [EF4::ZERO; 16];
    for r in 0..4 {
        for j in 0..16 {
            ext_rc[j] = ext_rc[j].add(p[1 + r].mul_base(F::from_canonical(RC_INIT[r][j])));
            ext_rc[j] = ext_rc[j].add(p[25 + r].mul_base(F::from_canonical(RC_FINAL[r][j])));
        }
    }
    let mut ext_sbox = [EF4::ZERO; 16];
    for j in 0..16 {
        ext_sbox[j] = tc[j].add(ext_rc[j]).cube();
    }
    let ext_out = mds_light_16_ef4(ext_sbox);
    let ext_sel = active.mul(is_ext);
    for j in 0..16 {
        acc = fold(acc, alpha, ext_sel.mul(tn[j].sub(ext_out[j])));
    }

    // 10. Poseidon2 Internal rounds (steps 5..24)
    let mut is_int = EF4::ZERO;
    let mut rc_int0 = EF4::ZERO;
    for r in 0..20 {
        is_int = is_int.add(p[5 + r]);
        rc_int0 = rc_int0.add(p[5 + r].mul_base(F::from_canonical(RC_INT[r])));
    }
    let mut int_s = [EF4::ZERO; 16];
    int_s[0] = tc[0].add(rc_int0).cube();
    let mut int_sum = int_s[0];
    for j in 1..16 {
        int_s[j] = tc[j];
        int_sum = int_sum.add(int_s[j]);
    }
    let int_sel = active.mul(is_int);
    for j in 0..16 {
        let int_out_j = int_sum.add(int_s[j].mul_base(F::from_canonical(INTERNAL_DIAG[j])));
        acc = fold(acc, alpha, int_sel.mul(tn[j].sub(int_out_j)));
    }

    // 11. Step 29 -> 30 -> 31 digest finalization & carry:
    //     - Non-Merkle blocks (0, 1, 2) at Step 29: direct carry tn[i] == tc[i]
    //     - Merkle blocks (3..22) at Step 29: Davies-Meyer feed-forward tn[i] == tc[i] + aux[i]
    //     - All active blocks at Step 30: direct carry tn[i] == tc[i]
    let non_merkle_29 = active.mul(one_minus_merkle).mul(p[29]);
    let merkle_29 = is_merkle.mul(p[29]);
    let carry_30 = active.mul(p[30]);
    for i in 0..8 {
        acc = fold(acc, alpha, non_merkle_29.mul(tn[i].sub(tc[i])));
        acc = fold(
            acc,
            alpha,
            merkle_29.mul(tn[i].sub(tc[i].add(tc[COL_AUX_START + i]))),
        );
        acc = fold(acc, alpha, carry_30.mul(tn[i].sub(tc[i])));
    }

    // 12. Inter-block Merkle chaining at Step 31 of Blocks 2..21 (rows 95..703)
    let z_minus_g31 = z.sub(EF4::from_base(G_31));
    let chain_sel = active
        .mul(p[31])
        .mul(z_minus_g31.mul(z_minus_g63).mul(z_minus_g735));
    let sel_left = chain_sel.mul(EF4::ONE.sub(path_bit));
    let sel_right = chain_sel.mul(path_bit);
    for i in 0..8 {
        acc = fold(acc, alpha, sel_left.mul(tn[i].sub(tc[i])));
    }
    for i in 0..8 {
        acc = fold(acc, alpha, sel_right.mul(tn[8 + i].sub(tc[i])));
    }

    // 13. Row 734 (Block 22 Step 30, after feed-forward): state[0..7] == publicInputs.root
    for i in 0..8 {
        acc = fold(
            acc,
            alpha,
            l734.mul(tc[i].sub(EF4::from_base(ctx.root[i]))),
        );
    }

    (acc, z_pow_stride, z_h)
}
