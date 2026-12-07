//! Full curve-free KoalaBear/Ext4 ZK-STARK Prover & Local Reference Verifier
//! with 3-Layer Perfect Zero-Knowledge Blinding (Trace + Overlapping Quotient Chunks + FRI Masking)
//! producing compact zero-copy binary proofs matching `contracts/src/verifier/StarkVerifier.sol`
//! byte-for-byte.

use crate::air::{
    build_blinded_trace, evaluate_constraints_at_point, AirPublicContext, WithdrawWitness,
    G_TRACE, LOG_TRACE_LEN, QUOTIENT_CHUNKS, QUOTIENT_COLS, QUOTIENT_OVERLAP, QUOTIENT_STRIDE,
    TRACE_LEN, TRACE_WIDTH,
};
use crate::field::{
    batch_inv_ef4, batch_inv_f, coset_eval_ef4, coset_eval_f, coset_interp_ef4,
    eval_base_poly_at_ef4, eval_ef4_poly_at_base, eval_ef4_poly_at_ef4, ntt_f, EF4, F, INV_TWO,
    MODULUS,
};
use crate::merkle::{hash_leaf_base, hash_leaf_ext4, verify_path, KeccakMerkleTree};
use crate::poseidon2::{pack_digest, unpack_digest};
use crate::transcript::KeccakTranscript;
use anyhow::{bail, Result};
use rand::Rng;
use rayon::prelude::*;

pub const DOMAIN_SEPARATOR: &[u8] = b"STARK-ETH-POOL-V0.1-KOALABEAR-KECCAK";

#[derive(Clone, Debug)]
pub struct ProverConfig {
    pub log_blowup: usize,
    pub fri_num_rounds: usize,
    pub fri_num_queries: usize,
    pub fri_pow_bits: usize,
    pub domain_shift: F,
}

impl ProverConfig {
    /// Default Alpha hardened profile matching `Deploy.s.sol` defaults:
    /// rate 1/32 (`log_blowup=5`), 7 FRI rounds (`final_poly_len=8`), 34 queries, 20-bit PoW grinding.
    /// - Exact proof size: 120,756 bytes (withdrawal RLP tx ~121,130 B, strictly under Ethereum L1's
    ///   131,072 B / 128 KiB P2P txpool limit with ~9.9 KiB headroom)
    /// - Conjectured union-bound security: 111.57 bits (capped by F_{p^4} OOD+AIR bound)
    /// - Proven Johnson query+PoW security: 105.00 bits (34 * 2.5 + 20)
    /// - Strict BCIKS20 parameterized-curve union bound: 69.47 bits (F_{p^4} commit ceiling)
    pub fn alpha_default() -> Self {
        Self {
            log_blowup: 5,
            fri_num_rounds: 7,
            fri_num_queries: 34,
            fri_pow_bits: 20,
            domain_shift: F(3),
        }
    }

    /// Alternative rate-1/8 Alpha hardened profile:
    /// rate 1/8 (`log_blowup=3`), 8 FRI rounds, 50 queries, 20-bit PoW grinding.
    /// - Conjectured union-bound security: 111.57 bits
    /// - Proven Johnson query+PoW security: 95.00 bits (50 * 1.5 + 20)
    /// - Strict BCIKS20 parameterized-curve union bound: 76.46 bits (F_{p^4} commit ceiling)
    pub fn alpha_rate8() -> Self {
        Self {
            log_blowup: 3,
            fri_num_rounds: 8,
            fri_num_queries: 50,
            fri_pow_bits: 20,
            domain_shift: F(3),
        }
    }

    /// Backward-compatible alias for the Alpha rate-1/16 default profile.
    pub fn security_100bit_rate16() -> Self {
        Self::alpha_default()
    }

    /// Backward-compatible alias for the Alpha rate-1/8 profile.
    pub fn security_115bit_rate8() -> Self {
        Self::alpha_rate8()
    }

    pub fn log_lde_len(&self) -> usize {
        LOG_TRACE_LEN + self.log_blowup
    }

    pub fn final_poly_len(&self) -> usize {
        1usize << (LOG_TRACE_LEN - self.fri_num_rounds)
    }

    /// Exact conjectured capacity union-bound security bits over F_{p^4}
    /// (accounts for OOD Schwartz-Zippel + AIR alpha-batching + DEEP/FRI commit + query+PoW).
    pub fn conjectured_security_bits_f64(&self) -> f64 {
        let f_ext = (MODULUS as f64).powi(4);
        let rho = 2f64.powi(-(self.log_blowup as i32));
        let eps_air_ood = (175.0 + 5084.0) / f_ext;
        let eps_commit = (59.0 + self.fri_num_rounds as f64) / f_ext;
        let eps_query = 2f64.powi(-(self.fri_pow_bits as i32)) * rho.powi(self.fri_num_queries as i32);
        -(eps_air_ood + eps_commit + eps_query).log2()
    }

    pub fn conjectured_security_bits(&self) -> usize {
        self.conjectured_security_bits_f64().floor() as usize
    }

    /// Proven Johnson query + PoW security bits: `q * (log_blowup / 2) + pow_bits`.
    pub fn johnson_query_security_bits_f64(&self) -> f64 {
        (self.fri_num_queries as f64) * (self.log_blowup as f64) * 0.5 + (self.fri_pow_bits as f64)
    }

    /// Strict proven BCIKS20 parameterized-curve Johnson union-bound security bits over F_{p^4}.
    pub fn bciks20_proven_security_bits_f64(&self) -> f64 {
        let f_ext = (MODULUS as f64).powi(4);
        let rho = 2f64.powi(-(self.log_blowup as i32));
        let d0 = (TRACE_LEN << self.log_blowup) as f64;
        let mut sum_d_sq = 0.0f64;
        for r in 0..self.fri_num_rounds {
            let dr = ((TRACE_LEN << self.log_blowup) >> r) as f64;
            sum_d_sq += dr * dr;
        }
        let l_deep = (TRACE_WIDTH * 2 + QUOTIENT_COLS - 1) as f64; // 59
        let mut best = 0.0f64;
        for m in 3..300 {
            let mf = m as f64;
            let omd = rho.sqrt() * (1.0 + 1.0 / (2.0 * mf));
            if omd >= 1.0 {
                continue;
            }
            let c = (mf + 0.5).powi(7) / (3.0 * rho.powf(1.5));
            let eps_commit = (l_deep * c * d0 * d0 + c * sum_d_sq) / f_ext;
            let eps_ood = (((mf + 0.5) / rho.sqrt()) * 5084.0 + 175.0) / f_ext;
            let eps_query =
                2f64.powi(-(self.fri_pow_bits as i32)) * omd.powi(self.fri_num_queries as i32);
            let tot = eps_commit + eps_ood + eps_query;
            if tot < 1.0 {
                let bits = -tot.log2();
                if bits > best {
                    best = bits;
                }
            }
        }
        best
    }
}

#[derive(Clone, Debug)]
pub struct PublicInputs {
    pub root: [u8; 32],
    pub nullifier_hash: [u8; 32],
    pub recipient: [u8; 20],
    pub relayer: [u8; 20],
    pub fee: u128,
    pub chain_id: u64,
    pub pool_address: [u8; 20],
}

pub struct ProofOutput {
    pub proof_bytes: Vec<u8>,
    pub commitment: [u8; 32],
    pub public_inputs: PublicInputs,
}

fn absorb_public_inputs(tr: &mut KeccakTranscript, pub_in: &PublicInputs) {
    tr.observe_bytes32(&pub_in.root);
    tr.observe_bytes32(&pub_in.nullifier_hash);
    tr.observe_address(&pub_in.recipient);
    tr.observe_address(&pub_in.relayer);
    tr.observe_uint256_u128(pub_in.fee);
    tr.observe_uint256_u64(pub_in.chain_id);
    tr.observe_address(&pub_in.pool_address);
}

#[inline]
fn fri_fold_pair(y0: EF4, y1: EF4, inv_x: F, beta: EF4) -> EF4 {
    let sum = y0.add(y1);
    let diff = y0.sub(y1);
    let even_term = sum.mul_base(F(INV_TWO));
    let odd_scaled = diff.mul_base(F(INV_TWO).mul(inv_x));
    even_term.add(beta.mul(odd_scaled))
}

#[inline]
fn random_ef4(rng: &mut impl Rng) -> EF4 {
    EF4([
        F::from_canonical(rng.random_range(0..MODULUS)),
        F::from_canonical(rng.random_range(0..MODULUS)),
        F::from_canonical(rng.random_range(0..MODULUS)),
        F::from_canonical(rng.random_range(0..MODULUS)),
    ])
}

/// Full DEEP-ALI OOD domain exclusion check (Audit C-05):
/// Rejects `z == 0`, `z in H`, `z in D_0`, and `g * z in D_0`.
pub fn is_valid_ood_point(z: EF4, log_lde: usize, shift: F) -> bool {
    if z == EF4::ZERO {
        return false;
    }
    // Check z in H: z^N == 1
    let mut cur = z;
    for _ in 0..LOG_TRACE_LEN {
        cur = cur.square();
    }
    if cur == EF4::ONE {
        return false;
    }
    // Check z in D_0: (z / shift)^|D_0| == 1
    let inv_shift = shift.inv();
    let check_in_lde = |pt: EF4| -> bool {
        let mut t = pt.mul_base(inv_shift);
        for _ in 0..log_lde {
            t = t.square();
        }
        t == EF4::ONE
    };
    if check_in_lde(z) || check_in_lde(z.mul_base(G_TRACE)) {
        return false;
    }
    true
}

/// Generate a complete, 3-layer ZK-blinded, curve-free STARK withdrawal proof serialized in the
/// exact compact binary format expected by `StarkVerifier.sol`.
pub fn prove_withdraw(
    cfg: &ProverConfig,
    witness: &WithdrawWitness,
    recipient: [u8; 20],
    relayer: [u8; 20],
    fee: u128,
    chain_id: u64,
    pool_address: [u8; 20],
    rng: &mut impl Rng,
) -> Result<ProofOutput> {
    let log_lde = cfg.log_lde_len();
    let lde_len = 1usize << log_lde;
    let half_lde = lde_len >> 1;
    let shift = cfg.domain_shift;

    // 1. Build Layer-1 blinded 27 x 1024 execution trace (288 CSPRNG rows + random unused path_bit)
    let (trace_cols, commitment_f, nullifier_hash_f, root_f) =
        build_blinded_trace(witness, chain_id, pool_address, rng);

    let commitment = pack_digest(commitment_f);
    let public_inputs = PublicInputs {
        root: pack_digest(root_f),
        nullifier_hash: pack_digest(nullifier_hash_f),
        recipient,
        relayer,
        fee,
        chain_id,
        pool_address,
    };
    let air_ctx = AirPublicContext {
        root: root_f,
        nullifier_hash: nullifier_hash_f,
        chain_id,
        pool_address,
    };

    // 2. Interpolate all 27 trace columns over H (size 1024) and evaluate on LDE coset D_0
    let trace_coeffs: Vec<Vec<F>> = trace_cols
        .par_iter()
        .map(|col| {
            let mut c = col.clone();
            ntt_f(&mut c, true);
            c
        })
        .collect();

    let trace_lde_cols: Vec<Vec<F>> = trace_coeffs
        .par_iter()
        .map(|coeffs| coset_eval_f(coeffs, lde_len, shift))
        .collect();

    // Commit trace LDE coset pairs (i, i + half_lde) into Keccak Merkle tree
    let trace_leaves: Vec<[u8; 32]> = (0..half_lde)
        .into_par_iter()
        .map(|i| {
            let mut pair = [F::ZERO; TRACE_WIDTH * 2];
            for col in 0..TRACE_WIDTH {
                pair[col] = trace_lde_cols[col][i];
                pair[TRACE_WIDTH + col] = trace_lde_cols[col][i + half_lde];
            }
            hash_leaf_base(&pair)
        })
        .collect();
    let trace_tree = KeccakMerkleTree::from_leaves(trace_leaves);
    let trace_root = trace_tree.root();

    // 3. Fiat-Shamir transcript: domain + 7 public inputs + trace_root -> alpha
    let mut tr = KeccakTranscript::init(DOMAIN_SEPARATOR);
    absorb_public_inputs(&mut tr, &public_inputs);
    tr.observe_bytes32(&trace_root);
    let alpha = tr.sample_ext4();

    // 4. Evaluate quotient polynomial Q(X) = C(X) / Z_H(X) on a 4N = 4096 coset!
    let q_domain_len = TRACE_LEN * 4; // 4096 (> max deg(Q) = 4060)
    let q_log_len = q_domain_len.trailing_zeros() as usize; // 12
    let omega_q = F::two_adic_generator(q_log_len);

    // Evaluate all 27 trace columns on the 4096 coset (note omega_q^4 == G_TRACE!)
    let trace_on_q: Vec<Vec<F>> = trace_coeffs
        .par_iter()
        .map(|coeffs| coset_eval_f(coeffs, q_domain_len, shift))
        .collect();

    let mut q_xs = Vec::with_capacity(q_domain_len);
    let mut x_cur = shift;
    for _ in 0..q_domain_len {
        q_xs.push(x_cur);
        x_cur = x_cur.mul(omega_q);
    }

    let zh_4: [F; 4] = [
        q_xs[0].pow(TRACE_LEN as u64).sub(F::ONE).inv(),
        q_xs[1].pow(TRACE_LEN as u64).sub(F::ONE).inv(),
        q_xs[2].pow(TRACE_LEN as u64).sub(F::ONE).inv(),
        q_xs[3].pow(TRACE_LEN as u64).sub(F::ONE).inv(),
    ];

    let q_evals: Vec<EF4> = (0..q_domain_len)
        .into_par_iter()
        .map(|i| {
            let next_i = (i + 4) & (q_domain_len - 1);
            let mut tc = [EF4::ZERO; TRACE_WIDTH];
            let mut tn = [EF4::ZERO; TRACE_WIDTH];
            for col in 0..TRACE_WIDTH {
                tc[col] = EF4::from_base(trace_on_q[col][i]);
                tn[col] = EF4::from_base(trace_on_q[col][next_i]);
            }
            let (c_val, _, _) =
                evaluate_constraints_at_point(&tc, &tn, &air_ctx, EF4::from_base(q_xs[i]), alpha);
            c_val.mul_base(zh_4[i & 3])
        })
        .collect();

    // Interpolate Q(X) on the 4096 coset -> split into 5 overlapping chunks of stride 896
    // (overlap = 128 EF4 coeffs) and blind boundaries with 4 uniform CSPRNG polynomials B_0..B_3 (Layer 2 ZK!)
    let q_all_coeffs = coset_interp_ef4(&q_evals, shift);
    let mut q_col_coeffs: Vec<Vec<EF4>> = Vec::with_capacity(QUOTIENT_COLS);
    for k in 0..QUOTIENT_CHUNKS {
        let mut chunk = vec![EF4::ZERO; TRACE_LEN];
        let start = k * QUOTIENT_STRIDE;
        let end = ((k + 1) * QUOTIENT_STRIDE).min(q_all_coeffs.len());
        if start < q_all_coeffs.len() {
            chunk[..(end - start)].copy_from_slice(&q_all_coeffs[start..end]);
        }
        q_col_coeffs.push(chunk);
    }

    // Apply telescoping overlap blinding polynomials B_0..B_3 of degree < 128:
    //   Q_k(X)     += X^896 * B_k(X)
    //   Q_{k+1}(X) -= B_k(X)
    // Preserves sum_{k=0..4} X^{896*k} Q_k(X) == Q(X) identically while keeping every deg(Q_k) < 1024!
    for k in 0..(QUOTIENT_CHUNKS - 1) {
        for i in 0..QUOTIENT_OVERLAP {
            let b = random_ef4(rng);
            q_col_coeffs[k][QUOTIENT_STRIDE + i] = q_col_coeffs[k][QUOTIENT_STRIDE + i].add(b);
            q_col_coeffs[k + 1][i] = q_col_coeffs[k + 1][i].sub(b);
        }
    }

    // Layer 3 ZK: Dedicated uniform random FRI/DEEP masking polynomial M(X) of full degree < 1024
    // committed as column 5 in `quotientRoot`, making all FRI layers and finalPoly perfectly uniform!
    let mut mask_poly = Vec::with_capacity(TRACE_LEN);
    for _ in 0..TRACE_LEN {
        mask_poly.push(random_ef4(rng));
    }
    q_col_coeffs.push(mask_poly);

    // Evaluate all 6 quotient/mask Ext4 columns on LDE coset D_0 (size lde_len)
    let q_lde_cols: Vec<Vec<EF4>> = q_col_coeffs
        .par_iter()
        .map(|col| coset_eval_ef4(col, lde_len, shift))
        .collect();

    // Commit quotient+mask LDE coset pairs (i, i + half_lde) into Keccak Merkle tree
    let q_leaves: Vec<[u8; 32]> = (0..half_lde)
        .into_par_iter()
        .map(|i| {
            let mut pair = [EF4::ZERO; QUOTIENT_COLS * 2];
            for k in 0..QUOTIENT_COLS {
                pair[k] = q_lde_cols[k][i];
                pair[QUOTIENT_COLS + k] = q_lde_cols[k][i + half_lde];
            }
            hash_leaf_ext4(&pair)
        })
        .collect();
    let q_tree = KeccakMerkleTree::from_leaves(q_leaves);
    let quotient_root = q_tree.root();

    // 5. Transcript: quotient_root -> OOD point z (with full domain exclusion check, Audit C-05)
    tr.observe_bytes32(&quotient_root);
    let z = tr.sample_ext4();
    if !is_valid_ood_point(z, log_lde, shift) {
        bail!("OOD point z fell inside excluded domain (0, H, D_0, or g^-1 D_0)");
    }
    let gz = z.mul_base(G_TRACE);

    // Evaluate OOD points T(z), T(g*z), Q_0..Q_4(z), M(z)
    let mut trace_ood_curr = [EF4::ZERO; TRACE_WIDTH];
    let mut trace_ood_next = [EF4::ZERO; TRACE_WIDTH];
    for col in 0..TRACE_WIDTH {
        trace_ood_curr[col] = eval_base_poly_at_ef4(&trace_coeffs[col], z);
        trace_ood_next[col] = eval_base_poly_at_ef4(&trace_coeffs[col], gz);
    }
    let mut q_ood = [EF4::ZERO; QUOTIENT_COLS];
    for k in 0..QUOTIENT_COLS {
        q_ood[k] = eval_ef4_poly_at_ef4(&q_col_coeffs[k], z);
    }

    // Sanity check: OOD AIR constraint identity MUST hold identically!
    let (air_eval, z_pow_stride, z_h) =
        evaluate_constraints_at_point(&trace_ood_curr, &trace_ood_next, &air_ctx, z, alpha);
    let mut q_recomb = q_ood[QUOTIENT_CHUNKS - 1];
    for k in (0..(QUOTIENT_CHUNKS - 1)).rev() {
        q_recomb = q_recomb.mul(z_pow_stride).add(q_ood[k]);
    }
    let quotient_check = z_h.mul(q_recomb);
    if air_eval != quotient_check {
        bail!("PROVER INTERNAL ERROR: OOD AIR constraint identity failed!");
    }

    for &v in &trace_ood_curr {
        tr.observe_ext4(v);
    }
    for &v in &trace_ood_next {
        tr.observe_ext4(v);
    }
    for &v in &q_ood {
        tr.observe_ext4(v);
    }

    // 6. DEEP batching challenge gamma & compute degree-tightened DEEP oracle D'(X) = X * D(X) on D_0
    //    (multiplying by X closes C-10 off-by-1 degree slack so deg(T_j), deg(Q_k), deg(M) <= 1023 strictly!)
    let gamma = tr.sample_ext4();
    let gamma_sq = gamma.square();
    let mut gamma_even = [EF4::ZERO; TRACE_WIDTH];
    let mut g_even = EF4::ONE;
    let mut sum_z_const = EF4::ZERO;
    let mut sum_gz_const = EF4::ZERO;
    for j in 0..TRACE_WIDTH {
        gamma_even[j] = g_even;
        sum_z_const = sum_z_const.add(g_even.mul(trace_ood_curr[j]));
        sum_gz_const = sum_gz_const.add(g_even.mul(gamma).mul(trace_ood_next[j]));
        g_even = g_even.mul(gamma_sq);
    }
    let mut gamma_q = [EF4::ZERO; QUOTIENT_COLS];
    let mut g_cur = g_even;
    for k in 0..QUOTIENT_COLS {
        gamma_q[k] = g_cur;
        sum_z_const = sum_z_const.add(g_cur.mul(q_ood[k]));
        g_cur = g_cur.mul(gamma);
    }

    let omega_lde = F::two_adic_generator(log_lde);
    let mut lde_xs = Vec::with_capacity(lde_len);
    let mut x_acc = shift;
    for _ in 0..lde_len {
        lde_xs.push(x_acc);
        x_acc = x_acc.mul(omega_lde);
    }

    let denoms_z: Vec<EF4> = lde_xs.iter().map(|&x| EF4::from_base(x).sub(z)).collect();
    let denoms_gz: Vec<EF4> = lde_xs.iter().map(|&x| EF4::from_base(x).sub(gz)).collect();
    let invs_z = batch_inv_ef4(&denoms_z);
    let invs_gz = batch_inv_ef4(&denoms_gz);

    let deep_layer0: Vec<EF4> = (0..lde_len)
        .into_par_iter()
        .map(|i| {
            let mut t_comb = EF4::ZERO;
            for j in 0..TRACE_WIDTH {
                t_comb = t_comb.add(gamma_even[j].mul_base(trace_lde_cols[j][i]));
            }
            let mut q_comb = EF4::ZERO;
            for k in 0..QUOTIENT_COLS {
                q_comb = q_comb.add(gamma_q[k].mul(q_lde_cols[k][i]));
            }
            let num_z = t_comb.add(q_comb).sub(sum_z_const);
            let num_gz = gamma.mul(t_comb).sub(sum_gz_const);
            let raw_deep = num_z.mul(invs_z[i]).add(num_gz.mul(invs_gz[i]));
            raw_deep.mul_base(lde_xs[i])
        })
        .collect();

    // 7. FRI commit & folding phase (Round 0 folds deep_layer0 directly; Rounds 1..R-1 commit Merkle trees)
    let r_count = cfg.fri_num_rounds;
    let beta0 = tr.sample_ext4();

    let mut fri_layers_evals: Vec<Vec<EF4>> = Vec::with_capacity(r_count);
    let mut fri_trees: Vec<KeccakMerkleTree> = Vec::with_capacity(r_count - 1);
    let mut fri_roots: Vec<[u8; 32]> = Vec::with_capacity(r_count - 1);

    let mut cur_evals = deep_layer0;
    let mut cur_shift = shift;
    let mut cur_beta = beta0;

    for r in 0..r_count {
        let cur_len = cur_evals.len();
        let half = cur_len >> 1;
        let cur_log = cur_len.trailing_zeros() as usize;
        let omega_r = F::two_adic_generator(cur_log);

        let mut xs = Vec::with_capacity(half);
        let mut x = cur_shift;
        for _ in 0..half {
            xs.push(x);
            x = x.mul(omega_r);
        }
        let inv_xs = batch_inv_f(&xs);

        let next_evals: Vec<EF4> = (0..half)
            .into_par_iter()
            .map(|j| fri_fold_pair(cur_evals[j], cur_evals[j + half], inv_xs[j], cur_beta))
            .collect();

        cur_shift = cur_shift.square();
        cur_evals = next_evals;

        if r + 1 < r_count {
            let next_half = cur_evals.len() >> 1;
            let leaves: Vec<[u8; 32]> = (0..next_half)
                .into_par_iter()
                .map(|j| hash_leaf_ext4(&[cur_evals[j], cur_evals[j + next_half]]))
                .collect();
            let tree = KeccakMerkleTree::from_leaves(leaves);
            let root = tree.root();
            tr.observe_bytes32(&root);
            cur_beta = tr.sample_ext4();
            fri_roots.push(root);
            fri_trees.push(tree);
            fri_layers_evals.push(cur_evals.clone());
        }
    }

    // Interpolate final polynomial on the remaining domain and assert strict low degree!
    let final_all = coset_interp_ef4(&cur_evals, cur_shift);
    let final_len = cfg.final_poly_len();
    for (idx, &c) in final_all.iter().enumerate().skip(final_len) {
        if c != EF4::ZERO {
            bail!(
                "PROVER INTERNAL ERROR: final FRI polynomial degree exceeded (non-zero coeff at {})",
                idx
            );
        }
    }
    let final_poly = final_all[..final_len].to_vec();
    for &c in &final_poly {
        tr.observe_ext4(c);
    }

    // 8. Grind PoW witness (if fri_pow_bits > 0)
    let pow_witness = tr.grind_pow(cfg.fri_pow_bits);

    // 9. Serialize compact zero-copy binary proof!
    let mut bytes = Vec::with_capacity(150_000);
    bytes.extend_from_slice(&trace_root);
    bytes.extend_from_slice(&quotient_root);
    for &v in &trace_ood_curr {
        bytes.extend_from_slice(&v.to_be_bytes());
    }
    for &v in &trace_ood_next {
        bytes.extend_from_slice(&v.to_be_bytes());
    }
    for &v in &q_ood {
        bytes.extend_from_slice(&v.to_be_bytes());
    }
    for root in &fri_roots {
        bytes.extend_from_slice(root);
    }
    for &c in &final_poly {
        bytes.extend_from_slice(&c.to_be_bytes());
    }
    bytes.extend_from_slice(&pow_witness.0.to_be_bytes());

    let half_log = log_lde - 1;
    for _q in 0..cfg.fri_num_queries {
        let idx0 = tr.sample_bits(half_log);

        // Trace row lo + hi + Merkle path
        for col in 0..TRACE_WIDTH {
            bytes.extend_from_slice(&trace_lde_cols[col][idx0].0.to_be_bytes());
        }
        for col in 0..TRACE_WIDTH {
            bytes.extend_from_slice(&trace_lde_cols[col][idx0 + half_lde].0.to_be_bytes());
        }
        for sib in trace_tree.open(idx0) {
            bytes.extend_from_slice(&sib);
        }

        // Quotient+Mask row lo + hi + Merkle path
        for k in 0..QUOTIENT_COLS {
            bytes.extend_from_slice(&q_lde_cols[k][idx0].to_be_bytes());
        }
        for k in 0..QUOTIENT_COLS {
            bytes.extend_from_slice(&q_lde_cols[k][idx0 + half_lde].to_be_bytes());
        }
        for sib in q_tree.open(idx0) {
            bytes.extend_from_slice(&sib);
        }

        // FRI rounds 1 .. R-1 openings
        let mut idx = idx0;
        for r in 1..r_count {
            let layer_evals = &fri_layers_evals[r - 1];
            let half = layer_evals.len() >> 1;
            let coset_idx = idx % half;
            bytes.extend_from_slice(&layer_evals[coset_idx].to_be_bytes());
            bytes.extend_from_slice(&layer_evals[coset_idx + half].to_be_bytes());
            for sib in fri_trees[r - 1].open(coset_idx) {
                bytes.extend_from_slice(&sib);
            }
            idx = coset_idx;
        }
    }

    // 10. Local Rust self-verification of serialized proof bytes!
    verify_proof_bytes(cfg, &bytes, &public_inputs)?;

    Ok(ProofOutput {
        proof_bytes: bytes,
        commitment,
        public_inputs,
    })
}

/// Complete local Rust verifier mirroring `contracts/src/verifier/StarkVerifier.sol` step-for-step.
pub fn verify_proof_bytes(
    cfg: &ProverConfig,
    proof: &[u8],
    pub_in: &PublicInputs,
) -> Result<()> {
    let root_f = unpack_digest(&pub_in.root).ok_or_else(|| anyhow::anyhow!("non-canonical root"))?;
    let nul_f = unpack_digest(&pub_in.nullifier_hash)
        .ok_or_else(|| anyhow::anyhow!("non-canonical nullifierHash"))?;
    let air_ctx = AirPublicContext {
        root: root_f,
        nullifier_hash: nul_f,
        chain_id: pub_in.chain_id,
        pool_address: pub_in.pool_address,
    };

    let mut cur = 0usize;
    let read_b32 = |buf: &[u8], off: &mut usize| -> Result<[u8; 32]> {
        if *off + 32 > buf.len() {
            bail!("proof truncated (bytes32)");
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&buf[*off..*off + 32]);
        *off += 32;
        Ok(out)
    };
    let read_ext4 = |buf: &[u8], off: &mut usize| -> Result<EF4> {
        if *off + 16 > buf.len() {
            bail!("proof truncated (ext4)");
        }
        let v = EF4::from_be_bytes(&buf[*off..*off + 16])
            .ok_or_else(|| anyhow::anyhow!("non-canonical ext4"))?;
        *off += 16;
        Ok(v)
    };
    let read_f = |buf: &[u8], off: &mut usize| -> Result<F> {
        if *off + 4 > buf.len() {
            bail!("proof truncated (base)");
        }
        let v = u32::from_be_bytes([buf[*off], buf[*off + 1], buf[*off + 2], buf[*off + 3]]);
        if v >= MODULUS {
            bail!("non-canonical base element");
        }
        *off += 4;
        Ok(F::from_canonical(v))
    };

    let mut tr = KeccakTranscript::init(DOMAIN_SEPARATOR);
    absorb_public_inputs(&mut tr, pub_in);

    let trace_root = read_b32(proof, &mut cur)?;
    tr.observe_bytes32(&trace_root);
    let alpha = tr.sample_ext4();

    let quotient_root = read_b32(proof, &mut cur)?;
    tr.observe_bytes32(&quotient_root);
    let z = tr.sample_ext4();
    let log_lde = cfg.log_lde_len();
    if !is_valid_ood_point(z, log_lde, cfg.domain_shift) {
        bail!("Invalid OOD point z");
    }

    let mut trace_ood_curr = [EF4::ZERO; TRACE_WIDTH];
    let mut trace_ood_next = [EF4::ZERO; TRACE_WIDTH];
    let mut q_ood = [EF4::ZERO; QUOTIENT_COLS];
    for v in &mut trace_ood_curr {
        *v = read_ext4(proof, &mut cur)?;
        tr.observe_ext4(*v);
    }
    for v in &mut trace_ood_next {
        *v = read_ext4(proof, &mut cur)?;
        tr.observe_ext4(*v);
    }
    for v in &mut q_ood {
        *v = read_ext4(proof, &mut cur)?;
        tr.observe_ext4(*v);
    }

    let (air_eval, z_pow_stride, z_h) =
        evaluate_constraints_at_point(&trace_ood_curr, &trace_ood_next, &air_ctx, z, alpha);
    let mut q_recomb = q_ood[QUOTIENT_CHUNKS - 1];
    for k in (0..(QUOTIENT_CHUNKS - 1)).rev() {
        q_recomb = q_recomb.mul(z_pow_stride).add(q_ood[k]);
    }
    if air_eval != z_h.mul(q_recomb) {
        bail!("AIR OOD constraint mismatch");
    }

    let gamma = tr.sample_ext4();
    let gz = z.mul_base(G_TRACE);
    let gamma_sq = gamma.square();
    let mut gamma_even = [EF4::ZERO; TRACE_WIDTH];
    let mut g_even = EF4::ONE;
    let mut sum_z_const = EF4::ZERO;
    let mut sum_gz_const = EF4::ZERO;
    for j in 0..TRACE_WIDTH {
        gamma_even[j] = g_even;
        sum_z_const = sum_z_const.add(g_even.mul(trace_ood_curr[j]));
        sum_gz_const = sum_gz_const.add(g_even.mul(gamma).mul(trace_ood_next[j]));
        g_even = g_even.mul(gamma_sq);
    }
    let mut gamma_q = [EF4::ZERO; QUOTIENT_COLS];
    let mut g_cur = g_even;
    for k in 0..QUOTIENT_COLS {
        gamma_q[k] = g_cur;
        sum_z_const = sum_z_const.add(g_cur.mul(q_ood[k]));
        g_cur = g_cur.mul(gamma);
    }

    let r_count = cfg.fri_num_rounds;
    let mut betas = Vec::with_capacity(r_count);
    let mut fri_roots = Vec::with_capacity(r_count - 1);
    betas.push(tr.sample_ext4());
    for _ in 1..r_count {
        let root = read_b32(proof, &mut cur)?;
        fri_roots.push(root);
        tr.observe_bytes32(&root);
        betas.push(tr.sample_ext4());
    }
    let final_len = cfg.final_poly_len();
    let mut final_poly = Vec::with_capacity(final_len);
    for _ in 0..final_len {
        let c = read_ext4(proof, &mut cur)?;
        tr.observe_ext4(c);
        final_poly.push(c);
    }

    let pow_witness = read_f(proof, &mut cur)?;
    if cfg.fri_pow_bits == 0 {
        if pow_witness != F::ZERO {
            bail!("Invalid PoW witness (must be 0 when fri_pow_bits == 0)");
        }
    } else if !tr.check_witness(cfg.fri_pow_bits, pow_witness) {
        bail!("Invalid PoW witness");
    }

    let depth0 = log_lde - 1;
    let mut omegas = Vec::with_capacity(r_count + 1);
    let mut shifts = Vec::with_capacity(r_count + 1);
    let mut sh = cfg.domain_shift;
    for r in 0..=r_count {
        omegas.push(F::two_adic_generator(log_lde - r));
        shifts.push(sh);
        sh = sh.square();
    }

    let compute_deep = |t_row: &[F; TRACE_WIDTH], q_row: &[EF4; QUOTIENT_COLS], x: F| -> EF4 {
        let mut t_comb = EF4::ZERO;
        for j in 0..TRACE_WIDTH {
            t_comb = t_comb.add(gamma_even[j].mul_base(t_row[j]));
        }
        let mut q_comb = EF4::ZERO;
        for k in 0..QUOTIENT_COLS {
            q_comb = q_comb.add(gamma_q[k].mul(q_row[k]));
        }
        let x_ext = EF4::from_base(x);
        let num_z = t_comb.add(q_comb).sub(sum_z_const);
        let num_gz = gamma.mul(t_comb).sub(sum_gz_const);
        let raw_deep = num_z
            .mul(x_ext.sub(z).inv())
            .add(num_gz.mul(x_ext.sub(gz).inv()));
        raw_deep.mul_base(x)
    };

    for q in 0..cfg.fri_num_queries {
        let idx0 = tr.sample_bits(depth0);

        let mut t_lo = [F::ZERO; TRACE_WIDTH];
        let mut t_hi = [F::ZERO; TRACE_WIDTH];
        for j in 0..TRACE_WIDTH {
            t_lo[j] = read_f(proof, &mut cur)?;
        }
        for j in 0..TRACE_WIDTH {
            t_hi[j] = read_f(proof, &mut cur)?;
        }
        let mut t_pair = [F::ZERO; TRACE_WIDTH * 2];
        t_pair[..TRACE_WIDTH].copy_from_slice(&t_lo);
        t_pair[TRACE_WIDTH..].copy_from_slice(&t_hi);
        let mut t_path = Vec::with_capacity(depth0);
        for _ in 0..depth0 {
            t_path.push(read_b32(proof, &mut cur)?);
        }
        if !verify_path(&hash_leaf_base(&t_pair), idx0, &t_path, &trace_root) {
            bail!("trace Merkle failed at query {}", q);
        }

        let mut q_lo = [EF4::ZERO; QUOTIENT_COLS];
        let mut q_hi = [EF4::ZERO; QUOTIENT_COLS];
        for k in 0..QUOTIENT_COLS {
            q_lo[k] = read_ext4(proof, &mut cur)?;
        }
        for k in 0..QUOTIENT_COLS {
            q_hi[k] = read_ext4(proof, &mut cur)?;
        }
        let mut q_pair = [EF4::ZERO; QUOTIENT_COLS * 2];
        q_pair[..QUOTIENT_COLS].copy_from_slice(&q_lo);
        q_pair[QUOTIENT_COLS..].copy_from_slice(&q_hi);
        let mut q_path = Vec::with_capacity(depth0);
        for _ in 0..depth0 {
            q_path.push(read_b32(proof, &mut cur)?);
        }
        if !verify_path(&hash_leaf_ext4(&q_pair), idx0, &q_path, &quotient_root) {
            bail!("quotient Merkle failed at query {}", q);
        }

        let x0 = shifts[0].mul(omegas[0].pow(idx0 as u64));
        let deep_lo = compute_deep(&t_lo, &q_lo, x0);
        let deep_hi = compute_deep(&t_hi, &q_hi, x0.neg());
        let mut expected_fold = fri_fold_pair(deep_lo, deep_hi, x0.inv(), betas[0]);

        let mut idx = idx0;
        for r in 1..r_count {
            let depth_r = depth0 - r;
            let half = 1usize << depth_r;
            let coset_idx = idx % half;
            let y0 = read_ext4(proof, &mut cur)?;
            let y1 = read_ext4(proof, &mut cur)?;
            let mut f_path = Vec::with_capacity(depth_r);
            for _ in 0..depth_r {
                f_path.push(read_b32(proof, &mut cur)?);
            }
            if !verify_path(&hash_leaf_ext4(&[y0, y1]), coset_idx, &f_path, &fri_roots[r - 1]) {
                bail!("FRI Merkle failed at query {} round {}", q, r);
            }
            let opened = if idx < half { y0 } else { y1 };
            if opened != expected_fold {
                bail!("FRI fold mismatch at query {} round {}", q, r);
            }
            let x_r = shifts[r].mul(omegas[r].pow(coset_idx as u64));
            expected_fold = fri_fold_pair(y0, y1, x_r.inv(), betas[r]);
            idx = coset_idx;
        }

        let x_final = shifts[r_count].mul(omegas[r_count].pow(idx as u64));
        let expected_final = eval_ef4_poly_at_base(&final_poly, x_final);
        if expected_fold != expected_final {
            bail!("Final poly mismatch at query {}", q);
        }
    }

    if cur != proof.len() {
        bail!("Trailing proof bytes: consumed {}, total {}", cur, proof.len());
    }
    Ok(())
}
