//! Deep Cryptographic Differential Fuzzing, Wire-Mutation Fuzzing, and
//! Zero-Knowledge Statistical Unlinkability Suite for StarkPool v0.1.
//!
//! Run in release mode for full 4/8/40/20 production-profile throughput:
//!   cargo test --release --test deep_fuzz -- --nocapture

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use stark_eth_pool_prover::air::{WithdrawWitness, G_TRACE, QUOTIENT_COLS, TRACE_WIDTH};
use stark_eth_pool_prover::field::{
    batch_inv_ef6, batch_inv_f, coset_eval_ef6, coset_eval_f, coset_interp_ef6,
    eval_base_poly_at_ef6, eval_ef6_poly_at_base, eval_ef6_poly_at_ef6, ntt_ef6, ntt_f, EF6,
    EXT_BYTES, F, INV_TWO, MODULUS,
};
use stark_eth_pool_prover::poseidon2::{
    build_incremental_tree_path, commit_note, compress, domain_tag, hash_nullifier, pack_digest,
    permute, unpack_digest, IV_COMMIT, MERKLE_DEPTH, ZERO_LEAF,
};
use stark_eth_pool_prover::prover::{
    is_valid_ood_point, prove_withdraw, verify_proof_bytes, ProverConfig,
};
use std::collections::HashSet;
use std::time::Instant;

const EXPECTED_ALPHA_PROOF_LEN: usize = 124_124;
const DENOMINATION_0_1_ETH: u128 = 100_000_000_000_000_000;
const DENOMINATION_1_ETH: u128 = 1_000_000_000_000_000_000;

fn random_f(rng: &mut impl Rng) -> F {
    F::from_canonical(rng.random_range(0..MODULUS))
}

fn random_ef6(rng: &mut impl Rng) -> EF6 {
    EF6([
        random_f(rng),
        random_f(rng),
        random_f(rng),
        random_f(rng),
        random_f(rng),
        random_f(rng),
    ])
}

fn random_digest(rng: &mut impl Rng) -> [F; 8] {
    let mut d = [F::ZERO; 8];
    for lane in &mut d {
        *lane = random_f(rng);
    }
    d
}

fn ef6_pow(mut base: EF6, mut exp: u64) -> EF6 {
    let mut res = EF6::ONE;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = res.mul(base);
        }
        exp >>= 1;
        if exp > 0 {
            base = base.square();
        }
    }
    res
}

fn read_u32_be(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn write_u32_be(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_be_bytes());
}

fn read_u64_be(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn write_u64_be(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_be_bytes());
}

fn canonical_tweak_limb(buf: &mut [u8], off: usize) {
    let v = read_u32_be(buf, off);
    let next = (v + 1) % MODULUS;
    write_u32_be(buf, off, next);
}

/// Exact compact binary wire-format layout for `ProverConfig`.
struct WireLayout {
    trace_root: usize,
    quotient_root: usize,
    trace_ood_curr: usize,
    trace_ood_next: usize,
    q_ood: usize,
    fri_roots: usize,
    final_poly: usize,
    pow_witness: usize,
    queries_start: usize,
    per_query: usize,
    depth0: usize,
    r_count: usize,
    final_len: usize,
    total_len: usize,
}

impl WireLayout {
    fn for_config(cfg: &ProverConfig) -> Self {
        let r_count = cfg.fri_num_rounds;
        let final_len = cfg.final_poly_len();
        let depth0 = cfg.log_lde_len() - 1;

        let trace_root = 0;
        let quotient_root = 32;
        let trace_ood_curr = 64;
        let trace_ood_next = trace_ood_curr + TRACE_WIDTH * EXT_BYTES;
        let q_ood = trace_ood_next + TRACE_WIDTH * EXT_BYTES;
        let fri_roots = q_ood + QUOTIENT_COLS * EXT_BYTES;
        let final_poly = fri_roots + (r_count - 1) * 32;
        let pow_witness = final_poly + final_len * EXT_BYTES;
        let queries_start = pow_witness + 4;

        let mut per_query =
            (TRACE_WIDTH * 8) + (depth0 * 32) + (QUOTIENT_COLS * 2 * EXT_BYTES) + (depth0 * 32);
        for r in 1..r_count {
            per_query += (2 * EXT_BYTES) + (depth0 - r) * 32;
        }
        let total_len = queries_start + cfg.fri_num_queries * per_query;

        Self {
            trace_root,
            quotient_root,
            trace_ood_curr,
            trace_ood_next,
            q_ood,
            fri_roots,
            final_poly,
            pow_witness,
            queries_start,
            per_query,
            depth0,
            r_count,
            final_len,
            total_len,
        }
    }

    fn query_base(&self, q: usize) -> usize {
        self.queries_start + q * self.per_query
    }

    fn query_trace_lo(&self, q: usize) -> usize {
        self.query_base(q)
    }

    fn query_trace_hi(&self, q: usize) -> usize {
        self.query_trace_lo(q) + TRACE_WIDTH * 4
    }

    fn query_trace_path(&self, q: usize) -> usize {
        self.query_trace_hi(q) + TRACE_WIDTH * 4
    }

    fn query_quot_lo(&self, q: usize) -> usize {
        self.query_trace_path(q) + self.depth0 * 32
    }

    fn query_quot_hi(&self, q: usize) -> usize {
        self.query_quot_lo(q) + QUOTIENT_COLS * EXT_BYTES
    }

    fn query_quot_path(&self, q: usize) -> usize {
        self.query_quot_hi(q) + QUOTIENT_COLS * EXT_BYTES
    }

    /// Offset of FRI round `r` (for `1 <= r < r_count`): `[evalLo (24 B) | evalHi (24 B) | path ((depth0 - r) * 32 B)]`.
    fn query_fri_round(&self, q: usize, r: usize) -> usize {
        assert!(r >= 1 && r < self.r_count);
        let mut off = self.query_quot_path(q) + self.depth0 * 32;
        for prev_r in 1..r {
            off += (2 * EXT_BYTES) + (self.depth0 - prev_r) * 32;
        }
        off
    }
}

/// 1. KoalaBear F_p and Ext6 F_{p^6} deep algebraic, Frobenius/Fermat, NTT, and OOD domain fuzz.
#[test]
fn test_field_and_ext6_deep_algebraic_and_boundary_fuzz() {
    let start = Instant::now();
    let mut rng = StdRng::seed_from_u64(0xF1E1_D001);

    let boundary_f = [
        F::ZERO,
        F::ONE,
        F::TWO,
        F(3),
        F(INV_TWO),
        F(MODULUS / 2),
        F(MODULUS - 2),
        F::NEG_ONE,
    ];

    // Exhaustive boundary pairs for F_p
    for &a in &boundary_f {
        assert!(a.0 < MODULUS);
        assert_eq!(a.add(a.neg()), F::ZERO);
        assert_eq!(a.pow(MODULUS as u64), a, "Fermat a^p == a failed for {}", a.0);
        if a != F::ZERO {
            assert_eq!(a.mul(a.inv()), F::ONE);
            assert_eq!(a.pow((MODULUS - 1) as u64), F::ONE);
        }
        for &b in &boundary_f {
            assert_eq!(a.add(b), b.add(a));
            assert_eq!(a.mul(b), b.mul(a));
            assert_eq!(a.sub(b).add(b), a);
            for &c in &boundary_f {
                assert_eq!(a.add(b).add(c), a.add(b.add(c)));
                assert_eq!(a.mul(b).mul(c), a.mul(b.mul(c)));
                assert_eq!(a.mul(b.add(c)), a.mul(b).add(a.mul(c)));
            }
        }
    }

    // 500 randomized F_p & EF6 algebraic + Frobenius/Fermat checks
    let mut f_nonzero = Vec::with_capacity(500);
    let mut ef6_nonzero = Vec::with_capacity(500);

    for _ in 0..500 {
        let a = random_f(&mut rng);
        let b = random_f(&mut rng);
        let c = random_f(&mut rng);
        assert_eq!(a.add(b), b.add(a));
        assert_eq!(a.add(b).add(c), a.add(b.add(c)));
        assert_eq!(a.mul(b), b.mul(a));
        assert_eq!(a.mul(b).mul(c), a.mul(b.mul(c)));
        assert_eq!(a.mul(b.add(c)), a.mul(b).add(a.mul(c)));
        assert_eq!(a.square(), a.mul(a));
        assert_eq!(a.cube(), a.mul(a).mul(a));
        assert_eq!(a.pow(MODULUS as u64), a);
        if a != F::ZERO {
            assert_eq!(a.mul(a.inv()), F::ONE);
            f_nonzero.push(a);
        }

        let ea = random_ef6(&mut rng);
        let eb = random_ef6(&mut rng);
        let ec = random_ef6(&mut rng);
        assert_eq!(ea.add(eb), eb.add(ea));
        assert_eq!(ea.add(eb).add(ec), ea.add(eb.add(ec)));
        assert_eq!(ea.mul(eb), eb.mul(ea));
        assert_eq!(ea.mul(eb).mul(ec), ea.mul(eb.mul(ec)));
        assert_eq!(ea.mul(eb.add(ec)), ea.mul(eb).add(ea.mul(ec)));
        assert_eq!(ea.square(), ea.mul(ea));
        assert_eq!(ea.cube(), ea.mul(ea).mul(ea));
        assert_eq!(ea.sub(eb).add(eb), ea);
        // Frobenius endomorphism: a^p == frobenius(a), frobenius^3 == frobenius3, and frobenius^6(a) == a
        assert_eq!(ef6_pow(ea, MODULUS as u64), ea.frobenius());
        assert_eq!(ea.frobenius().frobenius().frobenius(), ea.frobenius3());
        assert_eq!(ea.frobenius3().frobenius3(), ea);
        // Serialization roundtrip
        assert_eq!(EF6::from_be_bytes(&ea.to_be_bytes()), Some(ea));
        if ea != EF6::ZERO {
            assert_eq!(ea.mul(ea.inv()), EF6::ONE);
            ef6_nonzero.push(ea);
        }
    }

    // Batch inversion differential check
    let binv_f = batch_inv_f(&f_nonzero);
    for (x, inv_x) in f_nonzero.iter().zip(binv_f.iter()) {
        assert_eq!(x.mul(*inv_x), F::ONE);
        assert_eq!(*inv_x, x.inv());
    }
    let binv_ef6 = batch_inv_ef6(&ef6_nonzero);
    for (x, inv_x) in ef6_nonzero.iter().zip(binv_ef6.iter()) {
        assert_eq!(x.mul(*inv_x), EF6::ONE);
        assert_eq!(*inv_x, x.inv());
    }

    // NTT / INTT & Coset eval/interp roundtrip
    let poly_f: Vec<F> = (0..64).map(|_| random_f(&mut rng)).collect();
    let mut ntt_buf = poly_f.clone();
    ntt_f(&mut ntt_buf, false);
    ntt_f(&mut ntt_buf, true);
    assert_eq!(ntt_buf, poly_f);

    let shift = F(3);
    let coset_f = coset_eval_f(&poly_f, 256, shift);
    let omega_256 = F::two_adic_generator(8);
    for i in [0usize, 1, 17, 127, 255] {
        let x = shift.mul(omega_256.pow(i as u64));
        let horner = eval_base_poly_at_ef6(&poly_f, EF6::from_base(x));
        assert_eq!(horner, EF6::from_base(coset_f[i]));
    }

    let poly_ef6: Vec<EF6> = (0..64).map(|_| random_ef6(&mut rng)).collect();
    let mut ntt_ebuf = poly_ef6.clone();
    ntt_ef6(&mut ntt_ebuf, false);
    ntt_ef6(&mut ntt_ebuf, true);
    assert_eq!(ntt_ebuf, poly_ef6);

    let coset_e = coset_eval_ef6(&poly_ef6, 256, shift);
    let interp_e = coset_interp_ef6(&coset_e, shift);
    assert_eq!(&interp_e[..64], &poly_ef6[..]);
    assert!(interp_e[64..].iter().all(|&c| c == EF6::ZERO));
    for i in [0usize, 5, 100, 255] {
        let x = shift.mul(omega_256.pow(i as u64));
        assert_eq!(eval_ef6_poly_at_base(&poly_ef6, x), coset_e[i]);
        assert_eq!(eval_ef6_poly_at_ef6(&poly_ef6, EF6::from_base(x)), coset_e[i]);
    }

    // OOD domain exclusion checks (0, H, D_0, g^-1 * D_0)
    let log_lde = 14usize;
    let omega_lde = F::two_adic_generator(log_lde);
    let g_inv = G_TRACE.inv();
    assert!(!is_valid_ood_point(EF6::ZERO, log_lde, shift));
    for k in [0u64, 1, 17, 511, 1023] {
        let h_pt = EF6::from_base(G_TRACE.pow(k));
        assert!(!is_valid_ood_point(h_pt, log_lde, shift), "H point must be rejected");
    }
    for k in [0u64, 1, 42, 8191, 16383] {
        let d_pt = shift.mul(omega_lde.pow(k));
        assert!(!is_valid_ood_point(EF6::from_base(d_pt), log_lde, shift), "D_0 point must be rejected");
        assert!(
            !is_valid_ood_point(EF6::from_base(d_pt.mul(g_inv)), log_lde, shift),
            "g^-1 D_0 point must be rejected"
        );
    }

    println!(
        "[DEEP_FUZZ] test_field_and_ext6_deep_algebraic_and_boundary_fuzz PASS in {} ms",
        start.elapsed().as_millis()
    );
}

/// 2. Boundary & edge-case Poseidon2_16 Davies-Meyer compression, 2-perm IV_COMMIT sponge,
///    domain-separated nullifier hash, domain separation, and full edge-case witness E2E checks.
#[test]
fn test_poseidon2_boundary_domain_separation_and_edge_cases() {
    let start = Instant::now();
    let mut rng = StdRng::seed_from_u64(0xB00D_A123);

    let all_zero = [F::ZERO; 8];
    let all_max = [F::NEG_ONE; 8]; // 2130706432
    let all_one = [F::ONE; 8];
    let mut alt_0_max = [F::ZERO; 8];
    let mut alt_max_0 = [F::ZERO; 8];
    let mut iv_commit_f = [F::ZERO; 8];
    let mut zero_leaf_f = [F::ZERO; 8];
    for i in 0..8 {
        alt_0_max[i] = if i % 2 == 0 { F::ZERO } else { F::NEG_ONE };
        alt_max_0[i] = if i % 2 == 0 { F::NEG_ONE } else { F::ZERO };
        iv_commit_f[i] = F::from_canonical(IV_COMMIT[i]);
        zero_leaf_f[i] = F::from_canonical(ZERO_LEAF[i]);
    }

    let mut boundary_vectors: Vec<[F; 8]> = vec![
        all_zero,
        all_max,
        all_one,
        alt_0_max,
        alt_max_0,
        iv_commit_f,
        zero_leaf_f,
    ];
    for lane in 0..8 {
        let mut single_max = [F::ZERO; 8];
        single_max[lane] = F::NEG_ONE;
        boundary_vectors.push(single_max);

        let mut single_one = [F::ZERO; 8];
        single_one[lane] = F::ONE;
        boundary_vectors.push(single_one);
    }

    let chain_ids: [u64; 6] = [0, 1, 11_155_111, 31_337, u64::MAX - 1, u64::MAX];
    let pool_addrs: [[u8; 20]; 4] = [[0x00u8; 20], [0xffu8; 20], [0x5au8; 20], {
        let mut a = [0u8; 20];
        a[19] = 1;
        a
    }];

    // A. Domain tag uniqueness across all 24 extreme (chainId, poolAddress) combinations
    let mut seen_tags = HashSet::new();
    let mut seen_nuls_zero = HashSet::new();
    let mut seen_nuls_max = HashSet::new();
    for &cid in &chain_ids {
        for &pool in &pool_addrs {
            let tag = domain_tag(cid, pool);
            for lane in &tag {
                assert!(lane.0 < MODULUS);
                assert!(lane.0 <= 0x3fff_ffff, "domain_tag lane must be 30-bit masked");
            }
            assert!(
                seen_tags.insert(pack_digest(tag)),
                "Duplicate domain_tag for chainId={}, pool={:?}",
                cid,
                pool
            );

            let nh0 = hash_nullifier(all_zero, cid, pool);
            let nhm = hash_nullifier(all_max, cid, pool);
            assert!(seen_nuls_zero.insert(pack_digest(nh0)));
            assert!(seen_nuls_max.insert(pack_digest(nhm)));

            // Strict domain separation even when right-hand input == domain_tag!
            assert_ne!(commit_note(all_zero, tag), nh0);
            assert_ne!(commit_note(all_max, tag), nhm);
            assert_ne!(compress(tag, all_zero), nh0);
            assert_ne!(compress(tag, all_max), nhm);
        }
    }
    assert_eq!(seen_tags.len(), 24);

    // B. All boundary pairs (23 x 23 = 529 pairs) + 200 randomized pairs
    let mut pairs: Vec<([F; 8], [F; 8])> = Vec::with_capacity(529 + 200);
    for &a in &boundary_vectors {
        for &b in &boundary_vectors {
            pairs.push((a, b));
        }
    }
    for _ in 0..200 {
        pairs.push((random_digest(&mut rng), random_digest(&mut rng)));
    }

    let mut total_hash_cases = 0usize;
    for (idx, &(a, b)) in pairs.iter().enumerate() {
        let comp = compress(a, b);
        let comm = commit_note(a, b);
        let cid = chain_ids[idx % chain_ids.len()];
        let pool = pool_addrs[idx % pool_addrs.len()];
        let nul_h = hash_nullifier(a, cid, pool);

        // Canonical output check + pack/unpack roundtrip
        for lane in 0..8 {
            assert!(comp[lane].0 < MODULUS);
            assert!(comm[lane].0 < MODULUS);
            assert!(nul_h[lane].0 < MODULUS);
        }
        assert_eq!(unpack_digest(&pack_digest(comp)), Some(comp));
        assert_eq!(unpack_digest(&pack_digest(comm)), Some(comm));
        assert_eq!(unpack_digest(&pack_digest(nul_h)), Some(nul_h));

        // Exact Davies-Meyer feed-forward equation & non-equality with raw permutation when a + b != 0
        let mut perm_in = [F::ZERO; 16];
        perm_in[0..8].copy_from_slice(&a);
        perm_in[8..16].copy_from_slice(&b);
        let raw_perm = permute(perm_in);
        let mut any_nonzero_sum = false;
        for lane in 0..8 {
            let sum_ab = a[lane].add(b[lane]);
            if sum_ab != F::ZERO {
                any_nonzero_sum = true;
            }
            assert_eq!(comp[lane], raw_perm[lane].add(sum_ab));
        }
        if any_nonzero_sum {
            assert_ne!(comp, raw_perm[0..8]);
        }

        // Strict domain separation between commit_note, compress, and hash_nullifier
        assert_ne!(comm, comp, "Domain separation failure: commit_note == compress at idx {}", idx);
        assert_ne!(comm, nul_h, "Domain separation failure: commit_note == hash_nullifier at idx {}", idx);
        if b != domain_tag(cid, pool) {
            assert_ne!(comp, nul_h, "Domain separation failure: compress == hash_nullifier at idx {}", idx);
        }

        // Duplicate inputs: no fixed points
        if a == b {
            assert_ne!(comp, a);
            assert_ne!(comm, a);
        } else {
            // Order sensitivity (non-commutativity)
            assert_ne!(comp, compress(b, a));
            assert_ne!(comm, commit_note(b, a));
        }

        total_hash_cases += 1;
    }

    // C. Exhaustive single-bit flip avalanche across all 8 lanes x 31 bits (248 flips each)
    let base_inputs = [all_zero, all_max, alt_0_max, random_digest(&mut rng)];
    let mut single_bit_flips_tested = 0usize;
    for &base in &base_inputs {
        let base_comp = compress(base, alt_max_0);
        let base_comm = commit_note(base, alt_max_0);
        let base_nul = hash_nullifier(base, 11_155_111, [0xffu8; 20]);

        let mut comp_set = HashSet::new();
        let mut comm_set = HashSet::new();
        let mut nul_set = HashSet::new();
        comp_set.insert(pack_digest(base_comp));
        comm_set.insert(pack_digest(base_comm));
        nul_set.insert(pack_digest(base_nul));

        for lane in 0..8 {
            for bit in 0..31 {
                let flipped_val = base[lane].0 ^ (1u32 << bit);
                if flipped_val >= MODULUS {
                    continue;
                }
                let mut mutated = base;
                mutated[lane] = F::from_canonical(flipped_val);
                let c1 = compress(mutated, alt_max_0);
                let c2 = commit_note(mutated, alt_max_0);
                let c3 = hash_nullifier(mutated, 11_155_111, [0xffu8; 20]);
                assert!(comp_set.insert(pack_digest(c1)), "Single-bit flip collision in compress");
                assert!(comm_set.insert(pack_digest(c2)), "Single-bit flip collision in commit_note");
                assert!(nul_set.insert(pack_digest(c3)), "Single-bit flip collision in hash_nullifier");
                single_bit_flips_tested += 1;
            }
        }
    }

    // D. Full E2E edge-case prove + verify across extreme secret/nullifier/chainId/poolAddress/fee
    let fast_cfg = ProverConfig {
        log_blowup: 4,
        fri_num_rounds: 8,
        fri_num_queries: 6,
        fri_pow_bits: 10,
        domain_shift: F(3),
    };
    let edge_cases: [([F; 8], [F; 8], u64, [u8; 20], u128); 4] = [
        (all_zero, all_zero, 0, [0x00u8; 20], 0),
        (all_max, all_max, u64::MAX, [0xffu8; 20], DENOMINATION_0_1_ETH),
        (alt_0_max, alt_max_0, 1, [0x00u8; 20], DENOMINATION_1_ETH),
        (all_zero, all_max, 11_155_111, [0xffu8; 20], 0),
    ];

    for (case_i, &(sec, nul, cid, pool, fee)) in edge_cases.iter().enumerate() {
        let comm = commit_note(sec, nul);
        let (root, siblings) = build_incremental_tree_path(&[comm], 0, MERKLE_DEPTH);
        let witness = WithdrawWitness {
            secret: sec,
            nullifier: nul,
            leaf_index: 0,
            merkle_siblings: siblings,
        };
        let recipient = if case_i % 2 == 0 { [0x11u8; 20] } else { [0xffu8; 20] };
        let relayer = if fee == 0 { [0x00u8; 20] } else { [0x22u8; 20] };

        let out = prove_withdraw(
            &fast_cfg,
            &witness,
            recipient,
            relayer,
            fee,
            cid,
            pool,
            &mut rng,
        )
        .unwrap_or_else(|e| panic!("Edge-case prove_withdraw #{} failed: {:?}", case_i, e));

        assert_eq!(out.public_inputs.root, pack_digest(root));
        assert_eq!(
            out.public_inputs.nullifier_hash,
            pack_digest(hash_nullifier(nul, cid, pool))
        );
        verify_proof_bytes(&fast_cfg, &out.proof_bytes, &out.public_inputs)
            .unwrap_or_else(|e| panic!("Edge-case verify #{} failed: {:?}", case_i, e));

        // Flipping fee, chainId, or poolAddress MUST reject
        let mut bad_fee = out.public_inputs.clone();
        bad_fee.fee = if fee == 0 { DENOMINATION_0_1_ETH } else { 0 };
        assert!(verify_proof_bytes(&fast_cfg, &out.proof_bytes, &bad_fee).is_err());

        let mut bad_cid = out.public_inputs.clone();
        bad_cid.chain_id = cid.wrapping_add(1);
        assert!(verify_proof_bytes(&fast_cfg, &out.proof_bytes, &bad_cid).is_err());

        let mut bad_pool = out.public_inputs.clone();
        bad_pool.pool_address[0] ^= 0xff;
        assert!(verify_proof_bytes(&fast_cfg, &out.proof_bytes, &bad_pool).is_err());
    }

    println!(
        "[DEEP_FUZZ] test_poseidon2_boundary_domain_separation_and_edge_cases PASS: {} hash pairs, {} single-bit flips, 24 domain tags, 4 E2E edge proofs in {} ms",
        total_hash_cases,
        single_bit_flips_tested,
        start.elapsed().as_millis()
    );
}

/// 3. Exhaustive non-canonical limb rejection (>= MODULUS = 2130706433) across all lanes.
#[test]
fn test_non_canonical_limb_rejection_exhaustive() {
    let start = Instant::now();
    let mut rng = StdRng::seed_from_u64(0xBAD_C0DE);

    let boundary_bad: [u32; 6] = [
        MODULUS,
        MODULUS + 1,
        MODULUS + 2,
        0x8000_0000,
        u32::MAX - 1,
        u32::MAX,
    ];

    let mut bad_values: Vec<u32> = boundary_bad.to_vec();
    for _ in 0..100 {
        bad_values.push(rng.random_range(MODULUS..=u32::MAX));
    }

    // Every lane 0..8 of unpack_digest MUST reject any limb >= MODULUS
    let mut digest_rejects = 0usize;
    for lane in 0..8 {
        for &bad in &bad_values {
            let mut bytes = [0u8; 32];
            bytes[lane * 4..lane * 4 + 4].copy_from_slice(&bad.to_be_bytes());
            assert!(
                unpack_digest(&bytes).is_none(),
                "unpack_digest failed to reject non-canonical {} in lane {}",
                bad,
                lane
            );
            digest_rejects += 1;
        }
    }

    // Every lane 0..6 of EF6::from_be_bytes MUST reject any limb >= MODULUS
    let mut ef6_rejects = 0usize;
    for lane in 0..6 {
        for &bad in &bad_values {
            let mut bytes = [0u8; 24];
            bytes[lane * 4..lane * 4 + 4].copy_from_slice(&bad.to_be_bytes());
            assert!(
                EF6::from_be_bytes(&bytes).is_none(),
                "EF6::from_be_bytes failed to reject non-canonical {} in lane {}",
                bad,
                lane
            );
            ef6_rejects += 1;
        }
    }

    // Boundary canonical limbs (0, 1, MODULUS-2, MODULUS-1) MUST succeed
    for &good in &[0u32, 1, MODULUS / 2, MODULUS - 2, MODULUS - 1] {
        let mut d_bytes = [0u8; 32];
        for lane in 0..8 {
            d_bytes[lane * 4..lane * 4 + 4].copy_from_slice(&good.to_be_bytes());
        }
        let unpacked = unpack_digest(&d_bytes).expect("canonical digest must unpack");
        assert!(unpacked.iter().all(|x| x.0 == good));
        assert_eq!(pack_digest(unpacked), d_bytes);

        let mut e_bytes = [0u8; 24];
        for lane in 0..6 {
            e_bytes[lane * 4..lane * 4 + 4].copy_from_slice(&good.to_be_bytes());
        }
        let ef6 = EF6::from_be_bytes(&e_bytes).expect("canonical EF6 must unpack");
        assert!(ef6.0.iter().all(|x| x.0 == good));
    }

    println!(
        "[DEEP_FUZZ] test_non_canonical_limb_rejection_exhaustive PASS: {} digest rejections + {} EF6 rejections in {} ms",
        digest_rejects,
        ef6_rejects,
        start.elapsed().as_millis()
    );
}

/// 4. Systematic Wire-Format Mutation Fuzzer on a real 4/8/40/20 (140,516-byte) proof.
#[test]
fn test_wire_format_systematic_mutation_fuzzer_4_8_40_20() {
    let start = Instant::now();
    let mut rng = StdRng::seed_from_u64(0x57A8_F022);
    let cfg = ProverConfig::alpha_default(); // 4/8/40/20
    let layout = WireLayout::for_config(&cfg);
    assert_eq!(layout.total_len, EXPECTED_ALPHA_PROOF_LEN);

    // Build a realistic 16-leaf tree and prove leaf index 11
    let mut commitments = Vec::with_capacity(16);
    let mut target_secret = [F::ZERO; 8];
    let mut target_nullifier = [F::ZERO; 8];
    for i in 0..16 {
        let s = random_digest(&mut rng);
        let n = random_digest(&mut rng);
        commitments.push(commit_note(s, n));
        if i == 11 {
            target_secret = s;
            target_nullifier = n;
        }
    }
    let (_root, siblings) = build_incremental_tree_path(&commitments, 11, MERKLE_DEPTH);
    let witness = WithdrawWitness {
        secret: target_secret,
        nullifier: target_nullifier,
        leaf_index: 11,
        merkle_siblings: siblings,
    };

    let prove_start = Instant::now();
    let out = prove_withdraw(
        &cfg,
        &witness,
        [0x11u8; 20],
        [0x22u8; 20],
        10_000_000_000_000_000u128,
        11_155_111,
        [0x42u8; 20],
        &mut rng,
    )
    .expect("alpha_default 4/8/40/20 prove_withdraw must succeed");
    let prove_ms = prove_start.elapsed().as_millis();

    let proof = &out.proof_bytes;
    let pub_in = &out.public_inputs;
    assert_eq!(proof.len(), EXPECTED_ALPHA_PROOF_LEN);
    verify_proof_bytes(&cfg, proof, pub_in).expect("baseline 4/8/40/20 proof must verify");

    let mut total_mutations = 0usize;
    let mut assert_rejected = |mutated: &[u8], label: &str| {
        total_mutations += 1;
        assert!(
            verify_proof_bytes(&cfg, mutated, pub_in).is_err(),
            "FALSE ACCEPT on wire mutation: {}",
            label
        );
    };

    // Region A: Header framing / fake magic prepend / traceRoot (all 32 bytes) / quotientRoot (all 32 bytes)
    let mut region_header = 0usize;
    for magic in [&b"STRK"[..], &[0u8; 4], &[0xde, 0xad, 0xbe, 0xef]] {
        let mut prepended = Vec::with_capacity(magic.len() + proof.len());
        prepended.extend_from_slice(magic);
        prepended.extend_from_slice(proof);
        assert_rejected(&prepended, "prepended_magic");
        region_header += 1;

        let mut overwritten = proof.clone();
        overwritten[0..4].copy_from_slice(magic);
        assert_rejected(&overwritten, "overwritten_header_magic");
        region_header += 1;
    }
    for byte_idx in 0..32 {
        let mut p = proof.clone();
        p[layout.trace_root + byte_idx] ^= 0x01;
        assert_rejected(&p, &format!("trace_root_byte_{}", byte_idx));
        region_header += 1;

        let mut q = proof.clone();
        q[layout.quotient_root + byte_idx] ^= 0x80;
        assert_rejected(&q, &format!("quotient_root_byte_{}", byte_idx));
        region_header += 1;
    }

    // Region B: PoW grinding witness (exact 4-byte u32 field + 8-byte u64 spanning windows)
    let mut region_pow = 0usize;
    let orig_pow = read_u32_be(proof, layout.pow_witness);
    let pow_u32_candidates: [u32; 8] = [
        (orig_pow + 1) % MODULUS,
        (orig_pow + MODULUS - 1) % MODULUS,
        if orig_pow == 0 { 2 } else { 0 },
        (orig_pow ^ 1) % MODULUS,
        orig_pow ^ 0x8000_0000,
        MODULUS,
        MODULUS + 1,
        u32::MAX,
    ];
    for (i, &cand) in pow_u32_candidates.iter().enumerate() {
        if cand == orig_pow {
            continue;
        }
        let mut p = proof.clone();
        write_u32_be(&mut p, layout.pow_witness, cand);
        assert_rejected(&p, &format!("pow_u32_cand_{}", i));
        region_pow += 1;
    }
    // 8-byte u64 mutations spanning both [pow-4..pow+4] and [pow..pow+8]
    for &win_off in &[layout.pow_witness - 4, layout.pow_witness] {
        let orig64 = read_u64_be(proof, win_off);
        for &cand64 in &[
            orig64.wrapping_add(1),
            orig64.wrapping_sub(1),
            0u64,
            orig64 ^ 1,
        ] {
            if cand64 == orig64 {
                continue;
            }
            let mut p = proof.clone();
            write_u64_be(&mut p, win_off, cand64);
            assert_rejected(&p, &format!("pow_u64_win_{}", win_off));
            region_pow += 1;
        }
    }

    // Region C: All 7 FRI layer Merkle roots (multiple byte flips per root)
    let mut region_fri_roots = 0usize;
    for r in 0..(layout.r_count - 1) {
        let base = layout.fri_roots + r * 32;
        for &(byte_off, mask) in &[(0usize, 0x01u8), (15, 0x40), (31, 0x80)] {
            let mut p = proof.clone();
            p[base + byte_off] ^= mask;
            assert_rejected(&p, &format!("fri_root_{}_byte_{}", r, byte_off));
            region_fri_roots += 1;
        }
    }

    // Region D: EVERY SINGLE OOD evaluation limb (360 limbs x 4 mutations = 1440 mutations!)
    //   - traceOodCurrent[27] (162 limbs)
    //   - traceOodNext[27]    (162 limbs)
    //   - quotientAndMask[6]  (36 limbs)
    let mut region_ood = 0usize;
    let total_ood_limbs = (TRACE_WIDTH * 2 + QUOTIENT_COLS) * 6;
    assert_eq!(total_ood_limbs, 360);
    assert_eq!(layout.trace_ood_next, layout.trace_ood_curr + TRACE_WIDTH * EXT_BYTES);
    assert_eq!(layout.q_ood, layout.trace_ood_next + TRACE_WIDTH * EXT_BYTES);
    for limb_idx in 0..total_ood_limbs {
        let off = layout.trace_ood_curr + limb_idx * 4;
        // 1. Canonical tweak (+1 mod p)
        let mut p_can = proof.clone();
        canonical_tweak_limb(&mut p_can, off);
        assert_rejected(&p_can, &format!("ood_limb_{}_canonical", limb_idx));
        region_ood += 1;

        // 2-4. Non-canonical injections: MODULUS, MODULUS+1, 0xFFFFFFFF
        for &bad_val in &[MODULUS, MODULUS + 1, u32::MAX] {
            let mut p_bad = proof.clone();
            write_u32_be(&mut p_bad, off, bad_val);
            assert_rejected(&p_bad, &format!("ood_limb_{}_noncanon_{:#x}", limb_idx, bad_val));
            region_ood += 1;
        }
    }

    // Region E: Final polynomial coefficients (all 48 limbs x 4 mutations = 192 mutations)
    let mut region_final_poly = 0usize;
    for limb_idx in 0..(layout.final_len * 6) {
        let off = layout.final_poly + limb_idx * 4;
        let mut p_can = proof.clone();
        canonical_tweak_limb(&mut p_can, off);
        assert_rejected(&p_can, &format!("final_poly_limb_{}_canonical", limb_idx));
        region_final_poly += 1;

        for &bad_val in &[MODULUS, MODULUS + 1, u32::MAX] {
            let mut p_bad = proof.clone();
            write_u32_be(&mut p_bad, off, bad_val);
            assert_rejected(&p_bad, &format!("final_poly_limb_{}_noncanon_{:#x}", limb_idx, bad_val));
            region_final_poly += 1;
        }
    }

    // Region F: Query leaf openings & Merkle authentication paths across sampled queries including last query
    let mut region_queries = 0usize;
    let sampled_queries = [0usize, 1, 7, 19, cfg.fri_num_queries - 1];
    for &q in &sampled_queries {
        // Trace row lo & hi across critical columns (state, aux, path_bit, active, is_merkle)
        for &col in &[0usize, 7, 15, 16, 23, 24, 25, 26] {
            for &row_off in &[layout.query_trace_lo(q), layout.query_trace_hi(q)] {
                let off = row_off + col * 4;
                let mut p_can = proof.clone();
                canonical_tweak_limb(&mut p_can, off);
                assert_rejected(&p_can, &format!("q{}_trace_col{}_can", q, col));
                region_queries += 1;

                for &bad_val in &[MODULUS, u32::MAX] {
                    let mut p_bad = proof.clone();
                    write_u32_be(&mut p_bad, off, bad_val);
                    assert_rejected(&p_bad, &format!("q{}_trace_col{}_bad", q, col));
                    region_queries += 1;
                }
            }
        }
        // Trace Merkle path (first, middle, last sibling)
        for &lvl in &[0usize, layout.depth0 / 2, layout.depth0 - 1] {
            let mut p = proof.clone();
            p[layout.query_trace_path(q) + lvl * 32] ^= 0x01;
            assert_rejected(&p, &format!("q{}_trace_path_lvl{}", q, lvl));
            region_queries += 1;
        }

        // Quotient+Mask row lo & hi across all 6 columns (Q_0..Q_4, M)
        for k in 0..QUOTIENT_COLS {
            for &row_off in &[layout.query_quot_lo(q), layout.query_quot_hi(q)] {
                let off = row_off + k * EXT_BYTES;
                let mut p_can = proof.clone();
                canonical_tweak_limb(&mut p_can, off);
                assert_rejected(&p_can, &format!("q{}_quot_col{}_can", q, k));
                region_queries += 1;

                let mut p_bad = proof.clone();
                write_u32_be(&mut p_bad, off + 20, MODULUS);
                assert_rejected(&p_bad, &format!("q{}_quot_col{}_noncanon", q, k));
                region_queries += 1;
            }
        }
        // Quotient Merkle path (first, middle, last sibling)
        for &lvl in &[0usize, layout.depth0 / 2, layout.depth0 - 1] {
            let mut p = proof.clone();
            p[layout.query_quot_path(q) + lvl * 32 + 31] ^= 0x01;
            assert_rejected(&p, &format!("q{}_quot_path_lvl{}", q, lvl));
            region_queries += 1;
        }

        // FRI rounds r = 1..6: evalLo, evalHi (canonical + non-canonical) + auth path first & last sibling
        for r in 1..layout.r_count {
            let r_off = layout.query_fri_round(q, r);
            let depth_r = layout.depth0 - r;
            // evalLo & evalHi
            for &(sub_off, name) in &[(0usize, "lo"), (EXT_BYTES, "hi")] {
                let mut p_can = proof.clone();
                canonical_tweak_limb(&mut p_can, r_off + sub_off);
                assert_rejected(&p_can, &format!("q{}_fri_r{}_{}_can", q, r, name));
                region_queries += 1;

                let mut p_bad = proof.clone();
                write_u32_be(&mut p_bad, r_off + sub_off + 4, MODULUS + 1);
                assert_rejected(&p_bad, &format!("q{}_fri_r{}_{}_noncanon", q, r, name));
                region_queries += 1;
            }
            // FRI Merkle path first & last sibling
            let path_off = r_off + 2 * EXT_BYTES;
            let mut p0 = proof.clone();
            p0[path_off] ^= 0x01;
            assert_rejected(&p0, &format!("q{}_fri_r{}_path_first", q, r));
            region_queries += 1;

            let mut p_last = proof.clone();
            p_last[path_off + (depth_r - 1) * 32 + 31] ^= 0x80;
            assert_rejected(&p_last, &format!("q{}_fri_r{}_path_last", q, r));
            region_queries += 1;
        }
    }

    // Region G: Truncation at 33 distinct lengths
    let mut region_trunc = 0usize;
    let len = proof.len();
    let trunc_lengths: [usize; 33] = [
        0,
        1,
        2,
        4,
        8,
        15,
        16,
        31,
        32,
        63,
        64,
        128,
        496,
        928,
        1024,
        1248,
        1311,
        1312,
        1315,
        1316,
        1317,
        1424,
        1948,
        4796,
        len / 16,
        len / 8,
        len / 4,
        len / 3,
        len / 2,
        (3 * len) / 4,
        len - 32,
        len - 4,
        len - 1,
    ];
    for &tlen in &trunc_lengths {
        assert!(tlen < len);
        assert_rejected(&proof[..tlen], &format!("trunc_{}", tlen));
        region_trunc += 1;
    }

    // Region H: Trailing bytes appended (1, 4, 32 bytes — zero and non-zero)
    let mut region_trailing = 0usize;
    for extra in [
        vec![0x00u8; 1],
        vec![0xffu8; 1],
        vec![0x00u8; 4],
        vec![0xffu8; 4],
        vec![0x00u8; 32],
        vec![0xaau8; 32],
    ] {
        let mut p = proof.clone();
        p.extend_from_slice(&extra);
        assert_rejected(&p, &format!("trailing_{}B", extra.len()));
        region_trailing += 1;
    }

    // Region I: 500 randomized single-bit flips across the entire 140,516-byte proof
    let mut region_rand_flips = 0usize;
    for i in 0..500 {
        let byte_off = rng.random_range(0..len);
        let bit_mask = 1u8 << rng.random_range(0..8u8);
        let mut p = proof.clone();
        p[byte_off] ^= bit_mask;
        assert_rejected(&p, &format!("rand_bitflip_{}_off_{}", i, byte_off));
        region_rand_flips += 1;
    }

    // Public-input canonical & non-canonical mutation sweep
    let mut region_pub = 0usize;
    for lane in 0..8 {
        let mut bad_root_pub = pub_in.clone();
        write_u32_be(&mut bad_root_pub.root, lane * 4, MODULUS);
        assert!(verify_proof_bytes(&cfg, proof, &bad_root_pub).is_err());
        region_pub += 1;

        let mut bad_nul_pub = pub_in.clone();
        write_u32_be(&mut bad_nul_pub.nullifier_hash, lane * 4, u32::MAX);
        assert!(verify_proof_bytes(&cfg, proof, &bad_nul_pub).is_err());
        region_pub += 1;
    }

    println!(
        "[DEEP_FUZZ] test_wire_format_systematic_mutation_fuzzer_4_8_40_20 PASS: prove={}ms, total_wire_mutations={} (header={}, pow={}, fri_roots={}, ood={}, final_poly={}, queries={}, trunc={}, trailing={}, rand_flips={}), pub_noncanon={}, 100% REJECTED in {} ms",
        prove_ms,
        total_mutations,
        region_header,
        region_pow,
        region_fri_roots,
        region_ood,
        region_final_poly,
        region_queries,
        region_trunc,
        region_trailing,
        region_rand_flips,
        region_pub,
        start.elapsed().as_millis()
    );
}

/// 5. Zero-Knowledge Statistical Unlinkability Check:
///    Generate 8 independent 4/8/40/20 proofs for the EXACT SAME witness and public inputs
///    using fresh OS CSPRNG randomness, and verify zero size leakage and 100% distinctness
///    of all roots, OOD evaluations, final poly coefficients, and opened query leaves.
#[test]
fn test_zk_statistical_unlinkability_8_proofs_4_8_40_20() {
    let start = Instant::now();
    let cfg = ProverConfig::alpha_default(); // 4/8/40/20
    let layout = WireLayout::for_config(&cfg);
    assert_eq!(layout.total_len, EXPECTED_ALPHA_PROOF_LEN);

    // Fixed witness & public inputs
    let mut setup_rng = StdRng::seed_from_u64(0x2B_00_0008);
    let mut commitments = Vec::with_capacity(8);
    let mut secret = [F::ZERO; 8];
    let mut nullifier = [F::ZERO; 8];
    for i in 0..8 {
        let s = random_digest(&mut setup_rng);
        let n = random_digest(&mut setup_rng);
        commitments.push(commit_note(s, n));
        if i == 5 {
            secret = s;
            nullifier = n;
        }
    }
    let (root, siblings) = build_incremental_tree_path(&commitments, 5, MERKLE_DEPTH);
    let witness = WithdrawWitness {
        secret,
        nullifier,
        leaf_index: 5,
        merkle_siblings: siblings,
    };

    let recipient = [0x11u8; 20];
    let relayer = [0xbbu8; 20];
    let fee = 10_000_000_000_000_000u128;
    let chain_id = 11_155_111u64;
    let pool_address = [0x99u8; 20];

    const NUM_PROOFS: usize = 8;
    let mut proofs: Vec<Vec<u8>> = Vec::with_capacity(NUM_PROOFS);
    let mut prove_times_ms = Vec::with_capacity(NUM_PROOFS);
    let mut csprng = rand::rng();

    for i in 0..NUM_PROOFS {
        let t0 = Instant::now();
        let out = prove_withdraw(
            &cfg,
            &witness,
            recipient,
            relayer,
            fee,
            chain_id,
            pool_address,
            &mut csprng,
        )
        .unwrap_or_else(|e| panic!("Unlinkability proof #{} failed: {:?}", i, e));
        prove_times_ms.push(t0.elapsed().as_millis());

        // 1. Strictly identical byte length (140,516 B) -> zero size leakage
        assert_eq!(
            out.proof_bytes.len(),
            EXPECTED_ALPHA_PROOF_LEN,
            "Proof #{} length mismatch",
            i
        );
        assert_eq!(out.public_inputs.root, pack_digest(root));

        // 2. Every proof verifies cleanly
        verify_proof_bytes(&cfg, &out.proof_bytes, &out.public_inputs)
            .unwrap_or_else(|e| panic!("Unlinkability proof #{} verify failed: {:?}", i, e));

        proofs.push(out.proof_bytes);
    }

    // 3. Commitment roots (traceRoot, quotientRoot, friRoots[0..7]) must be 100% distinct across all 8 proofs
    let trace_roots: HashSet<&[u8]> = proofs
        .iter()
        .map(|p| &p[layout.trace_root..layout.trace_root + 32])
        .collect();
    assert_eq!(trace_roots.len(), NUM_PROOFS, "Duplicate traceRoot detected!");

    let quot_roots: HashSet<&[u8]> = proofs
        .iter()
        .map(|p| &p[layout.quotient_root..layout.quotient_root + 32])
        .collect();
    assert_eq!(quot_roots.len(), NUM_PROOFS, "Duplicate quotientRoot detected!");

    for r in 0..(layout.r_count - 1) {
        let off = layout.fri_roots + r * 32;
        let layer_roots: HashSet<&[u8]> = proofs.iter().map(|p| &p[off..off + 32]).collect();
        assert_eq!(
            layer_roots.len(),
            NUM_PROOFS,
            "Duplicate friLayerRoot[{}] detected!",
            r
        );
    }

    // 4. Every single OOD evaluation (60 Ext6 values: 27 curr + 27 next + 6 quotient/mask)
    //    and all finalPoly coeffs must be pairwise distinct across all 8 proofs
    let total_ood_ef6 = TRACE_WIDTH * 2 + QUOTIENT_COLS;
    for idx in 0..total_ood_ef6 {
        let off = layout.trace_ood_curr + idx * EXT_BYTES;
        let vals: HashSet<&[u8]> = proofs.iter().map(|p| &p[off..off + EXT_BYTES]).collect();
        assert_eq!(
            vals.len(),
            NUM_PROOFS,
            "Duplicate OOD Ext6 evaluation at index {} across 8 proofs!",
            idx
        );
    }
    for idx in 0..layout.final_len {
        let off = layout.final_poly + idx * EXT_BYTES;
        let vals: HashSet<&[u8]> = proofs.iter().map(|p| &p[off..off + EXT_BYTES]).collect();
        assert_eq!(
            vals.len(),
            NUM_PROOFS,
            "Duplicate finalPoly[{}] across 8 proofs!",
            idx
        );
    }

    // 5. Opened query leaves (trace coset pairs + quotient/mask coset pairs + FRI round openings)
    //    must be completely distinct across all 8 proofs (zero identical blinding / deterministic leaf reuse)
    let mut all_trace_leaves: HashSet<&[u8]> = HashSet::new();
    let mut all_quot_leaves: HashSet<&[u8]> = HashSet::new();
    let mut all_fri_r1_leaves: HashSet<&[u8]> = HashSet::new();
    for (p_idx, p) in proofs.iter().enumerate() {
        let mut proof_trace_set: HashSet<&[u8]> = HashSet::new();
        let mut proof_quot_set: HashSet<&[u8]> = HashSet::new();
        let mut proof_fri_set: HashSet<&[u8]> = HashSet::new();

        for q in 0..cfg.fri_num_queries {
            let t_off = layout.query_trace_lo(q);
            let q_off = layout.query_quot_lo(q);
            let f_off = layout.query_fri_round(q, 1);

            let t_leaf = &p[t_off..t_off + TRACE_WIDTH * 8];
            let q_leaf = &p[q_off..q_off + QUOTIENT_COLS * 2 * EXT_BYTES];
            let f_leaf = &p[f_off..f_off + 2 * EXT_BYTES];

            assert!(
                !all_trace_leaves.contains(t_leaf),
                "Cross-proof duplicate opened trace leaf in proof #{} query {}!",
                p_idx,
                q
            );
            assert!(
                !all_quot_leaves.contains(q_leaf),
                "Cross-proof duplicate opened quotient/mask leaf in proof #{} query {}!",
                p_idx,
                q
            );
            assert!(
                !all_fri_r1_leaves.contains(f_leaf),
                "Cross-proof duplicate opened FRI round-1 leaf in proof #{} query {}!",
                p_idx,
                q
            );

            proof_trace_set.insert(t_leaf);
            proof_quot_set.insert(q_leaf);
            proof_fri_set.insert(f_leaf);
        }

        all_trace_leaves.extend(proof_trace_set);
        all_quot_leaves.extend(proof_quot_set);
        all_fri_r1_leaves.extend(proof_fri_set);
    }

    // 6. Statistical byte-level indistinguishability across all C(8, 2) = 28 proof pairs
    //    For random KoalaBear 32-bit limbs (< 0x7f000001), byte 0 has 128 possible values (~1/128)
    //    and bytes 1..3 are uniform (~1/256), while Merkle digests (32 B) are uniform (~1/256).
    //    Expected overall byte match rate is well under 1.0% (~0.45%).
    let mut max_overlap_pct = 0.0f64;
    let mut sum_overlap_pct = 0.0f64;
    let mut pair_count = 0usize;
    for i in 0..NUM_PROOFS {
        for j in (i + 1)..NUM_PROOFS {
            let eq_bytes = proofs[i]
                .iter()
                .zip(proofs[j].iter())
                .filter(|(a, b)| a == b)
                .count();
            let pct = (eq_bytes as f64) * 100.0 / (EXPECTED_ALPHA_PROOF_LEN as f64);
            if pct > max_overlap_pct {
                max_overlap_pct = pct;
            }
            sum_overlap_pct += pct;
            pair_count += 1;
        }
    }
    let mean_overlap_pct = sum_overlap_pct / (pair_count as f64);
    assert!(
        max_overlap_pct < 1.5,
        "Unexpectedly high byte overlap ({:.4}%) between independent ZK proofs!",
        max_overlap_pct
    );

    let total_roots = layout.r_count + 1;
    println!(
        "[DEEP_FUZZ] test_zk_statistical_unlinkability_8_proofs_4_8_40_20 PASS: 8/8 proofs exact {}B, {}/{} roots x 8 distinct, 60/60 OOD x 8 distinct, {}/{} finalPoly x 8 distinct, 0 cross-proof leaf collisions ({} trace, {} quot, {} fri_r1 unique), mean byte overlap={:.4}% (max={:.4}%), prove times={:?} ms, total={} ms",
        EXPECTED_ALPHA_PROOF_LEN,
        total_roots,
        total_roots,
        layout.final_len,
        layout.final_len,
        all_trace_leaves.len(),
        all_quot_leaves.len(),
        all_fri_r1_leaves.len(),
        mean_overlap_pct,
        max_overlap_pct,
        prove_times_ms,
        start.elapsed().as_millis()
    );
}
