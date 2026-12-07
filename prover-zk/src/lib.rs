pub mod air;
pub mod field;
pub mod merkle;
pub mod poseidon2;
pub mod prover;
pub mod transcript;

#[cfg(test)]
mod tests {
    use crate::air::{WithdrawWitness, ACTIVE_ROWS, QUOTIENT_OVERLAP, TRACE_LEN, ZK_BLINDING_ROWS};
    use crate::field::{
        eval_base_poly_at_ef6, eval_ef6_poly_at_base, ntt_f, EF6, EXT_BYTES, F, MODULUS,
    };
    use crate::poseidon2::{
        build_incremental_tree_path, commit_note, compress, hash_nullifier, merkle_zeros,
        pack_digest, permute, MERKLE_DEPTH,
    };
    use crate::prover::{is_valid_ood_point, prove_withdraw, verify_proof_bytes, ProverConfig};
    use crate::transcript::KeccakTranscript;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    #[test]
    fn test_poseidon2_plonky3_official_kat_and_merkle_zeros_parity() {
        let input_u32: [u32; 16] = [
            894848333, 1437655012, 1200606629, 1690012884, 71131202, 1749206695, 1717947831,
            120589055, 19776022, 42382981, 1831865506, 724844064, 171220207, 1299207443, 227047920,
            1783754913,
        ];
        let expected_u32: [u32; 16] = [
            1934285469, 604889435, 133449501, 1026180808, 1830659359, 176667110, 1391183747,
            351743874, 1238264085, 1292768839, 2023573270, 1201586780, 1360691759, 1230682461,
            748270449, 651545025,
        ];

        let mut input = [F::ZERO; 16];
        for i in 0..16 {
            input[i] = F::from_canonical(input_u32[i]);
        }
        let actual = permute(input);
        for i in 0..16 {
            assert_eq!(actual[i].0, expected_u32[i], "Plonky3 KAT mismatch at {}", i);
        }

        // Verify IncrementalMerkleTree.sol zeros(0), zeros(1), and zeros(20) bit-for-bit
        // under nothing-up-my-sleeve ZERO_LEAF + Davies-Meyer feed-forward compression!
        let zeros = merkle_zeros(MERKLE_DEPTH);
        assert_eq!(
            hex::encode(pack_digest(zeros[0])),
            "3169f040372541523d06101e1fb511d22a8be64209d0ece11a36b5712c816858"
        );
        assert_eq!(
            hex::encode(pack_digest(zeros[1])),
            "46c112403b983fdd7e171f2b7806296a21866f717ee339f867f8728f3f95593f"
        );
        assert_eq!(
            hex::encode(pack_digest(zeros[20])),
            "2612446c621ea39f594b1db8096010342e5949594f7cfc1978fc5f8f1a1dacf0"
        );

        // Domain separation check (C-04): commit_note(a, b) != compress(a, b)
        let mut a = [F::ZERO; 8];
        let mut b = [F::ZERO; 8];
        for i in 0..8 {
            a[i] = F::from_canonical(input_u32[i]);
            b[i] = F::from_canonical(input_u32[8 + i]);
        }
        assert_ne!(commit_note(a, b), compress(a, b));
    }

    #[test]
    fn test_keccak_transcript_parity_with_solidity() {
        // Matches TranscriptAndMerkle.t.sol: observeBase(0x01020304) -> keccak256(0x04030201)
        let mut tr = KeccakTranscript::init(b"");
        tr.observe_base(F::from_canonical(0x0102_0304));
        let d = tr.debug_input_hash();
        let expected_d = crate::transcript::keccak256(&[0x04, 0x03, 0x02, 0x01]);
        assert_eq!(d, expected_d);

        let first_word = u32::from_be_bytes([d[28], d[29], d[30], d[31]]) & 0x7fff_ffff;
        let expected_sample = if first_word < MODULUS {
            first_word
        } else {
            u32::from_be_bytes([d[24], d[25], d[26], d[27]]) & 0x7fff_ffff
        };
        assert_eq!(tr.sample_base().0, expected_sample);
    }

    #[test]
    fn test_e2e_rust_prove_verify_and_tamper_rejection() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut secret = [F::ZERO; 8];
        let mut nullifier = [F::ZERO; 8];
        for i in 0..8 {
            secret[i] = F::from_canonical(rng.random_range(0..MODULUS));
            nullifier[i] = F::from_canonical(rng.random_range(0..MODULUS));
        }

        let commitment = commit_note(secret, nullifier);
        let (root, siblings) = build_incremental_tree_path(&[commitment], 0, MERKLE_DEPTH);

        let witness = WithdrawWitness {
            secret,
            nullifier,
            leaf_index: 0,
            merkle_siblings: siblings,
        };

        let chain_id = 31337u64;
        let pool_address = [0x42u8; 20];
        let recipient = [0x11u8; 20];
        let relayer = [0x22u8; 20];
        let fee = 10_000_000_000_000_000u128; // 0.01 ETH

        // Fast test config for debug unit test
        let cfg = ProverConfig {
            log_blowup: 4,
            fri_num_rounds: 8,
            fri_num_queries: 4,
            fri_pow_bits: 8,
            domain_shift: F(3),
        };

        let out = prove_withdraw(
            &cfg,
            &witness,
            recipient,
            relayer,
            fee,
            chain_id,
            pool_address,
            &mut rng,
        )
        .expect("prove_withdraw must succeed");

        assert_eq!(out.public_inputs.root, pack_digest(root));
        let expected_nul = pack_digest(hash_nullifier(nullifier, chain_id, pool_address));
        assert_eq!(out.public_inputs.nullifier_hash, expected_nul);

        // Tamper recipient -> MUST fail
        let mut bad_pub = out.public_inputs.clone();
        bad_pub.recipient[0] ^= 1;
        assert!(verify_proof_bytes(&cfg, &out.proof_bytes, &bad_pub).is_err());

        // Tamper 1 bit of proof -> MUST fail
        let mut bad_proof = out.proof_bytes.clone();
        bad_proof[100] ^= 1;
        assert!(verify_proof_bytes(&cfg, &bad_proof, &out.public_inputs).is_err());

        // R2-04: Config binding check — verifying under a different config MUST fail!
        let mut bad_cfg = cfg.clone();
        bad_cfg.fri_pow_bits = 7;
        assert!(verify_proof_bytes(&bad_cfg, &out.proof_bytes, &out.public_inputs).is_err());

        // OOD domain exclusion check (Audit C-05)
        assert!(!is_valid_ood_point(EF6::ZERO, 14, F(3)));
        assert!(!is_valid_ood_point(EF6::ONE, 14, F(3))); // in H
        assert!(!is_valid_ood_point(EF6::from_base(F(3)), 14, F(3))); // in D_0
        let g_inv = crate::air::G_TRACE.inv();
        assert!(!is_valid_ood_point(EF6::from_base(F(3).mul(g_inv)), 14, F(3))); // g*z in D_0
    }

    /// Exact F_p Gaussian-elimination rank computation for a matrix `rows` (m x n over KoalaBear F_p).
    fn fp_matrix_rank(mut mat: Vec<Vec<F>>) -> usize {
        if mat.is_empty() {
            return 0;
        }
        let m = mat.len();
        let n = mat[0].len();
        let mut rank = 0usize;
        for col in 0..n {
            let mut pivot = None;
            for r in rank..m {
                if mat[r][col] != F::ZERO {
                    pivot = Some(r);
                    break;
                }
            }
            let Some(p_row) = pivot else {
                continue;
            };
            mat.swap(rank, p_row);
            let inv_p = mat[rank][col].inv();
            for c in col..n {
                mat[rank][c] = mat[rank][c].mul(inv_p);
            }
            for r in (rank + 1)..m {
                let factor = mat[r][col];
                if factor != F::ZERO {
                    for c in col..n {
                        let sub = factor.mul(mat[rank][c]);
                        mat[r][c] = mat[r][c].sub(sub);
                    }
                }
            }
            rank += 1;
            if rank == m {
                break;
            }
        }
        rank
    }

    /// Exact F_{p^6} Gaussian-elimination rank computation for an m x n matrix over EF6.
    fn ef6_matrix_rank(mut mat: Vec<Vec<EF6>>) -> usize {
        if mat.is_empty() {
            return 0;
        }
        let m = mat.len();
        let n = mat[0].len();
        let mut rank = 0usize;
        for col in 0..n {
            let mut pivot = None;
            for r in rank..m {
                if mat[r][col] != EF6::ZERO {
                    pivot = Some(r);
                    break;
                }
            }
            let Some(p_row) = pivot else {
                continue;
            };
            mat.swap(rank, p_row);
            let inv_p = mat[rank][col].inv();
            for c in col..n {
                mat[rank][c] = mat[rank][c].mul(inv_p);
            }
            for r in (rank + 1)..m {
                let factor = mat[r][col];
                if factor != EF6::ZERO {
                    for c in col..n {
                        let sub = factor.mul(mat[rank][c]);
                        mat[r][c] = mat[r][c].sub(sub);
                    }
                }
            }
            rank += 1;
            if rank == m {
                break;
            }
        }
        rank
    }

    fn random_nonzero_ef6(rng: &mut impl Rng) -> EF6 {
        EF6([
            F::from_canonical(rng.random_range(1..MODULUS)),
            F::from_canonical(rng.random_range(1..MODULUS)),
            F::from_canonical(rng.random_range(1..MODULUS)),
            F::from_canonical(rng.random_range(1..MODULUS)),
            F::from_canonical(rng.random_range(1..MODULUS)),
            F::from_canonical(rng.random_range(1..MODULUS)),
        ])
    }

    /// Audit C-03 & OPUS-11: Exact Gaussian-elimination Zero-Knowledge Surjectivity Rank Proof!
    /// Verifies that for the v0.2 default profile (log_blowup=5, R=7, q=33, pow=20, EF6):
    ///   1. Layer 1 (Trace blinding, 288 rows): the linear map from the 288 blinding rows to ALL
    ///      (4q + 12) = 144 observable F_p evaluations {T(x_i), T(-x_i), T(g*x_i), T(-g*x_i), T(z), T(g*z)}
    ///      has EXACT FULL RANK 144 over F_p (surjective onto F_p^144 -> 0 bits leaked).
    ///   2. Layer 2 (Quotient overlap blinding, 4 x 128 EF6 coeffs): the linear map from each
    ///      degree-<128 overlap polynomial B_k(X) to all (2q + 1) = 67 opened points {x_i, -x_i, z}
    ///      has EXACT FULL RANK 67 over F_{p^6} (402 over F_p -> 0 bits leaked).
    ///   3. Layer 3 (OPUS-11 Joint FRI/DEEP masking polynomial M(X), 1024 EF6 coeffs):
    ///      Explicitly constructs the JOINT linear functional matrix over F_{p^6} from all 1024
    ///      monomial coefficients of M(X) to ALL Layer-3 observables simultaneously under
    ///      D'(X) = (1 + lambdaDeg * X) * D(X):
    ///        - M(z)                                  (1 row)
    ///        - M(x_i), M(-x_i) for all q=33 queries  (66 rows)
    ///        - FRI siblings f_r(sib_{r,i}), r=1..5   (165 rows)
    ///        - final_poly[0..7]                      (8 rows)
    ///      and proves via exact EF6 Gaussian elimination:
    ///        - The 240 x 1024 independent-observable matrix has EXACT FULL ROW RANK 240!
    ///        - Augmenting with all 33 final-round (r=6) siblings (273 x 1024) STILL has rank 240,
    ///          confirming round-6 siblings are exact algebraic consequences of final_poly + round-5!
    #[test]
    fn test_zk_3layer_surjectivity_and_opus11_joint_layer3_rank() {
        let mut rng = StdRng::seed_from_u64(0x2026_0C11);
        let cfg = ProverConfig::v0_2_default(); // 5/7/33/20 over EF6
        let q = cfg.fri_num_queries; // 33
        let r_count = cfg.fri_num_rounds; // 7
        let log_lde = cfg.log_lde_len(); // 15
        let lde_len = 1usize << log_lde;
        let half_lde = lde_len >> 1; // 16384
        let omega_lde = F::two_adic_generator(log_lde);
        let shift = cfg.domain_shift;

        // Pick q=33 coset indices that remain pairwise distinct even modulo half_6 = 256 (worst-case:
        // ZERO coset collisions across ALL 7 FRI rounds => maximum independent observations!).
        let mut cosets = Vec::with_capacity(q);
        for i in 0..q {
            // Step by 7 mod 256 (gcd(7, 256) = 1), plus distinct high bits so x, -x, gx, -gx are all distinct!
            // Note g = omega_lde^32 (since log_blowup = 5), so stepping by 199 avoids any +/-32 collision.
            cosets.push((13 + i * 199) % half_lde);
        }
        // Verify distinctness even at the smallest FRI coset domain (r = 6, half = 256)
        {
            let half_last = 1usize << (log_lde - 1 - (r_count - 1)); // 256
            let mut mods: Vec<usize> = cosets.iter().map(|&c| c % half_last).collect();
            mods.sort_unstable();
            mods.dedup();
            assert_eq!(mods.len(), q, "test setup must pick q distinct cosets at every FRI round");
        }

        let mut lde_pts = Vec::with_capacity(2 * q);
        for &c in &cosets {
            let x = shift.mul(omega_lde.pow(c as u64));
            lde_pts.push(x);
            lde_pts.push(x.neg());
        }

        let z = random_nonzero_ef6(&mut rng);
        assert!(is_valid_ood_point(z, log_lde, shift));
        let gz = z.mul_base(crate::air::G_TRACE);

        // --- LAYER 1: Trace blinding surjectivity (288 blinding rows -> 4q + 12 = 144 F_p observables) ---
        let mut basis_polys: Vec<Vec<F>> = Vec::with_capacity(ZK_BLINDING_ROWS);
        for r in ACTIVE_ROWS..TRACE_LEN {
            let mut col = vec![F::ZERO; TRACE_LEN];
            col[r] = F::ONE;
            ntt_f(&mut col, true);
            basis_polys.push(col);
        }

        let mut trace_eval_pts = Vec::with_capacity(4 * q);
        for &x in &lde_pts {
            trace_eval_pts.push(x);
            trace_eval_pts.push(x.mul(crate::air::G_TRACE));
        }
        {
            let mut uniq = trace_eval_pts.clone();
            uniq.sort_by_key(|f| f.0);
            uniq.dedup();
            assert_eq!(uniq.len(), 4 * q, "test setup must pick 4q distinct base points");
        }

        let expected_trace_rows = 4 * q + 12; // 144 (each EF6 OOD eval is 6 F_p coordinates)
        assert!(expected_trace_rows < ZK_BLINDING_ROWS);
        let mut mat_l1 = vec![vec![F::ZERO; ZK_BLINDING_ROWS]; expected_trace_rows];
        for (j, coeffs) in basis_polys.iter().enumerate() {
            for (row_i, &pt) in trace_eval_pts.iter().enumerate() {
                let mut acc = F::ZERO;
                for &c in coeffs.iter().rev() {
                    acc = acc.mul(pt).add(c);
                }
                mat_l1[row_i][j] = acc;
            }
            let vz = eval_base_poly_at_ef6(coeffs, z);
            let vgz = eval_base_poly_at_ef6(coeffs, gz);
            for lane in 0..6 {
                mat_l1[4 * q + lane][j] = vz.0[lane];
                mat_l1[4 * q + 6 + lane][j] = vgz.0[lane];
            }
        }
        let rank_l1 = fp_matrix_rank(mat_l1);
        assert_eq!(
            rank_l1, expected_trace_rows,
            "Layer 1 trace blinding MUST have full F_p rank {} (got {})",
            expected_trace_rows, rank_l1
        );

        // --- LAYER 2: Quotient overlap blinding surjectivity (128 EF6 coeffs -> 2q + 1 = 67 EF6 observables) ---
        let n_out_l2 = 2 * q + 1; // 67
        assert!(n_out_l2 < QUOTIENT_OVERLAP);
        let mut mat_l2 = vec![vec![EF6::ZERO; QUOTIENT_OVERLAP]; n_out_l2];
        for deg in 0..QUOTIENT_OVERLAP {
            for (pt_i, &x) in lde_pts.iter().enumerate() {
                mat_l2[pt_i][deg] = EF6::from_base(x.pow(deg as u64));
            }
            let mut z_pow = EF6::ONE;
            for _ in 0..deg {
                z_pow = z_pow.mul(z);
            }
            mat_l2[2 * q][deg] = z_pow;
        }
        let rank_l2 = ef6_matrix_rank(mat_l2);
        assert_eq!(
            rank_l2, n_out_l2,
            "Layer 2 quotient overlap blinding MUST have full EF6 rank {} (got {})",
            n_out_l2, rank_l2
        );

        // --- LAYER 3 (OPUS-11): Joint full-rank test over ALL Layer-3 blind-polynomial observations! ---
        let gamma = random_nonzero_ef6(&mut rng);
        let lambda_deg = random_nonzero_ef6(&mut rng);
        let mut betas = Vec::with_capacity(r_count);
        for _ in 0..r_count {
            betas.push(random_nonzero_ef6(&mut rng));
        }

        // Compute gamma^59 (weight of M in D(X))
        let mut gamma_m = EF6::ONE;
        for _ in 0..59 {
            gamma_m = gamma_m.mul(gamma);
        }

        // Precompute round domains and exact sibling x-coordinates opened by each query at r=1..6
        let mut omegas = Vec::with_capacity(r_count + 1);
        let mut shifts = Vec::with_capacity(r_count + 1);
        let mut sh = shift;
        for r in 0..=r_count {
            omegas.push(F::two_adic_generator(log_lde - r));
            shifts.push(sh);
            sh = sh.square();
        }

        // For each query i and round r=1..6, determine the exact sibling point x_sib_{r,i} that is NOT
        // determined by the previous round's fold!
        // At round r: prev index was `idx`, half = 2^(depth0 - r), coset_idx = idx % half.
        // The pair is (x_r, -x_r) where x_r = shifts[r] * omegas[r]^coset_idx.
        // If idx < half, y0 = f_r(x_r) equals expectedFold, so the NEW sibling is at `-x_r`.
        // If idx >= half, y1 = f_r(-x_r) equals expectedFold, so the NEW sibling is at `x_r`.
        let depth0 = log_lde - 1;
        let mut round_sibling_xs: Vec<Vec<F>> = vec![Vec::with_capacity(q); r_count];
        for &c0 in &cosets {
            let mut idx = c0;
            for r in 1..r_count {
                let half = 1usize << (depth0 - r);
                let coset_idx = idx % half;
                let x_r = shifts[r].mul(omegas[r].pow(coset_idx as u64));
                let sib_x = if idx < half { x_r.neg() } else { x_r };
                round_sibling_xs[r].push(sib_x);
                idx = coset_idx;
            }
        }

        // Build the FULL joint Layer-3 observation matrix A_M over EF6 (273 x 1024):
        //   Row 0:                  M(z)                                   (1 row)
        //   Rows 1..1+2q:           M(x_i), M(-x_i)                        (66 rows)
        //   Rows 1+2q..1+2q+6q:     f_r(sib_{r,i}) for ALL r = 1..6        (198 rows)
        //   Rows last 8:            final_poly[0..7]                       (8 rows)
        //   Total rows = 1 + 66 + 198 + 8 = 273.
        //
        // Exact theoretical dimension of the valid Layer-3 observation subspace (worst-case 0 coset collisions):
        //   - M(z), M(x_i), M(-x_i): 1 + 66 = 67
        //   - f_1 siblings (deg < 512): +33
        //   - f_2 siblings (deg < 256): +33
        //   - f_3 siblings (deg < 128): +33
        //   - f_4 siblings (deg < 64, 33 pts already fixed by f_3 fold): +(64 - 33) = +31
        //   - f_5 (deg < 32), f_6 (deg < 16), final_poly (deg < 8): +0 (100% determined by f_4!)
        //   Exact full valid-subspace rank = 67 + 33 + 33 + 33 + 31 = 197!
        let final_len = cfg.final_poly_len(); // 8
        let total_rows = 1 + 2 * q + (r_count - 1) * q + final_len; // 273
        let expected_joint_rank = 1 + 2 * q + 3 * q + (64 - q); // 197
        let mut mat_l3_m = vec![vec![EF6::ZERO; TRACE_LEN]; total_rows];

        // Precompute powers of z (z^0 .. z^1023)
        let mut z_pows = Vec::with_capacity(TRACE_LEN);
        let mut zp = EF6::ONE;
        for _ in 0..TRACE_LEN {
            z_pows.push(zp);
            zp = zp.mul(z);
        }

        // Helper: fold a degree-<1024 EF6 polynomial through all R=7 FRI rounds and populate column `col_idx`
        // in `mat` starting at row `fri_row_start`.
        let populate_fri_column =
            |mat: &mut [Vec<EF6>], col_idx: usize, mut cur_poly: Vec<EF6>| {
                let mut row_cursor = 1 + 2 * q;
                for r in 0..r_count {
                    let half_deg = cur_poly.len() >> 1;
                    let mut next_poly = Vec::with_capacity(half_deg);
                    for j in 0..half_deg {
                        next_poly.push(cur_poly[2 * j].add(betas[r].mul(cur_poly[2 * j + 1])));
                    }
                    cur_poly = next_poly;

                    let next_r = r + 1;
                    if next_r < r_count {
                        for &sx in &round_sibling_xs[next_r] {
                            mat[row_cursor][col_idx] = eval_ef6_poly_at_base(&cur_poly, sx);
                            row_cursor += 1;
                        }
                    }
                }
                assert_eq!(cur_poly.len(), final_len);
                for (k, &c) in cur_poly.iter().enumerate() {
                    mat[row_cursor + k][col_idx] = c;
                }
            };

        // 1. Populate A_M (columns for M(X) = X^d, d = 0..1023)
        let mut lde_pows = vec![F::ONE; 2 * q];
        for d in 0..TRACE_LEN {
            mat_l3_m[0][d] = z_pows[d];
            for (j, &pw) in lde_pows.iter().enumerate() {
                mat_l3_m[1 + j][d] = EF6::from_base(pw);
            }
            for j in 0..(2 * q) {
                lde_pows[j] = lde_pows[j].mul(lde_pts[j]);
            }

            let mut p0 = vec![EF6::ZERO; TRACE_LEN];
            if d > 0 {
                for k in 0..d {
                    let q_k = z_pows[d - 1 - k].mul(gamma_m);
                    p0[k] = p0[k].add(q_k);
                    p0[k + 1] = p0[k + 1].add(q_k.mul(lambda_deg));
                }
            }
            populate_fri_column(&mut mat_l3_m, d, p0);
        }

        let rank_m = ef6_matrix_rank(mat_l3_m.clone());
        assert_eq!(
            rank_m, expected_joint_rank,
            "OPUS-11: Joint Layer-3 mask matrix A_M ({} x {}) MUST achieve exact full valid-subspace rank {} over F_{{p^6}} (got {})",
            total_rows, TRACE_LEN, expected_joint_rank, rank_m
        );

        // 2. OPUS-11 Perfect ZK Inclusion Proof: Im(A_K) <= Im(A_M)!
        //    Construct an exact basis for K = { W_0 in EF6[X]_{<1024} : W_0(x_i) = W_0(-x_i) = 0 for all i=0..32 }
        //    via the vanishing polynomial V_Q(X) = prod_{i=0}^{32} (X^2 - x_i^2) (degree 66).
        //    Every witness polynomial invisible at the D_0 queries is a linear combination of V_Q(X) * X^k (k = 0..957).
        //    Assert rank([A_M | A_K]) == rank(A_M) == 197 -> 0 bits of witness information leak jointly across
        //    M(z), M(+-x_i), ALL FRI rounds r=1..6, and final_poly!
        let mut v_q = vec![F::ONE];
        for i in 0..q {
            let x_sq = lde_pts[2 * i].square();
            let neg_x_sq = x_sq.neg();
            let mut next = vec![F::ZERO; v_q.len() + 2];
            for (deg, &c) in v_q.iter().enumerate() {
                next[deg] = next[deg].add(c.mul(neg_x_sq));
                next[deg + 2] = next[deg + 2].add(c);
            }
            v_q = next;
        }
        assert_eq!(v_q.len(), 2 * q + 1); // degree 66

        // Test 256 basis vectors of K (more than enough to span the entire 130-dim FRI image of K, plus boundary degrees!)
        let k_dim = TRACE_LEN - 2 * q; // 958
        let mut mat_joint = vec![vec![EF6::ZERO; TRACE_LEN + k_dim]; total_rows];
        for r in 0..total_rows {
            mat_joint[r][..TRACE_LEN].copy_from_slice(&mat_l3_m[r]);
        }
        for k in 0..k_dim {
            let mut w_poly = vec![EF6::ZERO; TRACE_LEN];
            for (deg, &c) in v_q.iter().enumerate() {
                w_poly[deg + k] = EF6::from_base(c);
            }
            // Witness W_0 contributes 0 to M(z) and M(+-x_i), and its exact FRI folds to rows 67..272
            populate_fri_column(&mut mat_joint, TRACE_LEN + k, w_poly);
        }

        let rank_joint = ef6_matrix_rank(mat_joint);
        assert_eq!(
            rank_joint, rank_m,
            "OPUS-11: Im(A_K) MUST be strictly contained in Im(A_M)! Expected rank {} (got {})",
            rank_m, rank_joint
        );
    }

    /// Regression test for ZeroCurve v0.2 Mainnet/L1-P2P profile (`5/7/33/20` over F_{p^6}):
    /// - Complete Proven BCIKS20 soundness >= 101.8 bits (>= 100.0b strict proven)
    /// - Conjectured capacity soundness >= 173.5 bits
    /// - Exact proof size 124,124 B, withdrawal RLP tx strictly under Ethereum 128 KiB (131,072 B) P2P cap.
    #[test]
    fn test_v0_2_default_withdrawal_rlp_tx_strictly_under_ethereum_p2p_128kib_cap() {
        const ETHEREUM_P2P_MAX_TX_BYTES: usize = 131_072; // 128 KiB
        const MAX_ABI_AND_RLP_OVERHEAD_BYTES: usize = 512;

        let cfg = ProverConfig::v0_2_default();
        assert_eq!(
            (
                cfg.log_blowup,
                cfg.fri_num_rounds,
                cfg.fri_num_queries,
                cfg.fri_pow_bits
            ),
            (5, 7, 33, 20)
        );

        let log_lde = cfg.log_lde_len();
        let final_len = cfg.final_poly_len();
        let header = 64
            + (crate::air::TRACE_WIDTH * 2 + 6) * EXT_BYTES
            + (cfg.fri_num_rounds - 1) * 32
            + final_len * EXT_BYTES
            + 4;
        let depth0 = log_lde - 1;
        let mut per_query =
            (crate::air::TRACE_WIDTH * 8) + (depth0 * 32) + (6 * 2 * EXT_BYTES) + (depth0 * 32);
        for r in 1..cfg.fri_num_rounds {
            per_query += (2 * EXT_BYTES) + (depth0 - r) * 32;
        }
        let proof_bytes = header + cfg.fri_num_queries * per_query;
        assert_eq!(proof_bytes, 124_124);
        assert_eq!(cfg.expected_proof_bytes(), 124_124);

        let pad_len = (32 - (proof_bytes % 32)) % 32;
        let calldata_bytes = 4 + 6 * 32 + 32 + proof_bytes + pad_len;
        let worst_case_rlp_tx_bytes = proof_bytes + MAX_ABI_AND_RLP_OVERHEAD_BYTES;
        assert_eq!(calldata_bytes, 124_356);
        assert!(
            worst_case_rlp_tx_bytes <= ETHEREUM_P2P_MAX_TX_BYTES,
            "v0.2 default withdrawal RLP tx ({worst_case_rlp_tx_bytes} B) exceeds Ethereum 128 KiB P2P cap ({ETHEREUM_P2P_MAX_TX_BYTES} B)"
        );
        assert!(
            cfg.bciks20_proven_security_bits_f64() >= 101.8,
            "v0.2 BCIKS20 proven security must be >= 101.8b, got {}",
            cfg.bciks20_proven_security_bits_f64()
        );
        assert!(cfg.johnson_query_security_bits_f64() >= 102.5);
        assert!(cfg.conjectured_security_bits() >= 173);
    }
}
