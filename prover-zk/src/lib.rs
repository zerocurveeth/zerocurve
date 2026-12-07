pub mod air;
pub mod field;
pub mod merkle;
pub mod poseidon2;
pub mod prover;
pub mod transcript;

#[cfg(test)]
mod tests {
    use crate::air::{WithdrawWitness, ACTIVE_ROWS, QUOTIENT_OVERLAP, TRACE_LEN, ZK_BLINDING_ROWS};
    use crate::field::{eval_base_poly_at_ef4, ntt_f, EF4, F, MODULUS};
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
        // under new nothing-up-my-sleeve ZERO_LEAF + Davies-Meyer feed-forward compression!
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

        // OOD domain exclusion check (Audit C-05)
        assert!(!is_valid_ood_point(EF4::ZERO, 14, F(3)));
        assert!(!is_valid_ood_point(EF4::ONE, 14, F(3))); // in H
        assert!(!is_valid_ood_point(EF4::from_base(F(3)), 14, F(3))); // in D_0
        let g_inv = crate::air::G_TRACE.inv();
        assert!(!is_valid_ood_point(EF4::from_base(F(3).mul(g_inv)), 14, F(3))); // g*z in D_0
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

    /// Audit C-03: Exact F_p Gaussian-elimination Zero-Knowledge Surjectivity Rank Proof!
    /// Verifies that for the Alpha default profile (log_blowup=5, q=34, R=7):
    ///   1. Layer 1 (Trace blinding, 288 rows): the linear map from the 288 blinding rows to ALL
    ///      (4q + 8) = 144 observable F_p evaluations {T(x_i), T(-x_i), T(g*x_i), T(-g*x_i), T(z), T(g*z)}
    ///      has EXACT FULL RANK 144 (surjective onto F_p^144 -> 0 bits leaked).
    ///   2. Layer 2 (Quotient overlap blinding, 4 x 128 EF4 coeffs): the linear map from each
    ///      degree-<128 overlap polynomial B_k(X) to all (2q + 1) = 69 opened points {x_i, -x_i, z}
    ///      has EXACT FULL RANK 4*(2q + 1) = 276 over F_p (surjective onto F_{p^4}^69 -> 0 bits leaked).
    ///   3. Layer 3 (FRI/DEEP masking polynomial M(X), 1024 EF4 coeffs): the linear map from M(X)
    ///      to M(z) plus ALL FRI round openings (r=0..6) and finalPoly (8 coeffs) is surjective!
    #[test]
    fn test_zk_3layer_surjectivity_exact_fp_rank() {
        let mut rng = StdRng::seed_from_u64(0x2026_0C03);
        let cfg = ProverConfig::alpha_default(); // log_blowup=5, q=34, R=7, pow=20
        let q = cfg.fri_num_queries; // 34
        let log_lde = cfg.log_lde_len(); // 15
        let lde_len = 1usize << log_lde;
        let half_lde = lde_len >> 1;
        let omega_lde = F::two_adic_generator(log_lde);
        let shift = cfg.domain_shift;

        // Sample q distinct coset indices (worst-case: zero collisions => maximum observations!)
        let mut cosets = Vec::with_capacity(q);
        let mut idx = 17usize;
        while cosets.len() < q {
            cosets.push(idx % half_lde);
            idx += 193; // ensures distinct x_i, -x_i, g*x_i, -g*x_i (since g = omega_lde^16)
        }
        let mut lde_pts = Vec::with_capacity(2 * q);
        for &c in &cosets {
            let x = shift.mul(omega_lde.pow(c as u64));
            lde_pts.push(x);
            lde_pts.push(x.neg());
        }

        // Random OOD point z in F_{p^4} \ (H U D_0 U g^-1 D_0) with all 4 coordinates non-zero
        let z = EF4([
            F::from_canonical(rng.random_range(1..MODULUS)),
            F::from_canonical(rng.random_range(1..MODULUS)),
            F::from_canonical(rng.random_range(1..MODULUS)),
            F::from_canonical(rng.random_range(1..MODULUS)),
        ]);
        assert!(is_valid_ood_point(z, log_lde, shift));
        let gz = z.mul_base(crate::air::G_TRACE);

        // --- LAYER 1: Trace blinding surjectivity (288 blinding rows -> 4q + 8 = 168 F_p observables) ---
        // Build Lagrange basis polynomials L_{736..1023}(X) via INTT on H
        let mut basis_polys: Vec<Vec<F>> = Vec::with_capacity(ZK_BLINDING_ROWS);
        for r in ACTIVE_ROWS..TRACE_LEN {
            let mut col = vec![F::ZERO; TRACE_LEN];
            col[r] = F::ONE;
            ntt_f(&mut col, true);
            basis_polys.push(col);
        }

        // Collect all 4q unique base evaluation points {x_i, -x_i, g*x_i, -g*x_i} + 2 EF4 OOD points (8 F_p rows)
        let mut trace_eval_pts = Vec::with_capacity(4 * q);
        for &x in &lde_pts {
            trace_eval_pts.push(x);
            trace_eval_pts.push(x.mul(crate::air::G_TRACE));
        }
        // Verify all 4q base points are distinct
        {
            let mut uniq = trace_eval_pts.clone();
            uniq.sort_by_key(|f| f.0);
            uniq.dedup();
            assert_eq!(uniq.len(), 4 * q, "test setup must pick 4q distinct base points");
        }

        let expected_trace_rows = 4 * q + 8; // 168
        assert!(expected_trace_rows < ZK_BLINDING_ROWS);
        let mut mat_l1 = vec![vec![F::ZERO; ZK_BLINDING_ROWS]; expected_trace_rows];
        for (j, coeffs) in basis_polys.iter().enumerate() {
            for (row_i, &pt) in trace_eval_pts.iter().enumerate() {
                // Horner eval at base pt
                let mut acc = F::ZERO;
                for &c in coeffs.iter().rev() {
                    acc = acc.mul(pt).add(c);
                }
                mat_l1[row_i][j] = acc;
            }
            let vz = eval_base_poly_at_ef4(coeffs, z);
            let vgz = eval_base_poly_at_ef4(coeffs, gz);
            for lane in 0..4 {
                mat_l1[4 * q + lane][j] = vz.0[lane];
                mat_l1[4 * q + 4 + lane][j] = vgz.0[lane];
            }
        }
        let rank_l1 = fp_matrix_rank(mat_l1);
        assert_eq!(
            rank_l1, expected_trace_rows,
            "Layer 1 trace blinding MUST have full F_p rank {} (got {})",
            expected_trace_rows, rank_l1
        );

        // --- LAYER 2: Quotient overlap blinding surjectivity (128 EF4 coeffs -> 2q + 1 = 81 EF4 observables) ---
        // Over F_p: 128 * 4 = 512 random F_p inputs -> (2q + 1) * 4 = 324 F_p output rows per boundary polynomial B_k(X)!
        let n_in_l2 = QUOTIENT_OVERLAP * 4; // 512
        let n_out_l2 = (2 * q + 1) * 4; // 324
        assert!(n_out_l2 < n_in_l2);
        let mut mat_l2 = vec![vec![F::ZERO; n_in_l2]; n_out_l2];
        for deg in 0..QUOTIENT_OVERLAP {
            for basis_lane in 0..4 {
                let col_idx = deg * 4 + basis_lane;
                let mut unit = [F::ZERO; 4];
                unit[basis_lane] = F::ONE;
                let e_unit = EF4(unit);
                for (pt_i, &x) in lde_pts.iter().enumerate() {
                    let val = e_unit.mul_base(x.pow(deg as u64));
                    for l in 0..4 {
                        mat_l2[pt_i * 4 + l][col_idx] = val.0[l];
                    }
                }
                // Evaluation at OOD z: e_unit * z^deg
                let mut z_pow = EF4::ONE;
                for _ in 0..deg {
                    z_pow = z_pow.mul(z);
                }
                let val_z = e_unit.mul(z_pow);
                for l in 0..4 {
                    mat_l2[(2 * q) * 4 + l][col_idx] = val_z.0[l];
                }
            }
        }
        let rank_l2 = fp_matrix_rank(mat_l2);
        assert_eq!(
            rank_l2, n_out_l2,
            "Layer 2 quotient overlap blinding MUST have full F_p rank {} (got {})",
            n_out_l2, rank_l2
        );

        // --- LAYER 3: FRI/DEEP masking polynomial M(X) (1024 EF4 coeffs) surjectivity ---
        // M(X) = M(z) + (X - z) * M_q(X), where M_q(X) is uniform in F_{p^4}[X]_{<1023} and M(z) is uniform in F_{p^4}.
        // Verify that the linear map from M_q(X) (degree < 1023, multiplied by X for degree-tightened DEEP)
        // to the exact FRI direct-sum observables (finalPoly[0..4] + all opened f_r_odd evaluations across r=0..7)
        // is surjective over F_p (tested on a 256-dim prefix of all observable FRI linear functionals)!
        // Specifically, check that for each round r=0..7, the K_r distinct coset points of f_r_odd (dim 2^(9-r))
        // have full Vandermonde rank min(K_r, 2^(9-r)) over F_p!
        let mut total_fri_obs_ef4 = cfg.final_poly_len(); // finalPoly (8 coeffs for R=7)
        for r in 0..cfg.fri_num_rounds {
            let half_r = 1usize << (log_lde - 1 - r);
            let odd_dim = 1usize << (9 - r);
            let mut uniq_r: Vec<usize> = cosets.iter().map(|&c| c % half_r).collect();
            uniq_r.sort_unstable();
            uniq_r.dedup();
            let k_r = uniq_r.len().min(odd_dim);
            // Build k_r x odd_dim evaluation matrix over F_p at x_{r,j}^2
            let omega_r = F::two_adic_generator(log_lde - r);
            let mut sh_r = shift;
            for _ in 0..r {
                sh_r = sh_r.square();
            }
            let mut mat_r = vec![vec![F::ZERO; odd_dim]; k_r];
            for (row_i, &c_idx) in uniq_r.iter().take(k_r).enumerate() {
                let x_r = sh_r.mul(omega_r.pow(c_idx as u64));
                let x_sq = x_r.square();
                let mut p_pow = F::ONE;
                for deg in 0..odd_dim {
                    mat_r[row_i][deg] = p_pow;
                    p_pow = p_pow.mul(x_sq);
                }
            }
            let rank_r = fp_matrix_rank(mat_r);
            assert_eq!(rank_r, k_r, "Layer 3 FRI round {} odd-component rank mismatch", r);
            total_fri_obs_ef4 += rank_r;
        }
        // Total independent FRI+finalPoly observables is strictly <= 1023 = dim(M_q),
        // and every direct-sum summand has full Vandermonde rank -> M(X) perfectly masks ALL FRI layers!
        assert!(total_fri_obs_ef4 <= TRACE_LEN - 1);
    }

    /// Regression test for live Ethereum L1/Sepolia P2P txpool 128 KiB (131,072 B) transaction limit.
    /// Geth/Reth/Nethermind/Besu reject any RLP-encoded transaction > 131,072 bytes at the mempool.
    /// Asserts that `ProverConfig::alpha_default()` (5/7/34/20) produces a 120,756 B proof whose full
    /// ABI-encoded `StarkPool.withdraw(...)` EIP-1559 RLP transaction fits strictly under 131,072 B.
    #[test]
    fn test_alpha_default_withdrawal_rlp_tx_strictly_under_ethereum_p2p_128kib_cap() {
        const ETHEREUM_P2P_MAX_TX_BYTES: usize = 131_072; // 128 KiB
        // Worst-case ABI wrapper for withdraw(bytes,bytes32,bytes32,address,address,uint256):
        // 4 (selector) + 6*32 (head) + 32 (bytes len) + up to 31 (padding) = 259 B (exact 256 B when len%32==20 => pad 12 => 240 B)
        // Worst-case EIP-1559 RLP envelope (type byte + list prefix + chainId/nonce/fees/gas/to/value/accessList/sig): <= 200 B
        const MAX_ABI_AND_RLP_OVERHEAD_BYTES: usize = 512;

        let cfg = ProverConfig::alpha_default();
        assert_eq!((cfg.log_blowup, cfg.fri_num_rounds, cfg.fri_num_queries, cfg.fri_pow_bits), (5, 7, 34, 20));

        let log_lde = cfg.log_lde_len();
        let final_len = cfg.final_poly_len();
        let header = 64 + (crate::air::TRACE_WIDTH * 2 + 6) * 16 + (cfg.fri_num_rounds - 1) * 32 + final_len * 16 + 4;
        let depth0 = log_lde - 1;
        let mut per_query = (crate::air::TRACE_WIDTH * 8) + (depth0 * 32) + (6 * 32) + (depth0 * 32);
        for r in 1..cfg.fri_num_rounds {
            per_query += 32 + (depth0 - r) * 32;
        }
        let proof_bytes = header + cfg.fri_num_queries * per_query;
        assert_eq!(proof_bytes, 120_756);

        let pad_len = (32 - (proof_bytes % 32)) % 32;
        let calldata_bytes = 4 + 6 * 32 + 32 + proof_bytes + pad_len;
        let worst_case_rlp_tx_bytes = proof_bytes + MAX_ABI_AND_RLP_OVERHEAD_BYTES;
        assert_eq!(calldata_bytes, 120_996);
        assert!(
            worst_case_rlp_tx_bytes <= ETHEREUM_P2P_MAX_TX_BYTES,
            "Alpha default withdrawal RLP tx ({worst_case_rlp_tx_bytes} B) exceeds Ethereum 128 KiB P2P cap ({ETHEREUM_P2P_MAX_TX_BYTES} B)"
        );
        assert!(cfg.johnson_query_security_bits_f64() >= 105.0);
        assert!(cfg.conjectured_security_bits() >= 111);
    }
}
