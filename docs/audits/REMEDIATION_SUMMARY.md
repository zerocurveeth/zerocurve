# Wave 2A Audit Remediation Summary (`stark-eth-pool` Alpha)

- **Date:** 2026-12-06
- **Scope:** Complete lockstep remediation across `prover-zk/`, `contracts/src/`, `contracts/script/`, `contracts/test/`, `test-vectors/`, `scripts/`, and documentation for all findings from:
  - `docs/audits/CRYPTO_AUDIT.md` (`C-01` .. `C-11`)
  - `docs/audits/SOLIDITY_AUDIT.md` (`S-01` .. `S-09`)
  - `docs/audits/PROVER_STRESS_REPORT.md` (High CLI multi-leaf bug)
- **Out of Scope (deferred to Wave 2B client/WASM track):** `prover-wasm/` and `web/` (exact updated hash constants & formulas documented in `SPEC-ZK.md` Section 1).

---

## 1. Finding-to-Fix Verification Matrix

### Cryptographic & Soundness Audit (`CRYPTO_AUDIT.md`)

| ID | Severity | Fix Summary | Modified Files | Verification Proof |
|---|---|---|---|---|
| **C-01** | **CRITICAL** | Added Davies-Meyer feed-forward `(P(L \|\| R) + L + R)[0..8]` to Merkle compression (`compress` / `compressBytes32`) and nullifier hash (`hash_nullifier`); replaced raw commitment with a domain-separated 2-permutation Poseidon2 sponge (`IV_COMMIT`); replaced `ZERO_VALUE = bytes32(0)` with nothing-up-my-sleeve `keccak256("STARK-ETH-POOL-ZERO-LEAF-V0.1")` & recomputed all `zeros(0..31)`; rejected `bytes32(0)` and `ZERO_VALUE` on `StarkPool.deposit`; updated AIR to 27 cols (`is_merkle`, `aux` carry for `L+R`, 2-perm sponge). | `Poseidon2KoalaBear16.sol`, `IncrementalMerkleTree.sol`, `StarkPool.sol`, `Poseidon2Air.sol`, `prover-zk/src/{poseidon2,air}.rs` | `test_poseidon2_plonky3_official_kat_and_merkle_zeros_parity`, `test_PrecomputedZerosMatchPoseidon2`, `test_CompressMatchesPlonky3Kat`, `test_DepositNonCanonicalCommitmentReverts`, `EndToEndPoolWithdrawTest` (2/2), live Anvil 8/8 roots + 4/4 withdrawals |
| **C-02** | **HIGH** | Upgraded Alpha default profile (`Deploy.s.sol` & `ProverConfig::alpha_default()`) to `logBlowup=4` ($\rho=1/16$), `friRounds=8`, `friQueries=40`, `friPowBits=20` (**100.0b** proven Johnson query+PoW / **73.0b** strict BCIKS20 / **111.6b** conjectured union bound) and Rate-8 profile to `logBlowup=3, q=50, pow=20` (**95.0b** Johnson / **76.5b** BCIKS20 / **111.6b** conj). Added exact union-bound calculators in `ProverConfig` and documented exact bounds (including $\mathbb{F}_{p^4}$ BCIKS20 ceiling) in `SPEC-ZK.md` and `THREAT_MODEL.md`. | `Deploy.s.sol`, `prover-zk/src/{prover,main}.rs`, `SPEC-ZK.md`, `docs/THREAT_MODEL.md` | `testExpectedProofLengthsMatchCompactWireFormat`, `EndToEndPoolWithdrawTest`, `alpha-e2e-anvil.sh` |
| **C-03** | **HIGH** | Implemented full **3-layer perfect ZK blinding**: (1) 288 CSPRNG trace blinding rows (`736..1023`) + CSPRNG bits on all 716 unused active `path_bit` rows + randomized right-half/aux padding, (2) 5 overlapping quotient chunks `Q_0..Q_4` (stride `896`, overlap `128`) blinded by 4 independent uniform degree-$<128$ Ext4 polynomials `B_0..B_3`, (3) dedicated uniform degree-$<1024$ FRI/DEEP masking polynomial `M(X)` committed in `quotientRoot` (`QUOTIENT_COLS=6`) and batched into DEEP with $\gamma^{59}$. | `prover-zk/src/{air,prover}.rs`, `Poseidon2Air.sol`, `StarkVerifier.sol`, `SPEC-ZK.md` | `test_zk_3layer_surjectivity_exact_fp_rank` (exact $\mathbb{F}_p$ Gaussian elimination: Layer 1 rank `168/168`, Layer 2 rank `324/324`, Layer 3 full Vandermonde rank across all 8 FRI rounds) |
| **C-04** | **MEDIUM** | Enforced strict cryptographic domain separation across all 3 hash roles via distinct 240-bit tags: `IV_COMMIT` (`"STARK-ETH-POOL-COMMITMENT-V0.1"`), `domainTag` (`"STARK-ETH-POOL-NULLIFIER-V0.1"`), `ZERO_VALUE` (`"STARK-ETH-POOL-ZERO-LEAF-V0.1"`), and feed-forward `compress_ff` for Merkle nodes. | `Poseidon2Air.sol`, `IncrementalMerkleTree.sol`, `prover-zk/src/{poseidon2,air}.rs` | `test_poseidon2_plonky3_official_kat_and_merkle_zeros_parity` (`commit_note(a,b) != compress(a,b)`) |
| **C-05** | **MEDIUM** | Enforced full DEEP-ALI OOD domain exclusion (`z == 0`, `z ∈ H`, `z ∈ D_0`, `g·z ∈ D_0`) in both `StarkVerifier.sol` (`_isInLdeDomain` with cached `INV_DOMAIN_SHIFT`) and `prover-zk/src/prover.rs` (`is_valid_ood_point` in both prover and verifier). | `StarkVerifier.sol`, `prover-zk/src/prover.rs` | `test_e2e_rust_prove_verify_and_tamper_rejection` (explicit checks for `0`, `1 ∈ H`, `3 ∈ D_0`, `3·g^{-1} ∈ g^{-1}D_0`) |
| **C-06** | **MEDIUM** | Fixed `WhirVerifier.sol` line 216 to pass `cfg.finalRound.foldingPowBits` instead of hardcoded `0`; added `KoalaBearExt4.evalMultilinearCoeffs` and switched `WhirVerifier.sol:237` from `evaluateHypercube` to `evalMultilinearCoeffs` so `finalPoly` uses consistent monomial/coefficient basis matching `FriWhirCore.evalPolyAtBase`. | `WhirVerifier.sol`, `KoalaBearExt4.sol`, `WhirVerifier.t.sol` | `WhirVerifierTest::testWhirEndToEndZeroIntermediateRoundsAndSoundness` |
| **C-07** | **MEDIUM** | Enforced exact Merkle path length `qp.merklePaths[r].length == curLogSize - 1` (`InvalidMerklePathLength`) inside `FriWhirCore.verifyFri`. | `FriWhirCore.sol` | `SecurityStressTest::test_AuditFix_S02_FriWhirCoreEnforcesExactMerklePathDepth` |
| **C-08** | **LOW** | Added `MERKLE_TREE_LEVELS()` to `IStarkVerifier` (constant `20` on `StarkVerifier`), enforced code existence and depth match in `StarkPool` constructor, and locked `Deploy.s.sol` to `MERKLE_TREE_LEVELS == 20`. | `IStarkVerifier.sol`, `StarkVerifier.sol`, `StarkPool.sol`, `Deploy.s.sol` | `SecurityStressTest::test_AuditFix_S03_MismatchedDepthAndNoCodeVerifierRejected`, `StarkPoolTest::test_ConstructorImmutablesAndValidation` |
| **C-09** | **LOW** | Validated `KoalaBear.pow(domainShift, 1 << logLde) != 1` (disjoint coset), `friPowBits > 0`, and minimum 80-bit conjectured floor in `StarkVerifier` constructor, plus defensive `powWitness == 0` guard when `FRI_POW_BITS == 0` in Rust and Solidity. | `StarkVerifier.sol`, `prover-zk/src/prover.rs` | `SecurityStressTest::test_AuditFix_S05_DomainShiftInSubgroupAndZeroPowConfigRejected`, `StarkVerifierTest::testInvalidConfigReverts` |
| **C-10** | **LOW** | Tightened DEEP-ALI degree bound by multiplying `D(X)` by `X` (`D'(X) = X * D(X)`) in both Rust and Solidity, strictly enforcing $\deg(T_j), \deg(Q_k), \deg(M) \le 1023$ with zero off-by-one slack. | `StarkVerifier.sol`, `prover-zk/src/prover.rs` | `EndToEndPoolWithdrawTest` (2/2), `adversarial_tests.rs` (5/5) |
| **C-11** | **INFO** | Replaced stale hardcoded selector `0xf512b678` with exact `FieldElementOutOfRange(uint256)` selector `0xaf036cfb` in inline assembly. | `StarkVerifier.sol`, `KeccakMerkleVerifier.sol` | `SecurityStressTest::test_AuditFix_S01_CorrectErrorSelectorInAssembly` |

### Solidity & EVM Assembly Audit (`SOLIDITY_AUDIT.md`)

| ID | Severity | Fix Summary | Verification Proof |
|---|---|---|---|
| **S-01** | **MEDIUM** | Fixed hardcoded selector `0xf512b678` -> `0xaf036cfb` in `StarkVerifier.sol` and `KeccakMerkleVerifier.sol` (same as C-11). | `test_AuditFix_S01_CorrectErrorSelectorInAssembly` |
| **S-02** | **HIGH** | Enforced exact Merkle path depth `curLogSize - 1` in `FriWhirCore.verifyFri` (same as C-07). | `test_AuditFix_S02_FriWhirCoreEnforcesExactMerklePathDepth` |
| **S-03** | **HIGH** | Added `VerifierHasNoCode` and `IncompatibleVerifierDepth` checks in `StarkPool` constructor + depth-20 enforcement in `Deploy.s.sol` (same as C-08). | `test_AuditFix_S03_MismatchedDepthAndNoCodeVerifierRejected` |
| **S-04** | **MEDIUM** | Replaced high-level `.call{value: ...}("")` in `StarkPool.withdraw` with `_safeTransferEth` using `assembly ("memory-safe") { ok := call(gas(), to, amount, 0, 0, 0, 0) }`. Verified `extract_returndata` count in `forge inspect StarkPool irOptimized` dropped to **0**; 200KB bomb gas dropped from 286,699 to 171,916 (-114,783 gas), and 500KB bomb succeeds cleanly under a 700k cap. | `test_AuditFix_S04_ReturndataBombEliminated`, `forge inspect StarkPool irOptimized` (`0` occurrences) |
| **S-05** | **MEDIUM** | Validated `domainShift` coset disjointness, rejected `friPowBits == 0`, enforced >= 80-bit security floor in `StarkVerifier` constructor (same as C-09). | `test_AuditFix_S05_DomainShiftInSubgroupAndZeroPowConfigRejected` |
| **S-06** | **MEDIUM** | Added strict `offset > data.length \|\| len > data.length - offset` bounds check (`CalldataOutOfBounds`) to `KeccakTranscript.observeBytesCalldata`. | `test_AuditFix_S06_TranscriptObserveBytesCalldataOutOfBoundsReverts` |
| **S-07** | **LOW** | Hardened `KoalaBearExt4.inv` to revert `ZeroExt4Inverse()` on zero upper-128 bits or zero Frobenius norm (e.g., `PACKED_MODULUS`); validated `claimedEval` in `FriWhirCore.verifySumcheckRounds`. | `test_KoalaBearExt4_EdgesAndNonCanonicalHazards` |
| **S-08** | **LOW** | Rejected unmasked sibling bytes when `effectiveDigestBytes < 32` in `KeccakMerkleVerifier`; enforced exact `finalPolyCoeffs.length == maxFinalPolyLen` in `FriWhirCore.verifyFri`; validated `rc.numVariables <= cfg.numVariables` and masked `st.prevRoot` in `WhirVerifier`. | `TranscriptAndMerkleTest`, `FriWhirCoreTest`, `WhirVerifierTest` |
| **S-09** | **INFO** | Moved `emit Withdrawal(...)` before external ETH calls in `StarkPool.withdraw`; masked `mload` lanes in `Poseidon2KoalaBear16.packDigest`; removed dead custom errors in `KeccakTranscript` and `Poseidon2Air`; rejected `bytes32(0)` and `ZERO_VALUE` deposits in `StarkPool.deposit`. | `StarkPoolTest` (20/20), `Poseidon2KoalaBear16Test` (6/6) |

### Prover Stress & CLI Audit (`PROVER_STRESS_REPORT.md`)

| ID | Severity | Fix Summary | Verification Proof |
|---|---|---|---|
| **CLI-01** | **HIGH** | Added `--commitments <CSV_OR_FILE>` (supporting CSV, whitespace/newline files, and JSON arrays) and `--leaf-index <U32>` to `stark-eth-pool-prover prove`, plus a new `root --commitments` subcommand. Updated `scripts/alpha-e2e-anvil.sh` to invoke the real CLI directly for all 8 root checks and all 4 multi-leaf withdrawals (`0, 1, 5, 7`). | `scripts/alpha-e2e-anvil.sh` (100% pass on live Anvil Prague) |

---

## 2. Final Verification Results

1. **EIP-170 Contract Sizes (`forge build --sizes`, `solc 0.8.28`, `via_ir = true`):**
   - `StarkVerifier`: **18,670 B** runtime (**5,906 B** margin under 24,576 B), 19,876 B initcode.
   - `StarkPool`: **11,866 B** runtime (**12,710 B** margin under 24,576 B), 13,916 B initcode.
   - `extract_returndata` in `StarkPool` IR: **0** occurrences.
2. **Rust Test Suite (`cargo test --release`):** **9/9 passed** (4 unit tests including `test_zk_3layer_surjectivity_exact_fp_rank` + 5 adversarial/multi-leaf/benchmark integration tests; 0 failed).
3. **Foundry Test & Fuzz Suite (`forge test --fuzz-runs 2000`):** **75/75 passed** across 10 suites (**14,000** fuzz executions; 0 failed, 0 skipped), including both real Rust proof vectors (`e2e_withdraw.json` and `e2e_withdraw_115bit.json`) and all S-01..S-07 fix regression tests.
4. **Live Anvil Prague Multi-User Soak (`scripts/alpha-e2e-anvil.sh`):** **100% PASS** — deployed via `Deploy.s.sol` (4,096,636 + 3,143,144 gas), 8/8 deposit roots matched bit-for-bit via CLI `root`, 4/4 multi-leaf CLI proofs (`0, 1, 5, 7`) settled on-chain (`9.16M–9.18M` gas, exact wei deltas), 8/8 live attacks reverted, final pool balance `4.00 ETH` exact.
