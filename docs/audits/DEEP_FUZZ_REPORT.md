# StarkPool v0.1 — Deep Cryptographic Fuzzing, Wire-Mutation, ZK Unlinkability & Stateful Invariant Report

**Date:** 2026-12-07  
**Verdict:** **PASS — 0 bugs found** in `contracts/src/` and `prover-zk/src/` (0 soundness failures, 0 privacy/unlinkability cracks, 0 invariant violations, 0 false proof accepts).  
**Suites Added:**
- `prover-zk/tests/deep_fuzz.rs`
- `contracts/test/audit/DeepInvariant.t.sol`

**Toolchain:** `rustc / cargo 1.100.1` (`--release`), `forge 1.10.1`, `solc 0.8.28` (`via_ir = true`, `optimizer_runs = 200`, `evm_version = cancun`).

---

## Executive Summary

| Verification Track | Runs / Mutations | Execution Time | False Accepts / Violations | Result |
|---|---:|---:|---:|---|
| **Rust Field & Ext4 Algebraic + Boundary + OOD Domain Fuzz** | 500 random + 512 boundary triples + batch-inv + NTT | 1–3 ms | 0 | **PASS** |
| **Rust Poseidon2 Boundary, Domain Separation & Edge-Case E2E** | 729 hash pairs, 703 single-bit flips, 24 domain tags, 4 edge E2E proofs | 3.02 s – 7.62 s | 0 | **PASS** |
| **Rust Exhaustive Non-Canonical Limb Rejection (`>= 2,130,706,433`)** | 848 digest lanes + 424 Ext4 lanes | < 1 ms | 0 | **PASS** |
| **Rust Wire-Format Mutation Fuzzer (`4/8/40/20`, 140,516 B)** | **2,270** wire mutations + 16 non-canonical public inputs | 4.55 s | **0 (100% rejected)** | **PASS** |
| **Rust Wire-Format Mutation Fuzzer (`5/7/34/20`, 120,756 B L1-P2P)** | **2,301** wire mutations + 16 non-canonical public inputs | 9.41 s | **0 (100% rejected)** | **PASS** |
| **Rust ZK Statistical Unlinkability (8 independent proofs, identical witness)** | 8 proofs (`4/8/40/20`) + 8 proofs (`5/7/34/20`), 28 pairs each | 12.28 s / 23.65 s | **0 leaks / 0 collisions** | **PASS** |
| **Foundry Stateful Invariant Suite (`DeepPoolInvariantTest`)** | **500 sequences × 25 calls = 12,500 calls** (`fail-on-revert = true`) | 123.38 s | **0 violations / 0 reverts** | **PASS** |
| **Foundry 105-Leaf Ring-Buffer Rollover Soak** | 105 deposits (3.5× 30-root rollover) + withdrawals/attacks | < 1 s | **0 violations** | **PASS** |
| **Foundry 5,000-Run Stateless Crypto & Verifier Fuzz (`DeepStatelessFuzzTest`)** | **30,000 total fuzz runs** (6 tests × 5,000 runs) | 16.55 s wall (55.21 s CPU) | **0 violations / 0 false accepts** | **PASS** |

---

## Findings Summary

**0 bugs found** (`0 CRITICAL`, `0 HIGH`, `0 MEDIUM`, `0 LOW`) across all audited targets (`prover-zk/src/*`, `contracts/src/*`).

### Informational & Specification Notes (Non-Bugs)
1. **`powWitness` Wire Width (`u32` Canonical Field Element):** Per `SPEC-ZK.md`, `prover-zk/src/prover.rs`, and `StarkVerifier.sol`, `powWitness` is encoded as a 4-byte big-endian canonical KoalaBear `u32` (`< 0x7f000001`). The wire fuzzer tested both exact 4-byte mutations (`+1`, `-1`, `0`, `^1`, `^0x80000000`, `MODULUS`, `MODULUS+1`, `u32::MAX`) and 8-byte `u64` spanning-window mutations (`+1`, `-1`, `0`, `^1`) across `[pow-4..pow+4]` and `[pow..pow+8]`; 100% were rejected.
2. **Profile Transition Coverage (`4/8/40/20` -> `5/7/34/20`):** During this verification pass, the repository's default L1 profile was updated from `log_blowup=4, rounds=8, queries=40, pow=20` (`140,516 B`) to `log_blowup=5, rounds=7, queries=34, pow=20` (`120,756 B`) to stay strictly beneath Ethereum's 128 KiB P2P txpool cap. Both profiles were verified end-to-end in Rust (`deep_fuzz.rs`), and `DeepStatelessFuzzTest` derives all wire offsets dynamically from `test-vectors/e2e_withdraw.json` and `StarkVerifier.EXPECTED_PROOF_LEN()`.
3. **`Poseidon2KoalaBear16` Input Reduction Semantics:** As documented in contract NatSpec, internal array helpers `permute(uint32[16])` and `compress(uint32[8], uint32[8])` reduce input lanes modulo `MODULUS`, whereas all packed external/pool/verifier entrypoints (`isCanonicalDigest`, `packDigest`, `unpackDigest`, `compressBytes32`, `StarkPool.deposit`, `StarkVerifier.verifyProof`) strictly revert on any limb `>= 2,130,706,433`.

---

## 1. Rust Deep Cryptographic, Wire-Mutation & ZK Unlinkability Suite (`prover-zk/tests/deep_fuzz.rs`)

Command:
```sh
cargo test --release --test deep_fuzz -- --nocapture
```

### 1.1 Field, Ext4, Boundary Hash & Domain Separation Tests
- **`test_field_and_ext4_deep_algebraic_and_boundary_fuzz` (`1–3 ms`):**
  - Exhaustive boundary triples over `{0, 1, 2, 3, INV_TWO, MODULUS/2, MODULUS-2, MODULUS-1}` plus 500 randomized `F` and `EF4` triples verifying commutativity, associativity, distributivity, negation, inverses, Fermat's Little Theorem (`a^p == a`, `a^(p-1) == 1`), quartic Frobenius endomorphism (`a^p == frobenius(a)` and `frobenius^4(a) == a`), Montgomery batch inversion parity (`batch_inv_f` / `batch_inv_ef4`), radix-2 NTT/INTT and coset interpolation roundtrips, and full OOD domain exclusion (`0`, `H`, `D_0`, `g^-1 * D_0`).
- **`test_poseidon2_boundary_domain_separation_and_edge_cases` (`3.02 s – 7.62 s`):**
  - **729 hash pairs** (all `23 × 23 = 529` extreme boundary pairs — all-`0`, all-`MODULUS-1` (`2,130,706,432`), all-`1`, alternating `0`/`MODULUS-1`, single-lane `MODULUS-1`/`1`, `IV_COMMIT`, `ZERO_LEAF` — plus 200 randomized pairs).
  - Verified exact Davies-Meyer feed-forward identity `compress(a, b)[i] == (permute(a || b)[i] + a[i] + b[i]) mod p`, non-equivalence to raw permutation whenever `a + b != 0 mod p`, order sensitivity (`a != b => f(a, b) != f(b, a)`), and zero fixed points on duplicate inputs (`compress(x, x) != x`, `commit_note(x, x) != x`).
  - Verified **strict domain separation** across all 729 pairs and 24 extreme `(chainId, poolAddress)` tags (`chainId ∈ {0, 1, 11155111, 31337, u64::MAX-1, u64::MAX}`, `poolAddress ∈ {0x00..00, 0xff..ff, 0x5a..5a, 0x00..01}`): zero collisions or equivalences between `commit_note(a, b)`, `compress(a, b)`, and `hash_nullifier(a, chainId, poolAddress)`, even when `b == domain_tag(chainId, poolAddress)` or `b == IV_COMMIT`.
  - **703 single-bit flips** across all 8 lanes × 31 bits on `all_zero`, `all_max`, `alt_0_max`, and random inputs: 0 collisions in `compress`, `commit_note`, or `hash_nullifier`.
  - **4 full E2E edge-case proofs** (`prove_withdraw` + `verify_proof_bytes`) covering `secret/nullifier` = all-`0` / all-`MODULUS-1` / alternating, `chainId` = `0 / 1 / 11155111 / u64::MAX`, `poolAddress` = `0x00..00 / 0xff..ff`, `fee` = `0 / 0.1 ETH / 1 ETH`, plus negative checks flipping `fee`, `chainId`, and `poolAddress`.
- **`test_non_canonical_limb_rejection_exhaustive` (`< 1 ms`):**
  - Tested `MODULUS`, `MODULUS+1`, `MODULUS+2`, `0x80000000`, `u32::MAX-1`, `u32::MAX` + 100 random values in `[MODULUS, u32::MAX]` across all 8 digest lanes (**848 rejections**) and all 4 `EF4` lanes (**424 rejections**). 100% rejected.

### 1.2 Systematic Wire-Format Mutation Fuzzer
Tested against real production proofs across **every logical region** of the serialized binary wire format:

| Wire Region | `4/8/40/20` (`140,516 B`) Mutations | `5/7/34/20` (`120,756 B`) Mutations | Rejected |
|---|---:|---:|---:|
| Header framing / magic prepend / `traceRoot` (all 32 B) / `quotientRoot` (all 32 B) | 70 | 70 | **100%** |
| PoW grinding nonce (`u32` canonical/non-canonical + `u64` spanning windows) | 16 | 16 | **100%** |
| FRI layer Merkle roots (all intermediate rounds, multiple offsets per root) | 21 | 18 | **100%** |
| **Every single OOD limb** (`240` limbs × 4: `+1 mod p`, `MODULUS`, `MODULUS+1`, `0xFFFFFFFF`) | 960 | 960 | **100%** |
| **Every single `finalPoly` limb** (`+1 mod p`, `MODULUS`, `MODULUS+1`, `0xFFFFFFFF`) | 64 | 128 | **100%** |
| Query openings & Merkle auth paths across 5 sampled queries (first, middle, last) | 600 | 570 | **100%** |
| Truncations (33 distinct lengths from `0` to `len - 1`) | 33 | 33 | **100%** |
| Appended trailing bytes (`+1 B`, `+4 B`, `+32 B`, zero & non-zero) | 6 | 6 | **100%** |
| Randomized single-bit flips across full proof binary | 500 | 500 | **100%** |
| Public-input non-canonical `root` & `nullifierHash` lanes (`0..7`) | 16 | 16 | **100%** |
| **Total** | **2,286** | **2,317** | **100.00% (0 false accepts)** |

### 1.3 Zero-Knowledge Statistical Unlinkability Check (8 Independent Proofs)
Generated **8 independent proofs** using fresh OS CSPRNG randomness (`rand::rng()`) for the **exact same** `(secret, nullifier, leafIndex = 5, root, recipient, relayer, fee, chainId, poolAddress)`:

| Metric | `4/8/40/20` Run | `5/7/34/20` Run | Verdict |
|---|---:|---:|---|
| Proof byte length (all 8 proofs) | Strictly `140,516 B` (0 variance) | Strictly `120,756 B` (0 variance) | **Zero size leakage** |
| Verification rate | `8 / 8` PASS | `8 / 8` PASS | **PASS** |
| Distinct commitment roots per slot (`trace`, `quotient`, all `friLayerRoots`) | `8 / 8` across all 9 slots | `8 / 8` across all 8 slots | **100% distinct** |
| Distinct OOD Ext4 evaluations per slot (`27 curr + 27 next + 6 Q/M`) | `8 / 8` across all 60 slots | `8 / 8` across all 60 slots | **100% distinct** |
| Distinct `finalPoly` Ext4 coefficients per slot | `8 / 8` across all 4 coeffs | `8 / 8` across all 8 coeffs | **100% distinct** |
| Cross-proof opened query leaf collisions (`trace`, `quotient/mask`, `FRI r1`) | **0 collisions** (319 / 319 / 319 unique) | **0 collisions** (272 / 272 / 272 unique) | **Zero blinding reuse** |
| Pairwise full-proof byte overlap across all 28 pairs | Mean `0.4154%`, Max `0.4654%` | Mean `0.4121%`, Max `0.4687%` | **Matches random expectation (~0.4%)** |
| Per-proof wall time (ms) | `[2320, 536, 2222, 1579, 931, 2994, 591, 1004]` | `[7781, 1044, 3010, 2466, 342, 690, 5448, 2816]` | **PASS** |

---

## 2. Foundry Stateful Invariant & 5,000-Run Stateless Fuzz Suite (`contracts/test/audit/DeepInvariant.t.sol`)

Command:
```sh
forge test --match-path test/audit/DeepInvariant.t.sol --fuzz-runs 5000 -vv
```

### 2.1 Stateful Handler & Invariant Verification (`DeepPoolInvariantTest`)
Configured with `runs = 500`, `depth = 25`, `fail-on-revert = true` (**12,500 stateful handler calls** against real depth-20 `StarkPool` with `Poseidon2KoalaBear16` incremental Merkle tree).

**Handler Action Distribution (12,500 calls, 0 unexpected reverts, 0 discards):**

| Handler Action | Calls | Reverts | Behavior Asserted |
|---|---:|---:|---|
| `depositBatchValid` (1–10 deposits/call) | 1,375 | 0 | Pushes sequences past 30, 60, and 100+ leaves to repeatedly roll over the 30-root ring buffer |
| `depositValid` | 1,369 | 0 | Canonical commitment insertion, `nextIndex` increment, root history update |
| `depositNonCanonical` | 1,344 | 0 | Reverts with exact selector (`NonCanonicalCommitment` / `InvalidZeroCommitment` / `CommitmentAlreadySubmitted`) and leaves tree & balance untouched |
| `depositWrongValue` | 1,432 | 0 | Reverts `InvalidDepositValue` (`0`, `denom-1`, `denom+1`, random) and leaves tree & balance untouched |
| `withdrawValid` | 1,400 | 0 | Zero/non-zero fees (up to `DENOMINATION`), self & relayed, newest & historical-but-valid roots, exact ETH deltas |
| `withdrawExpiredRoot` | 1,349 | 0 | Roots `> 30` deposits old revert `UnknownMerkleRoot` without spending nullifier |
| `withdrawDoubleSpend` | 1,382 | 0 | Reused spent nullifiers revert `NullifierAlreadySpent` without ETH transfer |
| `forceSendEth` | 1,404 | 0 | Plain ETH transfer reverts `DirectEthNotAccepted`; `selfdestruct` & `vm.deal` ETH injections never break solvency/accounting |
| `withdrawInvalidParams` | 1,445 | 0 | Zero recipient, `fee > DENOMINATION`, zero relayer with `fee > 0`, and bad proof all revert cleanly |

**Invariants Verified After Every Single Call (12,500 / 12,500 PASS in `123.38 s`):**
1. **Solvency & Exact Accounting:** `address(pool).balance >= (successfulDeposits - successfulWithdrawals) * DENOMINATION` and `address(pool).balance == (successfulDeposits - successfulWithdrawals) * DENOMINATION + forceSentEth`.
2. **Leaf Counter Integrity:** `pool.nextIndex() == successfulDeposits`.
3. **Zero-Root Rejection:** `pool.isKnownRoot(bytes32(0)) == false` at all states (including before first wraparound when unfilled ring-buffer slots hold `bytes32(0)`).
4. **Nullifier Permanence:** Every spent nullifier maintains `pool.nullifierHashes(n) == true` and `pool.isSpent(n) == true` forever.
5. **Exact 30-Root Ring Buffer:** `pool.roots` and `pool.isKnownRoot` contain the **exact** last `min(deposits + 1, 30)` roots at exact slots `k % 30`, and every evicted root (`index < totalRoots - 30`) returns `isKnownRoot == false`.
6. **Commitment Monotonicity:** Every deposited commitment retains `pool.commitments(c) == true`.

Additionally, `test_Stateful105LeafRingBufferRolloverAndInvariants` deterministically drove **105 consecutive deposits** (3.5× full 30-root ring-buffer wraparounds) interleaved with historical-root withdrawals, expired-root attacks, double-spends, non-canonical/wrong-value deposits, and force-sent ETH, verifying all invariants after every single deposit.

### 2.2 5,000-Run Stateless Cryptographic & On-Chain Verifier Fuzzing (`DeepStatelessFuzzTest`)
Finished in **16.55 s wall / 55.21 s CPU** (**30,000 total fuzz runs**, 0 failures):

| Test Function | Runs | Mean Gas (`μ`) | Median Gas (`~`) | Properties Verified |
|---|---:|---:|---:|---|
| `testFuzz_KoalaBear_AlgebraicAndFermat` | 5,000 | 24,495 | 24,984 | Commutativity, associativity, distributivity, `inv`, `div`, Fermat `pow(a, p) == a` & `pow(a, p-1) == 1`, `validate` rejection for `>= MODULUS` |
| `testFuzz_KoalaBearExt4_AlgebraicAndFrobenius` | 5,000 | 70,401 | 70,579 | $\mathbb{F}_{p^4}$ ring/field axioms, `inv`, `div`, Frobenius `pow(a, p) == frobenius(a)` & `frobenius^4(a) == a`, `validate` rejection for `>= MODULUS` and dirty low 128 bits |
| `testFuzz_Poseidon2KoalaBear16_CanonicalAndDaviesMeyer` | 5,000 | 614,133 | 616,799 | Exact Davies-Meyer feed-forward equation, `compress(a, b) != permute(a \|\| b)[0..8]` when `a + b != 0` & `compress(a, 0) != permute(a, 0)[0..8]` when `a != 0`, `pack`/`unpack`/`compressBytes32` parity and strict `NonCanonicalFieldElement` rejection |
| `testFuzz_StarkVerifier_ArbitraryRandomBytesNeverVerify` | 5,000 | 76,662 | 22,334 | Arbitrary-length random bytes + exact `EXPECTED_PROOF_LEN` pseudo-random proofs never return `true` |
| `testFuzz_StarkVerifier_RealProofMutationsNeverVerify` | 5,000 | 9,269,729 | 9,154,842 | Mutations across all 9 regions of real `e2e_withdraw.json` proof (header roots, OOD canonical & non-canonical `>= MODULUS`, FRI roots, `finalPoly`, PoW nonce, query leaves & Merkle paths, full-proof random bit flips, truncation & trailing bytes) never return `true` |
| `testFuzz_StarkVerifier_MutatedPublicInputsNeverVerify` | 5,000 | 8,952,033 | 9,151,676 | Mutations to all 7 public inputs (including non-canonical `root` and `nullifierHash` limbs `>= MODULUS`) never return `true` |
| `test_BaselineRealProofVerifies` | 1 | 14,074,450 | — | Unmutated real `test-vectors/e2e_withdraw.json` proof verifies cleanly (`true`) |
| `test_Stateful105LeafRingBufferRolloverAndInvariants` | 1 | 654,768,244 | — | 105-leaf 3.5× ring-buffer rollover soak with per-step invariant checks |

---

## Conclusion

Across **30,000 Foundry stateless fuzz runs**, **12,500 stateful invariant calls (500 sequences)**, **105-leaf deterministic ring-buffer soak**, **2,286 / 2,317 systematic Rust wire mutations**, **1,272 non-canonical limb rejections**, **729 boundary/random Poseidon2 pairs + 703 single-bit flips**, and **16 independent ZK unlinkability proofs**, **0 bugs, 0 soundness flaws, 0 invariant violations, and 0 statistical unlinkability leaks** were found in `contracts/src/` or `prover-zk/src/`.
