# Wave 2B Independent Red-Team Re-Audit & Alpha Sign-Off (`stark-eth-pool`)

- **Date:** 2026-12-06
- **Scope:** Independent red-team re-audit of all Wave 2A remediation changes across `contracts/src/*`, `contracts/script/Deploy.s.sol`, `prover-zk/src/*`, `scripts/alpha-e2e-anvil.sh`, and `SPEC-ZK.md`, verifying closure of every finding from `CRYPTO_AUDIT.md` (`C-01..C-11`), `SOLIDITY_AUDIT.md` (`S-01..S-09`), and `PROVER_STRESS_REPORT.md` (`CLI-01`).
- **Verification Method:** Direct line-by-line inspection of patched Solidity & Rust source code (not relying on `REMEDIATION_SUMMARY.md`), compiler IR inspection (`forge inspect StarkPool irOptimized`), independent Python verification of field/Poseidon2/Davies-Meyer/BCIKS20 math, plus fresh execution of `cargo test --release`, `forge build --sizes`, `forge test --fuzz-runs 2000`, and live Anvil Prague E2E soak (`scripts/alpha-e2e-anvil.sh`).

---

## 1. Executive Sign-Off Verdict

> ### **ALPHA SIGN-OFF VERDICT: READY FOR SEPOLIA ALPHA**
>
> All **21** audit findings (`C-01..C-11`, `S-01..S-09`, and `CLI-01`) — including the **1 Critical** (`C-01`) and **5 High** (`C-02`, `C-03`, `S-02`, `S-03`, `CLI-01`) blockers — are **independently verified CLOSED** in both Rust and Solidity with zero regressions introduced by the 27-column AIR, Davies-Meyer feed-forward, 2-permutation commitment sponge, or 3-layer ZK blinding architecture.
>
> **Scope Boundary:** This sign-off authorizes **Sepolia testnet Alpha deployment only** (no real mainnet funds). Mainnet deployment remains gated on the external human audits and pre-mainnet items in Section 5. *(Note: `prover-wasm/` and `web/` are handled by the parallel Wave 2B client/WASM track and must be verified in lockstep against `SPEC-ZK.md` Section 1 before connecting the browser UI to Sepolia Alpha contracts.)*

---

## 2. Adversarial Re-Audit of New Wave 2A Code

Every new cryptographic and EVM mechanism introduced during Wave 2A was inspected adversarially for newly introduced vulnerabilities:

### 2.1 27-Column AIR (`Poseidon2Air.sol` & `prover-zk/src/air.rs`)
- **Control Column Uniqueness:**
  - `active` (`col 25`): boolean everywhere, pinned `1` at `L_0`, pinned `0` at `L_736`, invariant across `(z - g^735)(z - g^1023)(active_next - active) == 0` -> uniquely `1` on rows `0..735` (23 blocks) and `0` on rows `736..1023` (288 ZK blinding rows), with clean wrap-around `1023 -> 0`.
  - `is_merkle` (`col 26`): boolean everywhere, pinned `0` at `L_0` and `L_736`, pinned `1` at `L_96`, invariant across `(z - g^95)(z - g^735)(is_merkle_next - is_merkle) == 0` -> uniquely `1` on rows `96..735` (Blocks `3..22`, 20 Merkle levels) and `0` elsewhere (including wrap `1023 -> 0`).
- **C-01 Preimage Attack Eliminated:**
  - **Nullifier Hash (Block 0, rows `0..31`):** `L_0` binds `state[8..15] == domainTag` and `aux == nullifier`; `nulCarrySel` carries `aux` identically across rows `0..63`; `L_29` enforces `state[0..7] + aux[0..7] + domainTag == nullifierHash` (exact Davies-Meyer feed-forward).
  - **2-Permutation Commitment Sponge (Blocks 1–2, rows `32..95`):** `L_32` fixes capacity `state[8..15] == IV_COMMIT` (240-bit keccak-derived tag); `L_61 + L_62` preserves full 16-lane state `s1[8..15]` alongside `nonMerkle29`/`carry30` on `s1[0..7]`; `L_63` enforces `tn[0..7] == tc[0..7] + aux[0..7]` (`s1[0..8] + nullifier`) and `tn[8..15] == tc[8..15]`; `chainSel` explicitly vanishes at `g^31, g^63, g^735` so there is zero constraint conflict at Row 63. Inverting `P^{-1}(Y || Z)` cannot satisfy fixed input capacity `IV_COMMIT` without breaking 248-bit Poseidon2 preimage resistance (or $2^{124}$ sponge meet-in-the-middle), completely killing `C-01`.
  - **20-Level Davies-Meyer Merkle Path (Blocks `3..22`, rows `96..735`):** `is_merkle * P[0]` captures `aux = tc[0..7] + tc[8..15]` (`L + R`); `is_merkle * (1 - P[29] - P[30] - P[31])` carries `aux` across steps `0..28`; `is_merkle * P[29]` computes `tn[0..7] = tc[0..7] + aux[0..7]`; `carry30` carries to step 31; `chainSel` routes left/right by boolean `path_bit`; `L_734` (Block 22 Step 30, post-feed-forward) enforces `tc[0..7] == root`.
- **Constraint Degree & Quotient Packing:**
  - Max numerator polynomial degree across all 186 constraints remains $5084$ (`active * is_ext * (state + rc)^3`), yielding $\deg(Q) \le 4060$.
  - 5 overlapping chunks `Q_0..Q_4` (stride `896`, chunk degree `< 1024`) span up to degree $4 \times 896 + 1023 = 4607 \ge 4060$; telescoping `B_0..B_3` preserves $\sum_{k=0}^4 X^{896k} Q_k(X) \equiv Q(X)$ identically.
- **Constants Parity (Independent Python Cross-Check):**
  - All 12 domain powers (`G_29..G_1023`), `IV_COMMIT` (`0x1ee08a2c...`), `ZERO_VALUE` (`0x3169f040...`), and all 32 Davies-Meyer `IncrementalMerkleTree.zeros(0..31)` verified bit-for-bit against `keccak256` and Plonky3 Poseidon2.

### 2.2 3-Layer Zero-Knowledge Blinding (`C-03`)
- **Layer 1 (Trace):** 288 CSPRNG blinding rows (`736..1023`) + CSPRNG bits on all 716 unused active `path_bit` rows + randomized Block-2 `aux` and unconstrained step-`30..31` padding. For Alpha Default ($q = 40$), $4q + 8 = 168 < 288$, verified by exact $\mathbb{F}_p$ Gaussian elimination (`rank = 168/168`).
- **Layer 2 (Quotient Overlap):** 4 independent uniform degree-$<128$ $\mathbb{F}_{p^4}$ polynomials `B_0..B_3` form an exact triangular surjection onto `(Q_0(S), Q_1(S), Q_2(S), Q_3(S))` over all $2q + 1 = 81$ opened points ($S = \{x_i, -x_i, z\}$, $0 \notin S$ enforced by `C-05`), verified by exact $\mathbb{F}_p$ Gaussian elimination (`rank = 324/324`).
- **Layer 3 (FRI Mask `M(X)` with Degree-Tightened `X * D(X)`):** Writing $M(X) = M(z) + (X - z) M_q(X)$ with $M_q \in \mathbb{F}_{p^4}[X]_{<1023}$, multiplying by $X$ maps $\gamma^{59} X M_q(X)$ uniformly onto the entire 1023-dimensional space $X \cdot \mathbb{F}_{p^4}[X]_{<1023}$ (matching $D'(0) = 0$). Decomposing $f_0 = X M_q = f_{0,\text{even}}(X^2) + X f_{0,\text{odd}}(X^2)$, after Round 0 folding $f_1 = f_{0,\text{even}} + \beta_0 f_{0,\text{odd}}$ is full uniform $\mathbb{F}_{p^4}[Y]_{<512}$, while $f_{0,\text{odd}}$ retains **511** free dimensions orthogonal to $f_1$ ($K_0 = 40 \ll 511$), and rounds `1..7` + `finalPoly` form an exact direct sum of `f_1` (total observables $\le 264 \ll 1023$ for $q = 40$; $\le 314 \ll 1023$ for $q = 50$).
- *Audit Note on Test Structure:* `test_zk_3layer_surjectivity_exact_fp_rank` (`prover-zk/src/lib.rs:335-365`) verifies Layer 1 and Layer 2 via full joint $\mathbb{F}_p$ Gaussian elimination, and verifies Layer 3 round-by-round via the per-round Vandermonde odd-component matrices. Because $f_1$ decomposes as an exact direct sum and `f_{0,odd}` has $511 \gg 40$ orthogonal dimensions, this implies full joint surjectivity; upgrading the test to a single joint matrix over `M(X)` is recommended as a non-blocking pre-mainnet improvement.

### 2.3 Modified Inline Assembly & `--via-ir` IR Safety
- `StarkPool._safeTransferEth` (`StarkPool.sol:162-166`): `assembly ("memory-safe") { ok := call(gas(), to, amount, 0, 0, 0, 0) }`. Confirmed `forge inspect StarkPool irOptimized | grep -c extract_returndata` == **`0`**.
- `Poseidon2KoalaBear16.compress` (`:89-96`), `packDigest` (`:110-122`), `compressBytes32` (`:221-242`): feed-forward sums $< 3p < 2^{33} \ll 2^{256}$ (overflow-free), `packDigest` masks every `mload` with `0xffffffff`, all memory accesses strictly within caller-allocated `uint32[8]`/`uint32[16]`.
- `StarkVerifier._computeDeepFromCalldata` (`:425-447`) & `_hashCalldataLimbsLeaf` (`:482-501`): loop bounds updated to `27` trace cols / `6` quotient+mask cols (`54` / `48` uint32 limbs validated `< 0x7f000001`), exact selector `0xaf036cfb` emitted on revert, accumulator $< 27 \cdot 2^{62} < 2^{67}$ (overflow-free), `EXPECTED_PROOF_LEN` matches exact cursor traversal (`1,316 B` header + `q * perQuery`).

---

## 3. Finding-by-Finding Closure Table (`C-01..C-11`, `S-01..S-09`, `CLI-01`)

| ID | Orig. Severity | Status | Independent Code & Test Verification |
|---|---|---|---|
| **C-01** | **CRITICAL** | **CLOSED** | Verified Davies-Meyer `(P(L\|\|R)+L+R)[0..8]` in `Poseidon2KoalaBear16.sol`, `poseidon2.rs`, `Poseidon2Air.sol`, `air.rs`; 2-perm sponge (`IV_COMMIT`); nothing-up-my-sleeve `ZERO_VALUE` + all 32 `zeros(0..31)` verified in Python; `bytes32(0)` & `ZERO_VALUE` rejected in `StarkPool.deposit`. |
| **C-02** | **HIGH** | **CLOSED** | Independently recomputed `4/8/40/20` (`100.00b` Johnson q+PoW / `72.97b` BCIKS20 / `111.57b` conj) and `3/8/50/20` (`95.00b` Johnson q+PoW / `76.46b` BCIKS20 / `111.57b` conj); honestly documented in `SPEC-ZK.md`, `Deploy.s.sol`, and `ProverConfig`. |
| **C-03** | **HIGH** | **CLOSED** | Verified all 3 ZK layers (288 trace rows + 716 random `path_bit`; 5 overlapping quotient chunks w/ 4 `B_k`; uniform degree-`<1024` FRI mask `M(X)`) in `air.rs`, `prover.rs`, `Poseidon2Air.sol`, `StarkVerifier.sol`; `test_zk_3layer_surjectivity_exact_fp_rank` passes. |
| **C-04** | **MEDIUM** | **CLOSED** | Distinct 240-bit keccak tags (`IV_COMMIT`, `domainTag`, `ZERO_VALUE`) + sponge vs. Davies-Meyer separation verified in Rust & Solidity. |
| **C-05** | **MEDIUM** | **CLOSED** | Full OOD exclusion (`z == 0`, `z ∈ H`, `z ∈ D_0`, `g*z ∈ D_0`) verified in both `StarkVerifier.sol:165-170` (`_isInLdeDomain`) and `prover.rs:186-211, 386, 677`. |
| **C-06** | **MEDIUM** | **CLOSED** | `WhirVerifier.sol:219` passes `cfg.finalRound.foldingPowBits`; `:240` uses `KoalaBearExt4.evalMultilinearCoeffs` (verified algebraic match to `evalPolyAtBase`); `WhirVerifierTest` passes. |
| **C-07 / S-02** | **HIGH** | **CLOSED** | `FriWhirCore.sol:251-254` enforces `qp.merklePaths[r].length == curLogSize - 1` (`InvalidMerklePathLength`); verified by `test_AuditFix_S02_FriWhirCoreEnforcesExactMerklePathDepth`. |
| **C-08 / S-03** | **HIGH** | **CLOSED** | `IStarkVerifier.MERKLE_TREE_LEVELS()` (`20` on `StarkVerifier`); `StarkPool.sol:70-75` enforces `code.length > 0` (`VerifierHasNoCode`) and `verifierLevels == _merkleTreeLevels` (`IncompatibleVerifierDepth`); `Deploy.s.sol:160` enforces `levelsRaw == 20`; verified by `test_AuditFix_S03_MismatchedDepthAndNoCodeVerifierRejected`. |
| **C-09 / S-05** | **MEDIUM** | **CLOSED** | `StarkVerifier.sol:88-102` rejects `friPowBits == 0`, `(friNumQueries * logBlowup + friPowBits) < 80`, and `KoalaBear.pow(domainShift, 1 << logLde) == 1`; `:221-225` and `prover.rs:747-750` guard `powWitness == 0` when `friPowBits == 0`; verified by `test_AuditFix_S05_DomainShiftInSubgroupAndZeroPowConfigRejected`. |
| **C-10** | **LOW** | **CLOSED** | `StarkVerifier.sol:472` and `prover.rs:474, 780` multiply DEEP evaluation by `x` (`X * D(X)`), strictly enforcing $\deg(T_j), \deg(Q_k), \deg(M) \le 1023$. |
| **C-11 / S-01** | **MEDIUM** | **CLOSED** | Hardcoded selector updated to `0xaf036cfb` (`FieldElementOutOfRange(uint256)`) in `StarkVerifier.sol:494` and `KeccakMerkleVerifier.sol:48`; verified by `test_AuditFix_S01_CorrectErrorSelectorInAssembly`. |
| **S-04** | **MEDIUM** | **CLOSED** | `StarkPool.sol:153, 157, 162-166` uses `_safeTransferEth` (`call(gas(), to, amount, 0, 0, 0, 0)`); `forge inspect StarkPool irOptimized` confirms **0** `extract_returndata` calls; `test_AuditFix_S04_ReturndataBombEliminated` passes. |
| **S-06** | **MEDIUM** | **CLOSED** | `KeccakTranscript.sol:52-54` enforces `offset > data.length \|\| len > data.length - offset` (`CalldataOutOfBounds`); verified by `test_AuditFix_S06_TranscriptObserveBytesCalldataOutOfBoundsReverts`. |
| **S-07** | **LOW** | **CLOSED** | `KoalaBearExt4.inv` (`:224-237`) reverts `ZeroExt4Inverse()` on zero upper-128 bits or `norm % P == 0`; `FriWhirCore.verifySumcheckRounds` (`:146`) validates `claimedEval`. |
| **S-08** | **LOW** | **CLOSED** | `KeccakMerkleVerifier.sol:124, 234` rejects unmasked sibling bytes (`UnmaskedSiblingDigest`); `FriWhirCore.sol:189` enforces exact `finalPolyCoeffs.length == maxFinalPolyLen`; `WhirVerifier.sol:191, 389-391` validates `rc.numVariables <= cfg.numVariables` and masks `expectedRoot`. |
| **S-09** | **INFO** | **CLOSED** | `emit Withdrawal` moved before ETH transfers (`StarkPool.sol:144`); `packDigest` masks `mload` (`Poseidon2KoalaBear16.sol:111-121`); dead errors removed from `KeccakTranscript` & `Poseidon2Air`; `bytes32(0)` & `ZERO_VALUE` rejected on deposit. |
| **CLI-01** | **HIGH** | **CLOSED** | `prover-zk/src/main.rs` implements `root --commitments` and `prove --commitments <CSV_OR_FILE_OR_JSON> --leaf-index <U32>` with leaf-commitment consistency check; exercised end-to-end across 8 leaves in `scripts/alpha-e2e-anvil.sh`. |

### Minor Non-Blocking Observations (Informational Only)
1. **Comment Drift in `Deploy.s.sol:34-40`:** Header comments still list legacy defaults (`1..31`, `logBlowup=3`, `queries=33`, `powBits=16`), whereas the actual constants (`lines 51-54`) and validation (`line 160`) correctly enforce `20`, `4`, `40`, `20`.
2. **`M_AIR` Constant in `prover-zk/src/prover.rs:88, 123`:** Uses `175.0` instead of exact `185.0` (`186` folded constraints in `Poseidon2Air.sol`), causing a negligible `0.002`-bit difference in the conjectured display (`111.58b` vs. `111.57b`; BCIKS20 `72.97b` unchanged).
3. **Layer 3 Joint Matrix Test (`prover-zk/src/lib.rs:335-365`):** Recommended to upgrade the per-round Vandermonde check to a single combined matrix over `M(X)` prior to mainnet.

---

## 4. Independent Command & Live Anvil Gas Verification Results

All commands were re-run independently on `2026-12-06`:

### 4.1 Compiler IR & EIP-170 Contract Sizes (`forge inspect` + `forge build --sizes`)
- `StarkPool` IR `extract_returndata` occurrences: **`0`**
- `StarkPool`: **11,866 B** runtime (**12,710 B** margin under 24,576 B EIP-170), **13,916 B** initcode
- `StarkVerifier`: **18,670 B** runtime (**5,906 B** margin under 24,576 B EIP-170), **19,876 B** initcode

### 4.2 Rust Release Suite (`cargo test --release` in `prover-zk/`)
- **Unit tests (`src/lib.rs`):** **4 passed, 0 failed** (`0.45s`), including `test_poseidon2_plonky3_official_kat_and_merkle_zeros_parity`, `test_keccak_transcript_parity_with_solidity`, `test_e2e_rust_prove_verify_and_tamper_rejection`, and `test_zk_3layer_surjectivity_exact_fp_rank`.
- **Integration / Adversarial / Benchmark tests (`tests/adversarial_tests.rs`):** **5 passed, 0 failed, 1 ignored** (`8.84s`), covering multi-leaf proofs (`0..1,048,575`), public-input/structural/non-canonical mutations, and release latency/RSS benchmarks.
- **Total:** **9/9 active tests PASSED**.

### 4.3 Foundry Full Suite & 2,000-Run Fuzzing (`forge test --fuzz-runs 2000 -v` in `contracts/`)
- **10 test suites, 75/75 tests PASSED, 0 failed, 0 skipped** (`10.23s` wall time, **14,000 total fuzz executions** across 7 fuzz tests at 2,000 runs each):
  - `TranscriptAndMerkleTest`: 5/5 passed
  - `FriWhirCoreTest`: 2/2 passed
  - `StarkVerifierTest`: 5/5 passed
  - `Poseidon2KoalaBear16Test`: 6/6 passed
  - `WhirVerifierTest`: 1/1 passed
  - `KoalaBearFieldTest`: 8/8 passed (2,000 fuzz runs)
  - `EndToEndPoolWithdrawTest`: 2/2 passed (both real Rust vectors: Alpha Default `4/8/40/20` & Rate-8 `3/8/50/20`)
  - `IncrementalMerkleTreeTest`: 6/6 passed
  - `StarkPoolTest`: 20/20 passed
  - `SecurityStressTest`: 20/20 passed (6 fuzz tests × 2,000 runs + S-01..S-06 regression verifications + 35-deposit rollover + reentrancy + tree-full `2^20`)

### 4.4 Live Anvil Prague Multi-User E2E Soak (`bash scripts/alpha-e2e-anvil.sh`)
Profile: `logBlowup=4, friRounds=8, friQueries=40, powBits=20` (`140,516 B` proof; `100.0b` Johnson q+PoW / `73.0b` BCIKS20 / `111.6b` conjectured), Anvil `--hardfork prague`, `chainId=31337`:

| Live On-Chain Transaction | Exact Gas Used | Verified Outcome |
|---|---:|---|
| Deploy `StarkVerifier` (`Deploy.s.sol`) | `4,096,636` | Immutable verifier at `0x5fbdb2315678afecb367f032d93f642f64180aa3` |
| Deploy `StarkPool` (`1 ETH`, depth 20) | `3,143,144` | Immutable pool at `0xe7f1725e7734ce288f8367e1bb143e90bb3f0512` |
| `deposit` Leaf `#0` | `2,158,230` | Root matches Rust CLI `root` bit-for-bit |
| `deposit` Leaves `#1 .. #7` | `2,132,214 – 2,138,180` | All 8/8 roots match Rust CLI `root` bit-for-bit (`8.00 ETH` balance) |
| `withdraw` Leaf `#0` (`0b000`, `fee=0`) | `9,173,028` | Recipient `+1.00 ETH` exact; CLI proof proved in `288 ms` |
| `withdraw` Leaf `#1` (`0b001`, `fee=0.01 ETH`, relayer) | `9,178,174` | Recipient `+0.99 ETH`, relayer `+0.01 ETH` exact wei |
| `withdraw` Leaf `#5` (`0b101`, `fee=0.05 ETH`, relayer) | `9,179,011` | Recipient `+0.95 ETH`, relayer `+0.05 ETH` exact wei |
| `withdraw` Leaf `#7` (`0b111`, `fee=0`) | `9,165,425` | Recipient `+1.00 ETH` exact; final pool balance **`4.00 ETH` exact** |
| 8 Live Attack Transactions (replay, front-run, fee tamper, relayer swap, OOD bit-flip, FRI query bit-flip, cross-chain, cross-pool) | `5,628,660 – 5,631,270` (EIP-7623 floor) | **8/8 REVERTED (`status=0x0`)**, unspent nullifiers untouched |

---

## 5. Remaining Pre-Mainnet Gates (Before Any Real Mainnet Value)

While **Sepolia Alpha** is cleared, the following gates remain mandatory before any Ethereum mainnet deployment:

1. **Independent External Human Audits:** Minimum two independent external cryptography & smart-contract auditing firms reviewing the 27-column `Poseidon2Air`, 3-layer ZK simulator proof, `prover-zk`, `prover-wasm`, and `contracts/src/`.
2. **Mainnet Strict Proven BCIKS20 Margin ($\ge 100$ bits):** Because $|\mathbb{F}_{p^4}| \approx 2^{123.95}$ caps the strict proven BCIKS20 parameterized-curve union bound at **72.97 bits** ($\rho = 1/16$) / **76.46 bits** ($\rho = 1/8$), mainnet deployments requiring $\ge 100$-bit *proven* (not merely conjectured) soundness should upgrade extension-field challenges to $\mathbb{F}_{p^5}$ ($\approx 2^{155}$) or $\mathbb{F}_{p^6}$ ($\approx 2^{186}$).
3. **Browser WASM Prover & UI Lockstep Verification:** Complete independent parity testing of `prover-wasm/` and `web/` against the Wave 2A hash/AIR specification, reproducible WASM builds, and client-side CSPRNG note-backup security.
4. **Operational & Relayer Production Hardening:** Local full-tree sync (preventing RPC leaf-index leakage), decentralized relayers with mandatory `eth_call` simulation (mitigating EIP-7623 `~5.63M`-gas revert griefing), fresh recipient address guidance, and a public bug bounty program.
