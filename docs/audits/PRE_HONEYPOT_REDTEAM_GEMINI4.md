# Pre-Honeypot Hostile Black-Hat Forgery Audit — ZeroCurve v0.2

**Auditor:** Red-Teamer A (Gemini 4 Neon High)  
**Target:** ZeroCurve v0.2 Mainnet Release Candidate (`main` commit `759b91c`, `StarkVerifier.sol` + `Poseidon2Air.sol` + `KoalaBearExt6.sol` + `StarkPool.sol`)  
**Scope:** Soundness forgery hunt, exhaustive 1,024 × 27 × 186 AIR constraint audit, all 37 `memory-safe` Yul assembly blocks, 14,736-injection non-canonical `< p` calldata fuzzer, DEEP-ALI / FRI / RFC-6962 Merkle soundness, and 1 ETH Mainnet honeypot pool attack vectors.  
**Date:** 2026-12-08

---

## 1. Executive Verdict: **GO** (for ZeroCurve v0.2 `759b91c`)

| Category | Count |
|---|---|
| **Critical** | **0** |
| **High** | **0** |
| **Medium** | **0** |
| **Low** | **0** |
| **Informational** | **3** |

**Verdict: GO for locking 1 real ETH on Ethereum Mainnet inside ZeroCurve v0.2 (`main` commit `759b91c`) with the default `5/7/33/20` $\mathbb{F}_{p^6}$ L1-P2P profile (`124,124 B` proof).**

- **Zero forgery or drain paths found.** Exhaustive algebraic verification, a 988-attack mutated-witness forgery fuzzer, an exhaustive 27,648-cell trace sensitivity analysis, a Laurent-pole DEEP-ALI attack test, and a 14,736-injection non-canonical `< p` calldata fuzzer against a real `124,124 B` Rust-generated v0.2 proof produced **100.0% rejection** of every invalid witness, malformed field limb, and pool attack.
- **Proven Soundness Floor:** Over $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$ ($p = 2^{31} - 2^{24} + 1$, $p \equiv 11 \pmod{18}$, $\operatorname{ord}_{18}(p) = 6$), the default `5/7/33/20` profile achieves **101.87 bits strict proven BCIKS20 union-bound soundness**, **102.50 bits proven Johnson query + PoW security**, and **173.55 bits conjectured capacity security**.
- **Deployment Branch Requirement:** Ensure deployment broadcasts **ZeroCurve v0.2 (`759b91c`)** (`KoalaBearExt6.sol`, `124,124 B` proof, `(1 + lambdaDeg * X) * D(X)`, 100-root history, pull-payment fallback), **not** legacy v0.1 (`ef19a91`, `KoalaBearExt4.sol`, `X * D(X)` which had the `R2-03` `1/X` Laurent pole and 69.5-bit BCIKS20 bound).

---

## 2. Verified Findings

No Critical, High, Medium, or Low vulnerabilities were identified in ZeroCurve v0.2 (`759b91c`). Three minor informational observations are documented below:

### INFO-01 — Self-Directed `recipient == address(this)` Permanently Locks Withdrawn Funds in `pendingWithdrawals`
- **Location:** `contracts/src/pool/StarkPool.sol#L141-L180`
- **Mechanics:** `withdraw()` rejects `recipient == address(0)` (`ZeroRecipient()`), but does not reject `recipient == address(this)`. Because `StarkPool.receive()` unconditionally reverts with `DirectEthNotAccepted()`, a withdrawal targeting `recipient == address(pool)` causes `_tryTransferEthBounded()` to return `false` and credit `pendingWithdrawals[address(pool)] += recipientAmount`. Because `StarkPool` has no code path for itself to call `claimPendingWithdrawal()`, those funds become permanently unclaimable.
- **Impact:** Strictly self-inflicted burn by a depositor who explicitly generates a STARK proof binding `recipient == address(pool)`. Cannot steal other depositors' ETH or drain the 1 ETH honeypot.
- **Recommendation (optional future hardening):** Add `if (recipient == address(this)) revert InvalidRecipient();` in future pool versions.

### INFO-02 — Stale Constraint-Count Constant (`175.0` vs Exact `185.0`) in Rust Soundness Estimator
- **Location:** `prover-zk/src/prover.rs#L116`, `prover-zk/src/prover.rs#L152`
- **Mechanics:** Both `Poseidon2Air.sol` and `prover-zk/src/air.rs` fold exactly **186** constraints (Horner polynomial of degree `185` in $\alpha$). The Rust security-bit estimator helpers `conjectured_security_bits_f64()` and `bciks20_proven_security_bits_f64()` still use `175.0` from an earlier revision.
- **Impact:** Zero on-chain effect and negligible numerical delta:
  - Strict BCIKS20 proven bound: `101.8651` bits (`c=175`) vs `101.8651` bits (`c=185`) (`0.0000` bit delta).
  - Conjectured capacity bound: `173.5530` bits (`c=175`) vs `173.5503` bits (`c=185`) (`-0.0027` bit delta).

### INFO-03 — Retained `V0.1` Sub-Domain Strings in `Poseidon2Air.sol` and `IncrementalMerkleTree.sol`
- **Location:** `contracts/src/verifier/Poseidon2Air.sol#L55-L57`, `#L115`; `contracts/src/pool/IncrementalMerkleTree.sol#L23`
- **Mechanics:** `IV_COMMIT_PACKED`, `ZERO_VALUE`, and `domainTagExt6` retain the `"STARK-ETH-POOL-*-V0.1"` strings for circuit compatibility, while `StarkVerifier.sol` uses `"STARK_ETH_POOL_KOALABEAR_EXT6_V0_2"`.
- **Impact:** None. Cross-version proof replay is impossible because `StarkVerifier` binds `"STARK_ETH_POOL_KOALABEAR_EXT6_V0_2"` plus all 8 verifier config parameters (`_absorbConfig`, `R2-04`) into the Fiat-Shamir transcript, and `domainTagExt6` binds `(chainId, poolAddress)`.

---

## 3. Exhaustive `Poseidon2Air.sol` (674 LoC) 1,024-Row × 27-Column × 186-Constraint Audit

### 3.1 Trace Geometry & 32-Block Schedule (`N = 1,024`, `W = 27`)

| Block(s) | Row Range | Role | Active (`col 25`) | `is_merkle` (`col 26`) | `aux[0..7]` (`cols 16..23`) | `path_bit` (`col 24`) |
|---|---|---|---|---|---|---|
| Block 0 | `0..31` | `nullifierHash = P(nullifier \|\| domainTag)[0..7] + nullifier + domainTag` | `1` | `0` | Carries `nullifier` (`rows 0..31`) | Random bit $\in \{0,1\}$ |
| Block 1 | `32..63` | `s1 = P(secret \|\| IV_COMMIT)` (full 16-lane state carried across steps `29..31`) | `1` | `0` | Carries `nullifier` (`rows 32..63`) | Random bit $\in \{0,1\}$ |
| Block 2 | `64..95` | `commitment = P((s1[0..7] + nullifier) \|\| s1[8..15])[0..7]` | `1` | `0` | Constant random vector (`rows 64..95`) | Row `95`: `leafIndex` bit `0`; others random $\in \{0,1\}$ |
| Blocks 3..22 | `96..735` | 20-level Davies-Meyer Merkle compression `P(L \|\| R)[0..7] + L + R` (`level 0..19`) | `1` | `1` | Steps `0..29`: `L + R`; steps `30..31`: CSPRNG | Step `31` of Blocks `3..21` (`rows 127..703`): `leafIndex` bits `1..19`; others random $\in \{0,1\}$ |
| Blocks 23..31 | `736..1023` | 288 ZK blinding rows (all 25 secret-bearing cols uniform CSPRNG in $\mathbb{F}_p$) | `0` | `0` | Uniform CSPRNG | Uniform CSPRNG |

### 3.2 Complete 186-Constraint Audit Proof Table

All 186 $\alpha$-folded constraints were cross-verified line-for-line between `contracts/src/verifier/Poseidon2Air.sol` and `prover-zk/src/air.rs` (exact identical folding order, selectors, and signs):

| # | Section / Constraint Group | Count | Exact Algebraic Expression | Active Rows | Numerator Degree | Quotient Degree ($-1024$) | Soundness Verdict |
|---|---|---|---|---|---|---|---|
| 1a | `active` booleanity | 1 | `active * (1 - active)` | `0..1023` | 2,046 | 1,022 | **SOUND** |
| 1b | `is_merkle` booleanity | 1 | `is_merkle * (1 - is_merkle)` | `0..1023` | 2,046 | 1,022 | **SOUND** |
| 1c | `path_bit` booleanity | 1 | `active * path_bit * (1 - path_bit)` | `0..735` | 3,069 | 2,045 | **SOUND** (enforces $b \in \{0,1\}$ on all 20 Merkle levels + all active rows) |
| 2a | `active` start pin | 1 | `L_0 * (active - 1)` | `0` | 2,046 | 1,022 | **SOUND** |
| 2b | `active` off pin | 1 | `L_736 * active` | `736` | 2,046 | 1,022 | **SOUND** |
| 2c | `active` step carry | 1 | `(z - g^735)(z - g^1023)(active' - active)` | `0..734, 736..1022` | 1,025 | 1 | **SOUND** (uniquely pins `active` on all 1,024 rows) |
| 3a | `is_merkle` start pin | 1 | `L_0 * is_merkle` | `0` | 2,046 | 1,022 | **SOUND** |
| 3b | `is_merkle` on pin | 1 | `L_96 * (is_merkle - 1)` | `96` | 2,046 | 1,022 | **SOUND** |
| 3c | `is_merkle` off pin | 1 | `L_736 * is_merkle` | `736` | 2,046 | 1,022 | **SOUND** |
| 3d | `is_merkle` step carry | 1 | `(z - g^95)(z - g^735)(is_merkle' - is_merkle)` | `0..94, 96..734, 736..1023` | 1,025 | 1 | **SOUND** (wrap-around `1023 -> 0` is `0 == 0`; uniquely pins all 1,024 rows) |
| 4a | Block 0 `domainTag` pin | 8 | `L_0 * (state[8+i] - tag[i])` | `0` | 2,046 | 1,022 | **SOUND** (all 8 lanes pinned to `domainTagExt6(chainId, poolAddress)`) |
| 4b | Block 0 `nullifier` capture | 8 | `L_0 * (aux[i] - state[i])` | `0` | 2,046 | 1,022 | **SOUND** (copies private `nullifier` into `aux[0..7]`) |
| 4c | Block 0 Davies-Meyer output | 8 | `L_29 * (state[i] + aux[i] + tag[i] - nullifierHash[i])` | `29` | 2,046 | 1,022 | **SOUND** (full 8-lane feed-forward to public `nullifierHash`) |
| 5 | Non-Merkle `aux` carry | 8 | `active * (1 - is_merkle) * (z - g^63)(z - g^95)(aux'[i] - aux[i])` | `0..62, 64..94` | 3,071 | 2,047 | **SOUND** (unbroken chain `row 0 -> row 63`; prevents mismatched nullifier!) |
| 6a | Block 1 `IV_COMMIT` pin | 8 | `L_32 * (state[8+i] - IV_COMMIT[i])` | `32` | 2,046 | 1,022 | **SOUND** (all 8 capacity lanes strictly pinned; zero free lanes) |
| 6b | Block 1 capacity carry | 8 | `(L_61 + L_62) * (state'[8+i] - state[8+i])` | `61, 62` | 2,046 | 1,022 | **SOUND** (carries `s1[8..15]` from step 29 to step 31) |
| 6c | Row 63 sponge rate absorb | 8 | `L_63 * (state'[i] - (state[i] + aux[i]))` | `63 -> 64` | 2,046 | 1,022 | **SOUND** (absorbs exact `nullifier` from Block 0 into Block 2 rate) |
| 6d | Row 63 sponge cap handoff | 8 | `L_63 * (state'[8+i] - state[8+i])` | `63 -> 64` | 2,046 | 1,022 | **SOUND** (preserves full 248-bit sponge capacity into Block 2) |
| 7a | Merkle `L + R` aux capture | 8 | `is_merkle * P_0 * (aux[i] - (state[i] + state[8+i]))` | Step 0 of Blocks `3..22` | 3,038 | 2,014 | **SOUND** (captures exact `L + R` at every Merkle level `0..19`) |
| 7b | Merkle `aux` carry | 8 | `is_merkle * (1 - P_29 - P_30 - P_31) * (aux'[i] - aux[i])` | Steps `0..28` of Blocks `3..22` | 3,038 | 2,014 | **SOUND** (unbroken carry to Step 29 on all 20 Merkle levels) |
| 8 | Poseidon2 initial MDS | 16 | `active * P_0 * (state'[j] - M_E(state)[j])` | Step 0 of Blocks `0..22` | 3,038 | 2,014 | **SOUND** (matches `Poseidon2KoalaBear16` & Plonky3 bit-for-bit) |
| 9 | Poseidon2 external rounds | 16 | `active * sum_{s in {1..4,25..28}} P_s * (state'[j] - M_E((state + rc_ext)^3)[j])` | Steps `1..4, 25..28` | **5,084** | **4,060** | **SOUND** (max degree; all 128 external RCs verified) |
| 10 | Poseidon2 internal rounds | 16 | `active * sum_{s=5..24} P_s * (state'[j] - M_I((state_0 + rc_int)^3, state_{1..15})[j])` | Steps `5..24` | **5,084** | **4,060** | **SOUND** (all 20 internal RCs & 16 diagonal entries verified) |
| 11a | Non-Merkle Step 29 carry | 8 | `active * (1 - is_merkle) * P_29 * (state'[i] - state[i])` | `29, 61, 93` | 4,061 | 3,037 | **SOUND** |
| 11b | Merkle Step 29 feed-forward | 8 | `is_merkle * P_29 * (state'[i] - (state[i] + aux[i]))` | Step 29 of Blocks `3..22` | 3,038 | 2,014 | **SOUND** (enforces `P(L \|\| R)[i] + L[i] + R[i]` on all 8 lanes) |
| 11c | Step 30 digest carry | 8 | `active * P_30 * (state'[i] - state[i])` | Step 30 of Blocks `0..22` | 3,038 | 2,014 | **SOUND** |
| 12a | Merkle chain left child | 8 | `active * P_31 * (z-g^31)(z-g^63)(z-g^735) * (1 - b) * (state'[i] - state[i])` | `95, 127, ..., 703` | 4,064 | 3,040 | **SOUND** (places child in `L` when `path_bit == 0`) |
| 12b | Merkle chain right child | 8 | `active * P_31 * (z-g^31)(z-g^63)(z-g^735) * b * (state'[8+i] - state[i])` | `95, 127, ..., 703` | 4,064 | 3,040 | **SOUND** (places child in `R` when `path_bit == 1`) |
| 13 | Final root pin | 8 | `L_734 * (state[i] - root[i])` | `734` (Block 22 Step 30) | 2,046 | 1,022 | **SOUND** (all 8 lanes pinned to public `root`) |
| **TOTAL** | **All AIR Constraints** | **186** | **Horner $\alpha$-folded polynomial $C(z) = Z_H(z) \sum_{k=0}^4 z^{896k} Q_k(z)$** | **All 1,024 rows** | **Max 5,084** | **Max 4,060 $\le$ 4,607** | **100% SOUND (547-degree quotient headroom)** |

### 3.3 Selector & 41-Denominator Batch-Inverse Pole Analysis
- `Poseidon2Air._computeBasis(z)` computes 41 denominators for Montgomery batch inversion:
  - `denoms[0..31]`: $z^{32} - \omega_{32}^s$ for $s \in \{0..31\}$ (where $\omega_{32} = g^{32}$ has exact multiplicative order 32).
  - `denoms[32..40]`: $z - g^k$ for $k \in \{0, 29, 32, 61, 62, 63, 96, 734, 736\}$.
- **Pole Proof:** Because $2^{10} \mid (p - 1)$, $X^{1024} - 1$ splits completely over $\mathbb{F}_p$ into 1,024 distinct linear factors $\prod_{r=0}^{1023} (X - g^r)$. In any extension field $\mathbb{F}_{p^6} / \mathbb{F}_p$, a degree-1,024 polynomial has at most 1,024 roots, so ALL roots of $X^{1024} - 1$ in $\mathbb{F}_{p^6}$ lie strictly in $H \subset \mathbb{F}_p$. Every one of the 41 denominators divides $z^{1024} - 1$ (since $(z^{32} - \omega_{32}^s) \mid ((z^{32})^{32} - 1) = z^{1024} - 1$). Therefore, `StarkVerifier`'s OOD check `_isInTraceDomain(z)` ($z^{1024} \neq 1$) is a **necessary and sufficient** condition guaranteeing all 41 denominators and their prefix product `prefix[40]` are non-zero in $\mathbb{F}_{p^6}$.
- **Cross-Implementation Parity:** All 14 generator powers/inverses (`G_TRACE`, `OMEGA_32`, `G_29..G_1023`, `INV_32`, `INV_1024`), `IV_COMMIT_PACKED`, `ZERO_VALUE`, all 32 precomputed `zeros(0..31)` in `IncrementalMerkleTree.sol`, all 148 Poseidon2 round constants (`64 init + 20 int + 64 final`), and all 16 internal diagonal entries `V` were verified **bit-for-bit identical** across `Poseidon2Air.sol`, `Poseidon2KoalaBear16.sol`, `IncrementalMerkleTree.sol`, and `prover-zk/src/poseidon2.rs`.

### 3.4 Exhaustive 27,648-Cell Trace Sensitivity Map
Perturbing every cell $(r, c) \in \{0..1023\} \times \{0..26\}$ by $+2 \bmod p$ verified:
- **Active rows (`0..735`, `19,872` cells):** `19,200` strictly constrained cells + `672` intentionally unconstrained cells:
  - `352` unused capacity lanes (`cols 8..15`, steps `30..31`, all 22 blocks other than Block 1; randomized with CSPRNG in `air.rs`).
  - `320` unused Merkle aux lanes (`cols 16..23`, steps `30..31`, Blocks `3..22`; randomized with CSPRNG in `air.rs`).
  - **`0` unexpected unconstrained active cells.**
- **Blinding rows (`736..1023`, `7,776` cells):** `576` constrained control cells (`active = 0`, `is_merkle = 0`) + `7,200` free ZK blinding cells (`288 × 25`).

---

## 4. Audit of All 37 `memory-safe` Yul Assembly Blocks & Non-Canonical `< p` Calldata Fuzzing

### 4.1 Complete 37-Block Yul Assembly Audit Table

Every single `assembly ("memory-safe")` block in ZeroCurve v0.2 (`contracts/src/`) was audited for memory-safety compliance (no writes to `0x60` zero slot, no writes past allocated bounds, no scratch-space corruption, canonical `< p` preconditions, and zero overflow/underflow):

| File | Count | Line Numbers | Memory Access Pattern | Safety Verdict |
|---|---|---|---|---|
| `KoalaBear.sol` | 1 | `L60` (`pow`) | Stack-only (`mulmod`, `shr`, `mod`). Zero memory access. | **SAFE** |
| `KoalaBearExt6.sol` | 5 | `L105` (`add`), `L126` (`sub`), `L155` (`mulBase`), `L251` (`frob`), `L276` (`frob3`) | Stack-only carry-free 6×32-bit SIMD over low 192 bits. Max lane sum $2p-2 = \text{0xfe000000} < 2^{32}$ (zero cross-lane carry); `sub` adds `PACKED_MODULUS` giving $[1, 2p-1]$ (zero cross-lane borrow); `frob`/`frob3` use `twoM` and `M` with zero underflow for canonical inputs. | **SAFE** |
| `Poseidon2KoalaBear16.sol` | 8 | `L64`, `L81`, `L89`, `L110`, `L145`, `L164`, `L221`, `L249` | Strictly bounded reads/writes within Solidity-allocated `uint32[16]` (512 B) / `uint32[8]` (256 B) arrays. `compressBytes32` validates all 16 lanes `< p` before `_permuteInPlace`; unreduced MDS outputs $< 35p < 2^{37}$, S-box cube $< 2^{111} \ll 2^{256}$. | **SAFE** |
| `KeccakTranscript.sol` | 12 | `L69`, `L89`, `L109`, `L128`, `L146`, `L249`, `L258`, `L265`, `L291`, `L309`, `L331`, `L349` | Every `mstore` write is preceded by `_ensureCapacity` reserving the full 32-byte word (`oldLen + 32`: `+12` for `address`, `+28` for `base`, `+8` for `Ext6`). `_ensureCapacity` (`L331`) allocates at `mload(0x40)` and updates `0x40` to a 32-byte-aligned end before `mcopy`. | **SAFE** |
| `KeccakMerkleVerifier.sol` | 3 | `L33` (`hashLeafBase`), `L70` (`hashLeafExt6`), `L105` (`compressNode`) | Temporary unallocated scratch at `ptr := mload(0x40)` hashed immediately via `keccak256` with zero interleaved allocations. Error revert in `L48-L50` writes `0x00..0x24` (within `0x00..0x3f` scratch space) and immediately reverts (`0xaf036cfb`). | **SAFE** |
| `StarkVerifier.sol` | 6 | `L454` (`_computeDeepFromCalldata`), `L519` (`_hashCalldataLimbsLeaf`), `L550` (`_verifyMerklePathCalldata`), `L576`, `L582`, `L598` | `L454` read-only stack accumulation (max acc $\le 27(2^{31})^2 < 2^{67}$). `L519`/`L550` use temporary unallocated scratch at `mload(0x40)` with zero interleaved allocations. `L519` validates every 4-byte limb `< 0x7f000001` before any `_readExt6Unchecked` or DEEP accumulation reads it. `L598` masks exclusively the top 192 bits of `calldataload` (top 64 bits of packed `Ext6` always `0`). | **SAFE** |
| `StarkPool.sol` | 2 | `L196` (`_safeTransferEth`), `L206` (`_tryTransferEthBounded`) | `call(gas()/gasLimit, to, amount, 0, 0, 0, 0)`: zero memory reads, zero returndata copy (immune to returndata bombs). | **SAFE** |
| **TOTAL** | **37** | **All 37 blocks audited** | **Zero heap corruption, zero `0x60` clobber, zero unvalidated limb bypasses** | **37/37 SAFE** |

### 4.2 Complete Non-Canonical `< p` Calldata Coverage Proof
Every single field-element byte in `StarkVerifier.verifyProof` (`124,124 B` proof + `PublicInputs`) is validated `< 0x7f000001` **before** reaching `KoalaBearExt6` arithmetic or `Poseidon2Air`:
- `publicInputs.root` & `nullifierHash`: validated in `_absorbPublicInputs()` via `Poseidon2Air.unpackCanonicalDigestToExt6` (`NonCanonicalDigest`).
- Header `traceOodCurr` (162 limbs), `traceOodNext` (162 limbs), `qOod` (36 limbs), `finalPoly` (48 limbs): validated via `_readExt6` -> `KoalaBearExt6.validate` (`PackedExt6OutOfRange`).
- Header `powWitness` (1 limb): validated via `tr.checkWitness` -> `KeccakTranscript.observeBase` (`BaseElementOutOfRange`).
- All 33 query openings (`54` trace limbs + `72` quotient/mask limbs + `6 × 12 = 72` FRI round limbs = `198` limbs/query = `6,534` query limbs): validated in `_hashCalldataLimbsLeaf` (`FieldElementOutOfRange`, selector `0xaf036cfb`) **prior** to `_computeDeepFromCalldata` and `_readExt6Unchecked`.

---

## 5. FRI / DEEP-ALI / Merkle / `StarkPool` v0.2 Honeypot Soundness Verification

1. **Pole-Free Degree-Tightened DEEP-ALI `(1 + lambdaDeg * X) * D(X)` (`R2-03`):**
   - `StarkVerifier.sol#L224-L227` samples non-zero $\lambda_{\text{deg}} \in \mathbb{F}_{p^6}^*$ **after** observing `traceRoot`, `quotientRoot`, and all OOD evaluations, and multiplies `rawDeep` by `(1 + lambdaDeg * x)` (`L508-L509`).
   - Verified empirically via Python NTT interpolation: a cheating Laurent oracle $T(X) = a/X + \tilde{T}(X)$ that slipped past v0.1's `X * D(X)` (interpolated degree `1023 < 1024`) blows up to full LDE degree `|D| - 1` under v0.2's `(1 + lambdaDeg * X) * D(X)`, and an off-by-1 degree-`1024` oracle interpolates to degree `1024 >= 1024` — both rejected by FRI.
2. **FRI Folding & Query Index Bit-Ordering:**
   - `FriWhirCore.friFoldPair` computes $f_{\text{even}}(x^2) + \beta \cdot f_{\text{odd}}(x^2) = \frac{y_0 + y_1}{2} + \beta \cdot \frac{y_0 - y_1}{2x}$.
   - Domain progression $x_j = \text{shift}_r \cdot \omega_r^j$ with $\omega_r^2 = \omega_{r+1}$, $\text{shift}_{r+1} = \text{shift}_r^2$, paired coset leaves `(j, j + halfSize)` (`x` and `-x`), `cosetIdx = idx % halfSize`, and `openedVal = (idx < halfSize) ? y0 : y1` match `prover-zk/src/prover.rs` identically.
3. **RFC-6962 `0x00` / `0x01` Domain Separation:**
   - All leaves hash `keccak256(0x00 || bigEndianLimbs)` (`_hashCalldataLimbsLeaf`); all internal Merkle nodes hash `keccak256(0x01 || left || right)` (`_verifyMerklePathCalldata`). Second-preimage/leaf-node confusion is impossible.
4. **Full Fiat-Shamir Transcript Binding (`R2-04`):**
   - Transcript absorbs `DOMAIN_SEPARATOR` -> all 8 immutable verifier config parameters (`LOG_TRACE_LEN`, `LOG_BLOWUP`, `FRI_NUM_ROUNDS`, `FRI_NUM_QUERIES`, `FRI_POW_BITS`, `EFFECTIVE_DIGEST_BYTES`, `DOMAIN_SHIFT`, `EXT_DEGREE`) -> all 7 fixed-width `PublicInputs` (`root`, `nullifierHash`, `recipient`, `relayer`, `fee`, `chainId`, `poolAddress`).
5. **`StarkPool` v0.2 1-ETH Honeypot Attack Vectors:**
   - **Front-running deposit:** Front-running with the same commitment locks the attacker's own 1 ETH under the victim's secret; cannot steal creator funds.
   - **`ZERO_VALUE` / empty-leaf withdrawal:** `deposit()` rejects `bytes32(0)` and `ZERO_VALUE`. Withdrawing an empty tree slot requires finding `(secret, nullifier)` such that the 2-permutation Poseidon2 sponge `commit_note(secret, nullifier) == ZERO_VALUE`; best attack is $O(2^{124})$ meet-in-the-middle on the 248-bit sponge capacity.
   - **Duplicate commitment:** Rejected by `commitments[commitment]`.
   - **Forced ETH (`selfdestruct` / coinbase):** `StarkPool` never reads `address(this).balance`; forced ETH cannot unlock extra withdrawals.
   - **Direct ETH:** `receive()` reverts with `DirectEthNotAccepted()`.
   - **Pull-payment & gas-griefing (`claimPendingWithdrawal`):** `relayer` is paid first; `recipient` receives a `100,000`-gas-bounded zero-returndata call (`_tryTransferEthBounded`), falling back cleanly to `pendingWithdrawals[recipient] += recipientAmount` on revert or OOG; `claimPendingWithdrawal()` enforces both `nonReentrant` and CEI (`pendingWithdrawals[msg.sender] = 0` before ETH transfer).
   - **Cross-chain / cross-pool replay:** Bound twice (Fiat-Shamir transcript AND in-circuit `domainTagExt6(chainId, poolAddress)`).
   - **EIP-170 Bytecode Sizes (solc 0.8.28 `--via-ir`):** `StarkVerifier` = `21,802 B` (`2,774 B` margin), `StarkPool` = `12,275 B` (`12,301 B` margin).

---

## 6. Automated Verification & Fuzzer Execution Logs

### 6.1 Ext6 Algebra, Round Constants, 41 Denominators & Soundness Check (`/tmp/redteam_a_air_check.py`)
```text
=== 1. KoalaBearExt6 F_p[X]/(X^6 - X^3 + 1) Cryptographic Algebra Check ===
  [PASS] Phi_18(X) irreducible over F_p (ord_18(p)=6); frob, frob3, mul, inv verified on 54 edge+random Ext6 elements (incl. all P-1).

=== 2. Generator Powers, Inverses, IV_COMMIT, ZERO_VALUE, 148 RCs, Diag V (v0.2) ===
  [PASS] All 14 trace powers, 148 round constants, IV_COMMIT, ZERO_VALUE, and 16 diag entries match v0.2 bit-for-bit.

=== 3. Exact 41-Denominator Pole Verification over F_{p^6} ===
  [PASS] Verified: z not in H (z^1024 != 1) guarantees all 41 batch-inverse denominators are non-zero in F_{p^6}.

=== 4. ZeroCurve v0.2 Soundness Margin Check (5/7/33/20 over F_{p^6}) ===
  [c=175] BCIKS20 proven = 101.8651 bits, Conjectured = 173.5530 bits, Johnson query+PoW = 102.50 bits
  [c=185] BCIKS20 proven = 101.8651 bits, Conjectured = 173.5503 bits, Johnson query+PoW = 102.50 bits
```

### 6.2 Mutated-Witness Forgery Fuzzer & 27,648-Cell Coverage Map (`/tmp/redteam_a_witness_fuzz.py`)
```text
[PASS] Honest Depth-20 withdrawal trace: 0 / (1024 x 186) constraint violations.
[PASS] Mutated-Witness Forgery Fuzzer: 988/988 (100.0%) forgeries REJECTED!

=== Exhaustive 1,024 x 27 = 27,648 Cell Constraint Coverage Map ===
  Active rows (0..735):      19200 constrained cells, 672 unconstrained cells
  Blinding rows (736..1023): 576 constrained cells (active & is_merkle = 576), 7200 free ZK blinding cells (7200)
    - unused_capacity_steps_30_31_non_block1: 352
    - unused_merkle_aux_steps_30_31: 320
    - unused_block2_aux_row_64_to_95: 0
    - UNEXPECTED unconstrained active cells: 0
[PASS] ZERO unexpected unconstrained cells across ALL 27,648 trace cells!
```
*988 tested forgery vectors covered: wrong `secret` (8 lanes), wrong `nullifier` (8 lanes), mismatched `nullifier` between Block 0 and Block 2 spliced at every row `0..64` (65 attacks), non-boolean `path_bit` $\in \{2, 3, p-1, 12345\}$ and flipped `path_bit` at every Merkle level `0..19` (100 attacks), wrong sibling at every level `0..19` (20 attacks), corrupted Poseidon2 state at every round `0..28` across all 23 blocks (667 attacks), corrupted `IV_COMMIT` with honestly recomputed Block 1 (8 attacks), corrupted `domainTag` (8 attacks), corrupted sponge capacity carry rows `61..64` (32 attacks), omitted/zeroed Merkle Davies-Meyer feed-forward at every level `0..19` (40 attacks), disabled/non-boolean `active`/`is_merkle` control schedules (14 attacks), and mutated `root`/`nullifierHash`/`chainId`/`poolAddress` (18 attacks).*

### 6.3 DEEP-ALI Laurent `1/X` Pole & Degree-Slack Attack Check (`/tmp/redteam_a_ood_ext6_check.py`)
```text
Laurent 1/X pole attack on T(X) = a/X + tilde_T(X) (N=1024, |D|=2048):
  v0.1 `X * D(X)`                 interpolated degree = 1023  (< 1024 -> PASSES FRI! R2-03 confirmed in v0.1)
  v0.2 `(1 + lambdaDeg * X)*D(X)` interpolated degree = 2047  (== |D|-1 -> REJECTED BY FRI! R2-03 CLOSED!)

Off-by-1 degree slack attack T(X) of deg N=1024:
  v0.2 `(1 + lambdaDeg * X)*D(X)` interpolated degree = 1024  (>= 1024 -> REJECTED BY FRI!)
[PASS] ZeroCurve v0.2 DEEP-ALI strictly enforces deg(T_j), deg(Q_k), deg(M) <= 1023 with ZERO 1/X pole!
```

### 6.4 Foundry 14,736-Injection Non-Canonical Calldata Fuzzer, Yul Canary & StarkPool v0.2 Suite
Executed on the real `124,124 B` Rust-generated v0.2 proof (`test-vectors/e2e_withdraw.json`, `solc 0.8.28`, `via_ir = true`, `evm_version = "cancun"`):
```text
Ran 8 tests for test/RedteamV02Fuzz.t.sol:RedteamV02FuzzTest
[PASS] testKoalaBearExt6EdgeCases() (gas: 28067)
[PASS] testNonCanonicalHeaderAllLimbs() (gas: 661951628)
[PASS] testNonCanonicalPublicDigests() (gas: 303358548)
[PASS] testNonCanonicalQueries_0_to_10() (gas: 13911151484)
[PASS] testNonCanonicalQueries_11_to_21() (gas: 23997926262)
[PASS] testNonCanonicalQueries_22_to_32() (gas: 34067549686)
[PASS] testStarkPoolV02HoneypotAndPullPayment() (gas: 50276991)
[PASS] testYulMemorySafetyCanaries() (gas: 17748791)
Suite result: ok. 8 passed; 0 failed; 0 skipped; finished in 197.09s (416.11s CPU time)
```
- **Header non-canonical injections:** `1,636 / 1,636` (409 limbs × `{0x7f000001, 0x7f000002, 0x80000000, 0xffffffff}`) reverted with exact selectors (`PackedExt6OutOfRange` / `BaseElementOutOfRange`).
- **Query non-canonical injections (all 33 queries, all 6,534 limbs):** `13,068 / 13,068` (`{0x7f000001, 0xffffffff}`) reverted with exact selector `FieldElementOutOfRange(uint256)` (`0xaf036cfb`).
- **Public digest non-canonical injections:** `32 / 32` (`root` & `nullifierHash`, all 8 lanes) reverted with `NonCanonicalDigest(bytes32)`.
- **Total non-canonical injections rejected:** **`14,736 / 14,736 (100.00%)`**.
- **Yul memory-safety canaries:** Zero corruption of pre/post heap arrays and zero-slot `0x60 == 0`.
- **StarkPool v0.2 honeypot & pull-payment tests:** All deposit guards, forced-ETH invariance, public-input malleability checks, cross-chain replay rejection, double-spend rejection, reverting/OOG recipient fallback (`< 300k` total gas bounded by `RECIPIENT_TRANSFER_GAS_LIMIT = 100_000`), and `claimPendingWithdrawal()` reentrancy protection passed.
