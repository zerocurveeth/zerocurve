# ZeroCurve v0.2: Pre-Honeypot Hostile Red-Team Report (Red-Teamer B)

| | |
|---|---|
| **Target** | `contracts/src/verifier/StarkVerifier.sol` + `contracts/src/pool/StarkPool.sol` and every library they link (`Poseidon2Air`, `KoalaBear`, `KoalaBearExt6`, `KeccakTranscript`, `FriWhirCore`, `Poseidon2KoalaBear16`, `IncrementalMerkleTree`) |
| **Commit** | **`759b91c`** (ZeroCurve v0.2). No source file was modified; this report is the only file written |
| **Compiler** | solc `0.8.28`, `via_ir = true`, optimizer 200 runs, EVM `cancun` (pinned in `contracts/foundry.toml`) |
| **Deployed profile analysed** | `Deploy.s.sol` defaults: `LOG_TRACE_LEN=10`, `LOG_BLOWUP=5` (`\|D_0\| = 2^15`), `FRI_NUM_ROUNDS=7` (final poly length 8), `FRI_NUM_QUERIES=33`, `FRI_POW_BITS=20`, `EXT_DEGREE=6`, 32-byte Keccak digests, domain shift `3`, 1 ETH, depth 20 → `EXPECTED_PROOF_LEN = 124,124 B` |
| **Scenario** | Attacker knows only public chain data (roots, commitments, nullifier hashes, past Sepolia or mainnet proofs) and wants the 1 ETH honeypot deposit |
| **Method** | Manual review of every changed line since v0.1; an independent Python algebraic model of the AIR over F_{p^6} (`/tmp/redteam_b_air_audit_v02.py`, **134/134 checks**); a Python-to-Solidity OOD differential test; a 26-test scratch Foundry PoC suite against the real 124,124-byte Rust proof (`/tmp/redteam_b_foundry_v02/test/RedTeamBV02.t.sol`); a review of the `forge inspect … irOptimized` Yul; the repository's own suite (**93/93 pass**) |

---

## 1. Verdict

> **GO, with conditions, for the 1 ETH mainnet soundness honeypot (v0.2, `759b91c`).**
>
> I could not forge a withdrawal, double-spend or alias a nullifier, replay a proof across chains or configurations, take funds through the new pull-payment path, or exploit the F_{p^6} arithmetic. I found **no Critical, High or Medium code issues**. What remains is 2 Low items (one operational) and 9 Info items. None of them lets anyone take funds.
>
> v0.2 also closes three items from my v0.1 report:
> - **L-01** (proven soundness margin): the stated proven BCIKS20 bound rises from ≈69.5 to **≈101.87 bit** with F_{p^6}.
> - **I-03** (`sampleExt6` evaluation order): now sequential statements, confirmed in the Yul.
> - **I-06** (stale NatSpec defaults): fixed.
>
> **Conditions (operational, not code bugs):**
> 1. Generate the bait note fresh and offline (`prover-zk note --chain-id 1 --pool-address <pool>`). **Never** reuse a note from Sepolia, `test-vectors/*`, seeded unit tests or script logs (L-02).
> 2. After deployment, check on-chain that `StarkPool.VERIFIER()` is your new verifier and that its immutables are exactly `LOG_BLOWUP=5, FRI_NUM_ROUNDS=7, FRI_NUM_QUERIES=33, FRI_POW_BITS=20, DOMAIN_SHIFT=3, EXPECTED_PROOF_LEN=124124`. Also check `DENOMINATION=1 ether` and `LEVELS=20`. Leave `EXISTING_VERIFIER` unset (L-01).
> 3. Deploy from the pinned toolchain (solc 0.8.28 with via-IR) so the bytecode matches what was tested.

### Findings summary

| ID | Severity | Title | Exploitable for funds? |
|----|----------|-------|------------------------|
| L-01 | Low | The constructor's Johnson floor (`q·logBlowup + 2·pow ≥ 200`) still admits much weaker profiles (e.g. blowup 14 / 11 queries / pow 28); `EXISTING_VERIFIER` override is a footgun | Only through operator misconfiguration |
| L-02 | Low (operational, **High impact if violated**) | Bait note hygiene: seeded, test-vector and Sepolia notes are public or semi-public | Only if a non-fresh note is deposited |
| I-01 | Info | `KoalaBearExt6.add`/`sub`/`mul` are only correct on canonical inputs (carry/borrow/unchecked underflow); every reachable input was proven canonical | No |
| I-02 | Info | Pull-payment: contract recipients that cannot call `claimPendingWithdrawal()` strand their credit; a relayer can force the credit path for contract recipients through gas choice (not for EOAs) | No (funds stay owed to the recipient) |
| I-03 | Info | Withdrawal tx gas ≈ 13.2 M, about 79 % of the EIP-7825 per-tx cap (16,777,216); headroom ≈ 3.6 M | No (liveness margin) |
| I-04 | Info | Quotient capacity slack: 4·896+1023 = 4607 vs. 4060 needed | No |
| I-05 | Info | The commitment sponge's preimage security is capacity/2 ≈ 124 bit (invertible permutation, meet-in-the-middle), not 248 bit | No |
| I-06 | Info | Mixed version strings: `DOMAIN_SEPARATOR = "…EXT6_V0_2"` but nullifier tag, IV and zero-leaf strings are still `…V0.1` | No |
| I-07 | Info | `KeccakMerkleVerifier.hashLeafExt6` writes 8 bytes past its hashed region; the library is not linked into any deployed contract | No |
| I-08 | Info | The via-IR stack-to-memory mover is active (`memoryguard(0x0360)`) and spills constants (`160`, `864`, `1312`) to fixed slots. All 37 assembly blocks were verified memory-safe | No |
| I-09 | Info | The empty-tree root `zeros(20)` is permanently known (theoretical preimage target only); the fork/chain-split nullifier namespace is shared | No |

---

## 2. What Changed Since v0.1, and How Each Change Was Attacked

| v0.2 change | Attack performed | Result |
|---|---|---|
| **F_{p^6} = F_p[X]/(X^6 − X^3 + 1)** (`KoalaBearExt6`, 192-bit packing in the low bits) | Irreducibility proof; checked the `mul`, `frob`, `frob3` and `inv` closed forms against independent field operations; underflow and overflow bounds; boundary-value differential test in Foundry; non-canonical lane injection | Correct (§3.4) |
| **`(1 + λ·X)·D(X)` DEEP degree correction** (R2-03) | Algebraic soundness argument (correlated agreement); numerical check that an honest degree-(N−1) column gives degree N−1 and a degree-N slack column gives degree N (rejected); pole analysis | Sound (§3.2) |
| **8-constant config binding** (R2-04) | Same-length cross-config verifiers (PoW 19 and 21, shift 5) fed the real proof | All reject (PoC `test_06`) |
| **OPUS-07 Johnson constructor floor** | Exact boundary (`32·5+40 = 200` accepted, `31·5+40 = 195` rejected) and other invalid configs; weakest admitted profile found | As specified; see L-01 |
| **Pull-payment `StarkPool`** (`RECIPIENT_TRANSFER_GAS_LIMIT = 100,000`, `pendingWithdrawals`, `claimPendingWithdrawal`) | Reverting, gas-burning and re-entrant recipients; refusing relayer; claim by a third party; double claim; claim while still reverting | Credited exactly once; no theft (§3.5) |
| **100-root history** | Root kept for exactly 100 roots, evicted on the 101st | Correct (PoC `test_45`) |
| **Ext6 wire format** (24-byte big-endian limbs; quotient leaf 288 B; FRI leaf 48 B) | Calldata offsets in source and in Yul; canonical-limb checks on every lane; exhaustive bit flips | Correct (§4, §5) |

---

## 3. Attack Log

### 3.1 Vector 1: forging a witness against `Poseidon2Air.sol` (186 constraints, Ext6)

A token-normalised diff of `Poseidon2Air.sol` between v0.1 and v0.2 shows the change is **purely mechanical**:
- `uint256` → `Ext6`.
- `x << 224` → `Ext6.wrap(x)`, which places a base element in lane 0, the low 32 bits.
- `_cubeExt4` → `KoalaBearExt6.cube`.

The constraint set, selectors, fold order, round constants, diagonal and all `G_k` values are unchanged. The full independent analysis was therefore re-run, and the OOD differential test was re-targeted to the Ext6 packing.

| Check (`/tmp/redteam_b_air_audit_v02.py`) | Result |
|---|---|
| Round constants (`Poseidon2Air.sol` vs `Poseidon2KoalaBear16.sol`), internal diagonal `M_I` vs Plonky3, `MDSMat4` + outer circulant, schedule init → 4 external → 20 internal → 4 external, S-box `x^3` | identical |
| `G_TRACE`, 14 `G_k`, `OMEGA_32`, `INV_32`, `INV_1024`, two-adic table; `IV_COMMIT_PACKED` and `ZERO_VALUE` equal the masked Keccak of their documented strings | correct |
| Independent Poseidon2 reproduces all 31 on-chain `zeros(i)` and the e2e roots | correct |
| Honest trace satisfies all 186 constraints on all 1024 rows (including wrap-around `1023 → 0` and random blinding) | correct |
| **22/22 forgery mutations caught**: nullifier decoupling (×3, including a consistent double-spend with a fresh valid `nullifierHash`), non-boolean `path_bit` (2 and 1/2), lane swap, skipped or forged level, dropped Davies–Meyer feed-forward, forged L+R aux, `active`/`is_merkle` schedule tampering, round-cell perturbation, capacity/IV/tag tampering, wrong root/nullifierHash, wrap-around and blinding-row abuse | all caught |
| Positive controls (blinding rows, lanes 8..15 at steps 30–31, aux rows 64..95 really are free) | accepted |
| **Determinism closure**: starting only from (nullifier, secret, 20 path bits, 20 siblings), 18,804 cells are uniquely forced; **all 24 cells feeding the `nullifierHash` (row 29) and `root` (row 734) boundaries are determined**; the only undetermined active state cells are the 352 expected don't-cares | proven |
| Exact numerator degrees (size-8192 coset): max **5084** (`extRound`, `intRound`) → quotient degree **4060 ≤ 4607** = 5-chunk capacity | within bound |
| 41 batch-inverted denominators: poles only for `z ∈ H` (exhaustive over H), and `z ∈ H` is rejected first; `KoalaBearExt6.inv` reverts on 0 | no reachable pole |
| **OOD differential**: the real `Poseidon2Air.evaluateConstraintsAtOod` (Ext6) returns bit-identical `(constraintEval, quotientCheck)` to the Python port at 6 random F_{p^6} points (PoC `test_20`) | identical |

**Consequence (unchanged from v0.1).** Any trace that satisfies the AIR proves `nullifierHash = P(nul‖tag)[0..8] + nul + tag` and `root = MerklePath_20(P(P(secret‖IV)[0..8] + nul ‖ P(secret‖IV)[8..16])[0..8], bits, siblings)`, with boolean bits and **the same `nul`** in both places. Taking the funds therefore needs a Poseidon2 preimage or collision: at least about 2^124 work.

### 3.2 `(1 + λ·X)·D(X)`: pole-free degree correction (R2-03)

- **Ordering.** λ is sampled *after* every trace, quotient and OOD message and after γ, and before β₀. It is resampled until non-zero (`while (λ == 0)`), which cannot loop forever.
- **Soundness argument.** FRI accepts only if `D + λ·(X·D)` is close to RS[N] on the queried domain. λ is a fresh challenge applied to the fixed pair `(D, X·D)`. By correlated agreement (the same proximity-gap theorem used for FRI batching), acceptance with non-negligible probability over λ implies that `D` and `X·D` are close to `A` and `B` with `deg A, deg B < N` **on a common set** `S` with `|S| > N`. Since `B = X·A` on `S`, `B = X·A` identically, so `deg A ≤ N−2`. That is exactly the intended `deg T_j, Q_k, M ≤ N−1`.
- **The 1/X pole is gone.** Unlike `X·D`, there is no rational `c/X` explanation. The only formal pole is `X = −1/λ`. That point lies in `F_p` with probability ≈ p^−5 and would only zero one evaluation.
- **Numerical check (script §11).** For a random column of degree N−1, `(1+λx)·D` has degree **1023 (< N, accepted)**. For a degree-N slack column it has degree **1024 (≥ N, rejected by FRI)**.
- The DEEP batching powers are unchanged and all 60 exponents are distinct (`γ^{2j}`, `γ^{2j+1}`, `γ^{54+k}`).

### 3.3 FRI, Merkle, transcript and OOD

| Surface | Result |
|---|---|
| OOD exclusion `z ∉ {0} ∪ H ∪ D_0 ∪ g^{-1}D_0` | All four checks present, in F_{p^6}. `z` never meets FRI layer cosets except through the excluded DEEP denominators. The shift `3` has no 2-power order |
| Fold (rounds 0..6) | `(y0+y1)/2 + β(y0−y1)/(2x)`; pair `(j, j+half)`; `x_r = 3^{2^r} ω_{15−r}^j`; `idx mod half`; Horner on 8 coefficients at `3^{2^7} ω_8^{idx}`. In the Yul, the `y0`/`y1` selection reads the value captured *before* the cursor advance, and the path starts at `+84` = 36 + 48 |
| Merkle | Leaf = `keccak(0x00‖limbs)` with **217 / 289 / 49** bytes (trace / quotient / FRI); node = `keccak(0x01‖L‖R)`. Every limb is checked `< p` before hashing. Depth comes from immutables |
| Transcript | Domain separator → **8 config constants (R2-04)** → 7 public inputs → trace root → α → quotient root → z → 60 Ext6 OOD values → γ → λ → β₀ → 6 FRI roots/β → 8 final coefficients → PoW (witness absorbed) → 33 indices. `sampleExt6` is sequential in source and Yul |
| Calldata bounds | `cursor` ends exactly at 124,124; every over-read past a 24-byte field lands only in discarded low bits (`_readExt6Unchecked` keeps the top 192 bits) |

### 3.4 `KoalaBearExt6` arithmetic

All of the following are verified in Python against independent arithmetic and in Foundry against an independent schoolbook-plus-reduction reference:
- `p ≡ 11 (mod 18)` and `ord_18(p) = 6`, so `Φ_18 = X^6 − X^3 + 1` is irreducible. Also verified directly: `X^{p^6} = X` and `X^{p^k} ≠ X` for k = 1, 2, 3.
- `mul` closed form: `r0 = c0−c6−c9`, `r1 = c1−c7−c10`, `r2 = c2−c8`, `r3 = c3+c6`, `r4 = c4+c7`, `r5 = c5+c8`. Its underflow guards `7p²/5p²/3p²` cover the worst case exactly (`5+2`, `4+1`, `3` products of `(p−1)²`), and nothing overflows 2^256.
- `frob(a) = a^p` (because `X^p = −X^2`) and `frob3(a) = a^{p^3}` (because `X^{p^3} = X^{-1}`).
- `inv` = `frob3`/norm-tower algorithm; the norm is computed as a constant-term projection.

Foundry PoC `test_30`: 800 random and boundary-value pairs (`0, 1, 2, (p−1)/2, p−2, p−1` per lane) for add, sub and mul against the reference, `frob` vs `a^p`, `frob3` vs `frob³`, `a·a⁻¹ = 1`. `inv(0)` reverts, a non-canonical `mulBase` scalar reverts, and fold at `x=0` reverts. All pass.

PoC `test_31` documents **I-01**: non-canonical lanes carry or borrow across lanes in add and sub, and break `mul`'s unchecked guards. Top-64-bit garbage in `sub`'s second operand is silently discarded. This is **unreachable** because:
- OOD and final-poly values go through `_readExt6` → `validate`.
- Quotient and FRI values go through `_readExt6Unchecked` *after* `_hashCalldataLimbsLeaf` checks every limb `< p`.
- Challenges come from `sampleBase` rejection sampling.
- Constants are `< p`.
- `tComb` reduces each lane `mod p`.
- Every arithmetic output is canonical with zero top bits.

### 3.5 Pull-payment `StarkPool` and mainnet honeypot vectors

| Attack (PoC) | Result |
|---|---|
| **Nullifier-alias double-spend** with `nullifierHash + (p<<224)` against a pool holding 2 ETH (`test_40`) | `NonCanonicalDigest`; the second ETH is untouched; a plain replay gives `NullifierAlreadySpent` |
| **Deposit front-run** with the victim's commitment (`test_41`) | The victim's deposit reverts cleanly; the attacker's ETH is withdrawable *only* by the note owner |
| **Reverting recipient** (`test_42`) | Withdrawal settles; `pendingWithdrawals[recipient] = 1 ETH − fee` exactly once; the relayer is paid; a third party claiming gets `NothingToClaim`; a claim while still reverting gives `RecipientTransferFailed` with the credit preserved; after the fix, exactly one claim succeeds and a second gets `NothingToClaim`; pool balance drops by exactly one note |
| **Gas-burning recipient** (infinite loop) (`test_43`) | The 100k-gas push fails, the amount is credited, the nullifier is spent, and nothing else moves |
| **Re-entrant recipient** (re-enters `withdraw` from `receive`) (`test_44`) | The `nonReentrant` lock reverts the inner call, the bounded push fails, a single credit is recorded, and the balance is exact |
| **Relayer refuses ETH** (`test_47`) | The whole withdrawal reverts atomically; the nullifier is **not** burned |
| **100-root history** (`test_45`) | Root valid through 100 roots, evicted by the 101st (`UnknownMerkleRoot`) |
| **Guards** (`test_46`) | Direct ETH, wrong value, `ZERO_VALUE`, non-canonical commitment, empty-tree root proof and empty claim are all rejected |
| **Front-running a withdrawal / Sepolia replay / cross-config replay** (`test_05`, `test_06`) | `recipient`, `relayer`, `fee`, `chainId`, `pool` and all 8 config constants are in the transcript; Sepolia chainId 11155111 and chainId 1 are rejected |

**Yul confirmation (§5).** `withdraw` sets the lock, `staticcall`s the verifier with a strict `bool` decode, stores the nullifier, calls the relayer with `gas()`, calls the recipient with `0x0186a0` (= 100,000) gas, credits with checked addition, emits, and unlocks. `claimPendingWithdrawal` sets the lock, zeroes the balance, calls the sender, and unlocks. CEI holds everywhere.

### 3.6 Foundry PoC suite (`/tmp/redteam_b_foundry_v02/test/RedTeamBV02.t.sol`): 26/26 pass

| PoC | What it shows |
|---|---|
| `test_00` | The real 124,124-byte proof verifies; layout equals `EXPECTED_PROOF_LEN` |
| `test_01` | Four more real vectors verify, including leaf 15 (non-trivial path bits) and a 100 ETH / 99.99 ETH fee vector |
| `test_02` | Trace, quotient and FRI limbs set to `p`, `p+1`, `2^32−1`, or the same-residue alias `v+p`, give `FieldElementOutOfRange` |
| `test_03` | Each of the 6 lanes of an OOD value, the mask lane and the last final-poly lane give `PackedExt6OutOfRange`; PoW ≥ p gives `BaseElementOutOfRange` |
| `test_04` | Length ±1, ±8, ±24, ±32 gives `InvalidProofLength` |
| `test_05` | Root and nullifier aliases are rejected; fee ±, chainId 1 / 11155111, pool, recipient and relayer mutations are rejected |
| `test_06` | **R2-04**: same-length verifiers (PoW 19, PoW 21, shift 5) reject the proof |
| `test_07` | **OPUS-07** floor boundaries; the weakest admitted profile `(14, 11, 28)` deploys (L-01) |
| `test_10`–`test_15` | **Exhaustive single-bit flip** of all 1,892 header bytes plus all 3,704 bytes of query 0 and of the last query: **0 / 9,300 accepted** |
| `test_20` | Python AIR port == Solidity Ext6 evaluator |
| `test_30`, `test_31` | Ext6 boundary differential; non-canonical behaviour documented (I-01) |
| `test_40`–`test_47` | Pool and honeypot attacks (§3.5) |
| `test_90` | Gas: `verifyProof` ≈ 9.12 M; `withdraw` execution ≈ 11.18 M; estimated tx ≈ **13.19 M** (EIP-7623 floor 4.97 M) < 16,777,216 (I-03) |

---

## 4. Checklist of All 37 `memory-safe` Assembly Blocks

**Live** means reachable from the deployed `StarkVerifier`/`StarkPool` bytecode: 26 are live and 11 are not linked. All 37 are marked `memory-safe`; none is unmarked.

| # | Location | Live | Writes | Bounds / bits | Arithmetic | Verdict |
|---|---|---|---|---|---|---|
| 1 | `KoalaBear.pow` | yes | – | – | `a := mod(a,p)`; `mulmod` | OK |
| 2 | `KoalaBearExt6.add` | yes | – | canonical inputs required (I-01) | lane sum `< 2p < 2^32`, no carry | OK |
| 3 | `KoalaBearExt6.sub` | yes | – | same | `a + P6 − b`, lanes in `(0, 2p)` | OK |
| 4 | `KoalaBearExt6.mulBase` | yes | – | scalar `< p` checked in Solidity | `mulmod` per lane | OK |
| 5 | `KoalaBearExt6.frob` | yes (`inv`) | – | 6 lanes masked | `2p − (a1+a4) > 0` | OK (formula proven) |
| 6 | `KoalaBearExt6.frob3` | yes (`inv`) | – | 6 lanes masked | `2p − (a2+a5)`, `2p − (a1+a4)` | OK (formula proven) |
| 7 | `Poseidon2KoalaBear16.permute` | no | owned `output` | – | `mod p` | OK |
| 8–9 | `compress` (load / feed-forward) | no | owned `state` / `digest` | – | `< 3p → mod p` | OK |
| 10 | `packDigest` | no | – | lanes masked; canonicality checked | – | OK |
| 11 | `isCanonicalDigest` | yes | – | 8 lanes `shr` + mask | – | OK |
| 12–13 | `compressBytes32` (unpack + check / feed-forward + pack) | yes | owned `state` | first bad lane reported | `< 3p → mod p` | OK |
| 14 | `_permuteInPlace` | yes | owned `state` | – | unreduced MDS `< 35p`; S-box `< 2^110`; internal round `< 2^63`; reduced at layer ends | OK |
| 15 | `KeccakTranscript.observeBytes32` | yes | owned buffer, capacity `≥ newLen` | – | – | OK |
| 16 | `observeHashU64Digest` | no | owned buffer | – | – | OK |
| 17 | `observeAddress` | yes | capacity `newLen+12` for a 32-byte store | address ABI-cleaned, `shl 96` | – | OK |
| 18 | `observeBase` | yes | capacity `newLen+28` | `< p` checked | – | OK |
| 19 | `observeExt6` | yes | capacity `newLen+8` for a 32-byte store | validated first; 6 lanes byte-swapped | – | OK |
| 20 | `debugInputHash` | no | – | – | – | OK |
| 21–22 | `_flush` (hash / store) | yes | owned buffer (≥ 128 B) | – | – | OK |
| 23 | `_appendBytes` (`mcopy`) | yes | owned buffer | disjoint source and destination | – | OK |
| 24 | `_appendBytesCalldata` | no | owned buffer | bounds checked by caller | – | OK |
| 25 | `_ensureCapacity` | yes | allocates at `mload(0x40)`, bumps it 32-byte aligned | disjoint `mcopy` | bounded doubling | OK |
| 26 | `_bswap64` | no | – | – | – | OK |
| 27 | `StarkVerifier._computeDeepFromCalldata` | yes | – | 27 limbs inside the 108-byte row, pre-validated | 6 accumulators `≤ 27p² < 2^67`, `mod p` | OK |
| 28 | `_hashCalldataLimbsLeaf` | yes | scratch at `mload(0x40)` (≤ 289 B); revert data `0x00–0x23` | exact `calldatacopy`; every limb `< p` | – | OK |
| 29 | `_verifyMerklePathCalldata` | yes | 65-byte scratch at `mload(0x40)` | `depth·32` inside the proof | – | OK |
| 30 | `_readBytes32` | yes | – | in range | – | OK |
| 31 | `_readUint32` | yes | – | top 4 bytes | – | OK |
| 32 | `_readExt6Unchecked` | yes | – | top 24 bytes → 6 lanes; low 8 bytes discarded | – | OK |
| 33 | `StarkPool._safeTransferEth` | yes | – | `call(gas(), to, amt, 0,0,0,0)`, no returndata copy | – | OK |
| 34 | `StarkPool._tryTransferEthBounded` | yes | – | `call(100000, …, 0,0,0,0)` | – | OK |
| 35 | `KeccakMerkleVerifier.hashLeafBase` | no | scratch beyond the free pointer | limb `< p` | – | OK |
| 36 | `KeccakMerkleVerifier.hashLeafExt6` | no | scratch beyond the free pointer (+8-byte overhang, I-07) | validated | – | OK |
| 37 | `KeccakMerkleVerifier.compressNode` | no | 65-byte scratch | – | – | OK |

There are no memory-safety violations, no dirty-upper-bit issues (the Ext6 top 64 bits are zero by construction and checked by `validate`), no calldata miscounts, no overlapping `mcopy`, and no reachable overflow or underflow.

---

## 5. `forge inspect … irOptimized` Findings (v0.2)

Generated with `forge inspect StarkVerifier irOptimized` (4,575 lines) and `forge inspect StarkPool irOptimized` (2,368 lines):

1. **memoryguard.** The verifier uses `memoryguard(0x0360)`. Spilled locals sit at fixed slots `0x0100–0x0340`, including the constants `160` (`0x0340`, used as `shl(mload(0x0340), …)` for lane 5), `864` and `1312`. Each slot is written once (0, then the constant) and never by assembly. The pool uses `memoryguard(0x02a0)`.
2. **Scratch reuse.** Each inlined leaf-hash and Merkle block re-reads `mload(64)`, and nothing allocates between the write and the `keccak256`. Revert paths write `0x00–0x23` only.
3. **Calldata.** The proof base is `calldataload(4)+36`. `calldatacopy` lengths are `0xd8`/`288`/`48` and keccak lengths `217`/`289`/`49`. Path starts are `+252`/`+324`/`+84`. FRI `y0`/`y1` are read at `cursor` and `cursor+0x18` and selected with `lt(idx, half)`. Every cursor addition is overflow-checked.
4. **`sampleExt6`.** `c0…c4` are bound to sequential `let`s and `c5` is the final operand, so the order is deterministic.
5. **Pool.** Lock (`sstore(0x87,2)`) → `staticcall` to the verifier with a strict `bool` decode → nullifier `sstore` → relayer `call(gas())` → recipient `call(0x0186a0)` → checked credit `sstore` + `log2` → `Withdrawal` log → unlock. `claimPendingWithdrawal`: lock → `sstore(slot, 0)` → `call(gas(), caller(), …)` → log → unlock.

---

## 6. Detailed Findings

### L-01: The Johnson floor still admits much weaker profiles; deploy footguns (Low)

`(friNumQueries·logBlowup + 2·friPowBits) ≥ 200` encodes ≥ 100-bit Johnson query+PoW soundness. It does not bound the BCIKS20 commit-phase term or the field and degree terms. PoC `test_07` shows that `(logBlowup=14, queries=11, pow=28)` deploys, with `|D_0| = 2^24`. That profile still clears the floor, but its security has not been analysed. `Deploy.s.sol` still honours `EXISTING_VERIFIER`. **Mitigation**: condition 2 of the verdict (assert exact immutables on-chain); optionally pin the exact profile in the constructor for v1.0.

### L-02: Bait note hygiene (Low, operational; High impact if violated)

Seeded test notes (`StdRng::seed_from_u64(42)` and `0x2026_0C03` in `prover-zk/src/lib.rs`), every note behind `test-vectors/*.json` (including the `round3_*` 16-leaf set), notes printed by the e2e scripts, and archived Sepolia notes must all be treated as public. Depositing any of them on mainnet hands the 1 ETH to whoever holds that note. Generate the note offline and keep only the commitment online.

### I-01: `KoalaBearExt6` requires canonical inputs

See §3.4 and PoC `test_31`. No reachable path supplies non-canonical values. Consider a NatSpec warning on `add`, `sub` and `mul`.

### I-02: Pull-payment edge cases

The credit goes to `pendingWithdrawals[recipient]` and only `recipient` can claim it, so a contract recipient without a generic call path strands its own funds. For contract recipients, a relayer that chooses the tx gas can make the 100k push fail (EIP-150's 63/64 rule), forcing the credit path. For EOAs this is impossible: the value-transfer cost is charged to the caller and the callee executes no code. No theft in either case. A relayer that refuses ETH reverts the whole withdrawal atomically and does not burn the nullifier.

### I-03: Gas headroom under EIP-7825

Measured in Foundry with the proof held in memory and a warm verifier:
- `verifyProof` ≈ 9.12 M gas
- `withdraw` execution ≈ 11.18 M gas
- 124,356 calldata bytes → estimated tx ≈ **13.19 M gas**, against an EIP-7623 floor of 4.97 M

That is about 79 % of the 16,777,216 per-tx cap; v0.1 was about 48 %. It is fine today, but re-check it against any future opcode or calldata repricing, and dry-run on a mainnet fork before deployment.

### I-04 – I-09

- **I-04**: quotient capacity slack (4607 vs 4060). It only adds to the Schwartz–Zippel term.
- **I-05**: the commitment sponge's preimage security is ≈ 2^124 (meet-in-the-middle on the 248-bit capacity), still infeasible.
- **I-06**: mixed `V0_2` / `V0.1` domain strings. They are consistent between prover and verifier, so there is no impact.
- **I-07**: `KeccakMerkleVerifier.hashLeafExt6` has an 8-byte scratch overhang. The library is not imported anywhere in `contracts/src`.
- **I-08**: stack-to-memory mover active (see §5); verified safe.
- **I-09**: the `zeros(20)` root is permanently known (preimage needed), and chain splits share the nullifier namespace. Out of scope for the honeypot.

---

## 7. Reproduction (scratch artefacts outside the repository)

| Artefact | Purpose |
|---|---|
| `/tmp/redteam_b_air_audit_v02.py` | Ext6 AIR audit: constants, independent Poseidon2, honest trace, 22 mutations, determinism closure, exact degrees, pole analysis, Ext6 field proofs, `(1+λX)·D` degree check, OOD vectors. `REPO=<repo root> python3 -u /tmp/redteam_b_air_audit_v02.py` → `checks passed: 134; failures: 0` |
| `/tmp/redteam_b_foundry_v02/` | Scratch Foundry project: byte-identical copy of `contracts/src` at `759b91c`, `test/RedTeamBV02.t.sol` (26 PoCs, all passing), `vectors/ood.json` |
| `/tmp/redteam_b_v02_StarkVerifier.yul`, `/tmp/redteam_b_v02_StarkPool.yul` | `irOptimized` dumps |

No file under `contracts/src`, `prover-zk`, `prover-wasm`, `relayer`, `web`, `site` or `docs-site` was modified. Nothing was committed or pushed.
