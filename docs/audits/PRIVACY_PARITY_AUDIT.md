# ZeroCurve Privacy-Parity Audit Report (vs. Original Tornado Cash Classic)

- **Target System:** ZeroCurve (`zerocurve-eth` v0.1)
- **Reference Baseline:** Original Tornado Cash Classic (`Tornado.sol`, `ETHInstance.sol`, `MerkleTreeWithHistory.sol`, Groth16 over BN254 + BabyJubjub Pedersen commitments)
- **Audit Scope:**
  1. Constant proof size & EVM verification gas independence of private witness (`secret`, `nullifier`, `leafIndex`, `merkleSiblings`)
  2. Cryptographic unlinkability & zero-knowledge equivalence (Groth16 BN254 vs. ZeroCurve's post-remediation 3-layer blinded DEEP-ALI/FRI STARK)
  3. On-chain footprint parity (`StarkPool.sol` events, calldata, and storage state vs. Tornado Cash Classic)
  4. Exhaustive file-by-file Client / Web UI privacy audit (`web/index.html`, `web/vite.config.ts`, `web/src/**`, `prover-wasm/src/lib.rs`)
- **Date:** 2026-12-06
- **Companion Reports:** `CRYPTO_AUDIT.md`, `SOLIDITY_AUDIT.md`, `PROVER_STRESS_REPORT.md`

---

## 1. Executive Verdict

| Audit Dimension | Pre-Remediation v0.1 | Post-Remediation v0.1 (3-Layer ZK + Hash Fix) | Parity vs. Tornado Cash Classic |
|---|---|---|---|
| **1. Constant Proof Size & Gas Independence** | **PASS** (constant length; zero witness-dependent gas) | **PASS** (constant `140,516 B` / `160,916 B`; zero witness-dependent gas) | **EQUIVALENT** |
| **2. Cryptographic Unlinkability & Zero-Knowledge** | **FAIL** (`C-01` hash inversion; `C-03` unblinded `Q_0..Q_3` & FRI) | **PASS** (3-layer ZK: 288 trace rows + 5 overlapping quotient chunks + full-degree FRI mask $M(X)$) | **AT LEAST EQUIVALENT** *(strictly stronger PQ soundness, zero trusted setup, cross-chain nullifier domain separation)* |
| **3. On-Chain Footprint Parity (`StarkPool.sol`)** | **PASS** (exact `Deposit`/`Withdrawal` event & storage parity) | **PASS** (exact parity; zero extra identifying fields) | **EQUIVALENT** *(strictly cleaner: drops unused `_refund`, adds implicit `chainId`/`poolAddress` replay binding)* |
| **4. Client / Web UI Privacy (`web/src/`)** | **FAIL (2 HIGH, 4 MEDIUM)** | **FAIL (2 HIGH, 4 MEDIUM pending UI fixes)** | **BELOW PARITY until `PRIV-WEB-01` & `PRIV-WEB-02` are fixed** |

> **Overall Privacy-Parity Verdict:**
>
> - At the **cryptographic & on-chain protocol layer**, post-remediation ZeroCurve achieves **full privacy parity with (and strictly surpasses in post-quantum soundness and cross-chain nullifier isolation)** original Tornado Cash Classic, with **zero** STARK-specific witness leakage via proof size, verification gas, event logs, or storage state.
> - At the **browser client layer (`web/src/`)**, **two HIGH privacy leaks** currently break Tornado Cash parity and **must be fixed prior to public Alpha/Mainnet use**:
>   1. **`PRIV-WEB-01` (HIGH):** Pasting a secret note in `WithdrawTab.tsx:162-213` immediately fires an unbatched `nullifierHashes(nullifierHash)` RPC call to the centralized default RPC (`publicnode.com`), directly linking the user's IP (and depositor wallet address from `useWallet.ts:107`) to their exact `nullifierHash` prior to withdrawal.
>   2. **`PRIV-WEB-02` (HIGH):** `WithdrawTab.tsx:298-349` implements no relayer submission transport and no proof/calldata export, forcing every user to broadcast `StarkPool.withdraw()` through an injected browser wallet EOA (defeating relayer anonymity for fresh 0-ETH recipient addresses).

---

## 2. Constant Proof Size & On-Chain Gas Witness Independence

A critical STARK-specific privacy question is whether hash-based IOP proofs introduce subtle witness-dependent variations in **proof byte length** or **on-chain EVM verification gas** that Groth16 (fixed 256-byte pairing proof) does not exhibit — for instance, variable-length Merkle paths, variable zero-stripping, or branching on `leafIndex` bits.

### 2.1 Proof Byte Length: Strictly Constant (`0` Bits Leaked)

In `contracts/src/verifier/StarkVerifier.sol:104-120,129-131` and `prover-zk/src/prover.rs:548-607`:

1. **Exact Length Enforcement:** `EXPECTED_PROOF_LEN` is an `immutable` constant computed at deployment exclusively from public verifier parameters `(TRACE_WIDTH, QUOTIENT_COLS, LOG_TRACE_LEN, LOG_BLOWUP, FRI_NUM_ROUNDS, FRI_NUM_QUERIES)`. `verifyProof` immediately reverts with `InvalidProofLength(EXPECTED_PROOF_LEN, proof.length)` if `proof.length != EXPECTED_PROOF_LEN`.
2. **Fixed-Width Canonical Encodings:** Every KoalaBear base element is encoded as a fixed 4-byte big-endian `uint32` (`< 0x7f000001`), every $\mathbb{F}_{p^4}$ extension element as a fixed 16 bytes, every Keccak-256 Merkle sibling as a fixed 32 bytes, and `powWitness` as a fixed 4 bytes. There is zero variable-length integer encoding (VLQ/RLP), zero leading-zero stripping, and zero run-length compression.
3. **Fixed-Depth Circuit & Fixed FRI Paths:** The Poseidon2 AIR always executes all 20 Merkle compression levels (`MERKLE_DEPTH = 20`) regardless of `leafIndex` (whether `0`, `42`, or $2^{20}-1$). Every FRI query $q \in \{0,\dots,Q-1\}$ always opens:
   - one trace coset pair + $\text{depth}_0 = \log_2|D_0| - 1$ siblings,
   - one quotient+mask coset pair + $\text{depth}_0$ siblings, and
   - for each FRI round $r \in \{1,\dots,R-1\}$, one $\mathbb{F}_{p^4}$ coset pair + $(\text{depth}_0 - r)$ siblings.

Exact constant proof lengths:

| Configuration | `TRACE_WIDTH` | `QUOTIENT_COLS` | $\rho$ (`logBlowup`) | $q$ (`FRI_NUM_QUERIES`) | Header (B) | Per-Query (B) | Exact Proof Length (B) |
|---|---:|---:|---|---:|---:|---:|---:|
| Pre-Fix Profile A (100b conj.) | 26 | 4 | $1/16$ (`4`) | 21 | 1,252 | 3,408 | **72,820 B** (71.1 KiB) |
| Pre-Fix Profile B (115b conj.) | 26 | 4 | $1/8$ (`3`) | 33 | 1,252 | 3,120 | **104,212 B** (101.8 KiB) |
| **Post-Fix `alpha_default` (Hardened)** | **27** | **6** | $1/16$ (`4`) | **40** | **1,316** | **3,480** | **140,516 B** (137.2 KiB) |
| **Post-Fix `alpha_rate8` (Hardened)** | **27** | **6** | $1/8$ (`3`) | **50** | **1,316** | **3,192** | **160,916 B** (157.1 KiB) |

**Result:** Proof byte length is **strictly invariant** across all `(secret, nullifier, leafIndex, merkleSiblings)` witnesses.

### 2.2 On-Chain Verification Gas: Witness-Independent (`0` Bits Leaked)

Every control-flow branch and dynamic gas cost along the `StarkPool.withdraw` -> `StarkVerifier.verifyProof` execution path was audited line-by-line:

1. **AIR OOD Constraint Evaluation (`Poseidon2Air.sol:128-361`):**
   - Evaluates **all** 20 Merkle levels algebraically at the single Fiat-Shamir OOD point $z \in \mathbb{F}_{p^4}$ with **zero** branching on `leafIndex` or `path_bit`. Both routing terms `selLeft = chainSel * (1 - pathBit)` and `selRight = chainSel * pathBit` are unconditionally computed for every proof.
   - The 41-denominator Montgomery batch inversion (`_computeBasis`) executes a fixed-length loop independent of the witness.
2. **FRI Query Verification (`StarkVerifier.sol:309-392`, `KoalaBear.sol:59-73`, `KeccakTranscript.sol:168-176`):**
   - `KoalaBear.pow(rt.omegas[r], cosetIdx)` executes a loop whose iteration count and `mulmod` branch depend on the bit-length and Hamming weight of `cosetIdx`. Crucially, `cosetIdx` is sampled from the Keccak-256 Fiat-Shamir transcript *after* absorbing `traceRoot`, `quotientRoot`, OOD evaluations, FRI roots, `finalPoly`, and `powWitness`. Because the entire transcript is computationally independent of the witness under 3-layer ZK blinding (Section 3), `cosetIdx` has an identical uniform distribution for every `(secret, nullifier, leafIndex)`.
   - `KeccakTranscript.sampleBase` performs rejection sampling (`value < 0x7f000001`, rejection probability $2^{24}/2^{31} \approx 0.78\%$ per 32-bit draw). Again, this depends strictly on Keccak-256 random oracle outputs, never on witness values.
   - `_verifyMerklePathCalldata` switches on `and(idx, 1)` to order `(cur, sib)` vs. `(sib, cur)` — both branches execute identical opcodes (`mstore`, `mstore`, `keccak256`), and `idx` is the random FRI `cosetIdx`.
3. **Calldata Zero-Byte Density (EIP-2028: 4 vs. 16 gas; EIP-7623: 10 vs. 40 gas):**
   - Every canonical base-field limb in `proof` has MSB bit 31 equal to `0` (`< 0x7f000001`), and all blinded proof values (OOD evaluations, trace openings for `cols[0..24]`, overlapping quotient chunks `Q_0..Q_4`, FRI mask `M`, FRI openings, `finalPoly`, Merkle digests) are distributed identically and independently of the witness (Section 3).
   - The two deterministic public control columns (`col[25] = active`, `col[26] = is_merkle`) depend only on the public circuit schedule and the random FRI query index `cosetIdx`, never on the witness.
   - Hence calldata zero-byte density has zero statistical correlation with `secret`, `nullifier`, or `leafIndex` (exact parity with Groth16's 256-byte proof, whose random curve coordinates exhibit witness-independent zero-byte gas jitter).
4. **Pool-Level Branches (`StarkPool.sol:103-150`, `IncrementalMerkleTree.sol:66-84`):**
   - `isKnownRoot(root)` linearly scans the 30-root ring buffer backward from `currentRootIndex`, so gas varies slightly with root age (`0..29` slots). However, `root` is already a **public input** in calldata, and this loop is byte-for-byte identical to Tornado Cash Classic's `MerkleTreeWithHistory.isKnownRoot`.
   - `recipientAmount > 0` and `fee > 0` branches depend solely on the **public** `fee` parameter, identical to Tornado Cash Classic.
   - `deposit()` gas (`IncrementalMerkleTree._insert`) varies by ~3k–37k gas with `nextIndex` trailing-ones count (number of `filledSubtrees[i]` SSTOREs), which is public and identical to Tornado Cash Classic.
5. **Empirical Confirmation from Live Anvil Prague Soak Tests (`PROVER_STRESS_REPORT.md` §4.2):**
   - Comparing fee-0 withdrawals at extreme leaf bit-patterns — `leafIndex = 0` (`0b000`, all-left) vs. `leafIndex = 7` (`0b111`, all-right):
     - 115-bit profile: `7,086,149` gas (leaf 0) vs. `7,097,648` gas (leaf 7) — `+11,499` gas (`+0.16%`).
     - 100-bit profile: `4,940,300` gas (leaf 0) vs. `4,938,467` gas (leaf 7) — `-1,833` gas (`-0.04%`).
   - Opposite signs across profiles confirm the ~0.1–0.2% jitter is pure Fiat-Shamir `cosetIdx`/calldata-zero-byte noise with **zero** monotonic dependence on `leafIndex`.
6. **Off-Chain Proving Latency (`prover-zk/src/air.rs`, `prover-zk/src/prover.rs`):**
   - `build_blinded_trace` executes all 20 Merkle levels unconditionally; `build_incremental_tree_path` traverses the full deposit slice in $O(|\text{leaves}|)$ independent of `target_index`; proving latency variance (~120–400 ms) is dominated by PoW grinding (`grind_pow`), which depends solely on the random Fiat-Shamir digest.

**Finding:** **NONE (PASS).** ZeroCurve exhibits zero proof-size or verification-gas leakage on `secret`, `nullifier`, or `leafIndex`.

---

## 3. Unlinkability & Zero-Knowledge Equivalence (Groth16 BN254 vs. ZeroCurve 3-Layer Blinded STARK)

### 3.1 Baseline: Original Tornado Cash Classic (Groth16 on BN254)

In Tornado Cash Classic:
- **Zero-Knowledge:** Groth16 over BN254 achieves **perfect zero-knowledge** (unconditional simulatability given a valid SRS trapdoor), leaking zero information about `(secret, nullifier, leafIndex, merklePath)` from the 256-byte proof $\pi = (A, B, C)$.
- **Commitment Hiding:** `commitment = PedersenHash_BabyJubjub(nullifier || secret)` with 248-bit uniform random `secret`, giving computational hiding under BabyJubjub hardness.
- **Critical Vulnerability (Dec 6, 2026 Advisory & Quantum Threat):** While Groth16's *zero-knowledge* is unconditional, its **soundness** relies on BN254 pairing / knowledge-of-exponent assumptions and a trusted setup ceremony. Under the December 6, 2026 Ethereum Foundation BN254 security warning (classical TNFS degradation, AI-assisted algebraic attacks, and Shor's algorithm on a CRQC), an adversary who breaks BN254 soundness can **forge arbitrary withdrawal proofs without owning any deposit and drain 100% of the pool**, while Shor's algorithm on BabyJubjub breaks PedersenHash collision resistance (converting it to a discrete-log-known subset-sum instance). Because Tornado Cash pools are immutable, they cannot migrate off BN254.

### 3.2 ZeroCurve Pre-Remediation vs. Post-Remediation Unlinkability

As documented in `CRYPTO_AUDIT.md`, pre-remediation v0.1 failed privacy/soundness parity on two fronts:
- **`C-01` (CRITICAL):** Raw un-feed-forwarded `Poseidon2_16(L || R)[0..8]` was bijectively invertible in `< 50 µs`, enabling total pool drain.
- **`C-03` (HIGH):** Only trace rows (`704..1023`) were blinded; quotient chunks `Q_0..Q_3` and FRI/DEEP layers were unblinded, breaking full-proof ZK simulatability and exposing ~136–193 $\mathbb{F}_{p^4}$-linear functionals of $D(X)$ (vs. `2q + 2` claimed in `SPEC-ZK.md`).

**Post-Remediation Architecture (`prover-zk/src/poseidon2.rs`, `prover-zk/src/air.rs`, `prover-zk/src/prover.rs`):**
ZeroCurve resolves both issues with a **domain-separated Poseidon2 sponge/Davies-Meyer hash suite** and **3-Layer Perfect Zero-Knowledge Blinding** in the Random Oracle Model (Keccak-256):

#### Layer 1 — Trace Blinding (`prover-zk/src/air.rs:26-28,91-95,177-183`)
- Active trace occupies `ACTIVE_ROWS = 736` rows (`Blocks 0..22`: Block 0 Davies-Meyer nullifier hash, Blocks 1–2 two-permutation Poseidon2 sponge commitment with `IV_COMMIT`, Blocks 3–22 depth-20 Davies-Meyer Merkle path).
- All `ZK_BLINDING_ROWS = 288` trailing rows (`rows 736..1023`) on all 25 secret-bearing columns (`cols[0..24]`: `state[0..15]`, `aux[0..7]`, `path_bit`) are populated with independent uniform CSPRNG KoalaBear elements.
- All 716 non-chaining active rows of `path_bit` (`col[24]`) are populated with independent uniform CSPRNG bits in `{0, 1}` (eliminating the deterministic-zero active-row bias flagged in `C-03`). Unconstrained right-half lanes `state[8..15]` at carry steps `30..31` (except Block 1 capacity carry) and `aux[0..7]` on Block 2 and Merkle steps `30..31` are likewise randomized.
- Only the 2 deterministic public control columns (`col[25] = active`, `col[26] = is_merkle`) are unblinded, and neither depends on any private witness.
- **Exact Linear-Algebraic Rank Budget (Including Shifted-Row $T(gx)$ Equations from $Q(x)$!):**
  Each secret-bearing column $T_j(X) = W_j(X) + Z_{\text{active}}(X)\tilde{R}_j(X)$ has $b = 288$ independent uniform $\mathbb{F}_p$ degrees of freedom in $\tilde{R}_j \in \mathbb{F}_p[X]_{<288}$.
  Across $q$ FRI coset queries $\{x_i, -x_i\}_{i=1}^q$ and 2 OOD points $(z, gz) \in \mathbb{F}_{p^4}^2$, the verifier observes:
  - Direct trace openings: $2q$ base-field evaluations $T_j(\pm x_i)$ plus $2 \times 4 = 8$ base-field equations from $T_j(z), T_j(gz) \in \mathbb{F}_{p^4}$, totaling **$2q + 8$** equations per column.
  - **Shifted-row equations via $Q(\pm x_i)$:** Even though Layer 2 blinds individual chunks $Q_k'(\pm x_i)$, the verifier can sum $Q(\pm x_i) = \sum_{k=0}^4 (\pm x_i)^{896k} Q_k'(\pm x_i) = C(T(\pm x_i), T(\pm g x_i))/Z_H(\pm x_i)$, yielding a linear equation on $T(\pm g x_i)$. Even if the adversary were handed *all* 25 values $T_j(\pm g x_i)$ in the clear at all $2q$ shifted points, the total $\mathbb{F}_p$-linear equations per column $j$ is at most **$4q + 8$**:
    - **`alpha_default` ($q = 40$):** $4(40) + 8 = \mathbf{168} < \mathbf{288}$ (**120** spare $\mathbb{F}_p$ DoF per column; full row rank guaranteed).
    - **`alpha_rate8` ($q = 50$):** $4(50) + 8 = \mathbf{208} < \mathbf{288}$ (**80** spare $\mathbb{F}_p$ DoF per column; full row rank guaranteed).
    - **Hard Layer-1 ceiling:** $4q + 8 \le 288 \implies q_{\max}^{(1)} = \mathbf{70}$ queries.
  - Because $Z_{\text{active}}(u) \neq 0$ for all $u \in D_0 \cup \{z, gz\}$ (enforced by `C-05` OOD exclusion $z \notin \{0\} \cup H \cup D_0 \cup g^{-1}D_0$), the Vandermonde evaluation map on $\tilde{R}_j$ is **surjective**, making $(T(x_i), T(-x_i), T(gx_i), T(-gx_i), T(z), T(gz))$ jointly uniform and **100% statistically independent** of the witness $W$ (and hence making $Q(\pm x_i)$ and $Q(z)$ deterministically simulatable without $W$).

#### Layer 2 — Overlapping Quotient Chunk Blinding (`prover-zk/src/prover.rs:328-352`)
- The combined quotient polynomial $Q(X)$ ($\deg(Q) \le 4060$) is decomposed into `QUOTIENT_CHUNKS = 5` degree-$<1024$ polynomials of stride `QUOTIENT_STRIDE = 896` (overlap `QUOTIENT_OVERLAP = 128`):
  $$Q(X) = \sum_{k=0}^{4} X^{896 k} Q_k(X)$$
- Four independent uniform CSPRNG polynomials $B_0, B_1, B_2, B_3 \in \mathbb{F}_{p^4}[X]_{<128}$ are added in telescoping pairs:
  $$Q_k'(X) = Q_k(X) + X^{896} B_k(X), \qquad Q_{k+1}'(X) = Q_{k+1}(X) - B_k(X) \qquad (k = 0,1,2,3)$$
  preserving $\sum_{k=0}^4 X^{896k} Q_k'(X) \equiv Q(X)$ identically while keeping $\deg(Q_k') < 1024$.
- **Exact Rank & Surjectivity Check:** At the $2q + 1$ distinct evaluation points $U = \{z\} \cup \{x_i, -x_i\}_{i=1}^q \subset \mathbb{F}_{p^4} \setminus \{0\}$:
  - Each $B_k$ has $128$ uniform $\mathbb{F}_{p^4}$ coefficients vs. $2q + 1$ evaluations:
    - **`alpha_default` ($q = 40$):** $2(40) + 1 = \mathbf{81} < \mathbf{128}$ (**47** spare $\mathbb{F}_{p^4}$ DoF per boundary).
    - **`alpha_rate8` ($q = 50$):** $2(50) + 1 = \mathbf{101} < \mathbf{128}$ (**27** spare $\mathbb{F}_{p^4}$ DoF per boundary).
    - **Hard Layer-2 ceiling:** $2q + 1 \le 128 \implies q_{\max}^{(2)} = \mathbf{63}$ queries.
  - At every $u \in U$, the linear map $(B_0(u), B_1(u), B_2(u), B_3(u)) \mapsto (Q_0'(u), Q_1'(u), Q_2'(u), Q_3'(u))$ has a lower-triangular Jacobian with determinant $(u^{896})^4 \neq 0$ (since $0 \notin D_0$ and $z \neq 0$ is enforced by `C-05`). Therefore $(Q_0'(u), \dots, Q_4'(u))$ is **perfectly uniform** on the affine hyperplane $\{(q_0,\dots,q_4) : \sum_{k=0}^4 u^{896k} q_k = Q(u)\}$ for every $u \in U$ simultaneously! Even though unmasked $Q_4$ has $\deg \le 476$, the verifier never sees the polynomial $Q_4'$ directly — only $2q+1 \le 101 < 128$ evaluations, which are completely masked by $B_3$.

#### Layer 3 — Dedicated FRI/DEEP Masking Polynomial $M(X)$ (`prover-zk/src/prover.rs:354-361,425-476`)
- A dedicated full-degree uniform CSPRNG polynomial $M(X) \in \mathbb{F}_{p^4}[X]_{<1024}$ is committed as column 5 in `quotientRoot`, evaluated at $z$, and batched with weight $\gamma^{59}$ into the degree-tightened DEEP polynomial (`C-10` fix):
  $$D'(X) = X \cdot \left(\sum_{j=0}^{26} \gamma^{2j} \frac{T_j(X) - T_j(z)}{X - z} + \sum_{j=0}^{26} \gamma^{2j+1} \frac{T_j(X) - T_j(gz)}{X - gz} + \sum_{k=0}^{4} \gamma^{54+k} \frac{Q_k'(X) - Q_k'(z)}{X - z} + \gamma^{59} \frac{M(X) - M(z)}{X - z}\right)$$
- **Exact Rank & Surjectivity Check:** Since $z \neq 0$, the map $M \mapsto \bigl(M(z),\; \tilde{M}(X) := X \frac{M(X)-M(z)}{X-z}\bigr)$ is a bijection $\mathbb{F}_{p^4}[X]_{<1024} \xrightarrow{\sim} \mathbb{F}_{p^4} \times (X \cdot \mathbb{F}_{p^4}[X]_{<1023})$. Because $D'(0) = 0$ is a public, witness-independent invariant of every valid $D'(X)$, adding $\gamma^{59}\tilde{M}(X)$ (with $\gamma \neq 0$, probability $1 - |\mathbb{F}_{p^4}|^{-1}$) renders the entire polynomial $D'(X)$ **perfectly uniform** over the 1,023-dimensional space $X \cdot \mathbb{F}_{p^4}[X]_{<1023}$, independent of $(W, T, Q, M(z))$.
- Across all $q$ queries, the verifier observes $2q$ evaluations $M(\pm x_i)$ (constraining $2q$ values of $\tilde{M}$) plus at most $4 + \sum_{r=1}^7 \min(K_r, 2^{9-r})$ FRI functionals across rounds $1..7$ and `finalPoly`:
  - **`alpha_default` ($q = 40$):** $\le 80 + (4 + 4 + 8 + 16 + 32 + 40 + 40 + 40) = \mathbf{264} \ll \mathbf{1023}$ (**759+** spare $\mathbb{F}_{p^4}$ DoF).
  - **`alpha_rate8` ($q = 50$):** $\le 100 + (4 + 4 + 8 + 16 + 32 + 50 + 50 + 50) = \mathbf{314} \ll \mathbf{1023}$ (**709+** spare $\mathbb{F}_{p^4}$ DoF).

#### Cryptographic Unlinkability Verdict
In the programmable Random Oracle Model (Keccak-256) and Ideal Permutation Model (Poseidon2-KoalaBear16):
- **Proof Zero-Knowledge:** Post-remediation ZeroCurve achieves **perfect honest-verifier zero-knowledge (HVZK)** (and full NIZK in the ROM) for all $q \le 63$ queries — exact cryptographic parity with Groth16's zero-knowledge property.
- **Note Commitment Hiding:** `commitment = Sponge_Poseidon2(secret || IV_COMMIT; nullifier)` with 248-bit uniform random `secret` provides 248-bit classical / 124-bit post-quantum (Grover) hiding.
- **Cross-Chain & Cross-Pool Unlinkability (Superior to Tornado Cash Classic):** Tornado Cash Classic computed `nullifierHash = PedersenHash(nullifier)` without `chainId` or `poolAddress`, causing identical nullifiers across forks/redeployments. ZeroCurve binds `(chainId, poolAddress)` into `domainTag` inside `nullifierHash = compress_ff(nullifier, domainTag(chainId, poolAddress))`, preventing cross-chain correlation.

---

## 4. On-Chain Footprint Parity (`StarkPool.sol` vs. Tornado Cash Classic)

| On-Chain Artifact | Original Tornado Cash Classic (`Tornado.sol` / `ETHInstance.sol`) | ZeroCurve (`StarkPool.sol` / `IncrementalMerkleTree.sol`) | Parity Verdict |
|---|---|---|---|
| **`Deposit` Event** | `Deposit(bytes32 indexed commitment, uint32 leafIndex, uint256 timestamp)` | `Deposit(bytes32 indexed commitment, uint32 leafIndex, uint256 timestamp)` (`StarkPool.sol:32`) | **Exact 1:1 parity** |
| **`Withdrawal` Event** | `Withdrawal(address to, bytes32 nullifierHash, address indexed relayer, uint256 fee)` | `Withdrawal(address to, bytes32 nullifierHash, address indexed relayer, uint256 fee)` (`StarkPool.sol:35`) | **Exact 1:1 parity** |
| **`deposit` Calldata** | `deposit(bytes32 _commitment)` + `msg.value == denomination` | `deposit(bytes32 commitment)` + `msg.value == DENOMINATION` (`StarkPool.sol:79`) | **Exact 1:1 parity** |
| **`withdraw` Calldata** | `(bytes _proof, bytes32 _root, bytes32 _nullifierHash, address _recipient, address _relayer, uint256 _fee, uint256 _refund)` | `(bytes proof, bytes32 root, bytes32 nullifierHash, address recipient, address relayer, uint256 fee)` (`StarkPool.sol:103`) | **Exact parity** *(drops unused ETH `_refund`; `chainId` & `poolAddress` injected on-chain)* |
| **Pool Storage State** | `verifier`, `denomination`, `nullifierHashes`, `commitments`, `levels`, `filledSubtrees`, `roots[30]`, `currentRootIndex`, `nextIndex`, `_status` | `VERIFIER`, `DENOMINATION`, `nullifierHashes`, `commitments`, `LEVELS`, `filledSubtrees[31]`, `roots[30]`, `currentRootIndex`, `nextIndex`, `_reentrancyLock` | **Exact 1:1 parity** *(zero depositor address mapping, zero admin/owner slots)* |
| **Commitment Domain** | BN254 scalar field ($< r_{\text{BN254}} \approx 2^{253.6}$) | Canonical KoalaBear 8-limb digest (`each u32 < 0x7f000001`, 248-bit uniform, enforced on-chain via `isCanonicalDigest`) | **Equivalent** *(uniform over valid domain)* |
| **Root History Buffer** | 30-root circular buffer (`ROOT_HISTORY_SIZE = 30`) | 30-root circular buffer (`ROOT_HISTORY_SIZE = 30`, rejects `bytes32(0)`) | **Exact 1:1 parity** |
| **Admin / Upgrade Keys** | Immutable after ceremony burn | Zero admin, owner, governance, pause, or proxy code from genesis | **Equivalent / Strictly Immutable** |
| **Note:** Proof Calldata Size | 256 bytes (fixed) | `140,516 B` (`alpha_default`) / `160,916 B` (`alpha_rate8`) (fixed) | **Constant size** *(higher L1 gas, 0 bits extra metadata)* |

**Result:** `StarkPool.sol` emits **zero** extra identifying fields in events, calldata, or storage compared to original Tornado Cash Classic.

---

## 5. Exhaustive Client / Web UI Privacy Audit (`web/src/` & `prover-wasm/`)

Every single file in `web/index.html`, `web/vite.config.ts`, `web/package.json`, `web/src/**` (18 source files), and `prover-wasm/src/lib.rs` was inspected line-by-line for network metadata leaks, RPC query patterns, browser storage persistence, console logging, clipboard handling, and relayer/fee fingerprinting.

### 5.1 Findings Summary

| ID | Severity | File & Lines | Summary |
|---|---|---|---|
| **`PRIV-WEB-01`** | **HIGH** | `web/src/components/WithdrawTab.tsx:162-213` | Immediate single-nullifier `nullifierHashes(nullifierHash)` RPC call on note paste leaks `(IP, timestamp, nullifierHash)` to centralized RPC |
| **`PRIV-WEB-02`** | **HIGH** | `web/src/components/WithdrawTab.tsx:298-349` | No relayer HTTP/Tor broadcast transport or proof-export UI; `handleWithdraw` forces direct browser-wallet EOA submission |
| **`PRIV-WEB-03`** | **MEDIUM** | `web/src/hooks/useWallet.ts:101-165` | Passive `eth_accounts` auto-reconnect + immediate `getBalance(address)` call links depositor EOA to same third-party RPC used during Withdraw |
| **`PRIV-WEB-04`** | **MEDIUM** | `web/src/components/WithdrawTab.tsx:121-126` | Pasting a note auto-switches pool denomination, triggering an immediate targeted `eth_getLogs` scan for that pool |
| **`PRIV-WEB-05`** | **MEDIUM** | `web/src/crypto/note.ts:114-145`, `DepositTab.tsx:142-151` | Plaintext `.txt` backup filename leaks 4-byte commitment prefix & chain ID; `navigator.clipboard.writeText` has no auto-clear |
| **`PRIV-WEB-06`** | **MEDIUM** | `web/src/config/deployments.ts:54-55,72-73`, `DepositTab.tsx:584-595`, `WithdrawTab.tsx:779-790` | Centralized `publicnode.com` default RPCs for Sepolia/Mainnet and clickable Etherscan tx links without cross-tx IP correlation warning |
| **`PRIV-WEB-07`** | **LOW** | `web/src/crypto/poseidon2.ts:174-258`, `prover-wasm/src/lib.rs:209,244,267` | Client TS & WASM hash primitives still match pre-remediation raw Poseidon2 permutation (`C-01`/`C-04` sync required after remediation) |

---

### 5.2 Detailed Client Privacy Findings & Concrete Fixes

#### [`PRIV-WEB-01`] HIGH — Pre-Withdrawal Single-Nullifier RPC Query Breaks Deposit/Withdrawal Unlinkability
- **Location:** `web/src/components/WithdrawTab.tsx:162-213` (and acknowledged in `web/src/components/SettingsDrawer.tsx:123`).
- **Vulnerable Code:**
  ```ts
  const spent = await wallet.publicClient.readContract({
    address: poolAddress,
    abi: STARK_POOL_ABI,
    functionName: 'nullifierHashes',
    args: [nullifierHash],
  });
  ```
- **Attack / Leakage Mechanism:**
  The instant a user pastes their secret note into the Withdraw tab — before generating a proof, before clicking withdraw, and even if they plan to withdraw via a relayer or wait days — the frontend fires an `eth_call` containing the exact `nullifierHash` to `deployment.defaultRpcUrl` (defaulting to `https://ethereum-sepolia-rpc.publicnode.com` or `https://ethereum-rpc.publicnode.com`).
  - The RPC provider immediately records `(client IP, TLS fingerprint, timestamp, exact nullifierHash)`.
  - Even worse, if the user previously connected their depositor wallet in the same browser/IP, `useWallet.ts:107` sends `eth_getBalance(depositorEOA)` to the **exact same `publicClient` RPC endpoint**. The RPC operator trivially joins `(IP, depositorEOA)` with `(IP, nullifierHash)`, **completely deanonymizing the withdrawal** even if the user subsequently broadcasts via a relayer to a fresh address!
  - Note that original Tornado Cash Classic's privacy-hardened clients avoided single-nullifier lookups (or checked spent status strictly against locally synced `Withdrawal` event logs).
- **Concrete Fix:**
  1. Remove the `readContract({ functionName: 'nullifierHashes' })` `useEffect` in `WithdrawTab.tsx:162-213` completely.
  2. Extend `usePoolState.ts` (`fetchDepositLogsChunked`) to fetch all `Withdrawal` events (`STARK_POOL_ABI[12]`) for `poolAddress` in bulk alongside `Deposit` events, store `spentNullifiers: Set<Hex>` in memory, and check `poolState.spentNullifiers.has(nullifierHash.toLowerCase())` **100% locally** with zero per-note RPC requests.

#### [`PRIV-WEB-02`] HIGH — Missing Relayer Transport & Proof Export Forces Wallet-Linked Withdrawals
- **Location:** `web/src/components/WithdrawTab.tsx:298-349, 612-656`.
- **Root Cause:** Although `WithdrawTab.tsx` binds optional `relayer` and `fee` into the STARK proof, `handleWithdraw()` unconditionally calls `wallet.connect()` and `wallet.walletClient.writeContract({ functionName: 'withdraw', ... })`. There is no relayer submission client and no UI action to copy/download the generated `{ proofHex, root, nullifierHash, recipient, relayer, fee, calldata }` payload.
- **Privacy Impact:**
  - A user cannot withdraw to a fresh 0-ETH recipient address without funding a broadcaster EOA (which introduces a funding-graph link unless sourced from a separate private pool/exchange) and leaking their broadcaster EOA + wallet provider RPC IP (MetaMask/Infura/Alchemy).
  - Entering a third-party `relayer` address + `fee` in the current UI still submits via the user's own wallet EOA, leaking the user's wallet address while needlessly paying `fee` to `relayer`.
- **Concrete Fix:**
  1. Add a **"Download / Copy Withdrawal Payload JSON & Raw Calldata"** button immediately after proof generation so users can relay proofs out-of-band (Tor CLI, Flashbots Protect, or independent relayers) without ever connecting a wallet on the Withdraw tab.
  2. Implement an optional **Relayer Submission Mode** (`fetch(relayerUrl, { method: 'POST', credentials: 'omit', referrerPolicy: 'no-referrer', ... })`) with standardized fee-quote presets (preventing fee-amount fingerprinting, e.g., rounding relayer fees to standardized discrete bps tiers) that bypasses `wallet.connect()` entirely.

#### [`PRIV-WEB-03`] MEDIUM — Passive Wallet Auto-Connect & Immediate `getBalance` RPC Linkage
- **Location:** `web/src/hooks/useWallet.ts:101-165`.
- **Root Cause:** On initial page load, `useWallet` passively invokes `window.ethereum.request({ method: 'eth_accounts' })` and immediately calls `publicClient.getBalance({ address })` against the pool's public RPC.
- **Privacy Impact:** If a user previously connected their depositor EOA to deposit and later returns to withdraw, the UI automatically re-exposes the depositor EOA to the third-party RPC right alongside the withdrawal session (and risks the user accidentally clicking "Withdraw" with their depositor EOA still connected!).
- **Concrete Fix:**
  1. Do not passively auto-connect or query `getBalance` when the Withdraw tab is active (or require explicit per-session opt-in).
  2. Cross-check `wallet.address` against the `from` addresses / connected warning state and display a blocking red confirmation banner if the user attempts to self-relay a withdrawal from an address that has prior on-chain balance/history or matches `recipient`.

#### [`PRIV-WEB-04`] MEDIUM — Note Paste Auto-Switches Denomination Pool and Triggers Targeted RPC Scan
- **Location:** `web/src/components/WithdrawTab.tsx:121-126`.
- **Root Cause:** Pasting a `10 ETH` note while on the default `1 ETH` tab immediately triggers `onSelectDenomination('10')` -> `usePoolState` RPC reads and `eth_getLogs` specifically for the `10 ETH` pool at the exact second of note paste.
- **Privacy Impact:** Leaks to the RPC operator which denomination pool the user holds a note in right before proving/withdrawing.
- **Concrete Fix:** Sync `Deposit` + `Withdrawal` logs for all configured denomination pools uniformly on load (or require manual pool selection prior to pasting a note).

#### [`PRIV-WEB-05`] MEDIUM — Plaintext Note Backup Filename Metadata & Persistent OS Clipboard
- **Location:** `web/src/crypto/note.ts:114-145` (`downloadNoteBackupFile`), `web/src/components/DepositTab.tsx:142-151`.
- **Root Cause:**
  - Downloaded filename `zerocurve-note-${denomination}eth-chain${chainId}-${commitment.slice(2, 10)}.txt` embeds the first 4 bytes of the on-chain `commitment` and the file body embeds plaintext secrets + exact UTC creation timestamp. Cloud-synced `Downloads/` folders or OS metadata indexes expose deposit linkage even from directory listings alone.
  - `navigator.clipboard.writeText(note.raw)` leaves the unencrypted secret note in the OS clipboard indefinitely.
- **Concrete Fix:**
  - Provide password-encrypted backup export (WebCrypto PBKDF2/Argon2 + AES-256-GCM) with a generic filename (`zerocurve-backup.enc.json`) that omits the commitment prefix and timestamp.
  - Add an optional 60-second clipboard auto-clear (`navigator.clipboard.writeText('')`) with a warning about OS clipboard history managers.

#### [`PRIV-WEB-06`] MEDIUM — Centralized Default RPCs & Clickable Explorer Links
- **Location:** `web/src/config/deployments.ts:54-55,72-73`, `DepositTab.tsx:584-595`, `WithdrawTab.tsx:779-790`.
- **Root Cause:** Sepolia and Mainnet default to third-party HTTPS RPCs (`publicnode.com`), and confirmed deposit/withdrawal receipts render direct links to `etherscan.io/tx/<hash>`. While `index.html:10` correctly sets `<meta name="referrer" content="no-referrer" />` and links include `rel="noreferrer"`, clicking both deposit and withdrawal Etherscan links from the same IP/browser lets Etherscan correlate both transactions via IP + cookies.
- **Concrete Fix:** Display a prominent badge (`Third-Party Public RPC — Self-Host Recommended` vs. `Local Node`) in the header, and add a privacy disclaimer (or toggle in Settings) for external block-explorer links.

#### [`PRIV-WEB-07`] LOW — Client Crypto Synchronization Pending Remediation
- **Location:** `web/src/crypto/poseidon2.ts:174-258`, `prover-wasm/src/lib.rs:209,244,267`, `web/src/components/SecurityPanel.tsx:40`, `web/src/components/WithdrawTab.tsx:698`.
- **Root Cause:** Client-side TypeScript and `prover-wasm` wrappers still invoke pre-remediation raw `poseidon2Permute` compression (`C-01`/`C-04`) and display `"320 ZK blinding rows"` copy (now `288` trace rows + 5 overlapping quotient chunks + full-degree FRI mask $M(X)$ in `prover-zk`). Must be synchronized and rebuilt once the `contracts/` + `prover-zk/` remediation pass lands.

---

### 5.3 Verified Clean Controls in `web/src/` & `prover-wasm/` (Zero Leakage Found)

The following privacy controls were independently verified across all 21 frontend/WASM files:

| File(s) Checked | Control Verified | Result |
|---|---|---|
| `web/index.html`, `web/src/index.css`, `web/package.json`, `web/vite.config.ts` | Zero external CDNs, zero Google Fonts, zero analytics/telemetry, `base: './'`, `sourcemap: false`, `<meta name="referrer" content="no-referrer" />`, inline SVG data-URI favicon | **PASS** |
| `web/src/config/deployments.ts:96-115` (and repo-wide `grep`) | `localStorage` stores **only** user RPC/contract address overrides (`zerocurve.deployments.v1`); **zero** secrets, notes, nullifiers, commitments, or proofs ever written to `localStorage`, `sessionStorage`, or `indexedDB` | **PASS** |
| All `web/src/**/*.ts(x)` (repo-wide `grep`) | **Zero** `console.log`, `console.debug`, `console.info`, `console.warn`, or `console.error` calls anywhere in `web/src/` | **PASS** |
| `web/src/hooks/usePoolState.ts:42-101` | Full-pool `Deposit` log scan (`getLogs` without `commitment` topic filter) — never leaks `leafIndex` or `commitment` during Merkle tree sync | **PASS** |
| `web/src/crypto/poseidon2.ts:315-333`, `prover-wasm/src/lib.rs:172-194` | Unbiased CSPRNG note generation (`crypto.getRandomValues` / `getrandom` `wasm_js`) with strict rejection sampling `< 0x7f000001` (zero modulo bias) | **PASS** |
| `web/src/workers/prover.worker.ts`, `web/src/prover/proverClient.ts`, `web/src/prover/wasmAdapter.ts` | 100% local in-browser Web Worker proving; zero remote proving endpoints or network calls inside worker | **PASS** |
| `prover-wasm/src/lib.rs:80-82,332-338` | `console_error_panic_hook` error strings never format `secret` or `nullifier` (only public `commitment` hex on mismatch) | **PASS** |
| `web/src/components/WithdrawTab.tsx:472-517` | Built-in **Privacy Hygiene Coach** warns when `< 5` subsequent deposits exist and reminds users to withdraw to a fresh never-spent address (mitigating AI timing correlation and EOA secp256k1 quantum exposure) | **PASS** |

---

## 6. Recommended Privacy Hardening Checklist (Pre-Public Release)

1. **P0 (Required for Tornado Cash Client Privacy Parity):**
   - Fix **`PRIV-WEB-01`**: Sync `Withdrawal` events locally in `usePoolState.ts` and eliminate all `nullifierHashes(...)` RPC calls from `WithdrawTab.tsx`.
   - Fix **`PRIV-WEB-02`**: Add offline proof/calldata JSON export and an optional wallet-less HTTPS/`.onion` relayer submission flow with standardized fee tiers.
2. **P1 (Operational & AI-Metadata Hardening):**
   - Fix **`PRIV-WEB-03` & `PRIV-WEB-04`**: Disable passive wallet auto-connect on the Withdraw tab; sync all pool denominations uniformly on load.
   - Fix **`PRIV-WEB-05` & `PRIV-WEB-06`**: Add AES-256-GCM encrypted note download without commitment-prefixed filenames, clipboard auto-clear, and clear third-party RPC / explorer privacy badges.
   - Fix **`PRIV-WEB-07`**: Re-sync `web/src/crypto/poseidon2.ts` and rebuild `prover-wasm/pkg` against the post-remediation Davies-Meyer / sponge / 3-layer ZK `prover-zk` crate.
