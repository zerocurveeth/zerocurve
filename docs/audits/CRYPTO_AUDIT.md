# Cryptographic & Soundness Red-Team Audit Report (`stark-eth-pool` v0.1 Alpha)

- **Target:** `./` (`SPEC-ZK.md`, `prover-zk/src/*`, `contracts/src/verifier/*`, `contracts/src/pool/*`, `contracts/script/Deploy.s.sol`, `test-vectors/*`)
- **Audit Scope:** Adversarial cryptographic & soundness review — AIR constraint completeness, DEEP-ALI / FRI / WHIR soundness bounds, zero-knowledge blinding, and Poseidon2 commitment/nullifier/Merkle cryptography.
- **Date:** 2026-12-06

---

## 1. Executive Verdict

> **VERDICT: BLOCKED FOR ALPHA RELEASE.**
>
> Do **not** deploy `stark-eth-pool` v0.1 to any public testnet with value or announce Alpha soundness until **C-01 (CRITICAL)** and **C-02 / C-03 (HIGH)** are remediated and re-verified.

### Headline Breaks

1. **C-01 (CRITICAL — Total Pool Drain in <1 ms, Zero Deposit Required):** `Poseidon2KoalaBear16.compress(left, right)` (used for note commitments, Merkle internal nodes, and nullifier hashes across Solidity and Rust) computes the raw truncated permutation `P(left || right)[0..8]` with **zero Davies-Meyer feed-forward and zero fixed capacity**. Because `Poseidon2_16` over KoalaBear is a bijective permutation ($x^3$ is invertible via $x^{1{,}420{,}470{,}955} \bmod p$, and both external MDS and internal $1 + \operatorname{Diag}(V)$ matrices are non-singular), **any attacker can invert `compress` in <50 µs** to generate $p^8 \approx 2^{248}$ distinct valid `(secret, nullifier)` pairs whose `commitment` equals either `ZERO_VALUE = [0; 8]` (already present at every unused leaf index `nextIndex .. 2^20 - 1` from block 0) or **any victim's publicly emitted deposit commitment**, then run the honest prover to withdraw 100% of ETH in `StarkPool` with distinct unspent nullifier hashes.
2. **C-02 (HIGH — Proven Soundness Far Below Claims):** Under the proven **BCIKS20 Johnson bound** over $\mathbb{F}_{p^4}$ ($|\mathbb{F}_{p^4}| \approx 2^{123.95}$), actual soundness is only **56.64 bits** (100-bit profile) and **62.91 bits** (115-bit `Deploy.s.sol` default profile) — far below 100 bits. Even under the **conjectured** capacity bound, the advertised "115-bit" profile caps at **111.45 bits** due to the OOD Schwartz-Zippel + AIR $\alpha$-batching error ($\approx 2^{-111.60}$).
3. **C-03 (HIGH — Incomplete Zero-Knowledge Blinding):** Neither the 4 quotient chunks `Q_0..Q_3` nor the DEEP/FRI oracle polynomial `D(X)` are independently blinded. Opening `Q_0..Q_3(x)` leaks exact linear equations on unqueried shifted trace rows `T(gx)` at every query, `Q_0..Q_3` are deterministic cubic functions of `(W, R)` breaking ZK simulatability, and `SPEC-ZK.md`'s `2q + 2 < 320` formula undercounts actual observations by **~3x** (FRI layers + `finalPoly` expose **~136** independent $\mathbb{F}_{p^4}$-linear functionals of `D(X)` for `q = 21`, **~193** for `q = 33`, and exceed 320 for `q >= 68`).

---

## 2. Exact Soundness Analysis (Conjectured vs. Proven BCIKS20 Johnson Bound)

### Field & Circuit Parameters

| Parameter | Value | Source |
|---|---|---|
| Base field $\|\mathbb{F}_p\|$ | $p = 2^{31} - 2^{24} + 1 = 2{,}130{,}706{,}433 \approx 2^{30.9887}$ | `KoalaBear.sol:8` |
| Extension field $\|\mathbb{F}_{p^4}\|$ | $p^4 \approx 2^{123.9547}$ ($\mathbb{F}_p[X]/(X^4 - 3)$, verified irreducible) | `KoalaBearExt4.sol:7` |
| Trace length $N$ | $1024 = 2^{10}$ | `Poseidon2Air.sol:22` |
| AIR constraints folded with $\alpha$ | $M_{\text{AIR}} = 125$ (powers $\alpha^0 \dots \alpha^{124}$) | `Poseidon2Air.sol:164-357` |
| Max AIR numerator degree $d_{\max}$ | $5084$ honest ($5120$ with off-by-1 degree slack, see **C-10**) | `Poseidon2Air.sol:262-289` |
| DEEP batched functions | $56$ ($26 \times 2$ trace openings at $z, gz$ + $4$ quotient chunks at $z$; degree $L = 55$ in $\gamma$) | `StarkVerifier.sol:250-264` |
| FRI rounds $R$ | $8$ (radix-2 folding, `FINAL_POLY_LEN = 4`) | `StarkVerifier.sol:98` |
| Keccak-256 Merkle digests | $32$ bytes (256-bit, RFC-6962 `0x00`/`0x01` domain-separated; 128-bit classical collision resistance) | `StarkVerifier.sol:85,464,493` |

### Exact Union-Bound Security Bits per Profile

Let $\rho = 2^{-\text{logBlowup}}$, $|D_0| = N/\rho$, and $F = |\mathbb{F}_{p^4}| \approx 2^{123.9547}$.

- **Conjectured Capacity Bound (ethSTARK Conjecture 2.3, $\delta \to 1 - \rho$):**
  $$\varepsilon_{\text{conj}} = \underbrace{\frac{(M_{\text{AIR}} - 1) + d_{\max}}{F}}_{\text{AIR } \alpha + \text{OOD } z} + \underbrace{\frac{L}{F}}_{\text{DEEP } \gamma} + \underbrace{\frac{R}{F}}_{\text{FRI commit}} + \underbrace{2^{-\text{powBits}} \cdot \rho^q}_{\text{FRI query + PoW}}$$
- **Proven BCIKS20 Johnson Bound (BCIKS20 Theorems 1.4, 1.5, 7.2 over parameterized curve of degree $L = 55$, optimizing integer $m \ge 3$ with $1 - \delta = \sqrt{\rho}(1 + \frac{1}{2m})$ and Johnson list size $\mathcal{L} \le \frac{m + 1/2}{\sqrt{\rho}}$):**
  $$\varepsilon_{\text{BCIKS20}} = \underbrace{\frac{\mathcal{L} \cdot d_{\max} + (M_{\text{AIR}} - 1)}{F}}_{\text{OOD list-decoding + AIR}} + \underbrace{\frac{L (m + \tfrac{1}{2})^7 |D_0|^2}{3 \rho^{3/2} F}}_{\text{DEEP } \gamma \text{ CA}} + \underbrace{\frac{(m + \tfrac{1}{2})^7 \sum_{r=0}^{R-1} |D_r|^2}{3 \rho^{3/2} F}}_{\text{FRI commit (8 rounds)}} + \underbrace{2^{-\text{powBits}} \cdot \bigl(\sqrt{\rho}(1 + \tfrac{1}{2m})\bigr)^q}_{\text{FRI query + PoW}}$$
- **Proven Unique-Decoding Bound (BCIKS20 Theorem 1.2, $\delta = \frac{1 - \rho}{2}$):**
  $$\varepsilon_{\text{UD}} = \frac{L |D_0| + \sum_{r=0}^{R-1} |D_r| + d_{\max} + M_{\text{AIR}} - 1}{F} + 2^{-\text{powBits}} \cdot \left(\frac{1 + \rho}{2}\right)^q$$

| Error Component | Profile A: "100-bit" (`logBlowup=4`, $\rho=1/16$, $q=21$, `pow=16`) | Profile B: "115-bit" (`Deploy.s.sol` default: `logBlowup=3`, $\rho=1/8$, $q=33$, `pow=16`) |
|---|---|---|
| **Conjectured:** AIR + OOD ($z, \alpha$) | $2^{-111.60}$ | $2^{-111.60}$ |
| **Conjectured:** DEEP + FRI commit | $2^{-117.98}$ | $2^{-117.98}$ |
| **Conjectured:** FRI query + PoW | $2^{-100.00}$ ($21 \times 4 + 16$) | $2^{-115.00}$ ($33 \times 3 + 16$) |
| **TOTAL CONJECTURED SECURITY** | **100.00 bits** | **111.45 bits** *(claimed 115)* |
| **Proven BCIKS20:** Optimal $m$ / list size $\mathcal{L}$ | $m = 12$, $\mathcal{L} \le 50.0$ | $m = 10$, $\mathcal{L} \le 29.7$ |
| **Proven BCIKS20:** OOD + AIR (list-dec) | $2^{-105.99}$ | $2^{-106.74}$ |
| **Proven BCIKS20:** DEEP $\gamma$-batching CA | $2^{-60.25}$ | $2^{-65.51}$ |
| **Proven BCIKS20:** FRI commit ($R = 8$) | $2^{-65.62}$ | $2^{-70.88}$ |
| **Proven BCIKS20:** FRI query + PoW | $2^{-56.76}$ *(ceiling $58.00$b)* | $2^{-63.18}$ *(ceiling $65.50$b)* |
| **TOTAL PROVEN BCIKS20 JOHNSON** | **56.64 bits** | **62.91 bits** |
| **TOTAL PROVEN UNIQUE-DECODING** | **35.16 bits** | **43.39 bits** |
| **Post-Quantum Note (Grover on PoW)** | PoW drops $16 \to 8$ bits (**48.64b** BCIKS20 / **92.00b** conj.) | PoW drops $16 \to 8$ bits (**54.91b** BCIKS20 / **107.00b** conj.) |

> **Field-Size Ceiling under BCIKS20:** Over $\mathbb{F}_{p^4}$ ($|\mathbb{F}_{p^4}| \approx 2^{123.95}$), the BCIKS20 parameterized-curve commit term $\frac{L(m+1/2)^7 |D_0|^2}{3\rho^{3/2} F}$ caps proven BCIKS20 Johnson security at **73.07 bits** ($\rho = 1/16$) and **76.57 bits** ($\rho = 1/8$) even as $q \to \infty$. Reaching $\ge 100$ bits of *proven* BCIKS20 soundness requires a larger extension field (e.g., $\mathbb{F}_{p^5}$ or $\mathbb{F}_{p^6}$, or BabyBear/Goldilocks extension) or higher query counts in the unique-decoding regime ($q \ge 80$ yields $82.4$ bits at $\rho = 1/8$).

---

## 3. Summary of Findings

| ID | Severity | Component | Title |
|---|---|---|---|
| **C-01** | **CRITICAL** | Poseidon2 / Pool / AIR | Un-feed-forwarded truncated Poseidon2 permutation allows <1 ms preimage forgery & total pool drain |
| **C-02** | **HIGH** | StarkVerifier / Prover / Spec | Proven BCIKS20 Johnson soundness is only 56.6–62.9 bits; conjectured 115-bit profile caps at 111.5 bits |
| **C-03** | **HIGH** | Prover ZK Blinding / Spec | Unblinded quotient chunks & unblinded FRI layers/finalPoly break ZK simulatability and invalidate `2q+2 < 320` |
| **C-04** | **MEDIUM** | Poseidon2 / AIR | Zero domain separation between note commitment, Merkle internal node, and nullifier hash |
| **C-05** | **MEDIUM** | StarkVerifier / Prover | Incomplete OOD point domain exclusion (`z == 0`, `z in D_0`, `g*z in D_0` unchecked in Solidity; none checked in Rust) |
| **C-06** | **MEDIUM** | WhirVerifier (unused) | Basis mismatch (`evaluateHypercube` vs. `evalPolyAtBase`) on `finalPoly` and hardcoded `powBits = 0` in final sumcheck |
| **C-07** | **MEDIUM** | FriWhirCore (unused) | Standalone `FriWhirCore.verifyFri` never validates Merkle authentication path depth |
| **C-08** | **LOW** | StarkPool / Deploy / AIR | Hardcoded Depth-20 AIR vs. configurable `StarkPool` tree depth (`1..31`) risks permanent fund lock |
| **C-09** | **LOW** | StarkVerifier | Missing `domainShift` coset-disjointness check in constructor & unvalidated `powWitness` malleability when `FRI_POW_BITS == 0` |
| **C-10** | **LOW** | StarkVerifier / Prover | Off-by-one degree slack in DEEP-ALI + FRI permits degree-$N$ (`1024`) trace/quotient polynomials |
| **C-11** | **INFO** | StarkVerifier / KeccakMerkleVerifier | Hardcoded inline-assembly revert selector `0xf512b678` does not match `FieldElementOutOfRange(uint256)` (`0xaf036cfb`) |

---

## 4. Detailed Findings

### [C-01] CRITICAL — Un-Feed-Forwarded Truncated Poseidon2 Permutation Allows Instant (<1 ms) Preimage Forgery & Total Pool Drain

- **Locations:**
  - `contracts/src/pool/Poseidon2KoalaBear16.sol:78-93` (`compress`), `:155-227` (`compressBytes32`)
  - `contracts/src/verifier/Poseidon2Air.sol:16-18`, `:192-229`, `:233-314`, `:327-358`
  - `contracts/src/pool/IncrementalMerkleTree.sol:22` (`ZERO_VALUE`), `:88-128` (`zeros`, `_hashLeftRight`)
  - `prover-zk/src/poseidon2.rs:176-184` (`compress`)
  - `prover-zk/src/air.rs:84-108`

- **Root Cause & Mathematical Proof:**
  Every 2-to-1 hash in the protocol — note commitments, Merkle tree internal nodes, and nullifier hashes — is defined as a raw truncated permutation with **zero Davies-Meyer feed-forward and zero fixed capacity**:
  $$\operatorname{compress}(L, R) = P(L \mathbin{\|} R)[0..8], \qquad L, R \in \mathbb{F}_p^8$$
  where $P : \mathbb{F}_p^{16} \to \mathbb{F}_p^{16}$ is Plonky3's width-16 Poseidon2 permutation (`default_koalabear_poseidon2_16`).

  Every single step of $P$ is efficiently invertible over KoalaBear ($p = 2^{31} - 2^{24} + 1 = 2{,}130{,}706{,}433$):
  1. **S-box $x \mapsto x^3$:** Since $p - 1 = 2^{24} \cdot 127$ and $\gcd(3, p - 1) = 1$, the inverse is $x \mapsto x^d \bmod p$ with $d = 3^{-1} \bmod (p - 1) = 1{,}420{,}470{,}955$.
  2. **External linear layer $M_E = (I_4 + J_4) \otimes M_4$:** $\det(I_4 + J_4) = 5 \not\equiv 0 \pmod p$ and $\det(M_4) = -35 \not\equiv 0 \pmod p$, so $M_E^{-1}$ is an explicit linear map.
  3. **Internal diffusion layer $M_I = \mathbf{1}\mathbf{1}^T + \operatorname{Diag}(V)$:** By the Matrix Determinant Lemma, $\det(M_I) = (\prod_i V_i)(1 + \sum_i V_i^{-1})$ with $1 + \sum_i V_i^{-1} \equiv 2{,}130{,}706{,}419 \not\equiv 0 \pmod p$, so $M_I^{-1}$ is given explicitly by Sherman-Morrison.

  Therefore, for **any** target 8-limb digest $Y \in \mathbb{F}_p^8$ and **any** arbitrary right-half padding $Z \in \mathbb{F}_p^8$, computing
  $$(L \mathbin{\|} R) = P^{-1}(Y \mathbin{\|} Z)$$
  takes ~28 inverse rounds (<50 µs on a single CPU core) and satisfies $\operatorname{compress}(L, R) = P(L \mathbin{\|} R)[0..8] = Y$ **identically**. This produces $p^8 \approx 2^{248}$ distinct valid preimages for any target $Y$.

- **Exploit Scenarios (100% Pool Drain):**
  1. **Zero-Deposit Withdrawal of Empty Leaves (`ZERO_VALUE = [0; 8]`):** Every `StarkPool` initializes all unused leaf positions `nextIndex .. 2^20 - 1` to `ZERO_VALUE = [0; 8]`. As soon as the pool holds any ETH (even 1 deposit from a victim at leaf 0):
     - The attacker chooses any unused index $k \in [\text{nextIndex}, 2^{20}-1]$ (e.g., $k = 1$) and computes the public Merkle path to the current on-chain `root`.
     - The attacker picks any random $Z_i \in \mathbb{F}_p^8$, computes $(\text{secret}_i \mathbin{\|} \text{nullifier}_i) = P^{-1}([0; 8] \mathbin{\|} Z_i)$, so $\operatorname{compress}(\text{secret}_i, \text{nullifier}_i) = [0; 8]$.
     - The attacker computes $\text{nullifierHash}_i = \operatorname{compress}(\text{nullifier}_i, \text{domainTag}(\text{chainId}, \text{poolAddress}))$ and runs the **unmodified honest prover** `prove_withdraw`.
     - `StarkVerifier.verifyProof` returns `true` and `StarkPool.withdraw` pays `DENOMINATION` ETH. Repeating with $Z_1, Z_2, \dots$ yields fresh unspent `nullifierHash_i` values and drains **100% of ETH in the pool** without ever calling `deposit()`.
  2. **Victim Commitment Hijacking (Even in a 100%-Full Tree):** For any public `Deposit(commitment, leafIndex, timestamp)` event, computing $(\text{secret}_i \mathbin{\|} \text{nullifier}_i) = P^{-1}(\text{commitment} \mathbin{\|} Z_i)$ lets an attacker withdraw against that leaf arbitrarily many times with distinct nullifier hashes.
  3. **Merkle Tree Second-Preimage Forgery:** Any internal Merkle node $H = \operatorname{compress}(A, B)$ admits $2^{248}$ second preimages $(A', B') = P^{-1}(H \mathbin{\|} Z)$ in <50 µs, completely breaking Merkle binding.

- **Concrete Minimal Fix:**
  1. **Add Davies-Meyer / MMO feed-forward to 2-to-1 Merkle compression** in `Poseidon2KoalaBear16.sol`, `poseidon2.rs`, and `Poseidon2Air.sol` (and recompute `IncrementalMerkleTree.zeros(1..31)`):
     $$\operatorname{compress}_{\text{FF}}(L, R)[i] = \bigl(P(L \mathbin{\|} R)[i] + L[i] + R[i]\bigr) \bmod p \quad (\text{or } + L[i]\text{, note } + L[i] + R[i]\text{ also avoids trivial } \operatorname{compress}(L, R)=L\text{ self-loops}).$$
     In `Poseidon2Air.sol`, `aux[0..7]` is unused after Row 32 (`L_32`), so `aux[0..7]` can be repurposed across Blocks `1..21` to carry `L[0..7]` (or `L[i] + R[i]`) from Step 0 to Step 29 with **zero extra trace columns**, enforcing `digest[i] == state[29][i] + aux[i]`.
  2. **For note commitments (and best-practice domain separation, see C-04):** Prefer a **2-permutation sponge with 8-limb fixed capacity** (`s = P(secret || IV_COMMIT); s[0..8] += nullifier; commitment = P(s)[0..8]`), which adds only 1 block (32 rows) out of the 10 spare blocks and achieves provable indifferentiability up to $2^{124}$ queries in the ideal permutation model.
  3. Replace `ZERO_VALUE = bytes32(0)` in `IncrementalMerkleTree.sol:22` with a nothing-up-my-sleeve canonical digest (e.g., derived from `keccak256("STARK-ETH-POOL-ZERO-LEAF-V0.1")`) as defense-in-depth.

---

### [C-02] HIGH — Proven BCIKS20 Johnson-Bound Soundness Is Only 56.6–62.9 Bits (and Conjectured 115-Bit Profile Caps at 111.5 Bits)

- **Locations:**
  - `contracts/src/verifier/StarkVerifier.sol:18-20`, `:72-120`
  - `contracts/script/Deploy.s.sol:49-55`
  - `prover-zk/src/prover.rs:32-66` (`ProverConfig::conjectured_security_bits`)
  - `SPEC-ZK.md:64-69`

- **Root Cause:**
  `ProverConfig::conjectured_security_bits()` (`prover.rs:63-65`) computes only `fri_num_queries * log_blowup + fri_pow_bits`, which:
  1. **Assumes the unproven capacity conjecture** ($\delta \to 1 - \rho$, giving $\log_2(1/\rho)$ bits per query instead of the proven Johnson limit $\frac{1}{2}\log_2(1/\rho)$ bits per query). Under the proven **BCIKS20** Johnson bound, Profile A yields **56.64 bits** and Profile B yields **62.91 bits** (full breakdown in Section 2).
  2. **Ignores OOD + AIR union-bound terms:** Even under the conjectured capacity bound, the OOD Schwartz-Zippel + AIR $\alpha$-batching error is $\frac{5120 + 124}{|\mathbb{F}_{p^4}|} \approx 2^{-111.60}$, capping Profile B at **111.45 bits** rather than 115 bits.
  3. **Ignores quantum PoW halving:** Under Grover's algorithm, `friPowBits = 16` contributes only **8 bits** of post-quantum work (though `THREAT_MODEL.md` targets post-quantum security).

- **Impact:**
  Deployers using `Deploy.s.sol` defaults or `SPEC-ZK.md` profiles believe they have 100–115 bits of security, whereas proven soundness is 56.6–62.9 bits (within reach of well-resourced classical adversaries if any Reed-Solomon proximity gap conjecture fails) and even conjectured security for Profile B is overstated by ~3.5 bits.

- **Concrete Minimal Fix:**
  - Document **both** conjectured and proven BCIKS20 Johnson security bits honestly in `SPEC-ZK.md`, `THREAT_MODEL.md`, and `ProverConfig` (and cap `conjectured_security_bits()` by the OOD/AIR union bound $\approx 111.5$ bits).
  - For Alpha testnet: explicitly label current $\mathbb{F}_{p^4}$ profiles as *conjectured-bound* (~100b / ~111b conjectured; ~57b / ~63b proven BCIKS20).
  - For mainnet / $\ge 100$-bit *proven* soundness: increase query count (e.g., $q \ge 42$ at $\rho = 1/16$ + higher PoW, coupled with **C-03** FRI masking so extra queries do not erode ZK) and move OOD/DEEP/FRI challenges to a larger extension field (e.g., $\mathbb{F}_{p^5} \approx 2^{155}$ or $\mathbb{F}_{p^6} \approx 2^{186}$) to lift the BCIKS20 commit-phase ceiling above 100 bits.

---

### [C-03] HIGH — Incomplete Zero-Knowledge Blinding: Unblinded Quotient Chunks `Q_0..Q_3` & Unblinded FRI Oracle Break ZK Simulatability and Invalidate `SPEC-ZK.md`'s `2q + 2 < 320` Claim

- **Locations:**
  - `prover-zk/src/prover.rs:204-246` (unblinded quotient chunk split `Q_0..Q_3`)
  - `prover-zk/src/prover.rs:322-404` (unblinded DEEP oracle `deep_layer0`, FRI layers `f_1..f_7`, `final_poly`)
  - `prover-zk/src/air.rs:90-128` (`cols[COL_PATH_BIT]` zeroed on 684 unused active rows; 320 blinding rows on `704..1023`)
  - `SPEC-ZK.md:59-63`

- **Mathematical Analysis:**
  1. **What DOES hold (trace-only openings):** Each secret-bearing column $T_j(X) = W_j(X) + R_j(X)$ ($j \in \{0..24\}$) has blinding polynomial $R_j(X) = Z_{\text{active}}(X) \cdot \tilde{R}_j(X)$ where $Z_{\text{active}}(X) = \prod_{t=0}^{703}(X - g^t)$ and $\tilde{R}_j \in \mathbb{F}_p[X]_{<320}$ is uniform. Because $Z_{\text{active}}$ has no roots on $D_0 \cup \{z, gz\}$, the direct trace + OOD evaluations $\{T_j(x_i), T_j(-x_i), T_j(z), T_j(gz)\}$ impose **$2q + 8$** base-field $\mathbb{F}_p$-linear equations per column (**not** $2q + 2$, because $T_j(z), T_j(gz) \in \mathbb{F}_{p^4}$ each impose 4 $\mathbb{F}_p$ equations!). For $q = 21$ ($50 < 320$) and $q = 33$ ($74 < 320$), the Vandermonde evaluation matrix has full rank, so trace-only openings are individually uniform.
  2. **Why full-proof Zero-Knowledge FAILS:**
     - **Unblinded Quotient Chunks (`prover.rs:221-246`):** $Q(X) = C(T(X), T(gX))/Z_H(X)$ is sliced deterministically into `Q_0, Q_1, Q_2, Q_3` with **zero independent masking**. At every queried point $x \in \{x_i, -x_i\}$, the proof opens both $T(x)$ and $Q_0(x), \dots, Q_3(x)$. From $Q(x) = \sum_{k=0}^3 x^{kN} Q_k(x)$, an attacker immediately computes $C(T(x), T(gx)) = Z_H(x) Q(x)$, subtracting known $T(x)$ terms to extract an **exact $\mathbb{F}_{p^4}$-linear equation (4 $\mathbb{F}_p$ equations) on the unqueried shifted trace row $T(gx)$** at every single opened point ($8q$ extra equations). Moreover, `Q_0..Q_3` are deterministic degree-3 functions of $(W + R)$ (with $\deg(Q_3) \le 988 < 1023$ leaving 35 top coefficients identically zero); there is **no valid statistical/perfect ZK simulator** for unblinded cubic quotient chunks.
     - **Unblinded FRI Layers & `finalPoly` (`prover.rs:322-404`):** `deep_layer0` has no dedicated random FRI masking polynomial $M(X) \in \mathbb{F}_{p^4}[X]_{<N}$ (unlike ethSTARK §5.10 / Haböck24 / Plonky3 ZK). By direct-sum decomposition of $\mathbb{F}_{p^4}[X]_{<1024} \cong \mathbb{F}_{p^4}[X]_{<4} \oplus \bigoplus_{r=0}^7 \mathbb{F}_{p^4}[X]_{<2^{9-r}}$, the **exact** number of independent $\mathbb{F}_{p^4}$-linear functionals of $D(X)$ revealed by FRI + `finalPoly` is:
       $$\operatorname{Rank}_{\text{FRI}} = 4 + \sum_{r=0}^{7} \min\bigl(K_r,\; 2^{9-r}\bigr)$$
       where $K_r$ is the number of distinct coset pairs opened at round $r$ (Monte Carlo verified over 1,000 trials):
       - Profile A ($q = 21$, $\rho = 1/16$): **136.2 avg (max 137)** $\mathbb{F}_{p^4}$-functionals (vs. `44` claimed in `SPEC-ZK.md`).
       - Profile B ($q = 33$, $\rho = 1/8$): **193.0 avg (max 196)** $\mathbb{F}_{p^4}$-functionals (vs. `68` claimed in `SPEC-ZK.md`).
       - Notice that **all 25 trace columns combine into a single 320-dim $\mathbb{F}_{p^4}$-subspace** $Z_{\text{active}}(X) \cdot \mathbb{F}_{p^4}[X]_{<320}$ inside $D(X)$. If $q$ is raised to $\ge 68$ (e.g., to lift proven Johnson soundness), $\operatorname{Rank}_{\text{FRI}} + 2 > 320$, completely exhausting trace blinding in $D(X)$!
     - **Unrandomized `path_bit` (`air.rs:91-97`):** `cols[COL_PATH_BIT]` is left hardcoded to `0` on all 684 non-chaining active rows rather than populated with random bits in `{0, 1}`.

- **Concrete Minimal Fix:**
  1. **Commit a dedicated random FRI/DEEP masking polynomial** $M(X) \in \mathbb{F}_{p^4}[X]_{<N}$ (or 4 base columns / 1 Ext4 column committed in the quotient Merkle tree alongside `Q_0..Q_3`, evaluated at $z$, and batched into DEEP with weight $\gamma^{56}$). Because $M(X)$ is uniform of full degree $< N$, all FRI layers `f_1..f_7` and `finalPoly` become **perfectly uniform** independent of $W$, $T$, and $Q$ (Haböck 2024 / ethSTARK §5.10).
  2. **Randomize `Q_0..Q_3` chunk boundaries** (or use random quotient blinding polynomials) AND ensure the trace blinding count $b$ satisfies $b > 2q + 8 + \text{shifted-query leakage}$ (320 is ample for trace columns once $M(X)$ masks FRI).
  3. Populate all 684 non-chaining active rows of `cols[COL_PATH_BIT]` with independent CSPRNG bits in `{0, 1}`.
  4. Correct the blinding budget equations in `SPEC-ZK.md:59-63`.

---

### [C-04] MEDIUM — Zero Domain Separation Between Note Commitment, Merkle Internal Node, and Nullifier Hash

- **Locations:**
  - `contracts/src/pool/Poseidon2KoalaBear16.sol:78-93`
  - `contracts/src/verifier/Poseidon2Air.sol:16-18`, `:192-229`, `:335-358`
  - `prover-zk/src/air.rs:77-108`

- **Root Cause:**
  All three distinct hash roles call the exact same un-tagged function `Poseidon2_16(left, right)[0..8]`:
  - `nullifierHash = Poseidon2_16(nullifier, domainTag(chainId, poolAddress))[0..8]`
  - `commitment    = Poseidon2_16(secret, nullifier)[0..8]`
  - `merkleParent  = Poseidon2_16(leftChild, rightChild)[0..8]`

  While `nullifierHash` places `domainTag(chainId, poolAddress)` in the right half, **note commitments and Merkle internal nodes are algebraically identical** (e.g., an internal node `H(C_A, C_B)` has the exact same form as a commitment with `secret = C_A, nullifier = C_B`), and a note with `nullifier = domainTag` produces `commitment == nullifierHash(secret)`. Fixed tree depth (20 blocks in `Poseidon2Air.sol`) prevents submitting a height-1 internal node as a depth-20 leaf directly, but lack of domain separation violates cryptographic hygiene and becomes exploitable under any future protocol extension (e.g., v0.2 Privacy Pools association sets, variable-depth subtrees, or multi-asset notes).

- **Concrete Minimal Fix:**
  Bind distinct, non-overlapping domain-separation IVs into each hash role as part of the **C-01** fix (e.g., `IV_COMMIT`, `IV_MERKLE`, `IV_NULLIFIER` in sponge capacity, or distinct feed-forward/input domain tags).

---

### [C-05] MEDIUM — Incomplete OOD Point Domain Exclusion (`z == 0`, `z ∈ D_0`, `g·z ∈ D_0` Unchecked in Solidity; Zero OOD Checks in Rust)

- **Locations:**
  - `contracts/src/verifier/StarkVerifier.sol:150-153`, `:444-449`
  - `prover-zk/src/prover.rs:250-251`, `:317-320`, `:537`

- **Root Cause:**
  - `StarkVerifier.sol:151` checks only `_isInTraceDomain(z)` ($z^{1024} == 1$, i.e., $z \in H$). It does **not** reject:
    1. `z == 0` (which collapses `dp.gz = g * z = 0 == dp.z`, merging the two DEEP poles at $X = 0$),
    2. `z ∈ D_0` or `g * z ∈ D_0` (the LDE coset `shift * <omega_lde>`).
  - If $z \in D_0$ or $gz \in D_0$, DEEP-ALI's domain-disjointness precondition ($z, gz \notin D_0$) is violated: `prover.rs:319-320` panics in `batch_inv_ef4`, and `StarkVerifier.sol:446` reverts with `ZeroExt4Inverse()` if the matching point is queried (or silently skips the pole if unqueried).
  - `prover.rs:537` (`verify_proof_bytes`) performs **no** OOD domain exclusion check at all — not even `_isInTraceDomain(z)`.

- **Impact:**
  Under a uniform random oracle over $\mathbb{F}_{p^4}$, accidental collision probability is $(2|D_0| + 1) / |\mathbb{F}_{p^4}| \approx 2^{-109}$, so direct exploitation is infeasible, but this is a formal DEEP-ALI soundness precondition gap and a Rust/Solidity verifier parity bug.

- **Concrete Minimal Fix:**
  In both `StarkVerifier.sol:151` and `prover.rs:250,537`, reject `z == 0`, `z ∈ H`, `z ∈ D_0`, and `g * z ∈ D_0`:
  ```solidity
  if (z == 0 || _isInTraceDomain(z) || _isInLdeDomain(z) || _isInLdeDomain(KoalaBearExt4.mulBase(z, Poseidon2Air.G_TRACE))) {
      revert InvalidOodPoint(z);
  }
  ```
  where `_isInLdeDomain(pt)` checks `(pt / DOMAIN_SHIFT)^{|D_0|} == 1` (requiring only `LOG_LDE_LEN` Ext4 squarings).

---

### [C-06] MEDIUM — Standalone `WhirVerifier.sol` Mixes Hypercube vs. Monomial Basis on `finalPoly` and Hardcodes Final Sumcheck `powBits = 0`

- **Locations:**
  - `contracts/src/verifier/WhirVerifier.sol:216` (hardcoded `0` instead of `cfg.finalRound.foldingPowBits`)
  - `contracts/src/verifier/WhirVerifier.sol:237` (`KoalaBearExt4.evaluateHypercube(finalPolyCopy, finalPoint)`)
  - `contracts/src/verifier/WhirVerifier.sol:333` (`FriWhirCore.evalPolyAtBase(proof.finalPoly, selVars[i])`)

- **Root Cause:**
  Although `WhirVerifier.sol` is not currently invoked by `StarkVerifier.sol` or `StarkPool.sol`, it is shipped in `contracts/src/verifier/` and advertised as a modular WHIR PCS verifier:
  1. **Line 216:** `_runSumcheck(..., cfg.finalSumcheckRounds, 0)` silently ignores `cfg.finalRound.foldingPowBits`, disabling PoW grinding on the final sumcheck rounds even when configured.
  2. **Lines 237 vs. 333:** The same array `proof.finalPoly` is evaluated as **Boolean hypercube evaluations** (Lagrange basis $\prod_i ((1-b_i)(1-r_i) + b_i r_i)$) in `evaluateHypercube` at line 237, AND as **univariate monomial coefficients** ($\sum_j c_j x^j$) in `evalPolyAtBase` at line 333. These represent inequivalent polynomials for general multilinear functions (which forced `WhirVerifier.t.sol:61-72` to construct a special rank-1 tensor product to pass).

- **Concrete Minimal Fix:**
  Either remove unused `WhirVerifier.sol` from the Alpha deployment bundle, or fix line 216 to pass `cfg.finalRound.foldingPowBits` and make `finalPoly` evaluation consistent in monomial/coefficient basis (using `evalMultilinearCoeffs` $\prod_i (1, r_i)$ at line 237 to match `evalPolyAtBase` at line 333).

---

### [C-07] MEDIUM — Standalone `FriWhirCore.verifyFri` Does Not Enforce Merkle Authentication Path Depth

- **Locations:**
  - `contracts/src/verifier/FriWhirCore.sol:252-258`
  - `contracts/src/verifier/KeccakMerkleVerifier.sol:106-132`

- **Root Cause:**
  `FriWhirCore.verifyFri` calls `KeccakMerkleVerifier.verifySinglePath(leafHash, cosetIdx, qp.merklePaths[r], roots[r], cfg.effectiveDigestBytes)` without checking `qp.merklePaths[r].length == curLogSize - 1`. `verifySinglePath` only checks `index < (1 << siblings.length)`, so a malicious prover can supply shorter authentication paths (whenever `cosetIdx < 2^depth`, including `depth = 0` when `cosetIdx == 0`) or padded deeper paths.

  *(Note: `StarkVerifier.sol` does **not** call `FriWhirCore.verifyFri`; it uses `_verifyMerklePathCalldata` with fixed `depth0 = LOG_LDE_LEN - 1` and `depthR = depth0 - r`, so `StarkVerifier.sol` is unaffected.)*

- **Concrete Minimal Fix:**
  Add `if (qp.merklePaths[r].length != curLogSize - 1) revert InvalidMerkleDepth(...)` inside `FriWhirCore.verifyFri` before calling `verifySinglePath`.

---

### [C-08] LOW — Hardcoded Depth-20 AIR vs. Configurable `StarkPool` Tree Depth (`1..31`)

- **Locations:**
  - `contracts/src/pool/StarkPool.sol:63-70`
  - `contracts/script/Deploy.s.sol:156-164`
  - `contracts/src/verifier/Poseidon2Air.sol:18`, `:354`

- **Root Cause:**
  `Poseidon2Air.sol` hardcodes exactly 20 Merkle levels (Blocks `2..21`, root check at `L_701`), whereas `StarkPool`'s constructor and `Deploy.s.sol` allow any `_merkleTreeLevels` in `1..31`. Because both contracts are immutable, deploying `StarkPool` with `MERKLE_TREE_LEVELS != 20` paired with `StarkVerifier` would permanently lock all deposited ETH (no valid withdrawal proof can exist).

- **Concrete Minimal Fix:**
  Validate `_merkleTreeLevels == 20` (or expose `MERKLE_DEPTH()` on `IStarkVerifier` and enforce `_merkleTreeLevels == _verifier.MERKLE_DEPTH()`) in `StarkPool`'s constructor and `Deploy.s.sol`.

---

### [C-09] LOW — Missing `domainShift` Coset-Disjointness Check & Unvalidated `powWitness` Malleability When `FRI_POW_BITS == 0`

- **Locations:**
  - `contracts/src/verifier/StarkVerifier.sol:81-89` (constructor)
  - `contracts/src/verifier/StarkVerifier.sol:202-206` (`powWitness` handling)

- **Root Cause:**
  1. Constructor checks `domainShift != 0 && domainShift < KoalaBear.MODULUS`, but does not check that the LDE coset $D_0 = \text{domainShift} \cdot \langle \omega_{\text{lde}} \rangle$ is disjoint from the trace subgroup $H$ (e.g., deploying with `domainShift = 1` makes $H \subset D_0$).
  2. When `FRI_POW_BITS == 0`, lines 202-206 read `powWitness` without checking `powWitness < KoalaBear.MODULUS` and without absorbing it into the transcript, allowing $2^{32}$ malleable proof encodings per valid proof (and diverging from Rust `prover.rs:607`, which rejects `powWitness >= MODULUS`).

- **Concrete Minimal Fix:**
  - In constructor, require `KoalaBear.pow(domainShift, uint256(1) << logLde) != 1` (ensuring $D_0 \cap H = \emptyset$).
  - When `FRI_POW_BITS == 0`, require `powWitness == 0` (or `KoalaBear.validate(powWitness)`).

---

### [C-10] LOW — Off-by-One Degree Slack in DEEP-ALI + FRI Permits Degree-$N$ (`1024`) Polynomials

- **Locations:**
  - `contracts/src/verifier/StarkVerifier.sol:98-99`, `:385-389`
  - `prover-zk/src/prover.rs:59-61`, `:391-401`

- **Root Cause:**
  Honest trace columns $T_j$ and quotient chunks $Q_k$ have degree $\le N - 1 = 1023$, so dividing by $(X - z)$ and $(X - gz)$ yields a DEEP polynomial $D(X)$ of degree $\le N - 2 = 1022$. However, FRI verifies $\deg(D) < N = 1024$ (`FINAL_POLY_LEN = 4` after $R = 8$ folds, i.e., $\deg(D) \le 1023$). Consequently, a cheating prover can commit to $T_j$ or $Q_k$ of degree $N = 1024$ (e.g., $T_j + c Z_H$), giving effective RS code dimension $N + 1 = 1025$ ($\rho_{\text{eff}} = 1025 / |D_0|$) and max AIR numerator degree $5120$ instead of $5084$.

- **Impact:**
  Does **not** break AIR soundness (for any degree-$\le 1024$ polynomial $T_j$, $C(T(X), T(gX)) \equiv Z_H(X) Q(X)$ still implies $C(T(x), T(gx)) = 0\ \forall x \in H$, and $1025 < (1 - \delta)|D_0|$ still forces $T_j \in \mathbb{F}_p[X]$), so impact is limited to a tiny effective rate shift ($\approx 0.1\%$) and spec inaccuracy.

- **Concrete Minimal Fix:**
  Either add a standard degree-adjustment term $X \cdot D(X)$ (testing $\deg(D) \le N - 2$ tightly) or document the exact verified degree bound $\deg(T_j), \deg(Q_k) \le N$ ($d_{\max} = 5120$) in `SPEC-ZK.md`.

---

### [C-11] INFO — Wrong Hardcoded Custom Error Selector in Inline Assembly Range Checks

- **Locations:**
  - `contracts/src/verifier/StarkVerifier.sol:472`
  - `contracts/src/verifier/KeccakMerkleVerifier.sol:47`

- **Root Cause:**
  Both functions revert on non-canonical limbs (`>= 0x7f000001`) using hardcoded selector `0xf512b678`, whereas `bytes4(keccak256("FieldElementOutOfRange(uint256)")) == 0xaf036cfb`. Reverts still execute identically (zero soundness impact), but off-chain tooling and Foundry `expectRevert(StarkVerifier.FieldElementOutOfRange.selector)` cannot decode the custom error.

- **Concrete Minimal Fix:**
  Replace `0xf512b678` with `0xaf036cfb` in both files.

---

## 5. Verified Invariants (Checked & Passed)

The following components were verified line-by-line and held up under adversarial review:

1. **AIR Algebraic Structure (`Poseidon2Air.sol` + `prover-zk/src/air.rs`):**
   - `active` column is uniquely constrained to `1` on rows `0..703` and `0` on rows `704..1023` (including wrap-around `1023 -> 0` via `(z - g^703)(z - g^1023)(active_next - active) == 0`, `L_0 * (active - 1) == 0`, `L_704 * active == 0`, and booleanity).
   - `path_bit` is strictly boolean-constrained on all active rows (`active * path_bit * (1 - path_bit) == 0`), and Merkle routing at Step 31 of Blocks `1..20` (`chainSel = active * P[31] * (z - g^31) * (z - g^703)`) cleanly routes `state[0..7]` to left (`tn[0..7]`) or right (`tn[8..15]`) without cross-block bleed at Block 0 (`g^31`) or Block 21 (`g^703`).
   - All 25 two-adic generators, 11 `Poseidon2Air` domain constants (`G_TRACE`, `OMEGA_32`, `G_29`, `G_31`, `G_32`, `G_701`, `G_703`, `G_704`, `G_1023`, `INV_32`, `INV_1024`), `DTH_ROOT`, `INTERNAL_DIAG`, and all 19 packed round-constant words (`RC_INIT`, `RC_FINAL`, `RC_INT`) were independently verified via Python to match Plonky3 bit-for-bit across `Poseidon2Air.sol`, `Poseidon2KoalaBear16.sol`, and `poseidon2.rs`.
   - $X^4 - 3$ is irreducible over KoalaBear ($\left(\frac{3}{p}\right) = -1$ and $4 \mid (p - 1)$), so $\mathbb{F}_{p^4}$ is a valid field; Frobenius inversion and `extrapolate012` in `KoalaBearExt4.sol` are exact and overflow-free.
   - `aux[0..7]` carries `nullifier` identically from Row 0 (`L_0`) to Row 32 (`L_32`), algebraically binding `commitment` and `nullifierHash` to the same `nullifier` (once **C-01** is fixed).
   - Max honest constraint degree is $5084 \implies \deg(Q) \le 4060 < 4096 = 4N$, fitting in `QUOTIENT_CHUNKS = 4`.
2. **Public Input & Fiat-Shamir Transcript Binding (`StarkVerifier.sol:134-232`, `KeccakTranscript.sol`):**
   - `DOMAIN_SEPARATOR` and all 7 public inputs (`root`, `nullifierHash`, `recipient`, `relayer`, `fee`, `chainId`, `poolAddress`) are absorbed before sampling `alpha`, `z`, `gamma`, `betas`, PoW witness, or query indices.
   - `root` and `nullifierHash` are canonicality-checked (`< MODULUS`) in `_absorbPublicInputs` and `Poseidon2Air.evaluateConstraintsAtOod`.
   - PoW grinding (`FRI_POW_BITS`) **is** verified on-chain (`StarkVerifier.sol:204`) after absorbing `finalPoly` and before sampling query indices.
3. **Calldata Validation & Keccak Merkle Security (`StarkVerifier.sol`, `KeccakMerkleVerifier.sol`, `merkle.rs`):**
   - Exact length check `proof.length != EXPECTED_PROOF_LEN` rejects empty, truncated, and trailing-byte proofs (`StarkVerifier.sol:129`).
   - Every base-field and Ext4 proof element in calldata (header OODs, `finalPoly`, trace/quotient/FRI query openings) is strictly range-checked `< MODULUS` (`0x7f000001`).
   - RFC-6962 domain separation (`0x00` leaf prefix, `0x01` internal node prefix) is consistently enforced in `StarkVerifier.sol`, `KeccakMerkleVerifier.sol`, and `prover-zk/src/merkle.rs`.
   - Sampling FRI query indices with replacement matches the exact $(1 - \delta)^q$ binomial query soundness analysis (no duplicate-index bypass).
4. **Canonical Commitment Validation on Deposit (`StarkPool.sol:83-85`):**
   - `StarkPool.deposit` calls `Poseidon2KoalaBear16.isCanonicalDigest(commitment)`, preventing users from depositing non-canonical `bytes32` values (`>= MODULUS` in any 32-bit lane) that would alias or lock funds.

---

## 6. Recommended Fix Order for Coordinated Patch Pass

1. **P0 — Blockers (Must Fix Before Alpha):**
   - **C-01 + C-04:** Add Davies-Meyer feed-forward (`+ L + R`) to 2-to-1 Merkle compression, switch `commitment` to a domain-separated sponge (or feed-forward + distinct IV), recompute `IncrementalMerkleTree.zeros(1..31)`, replace `ZERO_VALUE = bytes32(0)`, and update `Poseidon2Air.sol` + `prover-zk` + E2E test vectors.
   - **C-03:** Add a dedicated random FRI/DEEP masking polynomial $M(X) \in \mathbb{F}_{p^4}[X]_{<N}$ (eliminating FRI/`finalPoly` leakage and restoring ZK simulatability), randomize unused `path_bit` active rows, and fix `SPEC-ZK.md` blinding bounds.
   - **C-02:** Update `SPEC-ZK.md`, `THREAT_MODEL.md`, and `ProverConfig` to report exact union-bound conjectured AND proven BCIKS20 Johnson security bits, and decide whether Alpha explicitly targets conjectured-bound testing or bumps parameters/extension field for proven $\ge 100$-bit security.
2. **P1 — Pre-Alpha Hardening:**
   - **C-05:** Enforce full OOD exclusion (`z == 0`, `z ∈ H`, `z ∈ D_0`, `g*z ∈ D_0`) in both `StarkVerifier.sol` and `prover-zk/src/prover.rs`.
   - **C-06 + C-07:** Fix or remove unused `WhirVerifier.sol` and add path-depth validation to `FriWhirCore.verifyFri`.
   - **C-08 + C-09 + C-10 + C-11:** Lock `StarkPool` tree depth to 20, validate `domainShift` disjointness and `powWitness == 0` when `FRI_POW_BITS == 0`, document/tighten off-by-1 degree slack, and fix error selector `0xaf036cfb`.
