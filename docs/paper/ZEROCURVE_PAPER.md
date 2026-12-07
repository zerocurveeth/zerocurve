# ZeroCurve: A Curve-Free, Post-Quantum Ethereum L1 Privacy Pool with Tornado Cash Privacy Parity

**Authors:** ZeroCurve Protocol Research & Security Engineering  
**Date:** December 7, 2026  
**Version:** v0.1.1-alpha Technical Paper (Live Ethereum Sepolia `5/7/34/20` Verified)  
**Keywords:** Ethereum L1, Privacy Pools, Zero-Knowledge STARKs, FRI, DEEP-ALI, KoalaBear, Poseidon2, Post-Quantum Cryptography, BN254 Deprecation

---

## Abstract

On December 6, 2026, the Ethereum Foundation issued a formal security advisory warning against reliance on the BN254 (`alt_bn128`) pairing-friendly elliptic curve for high-value and long-lived Ethereum zero-knowledge applications, citing compounding classical cryptanalytic erosion, AI-assisted algebraic attacks, and quantum discrete-logarithm risk. Existing immutable Ethereum privacy pools—including Tornado Cash Classic, legacy Privacy Pools, and RAILGUN—are permanently bound to BN254 Groth16 or PLONK verifiers, exposing locked ETH balances to catastrophic proof-forgery drains if BN254 soundness falls. Crucially, wrapping a hash-based STARK inside a BN254 SNARK for cheaper L1 gas does *not* resolve this exposure, because breaking outer BN254 soundness suffices to forge arbitrary withdrawals without ever solving the inner STARK.

We present **ZeroCurve** (`zerocurve-eth` v0.1.1-alpha), an immutable, non-custodial, fixed-denomination Ethereum L1 ETH privacy pool verified **directly on the EVM by a pure hash-based ZK-STARK verifier** with **zero elliptic curves, zero pairings, zero BN254/BLS12-381 precompiles, and zero trusted setup**. ZeroCurve combines: (i) a domain-separated two-permutation **Poseidon2-KoalaBear16** sponge note commitment and **Davies-Meyer feed-forward** 2-to-1 Merkle/nullifier compression over the 31-bit KoalaBear field ($p = 2^{31} - 2^{24} + 1$), (ii) a **3-layer zero-knowledge blinded DEEP-ALI / radix-2 FRI** proof system over $\mathbb{F}_{p^4}$ with Keccak-256 Fiat-Shamir and RFC-6962 Merkle commitments parameterized at **`5/7/34/20`** (`120,756 B` constant proof, `~121.1 KiB` EIP-1559 RLP transaction strictly beneath Ethereum L1's `128 KiB` DevP2P mempool cap, `7.89M–8.08M` live Sepolia withdrawal gas), (iii) an EIP-170 compliant (`< 24 KB`) Solidity verifier with zero-copy calldata evaluation, and (iv) a 100% static IPFS-safe browser WebAssembly prover and zero-log HTTP/`.onion` reference relayer. We provide a formal zero-knowledge proof sketch via Gaussian-elimination surjectivity, an exact union-bound soundness analysis comparing conjectured capacity bounds against proven BCIKS20 Johnson bounds (including a quintic $\mathbb{F}_{p^5}$ / sextic $\mathbb{F}_{p^6}$ roadmap for $>100$-bit and $>128$-bit proven post-quantum soundness), a formal privacy-parity analysis against Tornado Cash Classic, live Ethereum Sepolia verification results (5/5 Sourcify `exact_match`, 7/7 withdrawals including browser WASM, 7/7 red-team attack reverts), 42,500+ deep fuzz and stateful invariant runs with 0 bugs, and full disclosure of all 28 closed findings from our internal cryptographic, Solidity, prover, and client-privacy red-team audits.

---

## 1. Motivation: The BN254 Cliff & Why Wrapper SNARKs Fail

### 1.1 The December 6, 2026 BN254 Security Advisory

For nearly a decade, Ethereum's on-chain zero-knowledge ecosystem has centered on the BN254 (`alt_bn128`) pairing-friendly elliptic curve via EIP-196/EIP-197 precompiles (`0x06` `ecAdd`, `0x07` `ecMul`, `0x08` `ecPairing`). BN254 was originally targeted at ~128 bits of classical security, before Tower Number Field Sieve (TNFS) and extended NFS algorithms lowered its concrete pairing security well below 100 bits. On **December 6, 2026**, the Ethereum Foundation formally advised protocols securing long-term value to migrate off BN254, highlighting three converging threats:

1. **Sub-100-bit classical pairing margin & AI-assisted cryptanalysis:** Algorithmic advances in special-number-field sieve parameter selection and automated algebraic search continue to compress BN254's classical margin below modern 128-bit institutional standards.
2. **Quantum break via Shor's algorithm:** Any cryptographically relevant quantum computer (CRQC) solves the discrete logarithm problem over BN254, BLS12-381, and BabyJubjub in polynomial time.
3. **Trusted setup toxic waste:** Groth16 and KZG-based SNARKs depend on structured reference strings (SRS); compromise of ceremony toxic waste permits silent, undetectable proof forgery.

### 1.2 Asymmetry of Soundness Breaks in Immutable Privacy Pools

In a fixed-denomination privacy pool holding $V$ ETH across $M$ active deposits, a soundness break is **existentially fatal**:

- **Total Pool Drain via Proof Forgery:** An adversary who breaks Groth16/PLONK soundness over BN254 (via classical pairing inversion, quantum Shor's algorithm, or SRS trapdoor recovery) can synthesize valid withdrawal proofs for arbitrary unspent `nullifierHash` values against the current Merkle root without possessing any deposited note, draining **100% of ETH** in a single block.
- **Immutability Trap:** Tornado Cash Classic and similarly immutable pools intentionally burned all governance and upgrade keys so no administrator could censor or seize funds. That same immutability prevents them from upgrading their on-chain verifier contract off BN254.
- **Why STARK-in-BN254-SNARK Wrappers Do Not Solve the Problem:** A common engineering pattern compresses a large STARK proof (tens to hundreds of kilobytes) by verifying the STARK inside an outer Groth16 or PLONK proof over BN254 (`~256 B`, `~220k` L1 gas). While gas-efficient, **security is strictly bounded by the weakest verifier layer**:
  $$\Pr[\text{forge outer SNARK}(\pi_{\text{STARK}})] \;\ge\; \Pr[\text{break BN254 Groth16 soundness}].$$
  An adversary who breaks BN254 soundness completely bypasses the inner STARK, forging an outer proof asserting *"I verified a valid STARK withdrawal"* without ever producing one.

### 1.3 Design Thesis of ZeroCurve

ZeroCurve eliminates elliptic curves from the entire privacy-pool trust boundary:

1. **Zero Curves, Zero Pairings, Zero Trusted Setup:** Every cryptographic primitive is hash- or coding-theoretic—**KoalaBear** prime-field arithmetic, **Poseidon2-KoalaBear16**, **Keccak-256**, and **DEEP-ALI + radix-2 FRI**. Neither the Solidity contracts nor the Rust/WASM prover invokes `0x06`, `0x07`, `0x08`, or any elliptic-curve arithmetic.
2. **Direct L1 EVM Verification (`< 24 KB` EIP-170):** Verification executes natively in pure Solidity + Yul on Ethereum L1 without any SNARK wrapper.
3. **Tornado Cash Classic Privacy & Immutability Parity:** Fixed denominations (`0.1 / 1 / 10 ETH`), zero admin/owner/pause/upgrade keys, identical `Deposit`/`Withdrawal` event and storage footprints, constant witness-independent proof size and gas, and 3-layer zero-knowledge blinding.
4. **Zero-Backend Client-Side WASM Proving:** Notes and STARK proofs are generated strictly inside the user's browser Web Worker (`~125.2 KiB` gzipped WASM) from a static IPFS bundle.

---

## 2. Protocol Specification

### 2.1 Immutable Fixed-Denomination ETH Pool (`StarkPool.sol`)

Each `StarkPool` deployment is parameterized at construction by three immutable constants: a fixed wei denomination $D \in \{0.1, 1, 10\}\text{ ETH}$, a verified `IStarkVerifier` contract address $V$ (enforcing `V.code.length > 0` and `V.MERKLE_TREE_LEVELS() == LEVELS == 20`), and Merkle tree depth $L = 20$ (capacity $2^{20} = 1{,}048{,}576$ deposits). The contract exposes only two state-changing entrypoints:

1. **`deposit(bytes32 commitment)` (`payable`, `nonReentrant`):**
   - Requires `msg.value == DENOMINATION`, `commitment != bytes32(0)`, `commitment != ZERO_VALUE`, `isCanonicalDigest(commitment)` (all eight big-endian 32-bit limbs strictly less than $p = \texttt{0x7f000001}$), and `!commitments[commitment]`.
   - Records `commitments[commitment] = true`, appends `commitment` at `leafIndex = nextIndex` in the depth-20 incremental Merkle tree, updates the 30-root circular buffer `roots[0..29]`, and emits `Deposit(commitment, leafIndex, block.timestamp)`.
2. **`withdraw(bytes proof, bytes32 root, bytes32 nullifierHash, address recipient, address relayer, uint256 fee)` (`nonReentrant`):**
   - Validates `recipient != address(0)`, `fee <= DENOMINATION`, `(fee == 0 || relayer != address(0))`, `!nullifierHashes[nullifierHash]`, and `isKnownRoot(root)` (checking the 30-root ring buffer and rejecting `bytes32(0)`).
   - Constructs the 7-field public-input tuple:
     $$\mathbf{x}_{\text{pub}} = \bigl(\text{root},\; \text{nullifierHash},\; \text{recipient},\; \text{relayer},\; \text{fee},\; \texttt{block.chainid},\; \texttt{address(this)}\bigr)$$
     and requires `VERIFIER.verifyProof(proof, x_pub) == true`.
   - Follows strict Checks-Effects-Interactions: marks `nullifierHashes[nullifierHash] = true`, emits `Withdrawal(recipient, nullifierHash, relayer, fee)`, and transfers `DENOMINATION - fee` to `recipient` and `fee` to `relayer` using returndata-free low-level assembly (`call(gas(), to, amount, 0, 0, 0, 0)`) to prevent `--via-ir` `extract_returndata()` memory-bomb griefing (`S-04`).

### 2.2 In-Circuit Hash Construction & Lesson from Audit Finding `C-01`

A core architectural lesson from our cryptographic red-team audit (`C-01`, `C-04`) is that **naive truncation of a width-16 Poseidon2 permutation is fatally insecure as a 2-to-1 hash**.

**Proposition 1 (Trivial Preimage Inversion of Raw Truncated Poseidon2-KoalaBear16).**  
*Let $P : \mathbb{F}_p^{16} \to \mathbb{F}_p^{16}$ be Plonky3's `default_koalabear_poseidon2_16()` permutation over KoalaBear ($p = 2^{31} - 2^{24} + 1$). Define the naive compression $h_{\text{raw}}(L, R) := P(L \mathbin{\|} R)[0..8]$ for $L, R \in \mathbb{F}_p^8$. Then for any target digest $Y \in \mathbb{F}_p^8$ and any $Z \in \mathbb{F}_p^8$, a valid preimage $(L, R)$ satisfying $h_{\text{raw}}(L, R) = Y$ can be computed in $O(1)$ time ($\approx 50\,\mu\text{s}$), yielding $p^8 \approx 2^{248}$ distinct preimages.*

*Proof.* Every round operation of $P$ is efficiently invertible over $\mathbb{F}_p$:
1. The S-box $x \mapsto x^3$ satisfies $\gcd(3, p - 1) = \gcd(3, 2^{24} \cdot 127) = 1$, with inverse $x \mapsto x^d \bmod p$ for $d = 3^{-1} \bmod (p - 1) = 1{,}420{,}470{,}955$.
2. The external linear layer $M_E = (I_4 + J_4) \otimes M_4$ satisfies $\det(I_4 + J_4) = 5 \not\equiv 0 \pmod p$ and $\det(M_4) = -35 \not\equiv 0 \pmod p$.
3. The internal diffusion layer $M_I = \mathbf{1}\mathbf{1}^T + \operatorname{Diag}(V)$ has $1 + \sum_{i=0}^{15} V_i^{-1} \equiv 2{,}130{,}706{,}419 \not\equiv 0 \pmod p$, so $M_I^{-1}$ is explicitly given by Sherman-Morrison.

Hence $(L \mathbin{\|} R) := P^{-1}(Y \mathbin{\|} Z)$ satisfies $P(L \mathbin{\|} R)[0..8] = Y$ identically. In an unhardened pool, inverting $Y = \texttt{ZERO\_VALUE}$ (present at every empty leaf `nextIndex .. 2^20 - 1`) or any victim's public deposit `commitment` yields unlimited fresh `(secret, nullifier)` pairs and drains 100% of the pool without depositing. $\square$

**Hardened Hash Suite (Post-Remediation `C-01` + `C-04`):** ZeroCurve replaces raw truncation with three distinct, domain-separated, non-invertible constructions over $P$:

1. **Davies-Meyer Feed-Forward 2-to-1 Merkle Compression ($\operatorname{compress}_{\text{FF}}$):**
   $$\operatorname{compress}_{\text{FF}}(L, R)[i] \;=\; \bigl(P(L \mathbin{\|} R)[i] + L[i] + R[i]\bigr) \bmod p, \qquad i \in \{0,\dots,7\}.$$
   Adding $L + R$ destroys algebraic invertibility of $P$ (preventing both preimage inversion and trivial $L$-fixed-point self-loops) and fits into the AIR using existing `aux[0..7]` columns with zero extra trace width beyond a single `is_merkle` selector bit.
2. **Domain-Separated 2-Permutation Sponge Note Commitment ($\operatorname{commit}_{\text{note}}$):**
   $$s_1 = P\bigl(\text{secret} \mathbin{\|} \mathrm{IV}_{\text{commit}}\bigr), \qquad \text{commitment} = P\bigl((s_1[0..8] + \text{nullifier}) \mathbin{\|} s_1[8..16]\bigr)[0..8]$$
   where $\mathrm{IV}_{\text{commit}} \in \mathbb{F}_p^8$ is derived by 30-bit lane masking of $\operatorname{Keccak256}(\texttt{"STARK-ETH-POOL-COMMITMENT-V0.1"})$ (`240`-bit fixed capacity). In the ideal permutation model for $P$, a capacity-8 sponge achieves provable indifferentiability up to $O(p^4) \approx 2^{124}$ permutation queries and is strictly domain-separated from Merkle internal nodes.
3. **Domain-Separated Davies-Meyer Nullifier Hash ($\operatorname{hash}_{\text{nul}}$):**
   $$\text{nullifierHash} = \operatorname{compress}_{\text{FF}}\bigl(\text{nullifier},\; \operatorname{domainTag}(\text{chainId}, \text{poolAddress})\bigr)$$
   where $\operatorname{domainTag}(\text{chainId}, \text{poolAddress}) \in \mathbb{F}_p^8$ is derived by 30-bit masking of $\operatorname{Keccak256}(\texttt{"STARK-ETH-POOL-NULLIFIER-V0.1"} \mathbin{\|} \texttt{uint256(chainId)} \mathbin{\|} \texttt{address(poolAddress)})$.
4. **Nothing-Up-My-Sleeve Empty Leaf:** `ZERO_VALUE` is set to the 30-bit masked canonical digest of $\operatorname{Keccak256}(\texttt{"STARK-ETH-POOL-ZERO-LEAF-V0.1"})$ (with `zeros(i+1) = compress_FF(zeros(i), zeros(i))` precomputed on-chain for $i = 0 \dots 30$), and `StarkPool.deposit` rejects both `bytes32(0)` and `ZERO_VALUE`.

Exact domain-separation and empty-tree constants (packed big-endian as 8 canonical `uint32` KoalaBear limbs):

| Constant | Derivation | Packed `bytes32` Value |
|---|---|---|
| `IV_COMMIT` | `keccak256("STARK-ETH-POOL-COMMITMENT-V0.1")` masked `& 0x3fffffff` | `0x1ee08a2c14c4972a38791a0c29de3aa11db90dca0fff86831729a3121d9ef107` |
| `ZERO_VALUE` (`zeros(0)`) | `keccak256("STARK-ETH-POOL-ZERO-LEAF-V0.1")` masked `& 0x3fffffff` | `0x3169f040372541523d06101e1fb511d22a8be64209d0ece11a36b5712c816858` |
| `zeros(1)` | $\operatorname{compress}_{\text{FF}}(\texttt{ZERO\_VALUE}, \texttt{ZERO\_VALUE})$ | `0x46c112403b983fdd7e171f2b7806296a21866f717ee339f867f8728f3f95593f` |
| `zeros(20)` (empty root) | 20-level $\operatorname{compress}_{\text{FF}}$ empty tree root | `0x2612446c621ea39f594b1db8096010342e5949594f7cfc1978fc5f8f1a1dacf0` |

### 2.3 Depth-20 Incremental Merkle Tree & Transcript Anti-Frontrun Binding

- **Merkle Membership Statement:** Given private witness $\mathbf{w} = (\text{secret} \in \mathbb{F}_p^8,\; \text{nullifier} \in \mathbb{F}_p^8,\; \text{leafIndex} \in [0, 2^{20}),\; \{\text{sib}_\ell\}_{\ell=0}^{19} \in (\mathbb{F}_p^8)^{20})$, set $h_0 = \operatorname{commit}_{\text{note}}(\text{secret}, \text{nullifier})$, and for each $\ell \in \{0,\dots,19\}$ with LSB-first bit $b_\ell = (\text{leafIndex} \gg \ell) \mathbin{\&} 1 \in \{0, 1\}$:
  $$h_{\ell+1} = (1 - b_\ell)\,\operatorname{compress}_{\text{FF}}(h_\ell, \text{sib}_\ell) + b_\ell\,\operatorname{compress}_{\text{FF}}(\text{sib}_\ell, h_\ell), \qquad h_{20} = \text{root}.$$
- **Front-Run & Replay Resistance:** Before sampling *any* Fiat-Shamir challenge ($\alpha, z, \gamma, \beta_0 \dots \beta_{R-1}$, PoW witness, or FRI query indices), the verifier absorbs `DOMAIN_SEPARATOR = "STARK-ETH-POOL-V0.1-KOALABEAR-KECCAK"` followed by all 7 public inputs `(root, nullifierHash, recipient, relayer, fee, chainId, poolAddress)`. Mutating `recipient`, `relayer`, `fee`, `chainId`, or `poolAddress` in the mempool changes every downstream challenge uniformly, invalidating the proof with probability $\ge 1 - 2^{-\lambda}$.

---

## 3. Cryptographic Construction

### 3.1 KoalaBear Base Field & Quartic Extension $\mathbb{F}_{p^4}$

- **Base Field $\mathbb{F}_p$:** KoalaBear prime $p = 2^{31} - 2^{24} + 1 = 2{,}130{,}706{,}433 = \texttt{0x7f000001}$ ($\approx 2^{30.9887}$). Because $p - 1 = 2^{24} \cdot 127$, $\mathbb{F}_p^\times$ has two-adicity $24$ with primitive $2^{24}$-th root $g_{24} = \texttt{0x6ac49f88}$ and multiplicative generator $W = 3$.
- **Quartic Binomial Extension $\mathbb{F}_{p^4}$:** Defined as $\mathbb{F}_{p^4} = \mathbb{F}_p[X]/(X^4 - 3)$ with $|\mathbb{F}_{p^4}| = p^4 \approx 2^{123.9547}$. Because $4 \mid (p - 1)$ and Legendre symbol $\left(\frac{3}{p}\right) = 3^{(p-1)/2} \bmod p = -1$, $X^4 - 3$ is irreducible over $\mathbb{F}_p$ by Capelli's theorem. Frobenius automorphism $u \mapsto u^p$ multiplies coefficient $c_i$ by $\delta^i$ where $\delta = 3^{(p-1)/4} \bmod p = \texttt{0x7e010002}$, enabling fast norm-based inversion using a single base-field inverse. Four canonical 32-bit limbs pack into the upper 128 bits of a single EVM `uint256` word, enabling carry-free SIMD `add`/`sub` in Yul (`KoalaBearExt4.sol`).

### 3.2 Poseidon2-KoalaBear16 AIR (`N = 1024`, `W = 27`)

The execution trace is defined over the multiplicative subgroup $H = \langle g \rangle \subset \mathbb{F}_p^\times$ of size $N = 1024 = 32 \times 32$ ($g = g_{10} = \texttt{0x334d48c7}$, block-step subgroup generator $\omega_{32} = g^{32} = \texttt{0x0a28f031}$), with $W = 27$ base-field columns:

| Columns | Role | Visibility / Blinding |
|---|---|---|
| `cols[0..15]` | Width-16 Poseidon2-KoalaBear16 state | Secret-bearing; blinded on rows `736..1023` + idle lanes `state[8..15]` at steps `30..31` |
| `cols[16..23]` | `aux[0..7]`: carries `nullifier` across Blocks `0..1`; random on Block `2`; carries `L + R` across steps `0..29` of Merkle Blocks `3..22` | Secret-bearing; blinded on rows `736..1023`, Block `2`, and Merkle steps `30..31` |
| `col[24]` | `path_bit` $\in \{0, 1\}$ (LSB-first Merkle routing bit at step 31 of Blocks `2..21`) | Secret-bearing; uniform random in $\{0,1\}$ on all 716 non-chaining active rows + uniform $\mathbb{F}_p$ on rows `736..1023` |
| `col[25]` | `active`: `1` on rows `0..735`, `0` on rows `736..1023` | Deterministic public control column |
| `col[26]` | `is_merkle`: `1` on rows `96..735` (Blocks `3..22`), `0` elsewhere | Deterministic public control column |

**Block Schedule (23 Active Blocks $\times$ 32 Rows = 736 Active Rows; 288 Blinding Rows):**
- **Block 0 (rows `0..31`):** Nullifier hash $P(\text{nullifier} \mathbin{\|} \text{domainTag})$; Row `0` enforces `state[8..15] == domainTag` and `aux == state[0..7]`; Row `29` enforces `state[0..7] + aux + domainTag == nullifierHash`.
- **Block 1 (rows `32..63`):** Commitment sponge permutation 1, $s_1 = P(\text{secret} \mathbin{\|} \mathrm{IV}_{\text{commit}})$; Row `32` enforces `state[8..15] == IV_COMMIT`; Rows `61..62` carry capacity `state[8..15]`; Row `63` absorbs `nullifier` from `aux` into the rate (`tn[0..7] == tc[0..7] + aux[0..7]`) while preserving capacity (`tn[8..15] == tc[8..15]`).
- **Block 2 (rows `64..95`):** Commitment sponge permutation 2, squeezing `commitment = s_2[0..8]`.
- **Blocks 3..22 (rows `96..735`):** 20 Merkle levels. At Step 0 of each Merkle block, `aux[0..7]` captures `L + R = state[0..7] + state[8..15]` and carries it across steps `0..28`; Step 29 applies Davies-Meyer feed-forward `tn[0..7] == tc[0..7] + aux[0..7]`; Step 31 of Blocks `2..21` routes `state[0..7]` to `tn[0..7]` (if `path_bit == 0`) or `tn[8..15]` (if `path_bit == 1`). Row `734` (Block 22 Step 30, post-feed-forward) constrains `state[0..7] == root`.
- **Blocks 23..31 (rows `736..1023`):** **288 unconstrained ZK blinding rows**.

**Periodic Basis & Constraint Degree:** Using periodic selectors $P_s(X) = \frac{\omega_{32}^s(X^{1024} - 1)}{32(X^{32} - \omega_{32}^s)}$ ($s \in \{0,\dots,31\}$, $\deg P_s = 992$) and 9 point Lagrange selectors $L_t(X) = \frac{g^t(X^{1024}-1)}{1024(X-g^t)}$ ($t \in \{0, 29, 32, 61, 62, 63, 96, 734, 736\}$, $\deg L_t = 1023$), all 41 denominators are inverted at OOD point $z$ via a **single** Montgomery batch inversion in $\mathbb{F}_{p^4}$. All $M_{\text{AIR}} = 186$ algebraic constraints are folded with challenge $\alpha \in \mathbb{F}_{p^4}$ into $C(X) = \sum_{m=0}^{185} \alpha^m C_m(T(X), T(gX), X)$. The maximum numerator degree is:
$$d_{\max} = \deg\bigl(\text{active} \cdot \text{is\_ext} \cdot (T_j + \text{rc})^3\bigr) = 1023 + 992 + 3(1023) = 5084,$$
yielding quotient polynomial $Q(X) = C(X)/Z_H(X)$ of degree $\le d_{\max} - N = 4060$.

### 3.3 Three-Layer Zero-Knowledge Blinding & Formal Proof Sketch

Vanilla STARKs are not zero-knowledge: out-of-domain evaluations, unblinded quotient chunks, and unmasked FRI layers leak linear and cubic relations on the execution trace (`C-03`). ZeroCurve implements **3-layer zero-knowledge blinding** across trace, quotient, and DEEP/FRI layers:

1. **Layer 1 (Trace Blinding):** Each secret-bearing column $j \in \{0,\dots,24\}$ is populated with $b = 288$ independent uniform CSPRNG KoalaBear elements on rows `736..1023`, algebraically adding $R_j(X) = Z_{\text{active}}(X)\tilde{R}_j(X)$ where $Z_{\text{active}}(X) = \prod_{t=0}^{735}(X - g^t)$ and $\tilde{R}_j \xleftarrow{\$} \mathbb{F}_p[X]_{<288}$. All 716 non-chaining active rows of `path_bit` are randomized in $\{0, 1\}$.
2. **Layer 2 (Overlapping Quotient Chunk Blinding):** Rather than slicing $Q(X)$ deterministically into 4 non-overlapping chunks of degree $< 1024$, ZeroCurve decomposes $Q(X)$ into `QUOTIENT_CHUNKS = 5` overlapping degree-$<1024$ chunks with stride $S = 896$ and overlap $\Delta = 128$:
   $$Q(X) = \sum_{k=0}^{4} X^{896 k} Q_k(X),$$
   and applies four independent uniform CSPRNG telescoping blinding polynomials $B_0, B_1, B_2, B_3 \xleftarrow{\$} \mathbb{F}_{p^4}[X]_{<128}$:
   $$Q_k'(X) = Q_k(X) + X^{896} B_k(X), \qquad Q_{k+1}'(X) = Q_{k+1}(X) - B_k(X) \qquad (k = 0,1,2,3).$$
   The telescoping sum preserves $\sum_{k=0}^4 X^{896k} Q_k'(X) \equiv Q(X)$ identically while keeping every $\deg(Q_k') < 1024$.
3. **Layer 3 (Dedicated FRI/DEEP Masking Polynomial $M(X)$ & Degree Tightening):** The prover samples a full-degree uniform polynomial $M(X) \xleftarrow{\$} \mathbb{F}_{p^4}[X]_{<1024}$, commits $M$ as column 5 inside `quotientRoot` (`QUOTIENT_COLS = 6`), evaluates $M(z)$ in the OOD header, and batches all 60 rational terms into the degree-tightened DEEP polynomial (`C-10` fix):
   $$D'(X) = X \cdot \left(\sum_{j=0}^{26} \gamma^{2j} \frac{T_j(X) - T_j(z)}{X - z} + \sum_{j=0}^{26} \gamma^{2j+1} \frac{T_j(X) - T_j(gz)}{X - gz} + \sum_{k=0}^{4} \gamma^{54+k} \frac{Q_k'(X) - Q_k'(z)}{X - z} + \gamma^{59} \frac{M(X) - M(z)}{X - z}\right).$$
   Multiplying by $X$ enforces $\deg(D') < N = 1024 \iff \deg(T_j), \deg(Q_k'), \deg(M) \le N - 1 = 1023$ tightly (closing `C-10`'s off-by-1 degree slack).

**Theorem 1 (Zero-Knowledge of 3-Layer Blinded ZeroCurve STARK).**  
*Assume Keccak-256 is modeled as a programmable Random Oracle, $z \notin \{0\} \cup H \cup D_0 \cup g^{-1}D_0$ (enforced by `is_valid_ood_point`), and the FRI query count $q$ satisfies $4q + 8 \le 288$ and $2q + 1 \le 128$ (i.e., $q \le 63$, which holds for both hardened profiles $q = 40$ and $q = 50$). Then for any valid witness $\mathbf{w}$ and public inputs $\mathbf{x}_{\text{pub}}$, there exists a PPT simulator $\mathcal{S}(\mathbf{x}_{\text{pub}})$ whose output proof distribution is statistically indistinguishable from the honest prover's output, with statistical distance at most $|\mathbb{F}_{p^4}|^{-1} + \operatorname{negl}(256)$.*

*Proof Sketch (Gaussian-Elimination Surjectivity).* Condition on the overwhelming event $\gamma \neq 0$ (failure probability $|\mathbb{F}_{p^4}|^{-1} \approx 2^{-124}$) and absence of Keccak-256 ROM collisions. By programming the random oracle for Merkle commitments and Fiat-Shamir challenges $(\alpha, z, \gamma, \beta_0,\dots,\beta_{R-1}, \{x_i\}_{i=1}^q)$:

1. **Trace & Pointwise $Q$ Surjectivity (Layer 1):** For each secret-bearing column $j \in \{0,\dots,24\}$, define the evaluation set $E = \{x_i, -x_i, gx_i, -gx_i\}_{i=1}^q \subset D_0$ (size $\le 4q$) together with the two $\mathbb{F}_{p^4}$ OOD points $\{z, gz\}$ (each imposing 4 $\mathbb{F}_p$-linear equations via its Frobenius conjugates). Because $Z_{\text{active}}(u) \neq 0$ for all $u \in E \cup \{z, gz\}$, the $\mathbb{F}_p$-linear map
   $$\Phi_j : \tilde{R}_j \in \mathbb{F}_p[X]_{<288} \;\longmapsto\; \bigl(\{R_j(u)\}_{u \in E},\; R_j(z),\; R_j(gz)\bigr) \in \mathbb{F}_p^{|E|} \times \mathbb{F}_{p^4}^2$$
   has a Vandermonde matrix over distinct points (scaled by non-zero $Z_{\text{active}}(u)$) of at most $4q + 8 \le 208 < 288$ rows and $288$ columns. By Gaussian elimination, $\Phi_j$ has **full row rank** and is surjective. Thus the joint tuple $\bigl(\{T_j(\pm x_i), T_j(\pm gx_i)\}_{i=1}^q,\; T_j(z), T_j(gz)\bigr)$ is **perfectly uniform** and independent of $\mathbf{w}$ (even accounting for any shifted-point overlap $gx_i = \pm x_{i'}$, which merely reduces $|E|$). Since $T_{25}, T_{26}$ are public constants, the simulator computes $Q(u) = C(T(u), T(gu), u, \alpha, \mathbf{x}_{\text{pub}})/Z_H(u)$ identically for all $u \in U := \{z\} \cup \{\pm x_i\}_{i=1}^q$ without knowing $\mathbf{w}$.
2. **Quotient Chunk Surjectivity (Layer 2):** For each $k \in \{0,1,2,3\}$, the evaluation map $\Theta_k : B_k \in \mathbb{F}_{p^4}[X]_{<128} \mapsto \{B_k(u)\}_{u \in U} \in \mathbb{F}_{p^4}^{|U|}$ is a Vandermonde matrix with $|U| \le 2q + 1 \le 101 < 128$ rows, hence surjective. At every $u \in U$, the map $(B_0(u),\dots,B_3(u)) \mapsto (Q_0'(u),\dots,Q_3'(u))$ is lower-triangular with diagonal entries $u^{896} \neq 0$ (since $0 \notin D_0$ and $z \neq 0$), hence has determinant $u^{3584} \neq 0$. Therefore $(Q_0'(u),\dots,Q_4'(u))$ is **perfectly uniform** on the affine hyperplane $\sum_{k=0}^4 u^{896k} q_k = Q(u)$ independently across all $u \in U$.
3. **DEEP/FRI Surjectivity (Layer 3):** Because $z \neq 0$, the linear map $M \in \mathbb{F}_{p^4}[X]_{<1024} \mapsto \bigl(M(z),\; \tilde{M}(X) := X\frac{M(X)-M(z)}{X-z}\bigr)$ is a bijection onto $\mathbb{F}_{p^4} \times (X \cdot \mathbb{F}_{p^4}[X]_{<1023})$. Since $D'(0) = 0$ is a witness-independent invariant of every valid $D'(X) = X \cdot D(X)$ and $\gamma^{59} \neq 0$, $D'(X)$ is **perfectly uniform** over $X \cdot \mathbb{F}_{p^4}[X]_{<1023}$ independent of $(W, T, Q, M(z))$. Across all $q \le 50$ queries, the verifier observes $2q \le 100$ evaluations of $\tilde{M}$ (via $M(\pm x_i)$ and $M(z)$) plus at most $4 + \sum_{r=1}^7 \min(K_r, 2^{9-r}) \le 214$ FRI functionals across rounds $1..7$ and `finalPoly` (total $\le 314 \ll 1023$), so $\mathcal{S}$ samples $M(z)$, $\{M(\pm x_i)\}$, and consistent FRI layers/`finalPoly` directly without $\mathbf{w}$, then back-fills unqueried Merkle leaves with random digests via ROM programming. $\square$

*Empirical Rank Verification (`prover-zk` unit test `test_zk_3layer_surjectivity_exact_fp_rank`):* Exact $\mathbb{F}_p$ Gaussian elimination confirms full row rank across all three blinding layers simultaneously for both the finalized L1-P2P `5/7/34/20` default ($q = 34$: **Layer 1 exact $\mathbb{F}_p$ rank `144/144`** with $4q + 8 = 144 < 288$, **Layer 2 exact $\mathbb{F}_p$ rank `276/276`** per boundary polynomial with $4(2q + 1) = 276 < 512$, and **Layer 3 full Vandermonde rank across all 7 FRI rounds** `f_1..f_6` + `finalPoly[0..7]`) and the legacy `4/8/40/20` profile ($q = 40$: ranks `168/168`, `324/324`, and full 8-round FRI Vandermonde rank).

### 3.4 Keccak-256 Fiat-Shamir Transcript & RFC-6962 Merkle Commitments

- **Transcript (`KeccakTranscript.sol` / `transcript.rs`):** Matches Plonky3's `SerializingChallenger32<KoalaBear, HashChallenger<u8, Keccak256Hash, 32>>` byte-for-byte. Base elements are absorbed as 4 little-endian bytes, $\mathbb{F}_{p^4}$ as 16 LE bytes, `bytes32`/`uint256` big-endian, `address` as 20 raw bytes. Squeezing hashes the input buffer with `keccak256`, seeds the next state with the 32-byte digest, and pops 4-byte words with unbiased rejection sampling (`word & 0x7fffffff < 0x7f000001`).
- **Full OOD Domain Exclusion (`C-05`):** Both Rust and Solidity explicitly reject $z = 0$, $z \in H$ ($z^{1024} = 1$), $z \in D_0$ ($(z \cdot \text{shift}^{-1})^{|D_0|} = 1$), and $gz \in D_0$.
- **RFC-6962 Merkle Trees:** Every leaf is hashed as $\operatorname{Keccak256}(\texttt{0x00} \mathbin{\|} \text{be\_u32\_limbs})$ after canonicality validation (`< 0x7f000001`), and every internal node as $\operatorname{Keccak256}(\texttt{0x01} \mathbin{\|} \text{left} \mathbin{\|} \text{right})$ with full 32-byte digests (128-bit classical collision resistance, eliminating leaf/node confusion).

---

## 4. Formal Security & Soundness Analysis

### 4.1 Exact Union-Bound Soundness Decomposition

Let $F = |\mathbb{F}_{p^k}|$ be the challenge extension field size ($F = p^4 \approx 2^{123.95}$ in v0.1), $\rho = 2^{-\text{logBlowup}}$ the Reed-Solomon code rate, $|D_0| = N/\rho$ the LDE domain size, $R = 8$ FRI rounds (`FINAL_POLY_LEN = 4`), $M_{\text{AIR}} = 186$ AIR constraints of max numerator degree $d_{\max} = 5084$, $L = 2W + \text{QUOTIENT\_COLS} - 1 = 59$ the DEEP $\gamma$-curve degree, $q$ the FRI query count, and $w = \text{FRI\_POW\_BITS}$ the PoW grinding bits.

We analyze three standard soundness regimes in the Interactive Oracle Proof (IOP) + ROM model:

1. **Conjectured Capacity Bound (ethSTARK Conjecture 2.3, proximity parameter $\delta \to 1 - \rho$):**
   $$\varepsilon_{\text{conj}} \;=\; \underbrace{\frac{(M_{\text{AIR}} - 1) + d_{\max}}{F}}_{\text{AIR } \alpha\text{-fold} + \text{OOD } z} \;+\; \underbrace{\frac{L + R}{F}}_{\text{DEEP } \gamma + \text{FRI commit}} \;+\; \underbrace{2^{-w} \cdot \rho^q}_{\text{FRI query} + \text{PoW}}.$$
2. **Proven Johnson Query + PoW Bound (proximity parameter $\delta \to 1 - \sqrt{\rho}$):**
   $$\lambda_{\text{Johnson-Q}} \;=\; q \cdot \frac{\text{logBlowup}}{2} + w.$$
3. **Strict Proven BCIKS20 Parameterized-Curve Johnson Union Bound (BCIKS20 Theorems 1.4, 1.5, 7.2):** Optimizing integer $m \ge 3$ with $1 - \delta = \sqrt{\rho}\bigl(1 + \frac{1}{2m}\bigr)$ and Johnson list size $\mathcal{L} \le \frac{m + 1/2}{\sqrt{\rho}}$:
   $$\varepsilon_{\text{BCIKS20}} \;=\; \underbrace{\frac{\mathcal{L}\,d_{\max} + (M_{\text{AIR}} - 1)}{F}}_{\text{OOD list-decoding} + \text{AIR}} \;+\; \underbrace{\frac{(m + \tfrac{1}{2})^7\bigl(L\,|D_0|^2 + \sum_{r=0}^{R-1} |D_r|^2\bigr)}{3\,\rho^{3/2}\,F}}_{\text{DEEP } \gamma\text{-CA} + \text{FRI commit}} \;+\; \underbrace{2^{-w}\Bigl(\sqrt{\rho}\bigl(1 + \tfrac{1}{2m}\bigr)\Bigr)^q}_{\text{FRI query} + \text{PoW}}.$$

### 4.2 Concrete Security Table (Pre-Fix vs. Hardened v0.1 vs. Future Extension Upgrades)

All figures below were independently computed via exact union-bound optimization ($-\log_2 \varepsilon$):

| Profile & Extension Field | $\rho$ (`logB`) | $q$ | PoW $w$ | Conjectured (Classical / PQ) | Proven Johnson Q+PoW (Classical / PQ) | Strict Proven BCIKS20 (Classical / PQ) | Dominant Bottleneck |
|---|---|---|---|---:|---:|---:|---|
| Pre-Fix A ($\mathbb{F}_{p^4}$, $2^{123.95}$) | $1/16$ (`4`) | 21 | 16 | 100.00 / 92.00 b | 58.00 / 50.00 b | 56.64 / 49.29 b | FRI queries & PoW |
| Pre-Fix B ($\mathbb{F}_{p^4}$, $2^{123.95}$) | $1/8$ (`3`) | 33 | 16 | 111.46 / 106.94 b | 65.50 / 57.50 b | 62.91 / 56.09 b | FRI queries & OOD |
| **Live L1-P2P `5/7/34/20` ($\mathbb{F}_{p^4}$, `Deploy.s.sol` & Sepolia)** | **$1/32$ (`5`, $R=7$)** | **34** | **20** | **111.57 / 111.57 b** | **105.00 / 95.00 b** | **69.47 / 69.47 b** | **$\mathbb{F}_{p^4}$ BCIKS20 commit ceiling (`< 128 KiB` L1 P2P)** |
| Legacy Wave 2A `4/8/40/20` ($\mathbb{F}_{p^4}$, >128 KiB P2P) | $1/16$ (`4`, $R=8$) | 40 | 20 | 111.57 / 111.57 b | 100.00 / 90.00 b | 72.97 / 72.97 b | $\mathbb{F}_{p^4}$ BCIKS20 commit ceiling (blocked on L1 P2P) |
| Post-Fix `alpha_rate8` ($\mathbb{F}_{p^4}$, research/L2) | $1/8$ (`3`, $R=8$) | 50 | 20 | 111.57 / 111.57 b | 95.00 / 85.00 b | 76.46 / 73.71 b | $\mathbb{F}_{p^4}$ BCIKS20 commit ceiling |
| Future v0.2 $\mathbb{F}_{p^5}$ ($2^{154.94}$) | $1/16$ (`4`) | 45 | 20 | 142.56 / 142.56 b | 110.00 / 100.00 b | **100.82** / 94.85 b | Balanced commit/query |
| Future v0.2 $\mathbb{F}_{p^5}$ ($2^{154.94}$) | $1/16$ (`4`) | 56 | 20 | 142.56 / 142.56 b | 132.00 / 122.00 b | **103.96 / 103.93 b** | $\mathbb{F}_{p^5}$ commit ceiling |
| Future v0.2 $\mathbb{F}_{p^6}$ ($2^{185.93}$) | $1/16$ (`4`) | 64 | 24 | 173.55 / 173.55 b | 152.00 / 140.00 b | **134.76 / 129.74 b** | **>128b strict PQ proven** |

### 4.3 Post-Quantum Hash & Field-Size Margins

- **Grover Impact on PoW Grinding:** A quantum adversary running Grover's search reduces $w$-bit PoW grinding from $2^w$ to $2^{w/2}$ queries ($20 \to 10$ bits). Under the live `5/7/34/20` L1-P2P profile ($q = 34, w = 20, \rho = 1/32$), query+PoW security stays at **180 bits** conjectured (so the total conjectured bound remains pinned at **111.57 bits** even post-quantum!) and **95.00 bits** proven Johnson query+PoW (`+5.0` bits stronger than the superseded `4/8/40/20` profile).
- **Keccak-256 & Poseidon2 Hash Security:** Full 32-byte Keccak-256 digests retain 128-bit post-quantum preimage resistance under Grover and 128-bit classical collision resistance (and ~85-bit naive BHT / ~102-bit cost-realistic CNS quantum collision security). Poseidon2-KoalaBear16 outputs 8 canonical limbs ($\approx 248$ bits), providing ~124-bit classical collision resistance and ~124-bit Grover preimage resistance for note commitments.
- **Why $\mathbb{F}_{p^4}$ Caps Strict BCIKS20 Soundness & the Quintic $\mathbb{F}_{p^5}$ / Sextic $\mathbb{F}_{p^6}$ Upgrade Path:**
  Over $\mathbb{F}_{p^4}$ ($|\mathbb{F}_{p^4}| \approx 2^{123.95}$), the conservative BCIKS20 parameterized-curve commit term $\frac{L(m+1/2)^7 |D_0|^2}{3\rho^{3/2} F}$ caps strict proven soundness at **72.97–76.46 bits** regardless of $q$. To lift *strict proven* soundness past 100–128 bits in a future v0.2 verifier:
  - **Quintic Trinomial $\mathbb{F}_{p^5} = \mathbb{F}_p[X]/(X^5 + X^2 - 1)$:** Because $\gcd(5, p-1) = 1$, no binomial $X^5 - c$ is irreducible over KoalaBear, whereas $X^5 + X^2 - 1$ is verified irreducible via Rabin's test (matching Plonky3's `QuinticTrinomialExtendable`). Five 32-bit limbs pack into **160 bits** inside a single EVM `uint256` word, lifting $|\mathbb{F}_{p^5}| \approx 2^{154.94}$, conjectured security to **142.56 bits**, and strict proven BCIKS20 soundness to **103.93 bits post-quantum** (and further into $>110$ bits when combined with affine-space DEEP batching, which removes the factor $L = 59$).
  - **Sextic $\mathbb{F}_{p^6}$ or Octic Binomial $\mathbb{F}_{p^8} = \mathbb{F}_p[X]/(X^8 - 3)$:** Since $8 \mid (p-1)$ and $\left(\frac{3}{p}\right) = -1$, $X^8 - 3$ is an irreducible binomial packing all 8 limbs into a single 256-bit EVM word (`~247.9`-bit extension field), pushing strict proven BCIKS20 post-quantum soundness well past **128 bits** (`129.74 bits` already at $\mathbb{F}_{p^6}, q=64, w=24$).
- **Ethereum EOA secp256k1 Caveat:** Eliminating elliptic curves from `StarkPool` protects the pool against proof forgery and commitment breaks, but Ethereum L1 EOAs still use secp256k1 ECDSA. Users should withdraw to **fresh, never-spent addresses** (whose public keys remain hidden behind Keccak-160 address hashes until first spend) until Ethereum L1 adopts native post-quantum Account Abstraction.

---

## 5. Privacy Parity Analysis vs. Original Tornado Cash Classic

### 5.1 Side-by-Side Comparison Table

| Property | Original Tornado Cash Classic (BN254 Groth16) | ZeroCurve v0.1 (Post-Remediation STARK) |
|---|---|---|
| **Elliptic Curves / Pairings** | BN254 (`0x06`/`0x07`/`0x08`) + BabyJubjub | **Zero** (pure hash-based KoalaBear + Keccak-256) |
| **Trusted Setup Ceremony** | Required (Groth16 per-circuit SRS) | **Zero** (transparent) |
| **Post-Quantum Soundness** | **Broken** (Shor's algorithm enables 100% pool drain) | **Post-quantum hash/FRI soundness** (`111.6b` conj. PQ / `105.0b` Johnson Q+PoW) |
| **Proof Zero-Knowledge** | Perfect ZK (256-byte Groth16 proof) | **Perfect HVZK / ROM NIZK** (3-layer blinding, $q \le 63$) |
| **Proof Size Witness Independence** | Constant (`256 B`) | **Strictly constant** (`120,756 B` live `5/7/34/20`, `~121.1 KiB` RLP tx `< 128 KiB` L1 P2P cap) |
| **L1 Verification Gas Witness Independence** | Witness-independent (`~220k` gas) | **Witness-independent** (`7.89M–8.08M` live Sepolia gas; 0 bits leaked on `secret`, `nullifier`, `leafIndex`) |
| **On-Chain `Deposit` / `Withdrawal` Events** | `Deposit(commitment, leafIndex, timestamp)` / `Withdrawal(to, nullifierHash, relayer, fee)` | **Identical 1:1 event signatures & storage footprint** |
| **Cross-Chain / Cross-Pool Nullifier Isolation** | None (`Pedersen(nullifier)` identical across forks) | **Domain-separated** (`chainId`, `poolAddress` bound inside `nullifierHash`) |
| **Anti-Frontrun Binding** | Quadratic dummy constraints in R1CS | **Full Fiat-Shamir transcript absorption** of all 7 public inputs |
| **Admin / Upgrade Keys** | Immutable (after ceremony burn) | **Zero admin/owner/pause/proxy keys from genesis** |
| **Client-Side Proving** | Browser WASM/snarkjs (`~1–3 s`) | **Browser WASM Web Worker** (`~145 KiB` gzip, live Sepolia verified) + zero-log HTTP/`.onion` relayer |

### 5.2 Formal Privacy Properties & Network / AI-Heuristic Threat Model

Our companion audit (`docs/audits/PRIVACY_PARITY_AUDIT.md`) confirms that at the **cryptographic and smart-contract layer**, post-remediation ZeroCurve achieves **at least full privacy parity** with Tornado Cash Classic:
- **Deposit/Withdrawal Unlinkability:** Follows directly from Theorem 1 (3-layer ZK proof simulatability) and the 248-bit hidden `secret` inside the domain-separated Poseidon2 sponge commitment.
- **Proof-Size & Gas Independence:** Strictly constant `EXPECTED_PROOF_LEN` and zero witness-dependent EVM branches; live Anvil Prague multi-leaf trials (`leafIndex ∈ {0, 1, 5, 7}`) confirm `< 0.2%` Fiat-Shamir noise with zero correlation to leaf bits.
- **Relayer Neutrality:** Relayer address and fee are bound inside the Fiat-Shamir transcript before challenge generation, preventing relayers from redirecting funds or altering fees.

However, **protocol-level cryptography alone does not defeat network-layer or AI-era behavioral deanonymization**:
- **Timing & Graph Heuristics:** Withdrawing immediately after depositing, reusing gas heuristics, or funding/spending across correlated addresses collapses the effective anonymity set. ZeroCurve's UI includes a built-in **Privacy Hygiene Coach** warning whenever `< 5` subsequent deposits exist.
- **Client RPC & Relayer Hygiene (Closed in Wave 2B, `PRIV-WEB-01..07`):** Our file-by-file audit of `web/src/` originally uncovered two HIGH client privacy leaks—unbatched per-note `nullifierHashes(nullifierHash)` RPC calls on paste and lack of a wallet-less relayer export flow. Both (along with `PRIV-WEB-03..07`) were resolved in Wave 2B via bulk local `Withdrawal` event-log syncing, AES-256-GCM encrypted note backups, offline `zerocurve-withdraw-v0.1` JSON payload export, and a companion minimal zero-IP-logging HTTP/`.onion` reference relayer (`relayer/`).

### 5.3 v0.2 Roadmap: Association Sets, Tor/Offline CLI & PQ Accounts

ZeroCurve v0.1 ships intentionally minimal, immutable `deposit` + `withdraw` primitives with zero governance. Planned v0.2 companion deployments (strictly opt-in, separate immutable contracts) include:
1. **Privacy Pools Association Sets (Buterin et al.):** Proving membership in both the global deposit Merkle tree and a user-selected association-set Merkle tree inside the same curve-free Poseidon2 AIR, enabling voluntary regulatory separation without admin blacklists or BN254.
2. **`.onion` Relayers & Air-Gapped Offline CLI:** Native Tor hidden-service relayer broadcasting and offline STARK proof generation via `stark-eth-pool-prover` CLI (multi-leaf `--commitments-file` + `--leaf-index` flags, JSON-RPC stdin submission avoiding Linux `MAX_ARG_STRLEN`).
3. **Extension-Field Upgrade ($\mathbb{F}_{p^5}$ / $\mathbb{F}_{p^6}$) & PQ Account Abstraction:** Lifting strict proven BCIKS20 soundness past 100–128 bits and integrating with future Ethereum native post-quantum smart accounts.

---

## 6. Implementation, Benchmarks & Audit Transparency

### 6.1 Ethereum L1 Verifier & Browser WASM Engineering

- **Pure Solidity L1 Verifier (`solc 0.8.28`, `via_ir = true`, `optimizer_runs = 200`, `evm_version = cancun`):**
  - *Direct DEEP-to-FRI Round 0:* Eliminates an entire LDE Merkle tree commitment by recomputing DEEP evaluations directly from opened trace and quotient coset pairs on the fly.
  - *Zero-Copy Calldata Evaluation:* `_hashCalldataLimbsLeaf`, `_verifyMerklePathCalldata`, and `_computeDeepFromCalldata` stream canonical limbs straight from calldata via `calldataload` with zero heap allocation.
  - *Factored DEEP & Single Batch Inversion:* Precomputes $\sum_j \gamma^{2j} T_j(z) + \sum_k \gamma^{54+k} Q_k(z)$ and $\sum_j \gamma^{2j+1} T_j(gz)$ once per proof, reducing per-query DEEP work to 7 $\mathbb{F}_{p^4}$ multiplications + 1 batch inversion of $(x-z)(x-gz)$. All 41 periodic/boundary AIR selectors share 1 Montgomery batch inversion.
  - *EIP-170 Compliance:* Post-remediation runtime bytecode sizes are **`18,670 B`** for `StarkVerifier` (**5,906 B** margin under the `24,576 B` EIP-170 ceiling; `19,876 B` initcode) and **`11,866 B`** for `StarkPool` (**12,710 B** margin; `13,916 B` initcode), with **`0`** occurrences of `extract_returndata` in `StarkPool` optimized Yul IR (`S-04` verified).
- **Browser WASM Prover (`prover-wasm/` + `web/`):**
  - Compiled with `wasm-pack` (`opt-level = 3`, `lto = true`, `wasm-opt -O3`) to **`383,308 B` raw (`128,210 B` $\approx 125.2$ KiB gzipped)**, bundled into an off-main-thread Web Worker inside a 100% static, zero-CDN, IPFS-ready (`base: './'`) Vite bundle.

### 6.2 Live Ethereum Sepolia 128 KiB P2P Mempool Discovery, Finalized `5/7/34/20` Benchmarks & Deep Fuzz Verification

#### 6.2.1 Critical Live L1 Engineering Finding: Ethereum's 128 KiB (`131,072 B`) DevP2P `txMaxSize` Limit
During the initial live Ethereum Sepolia deployment under Wave 2A's `4/8/40/20` profile (`140,516 B` proof), all 5 contracts deployed cleanly, verified `5/5 exact_match` on Sourcify, and verified real withdrawal proofs cleanly via on-chain `eth_call`. However, live broadcast via `eth_sendRawTransaction` was rejected by the public Ethereum Sepolia P2P mempool (`oversized data: transaction size 140890, limit 131072`). Because local Anvil does not enforce DevP2P `txMaxSize = 128 KiB (131,072 B)`—enforced universally across Geth, Reth, Nethermind, and Besu—this constraint only surfaces on a real Ethereum network.

**Zero-Contract-Change Remediation (`5/7/34/20`):** Because `StarkVerifier.sol` is parameterized at construction, switching from `logBlowup = 4, friRounds = 8, queries = 40` to **`logBlowup = 5` ($\rho = 1/32$), `friRounds = 7` (`finalPolyLen = 8`), `queries = 34`, `pow = 20`** required **zero Solidity contract code changes** while simultaneously:
1. Shrinking the constant proof by `-19,760 B` (`140,516 B -> 120,756 B`), bringing ABI calldata to `120,996 B` and the full signed EIP-1559 RLP transaction to **`~121,114 B` (`~121.1 KiB`)** — **`~9,958 B` strictly beneath Ethereum L1's `131,072 B` P2P cap**.
2. Cutting L1 `StarkPool.withdraw()` gas by **`-1.30M gas`** (`9.18M -> 7.87M` Foundry; **`7.89M–8.08M` live on Sepolia**).
3. Raising proven Johnson query+PoW soundness by **`+5.0 bits`** (`100.0 b -> 105.0 b`, `95.0 b` post-quantum) while keeping conjectured security pinned at **`111.57 b`**.

Permanent regression guards (`test_alpha_default_withdrawal_rlp_tx_strictly_under_ethereum_p2p_128kib_cap` in Rust and `testWithdrawalRlpTxSizeStrictlyUnderEthereumP2p128KiBLimit` in Foundry) now enforce the `131,072 B` L1 P2P ceiling on every build.

#### 6.2.2 Live Sepolia Verification & 42,500+ Deep Fuzz / Stateful Invariant Suite
Full empirical verification spans both **live Ethereum Sepolia** (`docs/audits/SEPOLIA_LIVE_VERIFICATION.md`, blocks `12285790`–`12285855`) and our **42,500+ run deep cryptographic fuzzing & stateful invariant suite** (`docs/audits/DEEP_FUZZ_REPORT.md`):
- **Live Sepolia Contracts (`5/7/34/20`, 5/5 Sourcify `exact_match`):** `StarkVerifier` `0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b` + immutable `0.01 / 0.1 / 1 / 10 ETH` `StarkPool` contracts (`0x0B8D...A92a`, `0xB939...8412`, `0x8275...b14E`, `0xE25B...3577`).
- **Live Sepolia E2E & Red-Team Results:** **7/7** deposits matched CLI & WASM Poseidon2 depth-20 roots bit-for-bit; **7/7** live withdrawals settled with exact wei parity (including leaf `1` proved completely inside browser `prover-wasm` and relayed to a fresh zero-ETH EOA, with strictly constant `120,756 B` proof size and `0.045%` warm-recipient gas spread across `7,894,717–7,898,241 gas`); **7/7** live on-chain red-team attacks (non-canonical commitment, recipient front-run, `+1 wei` fee tamper, relayer substitution, 1-bit proof flip, unknown root, double-spend replay) reverted with exact Solidity custom errors.
- **Deep Cryptographic Fuzzing & Stateful Invariants (`DEEP_FUZZ_REPORT.md`, 0 bugs found):** **30,000** Foundry stateless crypto/verifier fuzz runs (`6 × 5,000` runs across `KoalaBear`, `KoalaBearExt4`, `Poseidon2KoalaBear16`, and real proof/public-input mutations), **12,500** stateful `StarkPool` invariant handler calls (`500 sequences × 25 calls`, `fail-on-revert = true`) + 105-leaf 3.5× ring-buffer rollover soak, **2,317** systematic Rust `5/7/34/20` wire-format mutations (`100.00%` rejected, 0 false accepts), **1,272** non-canonical limb rejections, **729** boundary/random Poseidon2 pairs + **703** single-bit flips, and **16** independent same-witness ZK unlinkability proofs (`0` cross-proof leaf collisions, `0.412%` byte overlap matching random expectation).

#### 6.2.3 End-to-End Benchmark Ledger

| Metric | Pre-Fix Profile A ($q=21$) | Legacy Wave 2A `4/8/40/20` (>128 KiB P2P) | **Live Sepolia `5/7/34/20` (L1-P2P Default)** | Post-Fix `alpha_rate8` (`3/8/50/20`, L2/research) |
|---|---:|---:|---:|---:|
| Trace Width / Quotient+Mask Cols | `26` / `4` | `27` / `6` | **`27` / `6`** | `27` / `6` |
| ZK Blinding Layers | Trace only (320 rows) | 3-Layer (`288` + `5` Q + $M$) | **3-Layer (`288` rows + `5` overlap Q + $M$)** | 3-Layer (`288` + `5` Q + $M$) |
| Security (Johnson / Conj / BCIKS20) | `58.0` / `100.0` / `56.6 b` | `100.0` / `111.6` / `73.0 b` | **`105.0 b` / `111.6 b` / `69.5 b`** | `95.0` / `111.6` / `76.5 b` |
| Exact Proof Size (bytes) | `72,820 B` (71.1 KiB) | `140,516 B` (137.2 KiB) | **`120,756 B` (117.9 KiB; RLP `~121.1 KiB <= 128 KiB`)** | `160,916 B` (157.1 KiB) |
| Native Rust Prove Time (`--release`) | `319.4 ms` | `1,182 ms` | **`~1.2 s`** | `741 ms` (min `273 ms`) |
| `StarkVerifier` Runtime / Initcode | `16,167 B` / `17,125 B` | `18,670 B` / `19,876 B` | **`18,670 B` / `19,876 B` (5,906 B EIP-170 margin)** | `18,670 B` / `19,876 B` |
| `StarkPool` Runtime / Initcode | `11,442 B` / `13,256 B` | `11,866 B` / `13,916 B` | **`11,866 B` / `13,916 B` (12,710 B EIP-170 margin)** | `11,866 B` / `13,916 B` |
| L1 `StarkPool.deposit()` Gas (Depth 20) | `2.12M–2.16M` | `2.13M–2.16M` (Anvil) | **`2.45M–2.56M` live Sepolia** (`2.17M` Foundry) | `2.17M` (Foundry) |
| L1 `StarkVerifier.verifyProof()` Gas | `3,689,195` | `6,817,068` | **`5,767,377`** (Foundry) | `8,180,149` |
| L1 `StarkPool.withdraw()` Total Gas | `4.94M–4.95M` | `9.16M–9.18M` (Anvil) | **`7.89M–8.08M` live Sepolia** (`7.87M` Foundry) | `10.95M` (Foundry) |
| Browser WASM Artifact (`prover-wasm`) | `383 KB` (`125 KiB` gz) | Wave 2B sync | **`~425 KB` (`~145 KiB` gz; live Sepolia proved)** | Wave 2B sync |

*Note on L1 Block Gas Budget & Prague EIP-7623:* At **`7.89M–8.08M` gas** live on Ethereum Sepolia, a full `5/7/34/20` withdrawal fits comfortably inside Ethereum L1's 30M–36M block gas limit (`~22–26%` of one block) and propagates freely across standard L1 P2P mempools (`~121.1 KiB <= 128 KiB`). Under EIP-7623, calldata floor gas (`~7.76M` gas on Sepolia for `120,996 B` calldata) applies even to reverted withdrawals; ZeroCurve's reference relayer (`relayer/`) mandates `eth_call` pre-simulation before signing or broadcasting to guarantee zero gas griefing on invalid or already-spent proofs.

### 6.3 Transparent Red-Team Audit Summary & Remediation Ledger

Before opening ZeroCurve Alpha to external testers, we conducted four adversarial internal audits: Cryptographic & Soundness (`CRYPTO_AUDIT.md`, `C-01..C-11`), Solidity & Yul Assembly (`SOLIDITY_AUDIT.md`, `S-01..S-09`), Prover & Live Prague Soak (`PROVER_STRESS_REPORT.md`, `CLI-01`), and Privacy Parity (`PRIVACY_PARITY_AUDIT.md`, `PRIV-WEB-01..07`). All Wave 2A contract, circuit, and prover remediations (`C-01..C-11`, `S-01..S-09`, `CLI-01`) are verified closed in `docs/audits/REMEDIATION_SUMMARY.md`:

| ID | Severity | Audit | Finding Summary | Resolution & Verification Proof |
|---|---|---|---|---|
| **C-01** | **CRITICAL** | Crypto | Raw truncated `Poseidon2_16(L \|\| R)[0..8]` invertible in `< 50 µs` -> 100% pool drain | **VERIFIED FIXED:** Davies-Meyer feed-forward (`+ L + R`) for Merkle & nullifier, 2-perm sponge (`IV_COMMIT`) for commitments, nothing-up-my-sleeve `ZERO_VALUE`, 27-col AIR (`EndToEndPoolWithdrawTest` 2/2, KAT tests, Anvil soak 100%) |
| **C-02** | **HIGH** | Crypto | Proven BCIKS20 soundness was 56.6–62.9b; conjectured 115b capped at 111.5b | **VERIFIED FIXED:** Hardened Alpha default `4/8/40/20` (100.0b proven Johnson Q+PoW / 73.0b strict BCIKS20 / 111.6b conj.); exact union-bound calculators in `ProverConfig`; $\mathbb{F}_{p^5}$/$\mathbb{F}_{p^6}$ mainnet roadmap |
| **C-03** | **HIGH** | Crypto | Unblinded quotient chunks & unblinded FRI layers broke ZK simulatability | **VERIFIED FIXED:** 3-layer ZK (288 trace rows + 716 random `path_bit` rows + 5 overlapping quotient chunks with $B_0..B_3$ + full-degree FRI mask $M(X)$); verified by `test_zk_3layer_surjectivity_exact_fp_rank` (ranks `168/168`, `324/324`, full FRI Vandermonde) |
| **C-04** | **MEDIUM** | Crypto | No domain separation across commitment, Merkle node, and nullifier hash | **VERIFIED FIXED:** Distinct 240-bit tags `IV_COMMIT`, `domainTag(chainId, poolAddress)`, `ZERO_VALUE`, and `compress_ff` (`commit_note(a,b) != compress(a,b)` KAT) |
| **C-05** | **MEDIUM** | Crypto | Incomplete OOD exclusion (`z == 0`, `z in D_0`, `gz in D_0` unchecked) | **VERIFIED FIXED:** Full OOD domain exclusion in `StarkVerifier.sol` (`_isInLdeDomain`) and `prover.rs` (`is_valid_ood_point`) |
| **C-06** | **MEDIUM** | Crypto | Unused `WhirVerifier.sol` mixed hypercube/monomial basis & `powBits = 0` | **VERIFIED FIXED:** Passed `cfg.finalRound.foldingPowBits` and added `KoalaBearExt4.evalMultilinearCoeffs` (`WhirVerifierTest` passing) |
| **C-07 / S-02** | **HIGH/MED** | Crypto/Sol | Unused `FriWhirCore.verifyFri` lacked Merkle path depth check (`StarkVerifier` unaffected) | **VERIFIED FIXED:** Enforced `merklePaths[r].length == curLogSize - 1` (`test_AuditFix_S02_FriWhirCoreEnforcesExactMerklePathDepth`) |
| **C-08 / S-03** | **HIGH/LOW** | Crypto/Sol | `StarkPool` allowed arbitrary tree depth `1..31` vs. hardcoded depth-20 verifier | **VERIFIED FIXED:** `IStarkVerifier.MERKLE_TREE_LEVELS()`, code-existence & depth-20 checks in `StarkPool` constructor & `Deploy.s.sol` (`test_AuditFix_S03_MismatchedDepthAndNoCodeVerifierRejected`) |
| **C-09 / S-05** | **MED/LOW** | Crypto/Sol | Missing `domainShift` coset-disjointness check & `friPowBits == 0` proof malleability | **VERIFIED FIXED:** Constructor enforces `pow(domainShift, 1 << logLde) != 1`, `friPowBits > 0`, and `>= 80`-bit floor (`test_AuditFix_S05_DomainShiftInSubgroupAndZeroPowConfigRejected`) |
| **C-10** | **LOW** | Crypto | Off-by-one degree slack in DEEP-ALI allowed degree-$N$ polynomials | **VERIFIED FIXED:** Degree-tightened DEEP oracle $D'(X) = X \cdot D(X)$ in Rust & Solidity |
| **C-11 / S-01** | **MED/INFO** | Crypto/Sol | Wrong hardcoded inline-assembly selector `0xf512b678` vs. `0xaf036cfb` | **VERIFIED FIXED:** Corrected to `0xaf036cfb` in `StarkVerifier.sol` & `KeccakMerkleVerifier.sol` (`test_AuditFix_S01_CorrectErrorSelectorInAssembly`) |
| **S-04** | **MEDIUM** | Solidity | `solc 0.8.28 --via-ir` `extract_returndata()` memory bomb on `withdraw` ETH calls | **VERIFIED FIXED:** Returndata-free assembly `_safeTransferEth`; `0` `extract_returndata` in IR; 200KB bomb gas cut by `-114,783` gas (`test_AuditFix_S04_ReturndataBombEliminated`) |
| **S-06** | **MEDIUM** | Solidity | Missing calldata bounds checks in unused `KeccakTranscript.observeBytesCalldata` | **VERIFIED FIXED:** Added `CalldataOutOfBounds` bounds check (`test_AuditFix_S06_TranscriptObserveBytesCalldataOutOfBoundsReverts`) |
| **S-07 / S-08** | **LOW** | Solidity | Non-canonical helper hazards & auxiliary lib consistency (`KeccakMerkleVerifier`/`WhirVerifier`) | **VERIFIED FIXED:** Hardened `KoalaBearExt4.inv`, `verifySumcheckRounds`, sibling masking, exact `finalPolyCoeffs.length`, and `rc.numVariables` bounds |
| **S-09** | **INFO** | Solidity | Post-interaction `Withdrawal` event, `bytes32(0)` deposit, minor hygiene | **VERIFIED FIXED:** `emit Withdrawal` moved pre-interaction; `bytes32(0)` & `ZERO_VALUE` rejected; `mload` masked; dead errors removed |
| **CLI-01** | **HIGH** | Prover | `prover-zk/src/main.rs` CLI hardcoded `leaf_index = 0` single-leaf tree | **VERIFIED FIXED:** Added `--commitments <CSV_OR_FILE>`, `--leaf-index <U32>`, and `root` subcommand (100% live Anvil Prague CLI soak) |
| **PRIV-WEB-01..02** | **HIGH** | Privacy | UI fires per-note `nullifierHashes` RPC call on paste; no relayer/export flow | **VERIFIED FIXED (Wave 2B):** Bulk local `Withdrawal` log sync + offline `zerocurve-withdraw-v0.1` JSON payload export + zero-log HTTP/`.onion` reference relayer (`relayer/`) |
| **PRIV-WEB-03..07** | **MED/LOW** | Privacy | Passive `eth_accounts` + `getBalance`, denomination auto-switch, plaintext backup filename, public RPCs, client hash sync | **VERIFIED FIXED (Wave 2B):** Explicit wallet opt-in, AES-256-GCM encrypted note backups, manual pool selection, custom RPC support, and live-Sepolia-verified `5/7/34/20` `prover-wasm` |

---

## 7. Conclusion

ZeroCurve demonstrates that **curve-free, post-quantum Ethereum L1 privacy pools with Tornado Cash Classic privacy parity are practical and live-verifiable on Ethereum today**—requiring zero BN254 pairings, zero trusted setup ceremonies, zero admin keys, `< 24 KB` immutable L1 verifier bytecode, a `120,756 B` constant proof strictly under L1's 128 KiB P2P mempool cap (`7.89M–8.08M` live Sepolia gas), and a `~145 KiB` gzipped browser WASM prover. Our adversarial audit, deep fuzzing (42,500+ runs, 0 bugs), and live Sepolia deployment process proved indispensable: catching and resolving raw-permutation Poseidon2 inversion (`C-01`), incomplete quotient/FRI blinding (`C-03`), overstated FRI soundness bounds (`C-02`), `--via-ir` returndata bombs (`S-04`), client-side RPC nullifier leakage (`PRIV-WEB-01..07`), and Ethereum's 128 KiB DevP2P `txMaxSize` mempool cap prior to any mainnet deployment. Once independent external third-party cryptography/Solidity audits and the $\mathbb{F}_{p^5}$/$\mathbb{F}_{p^6}$ strict-soundness upgrade are complete, ZeroCurve provides a clean, immutable path for Ethereum L1 privacy beyond the BN254 era.

---

## References

1. Ethereum Foundation Security Advisory, *Deprecating BN254 (`alt_bn128`) for Long-Term High-Value Zero-Knowledge Applications*, December 6, 2026.
2. E. Ben-Sasson, D. Carmon, Y. Ishai, S. Kopparty, and S. Saraf, *Proximity Gaps for Reed-Solomon Codes* (**BCIKS20**), FOCS 2020 / JACM 2023.
3. StarkWare Team, *ethSTARK Documentation (v1.2)*, ePrint 2021/582 (DEEP-ALI, Conjecture 2.3, §5.10 ZK masking).
4. L. Grassi, D. Khovratovich, and M. Schofnegger, *Poseidon2: A Faster Version of the Poseidon Hash Function*, AFRICACRYPT 2023; Plonky3 `p3_koala_bear` reference implementation.
5. U. Haböck, *A Summary on the FRI Low Degree Test*, ePrint 2022/1216; *Zero-Knowledge for FRI-based STARKs*, 2024.
6. V. Buterin, J. Illum, M. Nadler, F. Schär, and A. Soleimani, *Blockchain Privacy and Regulatory Compliance: Towards a Practical Equilibrium (Privacy Pools)*, 2024.
7. A. Pertsev, R. Semenov, and R. Storm, *Tornado Cash Privacy Solution (v1.4)*, 2019.
8. RFC 6962, *Certificate Transparency* (Merkle Tree Hash `0x00`/`0x01` domain separation); EIP-170 & EIP-7623 (Ethereum L1 contract size and calldata floor gas).
