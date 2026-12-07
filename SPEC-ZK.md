# ZeroCurve v0.2 — Curve-Free ZK-STARK Specification (`SPEC-ZK.md`)

> **Status:** ZeroCurve v0.2 (`Ext6` `5/7/33/20`, **`101.87-bit` complete proven BCIKS20 total soundness**) verified end-to-end (Rust prover `prover-zk/` -> pure Solidity `StarkVerifier.sol` -> `StarkPool.sol` on Foundry/Anvil Prague EVM). Independent external human audits remain mandatory before any Ethereum Mainnet deployment.  
> **Cryptographic Assumption:** Hash-only (Keccak-256 + Poseidon2 over KoalaBear). **Zero elliptic curves, zero pairings, zero BN254/BLS12-381 precompiles, zero trusted setup.**

---

## 1. Field & Cryptographic Primitives

| Primitive | Specification |
|---|---|
| Base field $\mathbb{F}_p$ | **KoalaBear**: $p = 2^{31} - 2^{24} + 1 = \texttt{0x7f000001} = 2{,}130{,}706{,}433$, two-adicity $24$, generator $g_{\text{mult}} = 3$, primitive $2^{24}$-th root `0x6ac49f88` (matching Plonky3 `p3_koala_bear`). |
| Extension field $\mathbb{F}_{p^6}$ | **Sextic cyclotomic extension** $\mathbb{F}_p[X]/(X^6 - X^3 + 1)$ ($|\mathbb{F}_{p^6}| = p^6 \approx 2^{185.93}$; $p \equiv 11 \pmod{18} \implies \Phi_{18}(X)$ irreducible; zero-mul reduction $X^6 = X^3 - 1, X^9 = -1$ and zero-mul Frobenius $\phi, \phi^3$; `6 × 32 = 192` bits packed into the low 192 bits of a single EVM `uint256` with top 64 bits strictly zero; `EXT_BYTES = 24`). |
| Base permutation $P$ | **Poseidon2-KoalaBear16** (Plonky3 `default_koalabear_poseidon2_16()`): width $t=16$, S-box $x \mapsto x^3$, $R_F = 8$ (4 initial + 4 final external rounds with initial MDS light layer), $R_P = 20$ internal rounds with `1 + Diag(V)`, exact Plonky3 Grain LFSR round constants. |
| Merkle & Nullifier Compression (`compress_ff`) | **Davies-Meyer feed-forward 2-to-1 compression** (Audit `C-01`): $\operatorname{compress}(L, R)[i] = (P(L \mathbin{\|} R)[i] + L[i] + R[i]) \bmod p$ for $i \in \{0..7\}$ (8 canonical limbs, 248 bits, packed big-endian into `bytes32`; generic collision & preimage resistance `~2^124` classical / `~2^83` quantum BHT ignoring qRAM, Audit `OPUS-10`). Eliminates raw-permutation inversion and self-loop fixed points. |
| Commitment Sponge (`commit_note`) | **Domain-separated 2-permutation Poseidon2 sponge** (Audit `C-01` + `C-04`) with 240-bit fixed capacity `IV_COMMIT`: $s_1 = P(\text{secret} \mathbin{\|} \text{IV\_COMMIT})$, $\text{commitment} = P((s_1[0..8] + \text{nullifier}) \mathbin{\|} s_1[8..16])[0..8]$ (248-bit digest: `~2^124` classical / `~2^83` quantum BHT collision and meet-in-the-middle preimage resistance, Audit `OPUS-10`). |
| Fiat-Shamir transcript | **Keccak-256** (`KeccakTranscript.sol` / `prover-zk/src/transcript.rs`), matching Plonky3 `SerializingChallenger32<KoalaBear, HashChallenger<u8, Keccak256Hash, 32>>`: base elements absorbed as 4 little-endian bytes, `Ext6` as 24 LE bytes (`6 × u32 LE`), `bytes32`/`uint256` big-endian, `address` 20 raw bytes; 32-byte digest flushed on squeeze and popped in 4-byte words with rejection sampling `< MODULUS`. |
| IOP Merkle commitments | **Keccak-256** binary Merkle trees with RFC-6962 domain separation: leaf `keccak256(0x00 || be_u32_limbs)`, internal node `keccak256(0x01 || left || right)`, strict 32-byte digests (128-bit classical collision / 128-bit PQ preimage resistance). |

### Exact Domain-Separation Constants (for Rust / Solidity / WASM / UI Parity)

All 8-limb tags are derived by hashing the ASCII domain string with Ethereum `keccak256`, unpacking 8 big-endian `uint32` words, and masking each lane with `& 0x3fffffff` ($< 2^{30} < p$, 240-bit domain-tag space / 120-bit classical collision resistance; 248-bit in-circuit Poseidon2 digests provide `~2^124` classical / `~2^83` quantum BHT collision and meet-in-the-middle preimage bounds):

| Constant | Derivation | Packed `bytes32` (8 x big-endian `uint32`) |
|---|---|---|
| `IV_COMMIT` | `keccak256("STARK-ETH-POOL-COMMITMENT-V0.1")` masked `& 0x3fffffff` | `0x1ee08a2c14c4972a38791a0c29de3aa11db90dca0fff86831729a3121d9ef107` |
| `ZERO_VALUE` (`zeros(0)`) | `keccak256("STARK-ETH-POOL-ZERO-LEAF-V0.1")` masked `& 0x3fffffff` | `0x3169f040372541523d06101e1fb511d22a8be64209d0ece11a36b5712c816858` |
| `zeros(1)` | `compress_ff(ZERO_VALUE, ZERO_VALUE)` | `0x46c112403b983fdd7e171f2b7806296a21866f717ee339f867f8728f3f95593f` |
| `zeros(20)` (empty pool root) | 20-level `compress_ff` tree of `ZERO_VALUE` | `0x2612446c621ea39f594b1db8096010342e5949594f7cfc1978fc5f8f1a1dacf0` |
| `domainTag(chainId, poolAddress)` | `keccak256("STARK-ETH-POOL-NULLIFIER-V0.1" \|\| uint256(chainId) \|\| address(poolAddress))` masked `& 0x3fffffff` | Per-(chain, pool) dynamic 8-limb tag |

---

## 2. Privacy Pool Withdrawal Statement

A withdrawal proves knowledge of private witness `(secret[8], nullifier[8], leafIndex, merkleSiblings[20][8])` for public inputs `(root, nullifierHash, recipient, relayer, fee, chainId, poolAddress)` such that:

1. **Domain-Separated Davies-Meyer Nullifier Hash:**
   $$\text{nullifierHash}[i] = \Bigl(P\bigl(\text{nullifier}[0..8] \mathbin{\|} \text{domainTag}(\text{chainId}, \text{poolAddress})[0..8]\bigr)[i] + \text{nullifier}[i] + \text{domainTag}[i]\Bigr) \bmod p$$
2. **Domain-Separated 2-Permutation Sponge Commitment:**
   $$s_1 = P\bigl(\text{secret}[0..8] \mathbin{\|} \text{IV\_COMMIT}[0..8]\bigr), \qquad \text{commitment} = P\bigl((s_1[0..8] + \text{nullifier}[0..8]) \mathbin{\|} s_1[8..16]\bigr)[0..8]$$
   using the exact same private `nullifier[0..8]` constrained via carry columns `aux[0..7]` from Row 0 to Row 63.
3. **Depth-20 Incremental Davies-Meyer Merkle Membership:**
   Starting from $h_0 = \text{commitment}$, for each level $l \in \{0,\dots,19\}$ with path bit $b_l = (\text{leafIndex} \gg l) \mathbin{\&} 1 \in \{0,1\}$:
   $$h_{l+1} = \begin{cases} \operatorname{compress}(h_l, \text{sib}_l) & b_l = 0 \\ \operatorname{compress}(\text{sib}_l, h_l) & b_l = 1 \end{cases}$$
   and $h_{20} = \text{root}$ (matching `IncrementalMerkleTree.sol` LSB-first bit-order, precomputed `zeros(0..31)`, and `ROOT_HISTORY_SIZE = 100` circular root buffer in v0.2, Audit `R3-06`/`B-06`).
4. **Full Config & Anti-Frontrun / Anti-Replay Transcript Binding (`R2-04`):**
   `DOMAIN_SEPARATOR = "STARK_ETH_POOL_KOALABEAR_EXT6_V0_2"`, followed by **all 8 verifier configuration constants** (`LOG_TRACE_LEN`, `LOG_BLOWUP`, `FRI_NUM_ROUNDS`, `FRI_NUM_QUERIES`, `FRI_POW_BITS`, `EFFECTIVE_DIGEST_BYTES`, `DOMAIN_SHIFT`, `EXT_DEGREE`), followed by **all 7 public inputs** `(root, nullifierHash, recipient, relayer, fee, chainId, poolAddress)` are absorbed into `KeccakTranscript` before sampling any verifier challenge (`alpha`, `z`, `gamma`, `lambdaDeg`, FRI `beta_r`, PoW witness, query indices).
5. **Non-Reverting Gas-Bounded Pull-Payment Fallback (`OPUS-01`):**
   `StarkPool.withdraw()` pays `relayer` first, then executes a gas-bounded (`RECIPIENT_TRANSFER_GAS_LIMIT = 100_000`) zero-returndata ETH push to `recipient`. If `recipient` reverts or exhausts `100k` gas, the withdrawal still settles, marks `nullifierHashes[nullifierHash] = true`, and credits `pendingWithdrawals[recipient]` (claimable via `claimPendingWithdrawal()`).

---

## 3. AIR Trace Layout & Constraints (`Poseidon2Air.sol`)

- **Trace domain:** $H = \{g^0, g^1, \dots, g^{1023}\}$, $N = 1024 = 32 \times 32$ ($\log_2 N = 10$, $g = \texttt{0x334d48c7}$).
- **Width:** $W = 27$ base-field columns:
  - `cols[0..15]`: Poseidon2-KoalaBear16 width-16 state
  - `cols[16..23]`: `aux[0..7]` carrying private `nullifier[0..7]` on Blocks 0–1 (rows `0..63`) and Davies-Meyer feed-forward `L + R` on Merkle Blocks 3–22 (rows `96..735`)
  - `col[24]`: `path_bit` $\in \{0,1\}$ (CSPRNG bits on unused active rows; real `leafIndex` bits on chaining rows `95, 127, ..., 703`)
  - `col[25]`: `active` ($1$ on active rows `0..735`, $0$ on ZK blinding rows `736..1023`)
  - `col[26]`: `is_merkle` ($1$ on Merkle Blocks 3–22 rows `96..735`, $0$ elsewhere)
- **Block schedule (32 rows per block, periodic basis $P_s(X) = L_s(X^{32})$ over $\omega_{32} = g^{32} = \texttt{0x0a28f031}$):**
  - **Block 0 (rows `0..31`)**: Nullifier hash permutation; Row 0 constrains `state[8..15] == domainTag` and `aux == state[0..7]`; Row 29 constrains `state[0..7] + aux[0..7] + domainTag == nullifierHash`.
  - **Block 1 (rows `32..63`)**: Commitment sponge perm 1; Row 32 constrains `state[8..15] == IV_COMMIT`; Rows `61 -> 62 -> 63` carry full 16-lane state `s1`; Row 63 constrains `tn[0..7] == tc[0..7] + aux[0..7]` and `tn[8..15] == tc[8..15]`.
  - **Block 2 (rows `64..95`)**: Commitment sponge perm 2; Row 93 outputs `commitment`; Step 31 (Row 95) chains into Block 3.
  - **Blocks 3..22 (rows `96..735`)**: 20 Davies-Meyer Merkle compression blocks; Step 0 captures `aux = L + R`, Steps `0..28` carry `aux`, Step 29 adds `tn[0..7] = tc[0..7] + aux[0..7]`, Step 30 carries digest, Step 31 routes into next block gated by `path_bit`; Row 734 (`L_734`, Block 22 Step 30) constrains `state[0..7] == root`.
  - **Blocks 23..31 (rows `736..1023`)**: **288 unconstrained CSPRNG ZK blinding rows**.
- **Constraint degree, overlapping quotient chunks, pole-free DEEP-ALI & FRI masking:**
  - Maximum constraint degree is $5N - 36 = 5084$ (from `active * is_ext * (state + rc)^3`), yielding quotient polynomial $Q(X) = C(X)/Z_H(X)$ of degree $\le 4060$.
  - $Q(X)$ is split into `QUOTIENT_CHUNKS = 5` degree-$<1024$ chunks `Q_0..Q_4` with **stride `896`** and **overlap `128`** (blinded by 4 independent degree-$<128$ CSPRNG $\mathbb{F}_{p^6}$ polynomials `B_0..B_3`), plus a 6th `Ext6` column `M(X)` (uniform degree-$<1024$ FRI masking polynomial) committed in the same `quotientRoot` Merkle tree (`QUOTIENT_COLS = 6`).
  - Randomized pole-free DEEP-ALI (`R2-03`): samples non-zero $\lambda_{\text{deg}} \in \mathbb{F}_{p^6}^\times$ immediately after $\gamma$ and evaluates $D'(X) = (1 + \lambda_{\text{deg}} \cdot X) \cdot D(X)$, tightly enforcing $\deg(T_j), \deg(Q_k), \deg(M) \le 1023$ with **zero `1/X` pole**.
  - Full OOD domain exclusion rejects `z == 0`, `z ∈ H`, `z ∈ D_0`, and `g·z ∈ D_0` in both Rust and Solidity (Audit `C-05`).
  - Constructor enforces the Johnson query+PoW `>= 100 bits` floor (`(friNumQueries * logBlowup + 2 * friPowBits) >= 200`, excluding slack and commit phase; Audit `OPUS-07` / `OPUSV2-06`), and dead `WhirVerifier.sol` is removed.
- **Verifier basis evaluation:** All 32 periodic selectors $P_0(z)\dots P_{31}(z)$ and 9 boundary selectors $(L_0, L_{29}, L_{32}, L_{61}, L_{62}, L_{63}, L_{96}, L_{734}, L_{736})$ are computed at OOD point $z$ using a **single** Montgomery batch inversion in $\mathbb{F}_{p^6}$.

---

## 4. 3-Layer Perfect Zero-Knowledge Blinding & Soundness Bounds

### 3-Layer Zero-Knowledge Blinding (Audit `C-03` & `OPUS-11` — Automated Joint Full-Rank Proof)

Verified by exact Gaussian elimination in `prover-zk/src/lib.rs` (`test_zk_3layer_surjectivity_and_opus11_joint_layer3_rank`) under the active v0.2 `5/7/33/20` profile over $\mathbb{F}_{p^6}$:

1. **Layer 1 — Trace Blinding (288 rows):** Rows `736..1023` of all 25 secret-bearing columns (`cols[0..24]`) are uniform CSPRNG KoalaBear elements; all 716 unused active rows of `path_bit` are uniform CSPRNG bits; unconstrained right-half lanes at steps `30..31` (non-sponge-carry blocks) and `aux` on Block 2 / Merkle steps `30..31` are randomized. Every column $T_j(X) = W_j(X) + Z_{\text{active}}(X)\tilde{R}_j(X)$ ($\deg \tilde{R}_j < 288$) is observed at $2q$ LDE points, $2q$ shifted points via $Q(x) = C(T(x), T(gx))/Z_H(x)$, and 2 OOD points in $\mathbb{F}_{p^6}$ ($12$ base-field equations):
   - v0.2 Default L1-P2P (`5/7/33/20`, $q = 33$): $4q + 12 = \mathbf{144 < 288}$ (**exact $\mathbb{F}_p$ rank `144/144`** verified by Gaussian elimination).
   - v0.2 Rate-8 (`3/8/54/20`, $q = 54$): $4q + 12 = \mathbf{228 < 288}$.
2. **Layer 2 — Quotient Chunk Overlap Blinding (4 × 128 $\mathbb{F}_{p^6}$ coefficients):** Four independent uniform polynomials $B_0, B_1, B_2, B_3 \in \mathbb{F}_{p^6}[X]_{<128}$ mask the chunk boundaries (`Q_k += X^896 * B_k`, `Q_{k+1} -= B_k`). Across all $2q + 1$ opened points $\{x_i, -x_i, z\}$:
   - v0.2 Default L1-P2P (`5/7/33/20`, $q = 33$): $2q + 1 = \mathbf{67 < 128}$ (**exact $\mathbb{F}_{p^6}$ rank `67/67`** / `402/402` over $\mathbb{F}_p$).
   - v0.2 Rate-8 (`3/8/54/20`, $q = 54$): $2q + 1 = \mathbf{109 < 128}$.
3. **Layer 3 — Joint FRI/DEEP Masking Polynomial $M(X)$ (1024 $\mathbb{F}_{p^6}$ coefficients, Audit `OPUS-11`):** Committed alongside `Q_0..Q_4` in `quotientRoot` and batched into `(1 + lambdaDeg * X) * D(X)` with weight $\gamma^{59}$. The automated test constructs the **complete joint `273 × 1024` linear observation matrix $A_M$** over $\mathbb{F}_{p^6}$ covering $M(z)$ (1 row), $M(\pm x_i)$ (66 rows), all FRI siblings $f_r(\text{sib}_{r,i})$ across rounds $r=1..6$ (198 rows), and `final_poly[0..7]` (8 rows), and proves via exact $\mathbb{F}_{p^6}$ Gaussian elimination:
   - **`rank(A_M) == 197`** (exact full valid-subspace rank under zero coset collisions: $67 + 33 + 33 + 33 + (64 - 33) = 197$), and
   - **`rank([A_M | A_K]) == rank(A_M) == 197`** for the full 958-dimensional witness-kernel basis $K = \{W_0 \in \mathbb{F}_{p^6}[X]_{<1024} : W_0(\pm x_i) = 0\}$ ($\operatorname{Im}(A_K) \subseteq \operatorname{Im}(A_M)$, proving **0 bits leaked jointly** across all Layer-3 openings).

### Exact Soundness Breakdown (`Ext6` $\mathbb{F}_{p^6}$ — Closes `OPUS-06` / `C-02`)

> **Soundness Headline (`v0.2`):** System proven soundness is the **minimum** across commit-phase, OOD/AIR, and query+PoW terms. Upgrading challenge arithmetic from $\mathbb{F}_{p^4}$ ($\approx 2^{123.95}$) to sextic cyclotomic **$\mathbb{F}_{p^6}$ ($\approx 2^{185.93}$)** lifts ZeroCurve v0.2's active L1-P2P profile (`5/7/33/20`) to **`101.87 bits` classical BCIKS20 proven soundness** (`>= 100.0 bits` strict proven; **`173.55 bits`** conjectured capacity) — with **zero elliptic curves** (immune to Shor's algorithm) — while keeping the signed withdrawal transaction strictly beneath Ethereum's 128 KiB DevP2P cap.  
> **Post-Quantum Soundness (QROM Honesty, `OPUSV2-03`):** Under conservative Quantum Random Oracle Model (QROM) analysis of non-interactive Fiat-Shamir / BCS STARKs (Chiesa–Manohar–Spooner, TCC 2019), generic Grover search over prover transcript and query choices incurs a quadratic loss, yielding **`~51 bits` proven PQ soundness** (roughly half the classical proven bound; the `92.23 bits` figure reflects only halving the 20-bit PoW without QROM query-search loss).

| Security Metric | v0.2 Default L1-P2P (`Deploy.s.sol`: `5/7/33/20`, $\rho=1/32$, $q=33$, `pow=20`) | v0.2 Rate-8 (`logBlowup=3`, $\rho=1/8$, $R=8$, $q=54$, `pow=20`, local/L2) |
|---|---|---|
| **Complete Proven Soundness (BCIKS20 Union Bound on $\mathbb{F}_{p^6}$)** (Thm 1.4/1.5/7.2, $L=59$) | **`101.87 bits`** classical ($m=43$) · **`~51 bits`** proven PQ in QROM (Chiesa–Manohar–Spooner TCC 2019; `92.23b` reflects PoW-halving only) | **`100.53 bits`** classical ($m=94$) · **`~50 bits`** proven PQ in QROM (`90.80b` PoW-halving only) |
| **Proven Johnson Query + PoW Component** ($-\log_2(\sqrt{\rho}) \cdot q + \text{pow}$; constructor floor `q * logBlowup + 2 * pow >= 200`, excluding slack & commit phase) | **`102.50 bits`** classical ($33 \times 2.5 + 20$; `~51b` QROM PQ / `92.50b` PoW-halving only) | **`101.00 bits`** classical ($54 \times 1.5 + 20$; `~50.5b` QROM PQ / `91.00b` PoW-halving only) |
| **Conjectured Capacity Union Bound** | **`173.55 bits`** classical (`~87b` QROM PQ / `173.10b` PoW-halving only) | **`173.55 bits`** classical (`~86b` QROM PQ / `171.58b` PoW-halving only) |
| **In-Circuit 248-bit Poseidon2 Digests** (`commit_note`, `compress_ff`, `nullifierHash`) | **`~2^124` classical / `~2^83` quantum (BHT)** collision & meet-in-the-middle preimage bounds (ignoring qRAM cost) | **`~2^124` classical / `~2^83` quantum (BHT)** collision & meet-in-the-middle preimage bounds (ignoring qRAM cost) |
| **Keccak-256 Merkle Digest Collision / Preimage Resistance** | `128 bits` classical collision / `~85 bits` BHT (`~102b` CNS) quantum collision / `128 bits` PQ preimage (strict 32-byte RFC-6962 `0x00`/`0x01`) | `128 bits` classical collision / `~85 bits` BHT (`~102b` CNS) quantum collision / `128 bits` PQ preimage (strict 32-byte RFC-6962 `0x00`/`0x01`) |

---

## 5. Compact Binary Proof Wire Format (`Ext6`, `EXT_BYTES = 24`)

Fixed-length zero-copy calldata layout (all `u32` and `Ext6` values big-endian canonical `< 0x7f000001`; `Ext6` = 6 × big-endian `u32` = `24 B`):

1. **Header (`1,892 B` for v0.2 Default `R = 7`, `FINAL_POLY_LEN = 8`; `1,828 B` for `R = 8`, `FINAL_POLY_LEN = 4`):**
   - `traceRoot` (`32 B`) || `quotientRoot` (`32 B`)
   - `traceOodCurrent[27]` (`27 * 24 B = 648 B`)
   - `traceOodNext[27]` (`27 * 24 B = 648 B`)
   - `quotientAndMaskOod[6]` (`6 * 24 B = 144 B`: `Q_0..Q_4(z)` + `M(z)`)
   - `friLayerRoots[R - 1]` (`6 * 32 B = 192 B` for `R = 7`, covering FRI rounds `1..R-1`)
   - `finalPolyCoeffs[FINAL_POLY_LEN]` (`8 * 24 B = 192 B` for `R = 7`)
   - `powWitness` (`4 B` big-endian `u32`, canonical `< MODULUS`)
2. **Queries (`q = 0 .. FRI_NUM_QUERIES - 1`; `3,704 B/query` for `5/7/33/20`, `3,400 B/query` for `3/8/54/20`):**
   - `traceRowLo[27]` (`108 B`) || `traceRowHi[27]` (`108 B`) || `traceMerklePath[logLde - 1]` (`(logLde - 1) * 32 B`)
   - `quotientMaskRowLo[6]` (`144 B`) || `quotientMaskRowHi[6]` (`144 B`) || `quotientMerklePath[logLde - 1]` (`(logLde - 1) * 32 B`)
   - For each FRI round `r = 1 .. R - 1`:
     - `evalLo` (`24 B`) || `evalHi` (`24 B`) || `friMerklePath[logLde - 1 - r]` (`(logLde - 1 - r) * 32 B`)

Total exact wire size (`5/7/33/20`): $1{,}892 + 33 \times 3{,}704 = \mathbf{124{,}124\text{ B}}$ (`124,356 B` `withdraw()` ABI calldata, `~124,524 B` signed EIP-1559 RLP tx — `+6,548 B` strictly below Ethereum's `131,072 B` / 128 KiB DevP2P cap).

---

## 6. Measured Benchmarks (ZeroCurve v0.2 `Ext6`: Real Rust Proof -> Ethereum L1 Solidity Verifier)

Measured on x86_64 Linux (`rustc --release`, `forge`, `solc 0.8.28`, `via_ir = true`, `optimizer_runs = 200`, `evm_version = cancun`, Foundry Prague EVM):

| Metric | v0.2 Default (`e2e_withdraw.json`, `Deploy.s.sol`, L1-P2P `< 128 KiB`) | v0.2 Rate-8 (`e2e_withdraw_115bit.json`, local/L2) |
|---|---|---|
| Challenge Extension Field | $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$ (`192`-bit packed `uint256`) | $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$ |
| Blowup / Rate $\rho$ | $32\times$ (`logBlowup = 5`, $\rho = 1/32$) | $8\times$ (`logBlowup = 3`, $\rho = 1/8$) |
| FRI Rounds / Queries / PoW | 7 rounds (`finalPoly = 8`) / 33 queries / 20-bit PoW | 8 rounds (`finalPoly = 4`) / 54 queries / 20-bit PoW |
| Security (Complete Proven BCIKS20 / Johnson Q+PoW / Conjectured) | **`101.87 b`** proven (`102.50 b` q+PoW / `173.55 b` conj.) | **`100.53 b`** proven (`101.00 b` q+PoW / `173.55 b` conj.) |
| ZK Blinding (3-Layer + `OPUS-11` Joint Proof) | 288 trace rows + 128-overlap $Q$ + degree-1023 FRI mask $M$ (`197/197` joint rank) | 288 trace rows + 128-overlap $Q$ + degree-1023 FRI mask $M$ |
| Rust CPU Proving Time (`prover-zk --release`) | **`396 ms`** (`~0.33–1.31 s` across PoW variance) | **`170 ms`** |
| Proof Size (bytes) | **`124,124 B`** (`124,356 B` calldata; RLP tx `~124,524 B <= 131,072 B` L1 P2P cap) | **`185,428 B`** (`185,668 B` calldata) |
| `StarkVerifier` Runtime / Initcode Bytecode | **`21,802 B`** runtime (`2,774 B` under EIP-170) / `23,093 B` initcode | **`21,802 B`** runtime / `23,093 B` initcode |
| `StarkPool` Runtime / Initcode Bytecode | **`12,275 B`** runtime (`12,301 B` under EIP-170) / `14,325 B` initcode | **`12,275 B`** runtime / `14,325 B` initcode |
| L1 `StarkPool.deposit()` Gas (Depth 20) | **`2,168,277 gas`** (Foundry) | **`2,168,277 gas`** (Foundry) |
| L1 `StarkVerifier.verifyProof()` Gas | **`9,022,390 gas`** (Foundry) | **`13,624,174 gas`** (Foundry) |
| L1 `StarkPool.withdraw()` Total Gas | **`11,183,835 gas`** (Foundry) | **`16,810,686 gas`** (Foundry) |
