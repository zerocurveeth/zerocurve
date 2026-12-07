# StarkPool v0.1 Alpha — Curve-Free ZK-STARK Specification (`SPEC-ZK.md`)

> **Status:** Audit-hardened (Wave 2A lockstep remediation complete) and verified end-to-end (Rust prover `prover-zk/` -> Ethereum L1 Solidity `StarkVerifier.sol` -> `StarkPool.sol` on live Anvil Prague EVM).  
> **Cryptographic Assumption:** Hash-only (Keccak-256 + Poseidon2 over KoalaBear). **Zero elliptic curves, zero pairings, zero BN254/BLS12-381 precompiles, zero trusted setup.**

---

## 1. Field & Cryptographic Primitives

| Primitive | Specification |
|---|---|
| Base field $\mathbb{F}_p$ | **KoalaBear**: $p = 2^{31} - 2^{24} + 1 = \texttt{0x7f000001} = 2{,}130{,}706{,}433$, two-adicity $24$, generator $g_{\text{mult}} = 3$, primitive $2^{24}$-th root `0x6ac49f88` (matching Plonky3 `p3_koala_bear`). |
| Extension field $\mathbb{F}_{p^4}$ | Quartic binomial extension $\mathbb{F}_p[X]/(X^4 - 3)$ ($\approx 123.95$-bit field, $W = 3$, $\text{DTH\_ROOT} = 2{,}113{,}994{,}754 = \texttt{0x7e010002}$). |
| Base permutation $P$ | **Poseidon2-KoalaBear16** (Plonky3 `default_koalabear_poseidon2_16()`): width $t=16$, S-box $x \mapsto x^3$, $R_F = 8$ (4 initial + 4 final external rounds with initial MDS light layer), $R_P = 20$ internal rounds with `1 + Diag(V)`, exact Plonky3 Grain LFSR round constants. |
| Merkle & Nullifier Compression (`compress_ff`) | **Davies-Meyer feed-forward 2-to-1 compression** (Audit C-01): $\operatorname{compress}(L, R)[i] = (P(L \mathbin{\|} R)[i] + L[i] + R[i]) \bmod p$ for $i \in \{0..7\}$ (8 canonical limbs, 248 bits, packed big-endian into `bytes32`; generic collision & preimage resistance `~2^124` classical / `~2^83` quantum BHT ignoring qRAM, Audit OPUS-10). Eliminates raw-permutation inversion and self-loop fixed points. |
| Commitment Sponge (`commit_note`) | **Domain-separated 2-permutation Poseidon2 sponge** (Audit C-01 + C-04) with 240-bit fixed capacity `IV_COMMIT`: $s_1 = P(\text{secret} \mathbin{\|} \text{IV\_COMMIT})$, $\text{commitment} = P((s_1[0..8] + \text{nullifier}) \mathbin{\|} s_1[8..16])[0..8]$ (248-bit digest: `~2^124` classical / `~2^83` quantum BHT collision and meet-in-the-middle preimage resistance, Audit OPUS-10). |
| Fiat-Shamir transcript | **Keccak-256** (`KeccakTranscript.sol` / `prover-zk/src/transcript.rs`), matching Plonky3 `SerializingChallenger32<KoalaBear, HashChallenger<u8, Keccak256Hash, 32>>`: base elements absorbed as 4 little-endian bytes, Ext4 as 16 LE bytes, `bytes32`/`address`/`uint256` absorbed raw/big-endian; 32-byte digest flushed on squeeze and popped in 4-byte words with rejection sampling `< MODULUS`. |
| IOP Merkle commitments | **Keccak-256** binary Merkle trees with RFC-6962 domain separation: leaf `keccak256(0x00 || be_u32_limbs)`, internal node `keccak256(0x01 || left || right)`, full 32-byte digests (128-bit classical collision resistance). |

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
   and $h_{20} = \text{root}$ (matching `IncrementalMerkleTree.sol` LSB-first bit-order and precomputed `zeros(0..31)`).
4. **Anti-Frontrun & Anti-Replay Binding:**
   All 7 public inputs `(root, nullifierHash, recipient, relayer, fee, chainId, poolAddress)` plus `DOMAIN_SEPARATOR = "STARK-ETH-POOL-V0.1-KOALABEAR-KECCAK"` are absorbed into `KeccakTranscript` before sampling any verifier challenge (`alpha`, `z`, `gamma`, FRI `beta_r`, PoW witness, query indices).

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
- **Constraint degree, overlapping quotient chunks & FRI masking:**
  - Maximum constraint degree is $5N - 36 = 5084$ (from `active * is_ext * (state + rc)^3`), yielding quotient polynomial $Q(X) = C(X)/Z_H(X)$ of degree $\le 4060$.
  - $Q(X)$ is split into `QUOTIENT_CHUNKS = 5` degree-$<1024$ chunks `Q_0..Q_4` with **stride `896`** and **overlap `128`** (blinded by 4 independent degree-$<128$ CSPRNG $\mathbb{F}_{p^4}$ polynomials `B_0..B_3`), plus a 6th Ext4 column `M(X)` (uniform degree-$<1024$ FRI masking polynomial) committed in the same `quotientRoot` Merkle tree (`QUOTIENT_COLS = 6`).
  - DEEP-ALI multiplies the combined rational function by $X$ (`D'(X) = X * D(X)`), strictly enforcing $\deg(T_j), \deg(Q_k), \deg(M) \le 1023$ (eliminating off-by-one degree slack, Audit C-10).
  - Full OOD domain exclusion rejects `z == 0`, `z ∈ H`, `z ∈ D_0`, and `g·z ∈ D_0` in both Rust and Solidity (Audit C-05).
- **Verifier basis evaluation:** All 32 periodic selectors $P_0(z)\dots P_{31}(z)$ and 9 boundary selectors $(L_0, L_{29}, L_{32}, L_{61}, L_{62}, L_{63}, L_{96}, L_{734}, L_{736})$ are computed at OOD point $z$ using a **single** Montgomery batch inversion in $\mathbb{F}_{p^4}$.

---

## 4. 3-Layer Perfect Zero-Knowledge Blinding & Soundness Bounds

### 3-Layer Zero-Knowledge Blinding (Audit C-03 — Proven by Exact $\mathbb{F}_p$ Rank Test)

1. **Layer 1 — Trace Blinding (288 rows):** Rows `736..1023` of all 25 secret-bearing columns (`cols[0..24]`) are uniform CSPRNG KoalaBear elements; all 716 unused active rows of `path_bit` are uniform CSPRNG bits; unconstrained right-half lanes at steps `30..31` (non-sponge-carry blocks) and `aux` on Block 2 / Merkle steps `30..31` are randomized. Every column $T_j(X) = W_j(X) + Z_{\text{active}}(X)\tilde{R}_j(X)$ ($\deg \tilde{R}_j < 288$) is observed at $2q$ LDE points, $2q$ shifted points via $Q(x) = C(T(x), T(gx))/Z_H(x)$, and 2 OOD points in $\mathbb{F}_{p^4}$ ($8$ base-field equations):
   - Alpha Default L1-P2P (`5/7/34/20`, $q = 34$): $4q + 8 = \mathbf{144 < 288}$ (exact $\mathbb{F}_p$ rank `144/144` verified by Gaussian elimination in `test_zk_3layer_surjectivity_exact_fp_rank`).
   - Legacy `4/8/40/20` ($q = 40$) & Alpha Rate-8 ($q = 50$): $4q + 8 = \mathbf{168}$ / $\mathbf{208 < 288}$.
2. **Layer 2 — Quotient Chunk Overlap Blinding (4 × 128 $\mathbb{F}_{p^4}$ coefficients):** Four independent uniform polynomials $B_0, B_1, B_2, B_3 \in \mathbb{F}_{p^4}[X]_{<128}$ mask the chunk boundaries (`Q_k += X^896 * B_k`, `Q_{k+1} -= B_k`). Across all $2q + 1$ opened points $\{x_i, -x_i, z\}$:
   - Alpha Default L1-P2P (`5/7/34/20`, $q = 34$): $2q + 1 = \mathbf{69 < 128}$ (exact $\mathbb{F}_p$ rank `276/276` per boundary polynomial verified by Gaussian elimination).
   - Legacy `4/8/40/20` ($q = 40$) & Alpha Rate-8 ($q = 50$): $2q + 1 = \mathbf{81}$ / $\mathbf{101 < 128}$.
3. **Layer 3 — Dedicated FRI/DEEP Masking Polynomial $M(X)$ (1024 $\mathbb{F}_{p^4}$ coefficients):** Committed alongside `Q_0..Q_4` in `quotientRoot` and batched into DEEP with weight $\gamma^{59}$, making $D'(X)$, all intermediate FRI layers (`f_1..f_6` for `R = 7`, `f_1..f_7` for `R = 8`), and `finalPoly` **perfectly uniformly random** independent of $T$, $Q$, and the witness $W$.

### Exact Soundness Breakdown (Proven Total BCIKS20 vs. Partial Johnson & Conjectured Bounds)

> **Soundness Headline (`OPUS-06`):** System proven soundness is the **minimum** across commit-phase, OOD/AIR, and query+PoW terms. For v0.1 Alpha (`5/7/34/20`) over $\mathbb{F}_{p^4}$, **complete proven BCIKS20 soundness is `~69.5 bits` (`69.47 bits`)**. The `105.0 bits` Johnson figure counts only the query+PoW component (omitting the commit-phase error), and the `111.6 bits` figure relies on the optimistic up-to-capacity proximity-gap conjecture (whose strongest form has been weakened by recent literature). Migrating extension challenges to $\mathbb{F}_{p^5}$ / $\mathbb{F}_{p^6}$ for $\ge 100$ bits **complete proven** total soundness is mandatory before Ethereum Mainnet.

| Security Metric | Alpha Default L1-P2P (`Deploy.s.sol`: `5/7/34/20`, $\rho=1/32$, $q=34$, `pow=20`) | Alpha Rate-8 (`logBlowup=3`, $\rho=1/8$, $q=50$, `pow=20`) |
|---|---|---|
| **Complete Proven Soundness (BCIKS20 Union Bound on $\mathbb{F}_{p^4}$)** (Thm 1.4/1.5/7.2, $L=59, m=3$) | **`~69.5 bits`** (`69.47 bits`; capped by $\mathbb{F}_{p^4}$ commit-phase error; query component `95.6b`) | **`~76.5 bits`** (`76.46 bits`; capped by $\mathbb{F}_{p^4}$ commit-phase error; query component `83.9b`) |
| **Query + PoW Johnson Component Only** *(partial — excludes commit-phase term)* ($-\log_2(\sqrt{\rho}) \cdot q + \text{pow}$) | `105.0 bits` ($34 \times 2.5 + 20$; `95.0b` PQ under Grover PoW halving) | `95.0 bits` ($50 \times 1.5 + 20$; `85.0b` PQ under Grover PoW halving) |
| **Conjectured Capacity Union Bound** *(optimistic; strongest up-to-capacity conjecture weakened)* | `111.6 bits` (`111.57 bits`, capped by $2^{-111.57}$ OOD/AIR over $\mathbb{F}_{p^4}$) | `111.6 bits` (`111.57 bits`, capped by $2^{-111.57}$ OOD/AIR over $\mathbb{F}_{p^4}$) |
| **In-Circuit 248-bit Poseidon2 Digests** (`commit_note`, `compress_ff`, `nullifierHash`) | **`~2^124` classical / `~2^83` quantum (BHT)** collision & meet-in-the-middle preimage bounds (ignoring qRAM cost) | **`~2^124` classical / `~2^83` quantum (BHT)** collision & meet-in-the-middle preimage bounds (ignoring qRAM cost) |
| **Keccak-256 Merkle Digest Collision Resistance** | `128 bits` classical (full 32-byte digests, RFC-6962 `0x00`/`0x01`) | `128 bits` classical (full 32-byte digests, RFC-6962 `0x00`/`0x01`) |

*(Pre-Mainnet Gate: Migrating extension-field challenges from $\mathbb{F}_{p^4} \approx 2^{123.95}$ to $\mathbb{F}_{p^5} \approx 2^{155}$ or $\mathbb{F}_{p^6} \approx 2^{186}$ to reach $\ge 100$ bits complete proven total soundness is required before Ethereum Mainnet.)*

---

## 5. Compact Binary Proof Wire Format

Fixed-length zero-copy calldata layout (all `u32` and `EF4` values big-endian canonical `< 0x7f000001`):

1. **Header (`1,348 B` for Alpha Default `R = 7`, `FINAL_POLY_LEN = 8`; `1,316 B` for `R = 8`, `FINAL_POLY_LEN = 4`):**
   - `traceRoot` (`32 B`) || `quotientRoot` (`32 B`)
   - `traceOodCurrent[27]` (`27 * 16 B = 432 B`)
   - `traceOodNext[27]` (`27 * 16 B = 432 B`)
   - `quotientAndMaskOod[6]` (`6 * 16 B = 96 B`: `Q_0..Q_4(z)` + `M(z)`)
   - `friLayerRoots[R - 1]` (`6 * 32 B = 192 B` for `R = 7`, covering FRI rounds `1..R-1`)
   - `finalPolyCoeffs[FINAL_POLY_LEN]` (`8 * 16 B = 128 B` for `R = 7`)
   - `powWitness` (`4 B` big-endian `u32`, canonical `< MODULUS`)
2. **Queries (`q = 0 .. FRI_NUM_QUERIES - 1`):**
   - `traceRowLo[27]` (`108 B`) || `traceRowHi[27]` (`108 B`) || `traceMerklePath[logLde - 1]` (`(logLde - 1) * 32 B`)
   - `quotientMaskRowLo[6]` (`96 B`) || `quotientMaskRowHi[6]` (`96 B`) || `quotientMerklePath[logLde - 1]` (`(logLde - 1) * 32 B`)
   - For each FRI round `r = 1 .. R - 1`:
     - `evalLo` (`16 B`) || `evalHi` (`16 B`) || `friMerklePath[logLde - 1 - r]` (`(logLde - 1 - r) * 32 B`)

---

## 6. Measured Benchmarks (Audit-Hardened Alpha: Real Rust Proof -> Ethereum L1 Solidity Verifier)

Measured on 8-core x86_64 Linux (`rustc 1.100.1 --release`, `forge 1.10.1`, `solc 0.8.28`, `via_ir = true`, `evm_version = cancun`, Anvil `--hardfork prague`):

| Metric | Alpha Default (`e2e_withdraw.json`, `Deploy.s.sol`, L1-P2P `< 128 KiB`) | Alpha Rate-8 (`e2e_withdraw_115bit.json`, research/L2) |
|---|---|---|
| Blowup / Rate $\rho$ | $32\times$ (`logBlowup = 5`, $\rho = 1/32$) | $8\times$ (`logBlowup = 3`, $\rho = 1/8$) |
| FRI Rounds / Queries / PoW | 7 rounds (`finalPoly = 8`) / 34 queries / 20-bit PoW | 8 rounds (`finalPoly = 4`) / 50 queries / 20-bit PoW |
| Security (Complete Proven BCIKS20 / Johnson Q+PoW / Conjectured) | **~69.5 b** proven (`105.0 b` q+PoW / `111.6 b` conj.) | **~76.5 b** proven (`95.0 b` q+PoW / `111.6 b` conj.) |
| ZK Blinding (3-Layer) | 288 trace rows + 128-overlap $Q$ + degree-1023 FRI mask $M$ | 288 trace rows + 128-overlap $Q$ + degree-1023 FRI mask $M$ |
| Rust CPU Proving Time | **~1.2 s** | **741 ms** (min **273 ms**) |
| Proof Size (bytes) | **120,756 B** (~117.9 KB; RLP tx `~121,130 B <= 131,072 B` L1 P2P cap) | **160,916 B** (~157.1 KB) |
| `StarkVerifier` Runtime Bytecode | **18,670 B** (5,906 B under EIP-170) | **18,670 B** (5,906 B under EIP-170) |
| `StarkPool` Runtime Bytecode | **11,866 B** (12,710 B under EIP-170) | **11,866 B** (12,710 B under EIP-170) |
| L1 `StarkPool.deposit()` Gas (Depth 20) | **2,168,221 gas** (Foundry) | **2,168,233 gas** (Foundry) |
| L1 `StarkVerifier.verifyProof()` Gas | **5,767,377 gas** | **8,180,149 gas** |
| L1 `StarkPool.withdraw()` Total Gas | **7,872,741 gas** (Foundry) | **10,954,640 gas** (Foundry) |
