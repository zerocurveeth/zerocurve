# ZeroCurve: A Curve-Free, Post-Quantum Fork of Tornado Cash Verified Directly on Ethereum L1

**Authors:** ZeroCurve Protocol Research & Security Engineering  
**Date:** December 7, 2026  
**Version:** v0.2 Technical Whitepaper (`Ext6` `5/7/33/20`, `101.87b` Strict Proven BCIKS20)  
**Keywords:** Ethereum L1, Tornado Cash Fork, Privacy Pools, Zero-Knowledge STARKs, FRI, DEEP-ALI, KoalaBear, Poseidon2, Post-Quantum Cryptography, BN254 Deprecation

---

## Abstract

On December 6, 2026, following Justin Drake's December 3 warning that accelerating AI-assisted classical cryptanalysis had pushed elliptic-curve systems into "cryptographic war mode," the Ethereum Foundation issued a formal security advisory warning against continued reliance on the BN254 (`alt_bn128`) pairing-friendly elliptic curve for high-value Ethereum zero-knowledge applications. Legacy immutable Ethereum privacy pools—above all **Tornado Cash Classic**—are permanently bound to BN254 Groth16 verifiers and burned all upgrade keys by design, leaving locked ETH exposed to single-block proof-forgery drains if BN254 soundness falls. Compressing a hash-based STARK inside an outer BN254 SNARK wrapper for cheaper L1 gas does *not* resolve this exposure: breaking outer BN254 soundness suffices to forge arbitrary withdrawals without ever solving the inner STARK. Independently, recent Ethereum Research ([`ethresear.ch/t/26329`](https://ethresear.ch/t/26329)) demonstrates that classic Tornado Cash's Baby Jubjub Pedersen commitments also suffer $\approx 7\times$ retroactive anonymity-set shrinkage under discrete-logarithm adversaries via linear subtraction ($C - N$) and range filtering—proving that replacing only the SNARK verifier is insufficient and that commitments, Merkle trees, nullifiers, and proofs must *all* be curve-free.

We present **ZeroCurve** (`zerocurve-eth` `v0.2`), an **urgent, open-source architectural fork of Tornado Cash Classic** built as an emergency response to the December 2026 AI-assisted classical elliptic-curve and post-quantum threat. ZeroCurve preserves Tornado Cash Classic's minimal, immutable, non-custodial fixed-denomination ETH pool (`0.01 / 0.1 / 1 / 10 / 100 ETH`), depth-20 Merkle tree (expanded to a **100-root** ring buffer in v0.2), nullifier double-spend guard, relayer fee architecture (hardened with a non-reverting gas-bounded `100k`-gas pull-payment fallback), and dead-simple `deposit -> .txt note -> withdraw` UX—with zero admin keys, zero governance token, and zero VC backing—while stripping out 100% of its vulnerable BN254 Groth16 / Pedersen curve stack. In its place, ZeroCurve verifies withdrawals **directly on Ethereum L1 in pure Solidity + Yul (`21,802 B` runtime bytecode)** using a **curve-free, hash-only 3-layer zero-knowledge blinded STARK** combining: (i) domain-separated two-permutation **Poseidon2-KoalaBear16** sponge note commitments and **Davies-Meyer feed-forward** 2-to-1 Merkle/nullifier compression over the 31-bit KoalaBear field ($p = 2^{31} - 2^{24} + 1$; `~2^124` classical / `~2^83` quantum BHT 248-bit digest bounds), (ii) a **3-layer ZK-blinded pole-free DEEP-ALI (`(1 + lambdaDeg * X) * D(X)`) / radix-2 FRI** proof system over the **sextic cyclotomic extension $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$** (`6 × 32 = 192` bits packed in a single EVM `uint256`, zero-mul reduction & Frobenius) with config-bound Keccak-256 Fiat-Shamir and RFC-6962 Merkle commitments parameterized at **`5/7/33/20`** (**`124,124 B`** constant proof, **`~124,524 B`** signed EIP-1559 RLP transaction—**`+6,548 B` strictly beneath Ethereum L1's `131,072 B` / `128 KiB` DevP2P mempool cap**, **`11.18M`** Foundry exec / **`~13.19M`** Prague L1 tx gas), and (iii) a static IPFS-safe browser WebAssembly prover (`~563 KiB` raw / `~184 KiB` gzip) plus a stateless zero-IP-logging HTTP/`.onion` reference relayer running a local `< 2 ms` Node WASM `verify_proof_bytes` pre-check before `eth_call` and global rate-limit buckets. We prove statistical zero-knowledge via automated exact $\mathbb{F}_{p^6}$ Gaussian-elimination joint rank proofs across all three layers (`144/144`, `67/67`, and Layer-3 joint `197/197` with $\operatorname{Im}(A_K) \subseteq \operatorname{Im}(A_M)$), establish **`101.87 bits` complete proven BCIKS20 total soundness** (`>= 100b` strict proven; `102.50b` Johnson query+PoW; `173.55b` conjectured capacity), document our live Ethereum Sepolia v0.1 baseline (`6/6` Sourcify `exact_match`, live zero-log relayer, `6/6` attack classes / `7` reverted transactions) and v0.2 hardening closure, report `42,500+` fuzz and stateful invariant runs with `0` bugs, and set out the remaining external-audit and Mainnet-builder gates required before any Mainnet ETH deployment.

---

### Executive Reading Guide & Threat Summary

> **Looking for a 2–3 minute non-technical overview?** See the companion **[Litepaper (`ZEROCURVE_LITEPAPER.md`)](./ZEROCURVE_LITEPAPER.md)** for a plain-English summary of the December 6, 2026 BN254 advisory, how ZeroCurve forks Tornado Cash without elliptic curves, and how to test on Sepolia.

| Dimension | Active ZeroCurve `v0.2` Specification (`Ext6` `5/7/33/20`) |
|---|---|
| **Lineage & Emergency Mandate** | Direct minimal fork of **Tornado Cash Classic** built as an emergency response to the **Dec 6, 2026 EF BN254 advisory** & Dec 3 AI-assisted classical cryptanalysis warning |
| **Cryptographic Trust Boundary** | **Zero elliptic curves**, zero pairings (`0x06`/`0x07`/`0x08`), zero BN254 wrappers, zero trusted setup; pure hash + coding-theoretic STARK over KoalaBear, $\mathbb{F}_{p^6}$, Poseidon2-16, and Keccak-256 |
| **Canonical L1-P2P Parameters** | `logTraceLen=10` ($N=1024$), `logBlowup=5` ($\rho=1/32$), `friRounds=7` (`finalPoly=8`), `friQueries=33`, `friPowBits=20` over $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$ |
| **Soundness Bounds (Exact)** | **`101.87-bit` classical proven BCIKS20** · **`~51-bit` proven PQ in QROM** (Chiesa–Manohar–Spooner TCC 2019; `92.23b` reflects PoW-halving only) · **`102.50-bit`** Johnson Q+PoW · **`173.55-bit`** conjectured · zero elliptic curves (immune to Shor) · `~2^124` cl. / `~2^83` q. (BHT) 248-bit Poseidon2 digests |
| **Proof Size & L1 P2P Margin** | Strictly constant **`124,124 B`** proof · `124,356 B` ABI calldata · **`~124,524 B`** EIP-1559 RLP tx (**`+6,548 B` under Ethereum's `131,072 B` / `128 KiB` DevP2P `txMaxSize` cap**) |
| **Contract Size & Measured L1 Gas** | `StarkVerifier` **`21,802 B`** (`2,774 B` < EIP-170) · `StarkPool` **`12,275 B`** (`100`-root buffer + `OPUS-01` pull-payment) · Foundry deposit **`2.17M`** gas · Foundry withdraw **`11.18M`** exec / **`~13.19M`** Prague L1 tx gas |
| **Verification & Audit Posture** | All v0.2 technical gates closed (`OPUS-01/06/07/11`, `R2-03/04`, `R3-04/06`, `G4-01`) · live v0.1 Sepolia baseline (`6/6` Sourcify `exact_match`, `6/6` live attack reverts) · `42,500+` fuzz/invariant runs (`0` bugs) · **0 external human audits (testnet only)** |

---

## 1. Introduction: Emergency Fork of Tornado Cash in the Post-BN254 Era

### 1.1 The December 2026 AI Cryptanalysis & BN254 Cliff

For nearly a decade, Ethereum's on-chain zero-knowledge ecosystem standardized on the BN254 (`alt_bn128`) pairing-friendly elliptic curve via EIP-196/EIP-197 precompiles (`0x06` `ecAdd`, `0x07` `ecMul`, `0x08` `ecPairing`). Originally targeted at ~128 bits of classical security, BN254's concrete security margin was already eroded well below 100 bits by Tower Number Field Sieve (TNFS) and extended NFS attacks.

In December 2026, two rapid milestones turned a long-term migration plan into an acute operational emergency:
1. **Accelerating AI-Assisted Classical Cryptanalysis (December 3, 2026):** Ethereum researcher Justin Drake warned that AI-guided algebraic search and automated special-number-field sieve optimization had pushed classical elliptic-curve assumptions into "cryptographic war mode," compressing realistic attack timelines on weakened curves like BN254 far ahead of quantum timelines.
2. **Ethereum Foundation BN254 Security Advisory (December 6, 2026):** Three days later, the Ethereum Foundation formally advised protocols securing long-lived or high-value assets to migrate off BN254 immediately, citing compounding classical pairing erosion, AI-assisted algebraic attacks, trusted-setup toxic-waste exposure, and eventual quantum discrete-logarithm breaks via Shor's algorithm.

### 1.2 Asymmetry of Soundness Breaks in Immutable Privacy Pools & the Wrapper-SNARK Trap

In a fixed-denomination privacy pool holding $V$ ETH across $M$ unspent deposits, a verifier soundness break is **existentially fatal**:

- **Single-Block 100% Pool Drain via Proof Forgery:** An adversary who breaks Groth16 or PLONK soundness over BN254 (via classical AI-assisted pairing inversion, quantum Shor's algorithm, or SRS trapdoor recovery) does not need any user's secret note. They can synthesize valid withdrawal proofs for arbitrary unspent `nullifierHash` values against any known Merkle root and drain **100% of locked ETH** in a single block.
- **The Immutability Trap:** Tornado Cash Classic deliberately burned all admin, governance, and upgrade keys so no party could censor withdrawals or confiscate deposits. That same immutability means legacy BN254 privacy pools **cannot be upgraded in place**.
- **Why STARK-in-BN254-SNARK Wrappers Fail:** A popular engineering shortcut compresses a large hash-based STARK proof by verifying it inside an outer BN254 Groth16/PLONK SNARK (`~256 B`, `~220k` L1 gas). While gas-efficient, **protocol soundness is strictly bounded above by the weakest verifier layer**:
  $$\Pr[\text{forge outer SNARK}(\pi_{\text{STARK}})] \;\ge\; \Pr[\text{break BN254 Groth16 soundness}].$$
  Breaking BN254 lets an attacker forge an outer proof asserting *"I verified a valid inner STARK"* without ever solving the inner STARK. Eliminating elliptic-curve exposure requires verifying the raw hash-based STARK **directly on Ethereum L1**.
- **Why Swapping Only the Verifier Fails (7× Retroactive Commitment Shrinkage):** Even if a protocol replaces Groth16 with a post-quantum proof system while retaining Tornado Cash's Baby Jubjub Pedersen commitments, discrete-logarithm adversaries can still retroactively shrink the anonymity set by $\approx 7\times$ via linear subtraction $C - N$ and scalar range filtering ([`ethresear.ch/t/26329`](https://ethresear.ch/t/26329); analyzed in Section 5.3). Together with the December 6, 2026 EF BN254 advisory (proof-forgery theft risk), this establishes that **commitments, Merkle trees, nullifiers, and proofs must all be curve-free**.

### 1.3 Tornado Cash Classic Heritage: What We Preserved vs. What We Replaced

ZeroCurve is intentionally **not** a reinvention of privacy-pool economics or governance. It is a disciplined **emergency fork of Tornado Cash Classic** designed to preserve every battle-tested property of the original protocol while replacing 100% of its cryptographic foundation from scratch:

| Component | Preserved from Tornado Cash Classic | Replaced / Hardened in ZeroCurve (`v0.2`) |
|---|---|---|
| **Pool Contract Architecture** | Minimal immutable fixed-denomination ETH pools (`0.01 / 0.1 / 1 / 10 / 100 ETH`), depth-20 incremental Merkle tree ($2^{20}$ leaves), circular root history buffer, `nullifierHashes` double-spend mapping, `deposit` + `withdraw` entrypoints, zero admin/owner/pause/proxy keys, zero token | Expanded **`ROOT_HISTORY_SIZE = 100`** (`R3-06`/`B-06`), non-reverting gas-bounded (`100k` gas) pull-payment fallback `pendingWithdrawals` + `claimPendingWithdrawal()` (`OPUS-01`), returndata-free ETH transfer assembly (`S-04`), canonical KoalaBear limb validation on deposit, explicit `chainId` and `poolAddress` binding inside nullifiers & verifier transcript |
| **User Experience & Footprint** | `deposit ETH -> save private .txt note -> withdraw to fresh address` (direct or via fee-compensated relayer); identical 1-log `Deposit` / `Withdrawal` event signatures | AES-256-GCM encrypted note backups, bulk local `Withdrawal` event-log spent checking (zero per-note or post-relay receipt RPC leaks), quantized fee quotes, offline JSON withdrawal export, stateless zero-IP-logging HTTP/`.onion` relayer with local `< 2 ms` Node WASM `verify_proof_bytes` pre-check (`R3-04`/`G4-01`) |
| **Hash & Commitment Primitives** | *(Removed: Pedersen / BabyJubjub commitments, MiMC-7 / BN254-field Merkle tree)* | Plonky3-compatible **Poseidon2-KoalaBear16** with domain-separated **2-permutation sponge** note commitments (`IV_COMMIT`), **Davies-Meyer feed-forward** (`P(L \|\| R) + L + R`) Merkle/nullifier compression (`~2^124` cl. / `~2^83` q. BHT), nothing-up-my-sleeve `ZERO_VALUE` |
| **Zero-Knowledge Proof System** | *(Removed: BN254 Groth16 R1CS circuit, `0x06`/`0x07`/`0x08` precompiles, multi-party trusted setup SRS)* | **3-layer ZK-blinded pole-free DEEP-ALI (`(1 + lambdaDeg * X) * D(X)`) + radix-2 FRI STARK** over KoalaBear $\mathbb{F}_p$ and **$\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$** (`101.87b` complete proven BCIKS20) with config-bound Keccak-256 Fiat-Shamir & RFC-6962 Merkle trees, verified natively in **`21,802 B`** pure Solidity + Yul (`StarkVerifier.sol`), zero trusted setup, browser WASM Web Worker (`~184 KiB` gzip) |

---

## 2. Protocol Specification

### 2.1 Immutable Fixed-Denomination ETH Pool (`StarkPool.sol`)

Each `StarkPool` deployment is parameterized at construction by three immutable constants: a fixed wei denomination $D \in \{0.01, 0.1, 1, 10, 100\}\text{ ETH}$, a verified `IStarkVerifier` contract address $V$ (enforcing `V.code.length > 0` and `V.MERKLE_TREE_LEVELS() == LEVELS == 20`), and Merkle tree depth $L = 20$ (capacity $2^{20} = 1{,}048{,}576$ deposits). The contract has no owner, admin, pause switch, or upgrade proxy and exposes three state-changing entrypoints:

1. **`deposit(bytes32 commitment)` (`payable`, `nonReentrant`):**
   - Requires `msg.value == DENOMINATION`, `commitment != bytes32(0)`, `commitment != ZERO_VALUE`, `isCanonicalDigest(commitment)` (all eight big-endian 32-bit limbs strictly less than $p = \texttt{0x7f000001}$), and `!commitments[commitment]`.
   - Records `commitments[commitment] = true`, inserts `commitment` at `leafIndex = nextIndex` in the depth-20 incremental Merkle tree, advances the **100-root** circular buffer `roots[0..99]` (`ROOT_HISTORY_SIZE = 100`, Audit `R3-06`/`B-06`), and emits `Deposit(commitment, leafIndex, block.timestamp)`.
2. **`withdraw(bytes proof, bytes32 root, bytes32 nullifierHash, address recipient, address relayer, uint256 fee)` (`nonReentrant`):**
   - Validates `recipient != address(0)`, `fee <= DENOMINATION`, `(fee == 0 || relayer != address(0))`, `!nullifierHashes[nullifierHash]`, and `isKnownRoot(root)` (checking the 100-root ring buffer and strictly rejecting `bytes32(0)`).
   - Constructs the 7-field public-input tuple:
     $$\mathbf{x}_{\text{pub}} = \bigl(\text{root},\; \text{nullifierHash},\; \text{recipient},\; \text{relayer},\; \text{fee},\; \texttt{block.chainid},\; \texttt{address(this)}\bigr)$$
     and requires `VERIFIER.verifyProof(proof, x_pub) == true`.
   - Follows strict Checks-Effects-Interactions (`S-09`) plus non-reverting pull-payment fallback (`OPUS-01`): marks `nullifierHashes[nullifierHash] = true`, pays `fee` to `relayer` first via returndata-free assembly (`_safeTransferEth`, eliminating `--via-ir` `extract_returndata()` bombs, `S-04`), then attempts a gas-bounded (`RECIPIENT_TRANSFER_GAS_LIMIT = 100_000`) zero-returndata ETH push (`_tryTransferEthBounded`) to `recipient`. If `recipient` reverts or exhausts `100k` gas (e.g., CREATE2 or EIP-7702 TOCTOU griefing), the withdrawal still settles, credits `pendingWithdrawals[recipient] += recipientAmount`, and emits `WithdrawalCredited(recipient, recipientAmount)` followed by `Withdrawal(recipient, nullifierHash, relayer, fee)`.
3. **`claimPendingWithdrawal()` (`nonReentrant`, `OPUS-01`):**
   - Allows any recipient with a credited pull-payment balance in `pendingWithdrawals[msg.sender]` to claim it cleanly after fixing or upgrading their receiving contract/wallet, emitting `PendingWithdrawalClaimed(msg.sender, amount)`.

### 2.2 In-Circuit Hash Construction & Lesson from Audit Finding `C-01`

A foundational lesson from our cryptographic red-team audit (`C-01`, `C-04`) is that **naive truncation of a width-16 Poseidon2 permutation is fatally insecure as a 2-to-1 compression function**.

**Proposition 1 (Trivial Preimage Inversion of Raw Truncated Poseidon2-KoalaBear16).**  
*Let $P : \mathbb{F}_p^{16} \to \mathbb{F}_p^{16}$ be Plonky3's `default_koalabear_poseidon2_16()` permutation over KoalaBear ($p = 2^{31} - 2^{24} + 1$). Define the naive compression $h_{\text{raw}}(L, R) := P(L \mathbin{\|} R)[0..8]$ for $L, R \in \mathbb{F}_p^8$. Then for any target digest $Y \in \mathbb{F}_p^8$ and arbitrary $Z \in \mathbb{F}_p^8$, a valid preimage $(L, R)$ satisfying $h_{\text{raw}}(L, R) = Y$ can be computed in $O(1)$ time ($\approx 50\,\mu\text{s}$), yielding $p^8 \approx 2^{248}$ distinct preimages.*

*Proof.* Every round operation of $P$ is efficiently invertible over $\mathbb{F}_p$:
1. The S-box $x \mapsto x^3$ satisfies $\gcd(3, p - 1) = \gcd(3, 2^{24} \cdot 127) = 1$, with inverse $x \mapsto x^d \bmod p$ for $d = 3^{-1} \bmod (p - 1) = 1{,}420{,}470{,}955$.
2. The external linear layer $M_E = (I_4 + J_4) \otimes M_4$ satisfies $\det(I_4 + J_4) = 5 \neq 0 \pmod p$ and $\det(M_4) = -35 \neq 0 \pmod p$.
3. The internal diffusion layer $M_I = \mathbf{1}\mathbf{1}^T + \operatorname{Diag}(V)$ has $1 + \sum_{i=0}^{15} V_i^{-1} = 2{,}130{,}706{,}419 \neq 0 \pmod p$, so $M_I^{-1}$ is explicitly given by the Sherman-Morrison formula.

Hence $(L \mathbin{\|} R) := P^{-1}(Y \mathbin{\|} Z)$ satisfies $P(L \mathbin{\|} R)[0..8] = Y$ identically. In an unhardened pool, inverting $Y = \texttt{ZERO\_VALUE}$ (present at every empty leaf `nextIndex .. 2^20 - 1`) or any victim's public deposit `commitment` yields unlimited fresh `(secret, nullifier)` pairs and drains 100% of the pool without depositing. $\square$

**Hardened Hash Suite (Post-Remediation `C-01` + `C-04`):** ZeroCurve replaces raw truncation with three distinct, domain-separated, non-invertible constructions over $P$:

1. **Davies-Meyer Feed-Forward 2-to-1 Merkle Compression ($\operatorname{compress}_{\text{FF}}$):**
   $$\operatorname{compress}_{\text{FF}}(L, R)[i] \;=\; \bigl(P(L \mathbin{\|} R)[i] + L[i] + R[i]\bigr) \bmod p, \qquad i \in \{0,\dots,7\}.$$
   Adding $L + R$ destroys algebraic invertibility of $P$ (preventing both preimage inversion and trivial $L$-fixed-point self-loops) and fits inside the AIR using existing `aux[0..7]` columns with only one additional `is_merkle` selector column.
2. **Domain-Separated 2-Permutation Sponge Note Commitment ($\operatorname{commit}_{\text{note}}$):**
   $$s_1 = P\bigl(\text{secret} \mathbin{\|} \mathrm{IV}_{\text{commit}}\bigr), \qquad \text{commitment} = P\bigl((s_1[0..8] + \text{nullifier}) \mathbin{\|} s_1[8..16]\bigr)[0..8]$$
   where $\mathrm{IV}_{\text{commit}} \in \mathbb{F}_p^8$ is derived by 30-bit lane masking (`& 0x3fffffff`) of $\operatorname{Keccak256}(\texttt{"STARK-ETH-POOL-COMMITMENT-V0.1"})$ (`240`-bit fixed capacity). In the ideal permutation model for $P$, a capacity-8 sponge achieves provable indifferentiability up to $O(p^4) \approx 2^{124}$ permutation queries and is strictly domain-separated from Merkle internal nodes.
3. **Domain-Separated Davies-Meyer Nullifier Hash ($\operatorname{hash}_{\text{nul}}$):**
   $$\text{nullifierHash} = \operatorname{compress}_{\text{FF}}\bigl(\text{nullifier},\; \operatorname{domainTag}(\text{chainId}, \text{poolAddress})\bigr)$$
   where $\operatorname{domainTag}(\text{chainId}, \text{poolAddress}) \in \mathbb{F}_p^8$ is derived by 30-bit lane masking of $\operatorname{Keccak256}(\texttt{"STARK-ETH-POOL-NULLIFIER-V0.1"} \mathbin{\|} \texttt{uint256(chainId)} \mathbin{\|} \texttt{address(poolAddress)})$.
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
- **Full Config & Front-Run / Replay Resistance (`R2-04`):** Before sampling *any* Fiat-Shamir challenge ($\alpha, z, \gamma, \lambda_{\text{deg}}, \beta_0,\dots,\beta_{R-1}$, PoW witness, or FRI query indices), the verifier absorbs `DOMAIN_SEPARATOR = "STARK_ETH_POOL_KOALABEAR_EXT6_V0_2"`, followed by **all 8 verifier config immutables** (`LOG_TRACE_LEN`, `LOG_BLOWUP`, `FRI_NUM_ROUNDS`, `FRI_NUM_QUERIES`, `FRI_POW_BITS`, `EFFECTIVE_DIGEST_BYTES`, `DOMAIN_SHIFT`, `EXT_DEGREE`), followed by **all 7 public inputs** `(root, nullifierHash, recipient, relayer, fee, chainId, poolAddress)`. Mutating any config constant or public input changes every downstream challenge uniformly, invalidating the proof except with negligible probability $\le 2^{-\lambda}$.

---

## 3. Cryptographic Construction

### 3.1 KoalaBear Base Field & Sextic Cyclotomic Extension $\mathbb{F}_{p^6}$ (`OPUS-06` / `C-02`)

- **Base Field $\mathbb{F}_p$:** KoalaBear prime $p = 2^{31} - 2^{24} + 1 = 2{,}130{,}706{,}433 = \texttt{0x7f000001}$ ($\approx 2^{30.9887}$). Because $p - 1 = 2^{24} \cdot 127$, $\mathbb{F}_p^\times$ has two-adicity $24$ with primitive $2^{24}$-th root $g_{24} = \texttt{0x6ac49f88}$ and multiplicative generator $W = 3$.
- **Sextic Cyclotomic Extension $\mathbb{F}_{p^6}$ (`KoalaBearExt6.sol`):** Defined as $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$ with $|\mathbb{F}_{p^6}| = p^6 \approx 2^{185.9321}$. Because $p \equiv 11 \pmod{18}$ has multiplicative order $6$ in $(\mathbb{Z}/18\mathbb{Z})^\times$, the 18th cyclotomic polynomial $\Phi_{18}(X) = X^6 - X^3 + 1$ is irreducible over $\mathbb{F}_p$. Crucially, polynomial reduction obeys $X^6 \equiv X^3 - 1$ and $X^9 \equiv -1$ (**zero constant multiplications**), and both Frobenius maps $\phi(a) = a^p = (a_0 + a_3, a_5, -a_1 - a_4, -a_3, a_2, a_4)$ and $\phi^3(a) = a^{p^3} = (a_0 + a_3, a_2, a_1, -a_3, -a_2 - a_5, -a_1 - a_4)$ require **zero multiplications**, enabling fast norm-based inversion ($b = a \cdot \phi^3(a)$, $t = \phi(b)\phi^2(b)$, $\text{norm} = (bt)_0 \in \mathbb{F}_p$, $a^{-1} = \text{norm}^{-1} \phi^3(a) t$) with just 3 $\mathbb{F}_{p^6}$ multiplications, 1 norm dot product, 1 base-field inverse, and 1 scalar multiply. All six canonical 32-bit limbs pack into the low `6 × 32 = 192` bits of a single EVM `uint256` word (with top 64 bits strictly zero), enabling carry-free SIMD `add`/`sub`/`mulBase`/`frob`/`frob3` with zero heap allocation (`EXT_BYTES = 24`).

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
- **Blocks 23..31 (rows `736..1023`):** **288 unconstrained CSPRNG ZK blinding rows**.

**Periodic Basis & Constraint Degree:** Using periodic selectors $P_s(X) = \frac{\omega_{32}^s(X^{1024} - 1)}{32(X^{32} - \omega_{32}^s)}$ ($s \in \{0,\dots,31\}$, $\deg P_s = 992$) and 9 point Lagrange selectors $L_t(X) = \frac{g^t(X^{1024}-1)}{1024(X-g^t)}$ ($t \in \{0, 29, 32, 61, 62, 63, 96, 734, 736\}$, $\deg L_t = 1023$), all 41 denominators are inverted at OOD point $z$ via a **single** Montgomery batch inversion in $\mathbb{F}_{p^6}$. All $M_{\text{AIR}} = 186$ algebraic constraints are folded with challenge $\alpha \in \mathbb{F}_{p^6}$ into $C(X) = \sum_{m=0}^{185} \alpha^m C_m(T(X), T(gX), X)$. The maximum numerator degree is:
$$d_{\max} = \deg\bigl(\text{active} \cdot \text{is\_ext} \cdot (T_j + \text{rc})^3\bigr) = 1023 + 992 + 3(1023) = 5084,$$
yielding quotient polynomial $Q(X) = C(X)/Z_H(X)$ of degree $\le d_{\max} - N = 4060$.

### 3.3 Three-Layer Zero-Knowledge Blinding & Formal Proof Sketch

Vanilla STARKs are not zero-knowledge: out-of-domain evaluations, unblinded quotient chunks, and unmasked FRI layers leak linear and cubic relations on the execution trace (`C-03`). ZeroCurve implements **3-layer zero-knowledge blinding** across trace, quotient, and DEEP/FRI layers:

1. **Layer 1 (Trace Blinding):** Each secret-bearing column $j \in \{0,\dots,24\}$ is populated with $b = 288$ independent uniform CSPRNG KoalaBear elements on rows `736..1023`, algebraically adding $R_j(X) = Z_{\text{active}}(X)\tilde{R}_j(X)$ where $Z_{\text{active}}(X) = \prod_{t=0}^{735}(X - g^t)$ and $\tilde{R}_j \xleftarrow{\$} \mathbb{F}_p[X]_{<288}$. All 716 non-chaining active rows of `path_bit` are randomized uniformly in $\{0, 1\}$.
2. **Layer 2 (Overlapping Quotient Chunk Blinding):** Rather than slicing $Q(X)$ deterministically into 4 non-overlapping chunks of degree $< 1024$, ZeroCurve decomposes $Q(X)$ into `QUOTIENT_CHUNKS = 5` overlapping degree-$<1024$ chunks with stride $S = 896$ and overlap $\Delta = 128$:
   $$Q(X) = \sum_{k=0}^{4} X^{896 k} Q_k(X),$$
   and applies four independent uniform CSPRNG telescoping blinding polynomials $B_0, B_1, B_2, B_3 \xleftarrow{\$} \mathbb{F}_{p^6}[X]_{<128}$:
   $$Q_k'(X) = Q_k(X) + X^{896} B_k(X), \qquad Q_{k+1}'(X) = Q_{k+1}(X) - B_k(X) \qquad (k = 0,1,2,3).$$
   The telescoping sum preserves $\sum_{k=0}^4 X^{896k} Q_k'(X) \equiv Q(X)$ identically while keeping every $\deg(Q_k') < 1024$.
3. **Layer 3 (Dedicated FRI/DEEP Masking Polynomial $M(X)$ & Pole-Free Degree Tightening, `R2-03`):** The prover samples a full-degree uniform polynomial $M(X) \xleftarrow{\$} \mathbb{F}_{p^6}[X]_{<1024}$, commits $M$ as column 5 inside `quotientRoot` (`QUOTIENT_COLS = 6`), evaluates $M(z)$ in the OOD header, samples a non-zero degree-tightening challenge $\lambda_{\text{deg}} \in \mathbb{F}_{p^6}^\times$ immediately after $\gamma$, and batches all 60 rational terms into the **pole-free** degree-tightened DEEP polynomial (`R2-03` upgrade over v0.1's `X * D(X)`):
   $$D'(X) = (1 + \lambda_{\text{deg}} \cdot X) \cdot \left(\sum_{j=0}^{26} \gamma^{2j} \frac{T_j(X) - T_j(z)}{X - z} + \sum_{j=0}^{26} \gamma^{2j+1} \frac{T_j(X) - T_j(gz)}{X - gz} + \sum_{k=0}^{4} \gamma^{54+k} \frac{Q_k'(X) - Q_k'(z)}{X - z} + \gamma^{59} \frac{M(X) - M(z)}{X - z}\right).$$
   Multiplying by $(1 + \lambda_{\text{deg}} \cdot X)$ tightly enforces $\deg(D') < N = 1024 \iff \deg(T_j), \deg(Q_k'), \deg(M) \le N - 1 = 1023$ while **completely eliminating the `1/X` Laurent pole** (`R2-03`).

**Theorem 1 (Zero-Knowledge of 3-Layer Blinded ZeroCurve v0.2 STARK).**  
*Assume Keccak-256 is modeled as a programmable Random Oracle, $z \notin \{0\} \cup H \cup D_0 \cup g^{-1}D_0$ (enforced by `is_valid_ood_point`), and the FRI query count $q$ satisfies $4q + 12 \le 288$ and $2q + 1 \le 128$ (i.e., $q \le 63$, which holds with wide margin for the v0.2 L1-P2P default $q = 33$ as well as v0.2 rate-8 $q = 54$). Then for any valid witness $\mathbf{w}$ and public inputs $\mathbf{x}_{\text{pub}}$, there exists a PPT simulator $\mathcal{S}(\mathbf{x}_{\text{pub}})$ whose output proof distribution is statistically indistinguishable from the honest prover's output, with statistical distance at most $2|\mathbb{F}_{p^6}|^{-1} + \operatorname{negl}(256)$.*

*Proof Sketch (Joint Gaussian-Elimination Surjectivity, `OPUS-11`).* Condition on the overwhelming event $\gamma \neq 0$, $1 + \lambda_{\text{deg}} z \neq 0$, and absence of Keccak-256 ROM collisions (failure probability $\le 2|\mathbb{F}_{p^6}|^{-1} \approx 2^{-185}$). By programming the random oracle for Merkle commitments and Fiat-Shamir challenges $(\alpha, z, \gamma, \lambda_{\text{deg}}, \beta_0,\dots,\beta_{R-1}, \{x_i\}_{i=1}^q)$:

1. **Trace & Pointwise $Q$ Surjectivity (Layer 1):** For each secret-bearing column $j \in \{0,\dots,24\}$, define $E = \{x_i, -x_i, gx_i, -gx_i\}_{i=1}^q \subset D_0$ (size $\le 4q$) together with the two $\mathbb{F}_{p^6}$ OOD points $\{z, gz\}$ (each imposing 6 $\mathbb{F}_p$-linear equations). Because $Z_{\text{active}}(u) \neq 0$ for all $u \in E \cup \{z, gz\}$, the $\mathbb{F}_p$-linear map $\Phi_j : \tilde{R}_j \in \mathbb{F}_p[X]_{<288} \mapsto (\{R_j(u)\}_{u \in E}, R_j(z), R_j(gz))$ has at most $4q + 12 = 144 < 288$ rows at $q = 33$ and exact **full row rank `144/144`**, making all opened trace evaluations perfectly uniform and independent of $\mathbf{w}$.
2. **Quotient Chunk Surjectivity (Layer 2):** For each $k \in \{0,1,2,3\}$, the evaluation map $\Theta_k : B_k \in \mathbb{F}_{p^6}[X]_{<128} \mapsto \{B_k(u)\}_{u \in U} \in \mathbb{F}_{p^6}^{|U|}$ over $U := \{z\} \cup \{\pm x_i\}_{i=1}^q$ has $|U| \le 2q + 1 = 67 < 128$ rows (`67/67` exact $\mathbb{F}_{p^6}$ rank / `402/402` over $\mathbb{F}_p$), making $(Q_0'(u),\dots,Q_4'(u))$ perfectly uniform on the hyperplane $\sum_{k=0}^4 u^{896k} q_k = Q(u)$.
3. **Joint DEEP/FRI Surjectivity & Kernel Inclusion (Layer 3, `OPUS-11`):** Because $M(X) \xleftarrow{\$} \mathbb{F}_{p^6}[X]_{<1024}$ enters $D'(X)$ via $\gamma^{59}(1 + \lambda_{\text{deg}} X)\frac{M(X) - M(z)}{X - z}$, let $A_M \in \mathbb{F}_{p^6}^{273 \times 1024}$ be the **joint linear observation matrix** mapping the 1024 monomial coefficients of $M(X)$ simultaneously to $M(z)$ (`1` row), $M(\pm x_i)$ (`66` rows), all FRI siblings $f_r(\text{sib}_{r,i})$ across rounds $r=1..6$ (`198` rows), and `finalPoly[0..7]` (`8` rows). Under zero coset collisions (maximum independent observations), the theoretical valid-subspace dimension is $1 + 66 + 33 + 33 + 33 + (64 - 33) = \mathbf{197}$ (rounds 5–6 and `finalPoly` are algebraic consequences of the degree-$<64$ polynomial $f_4$). Let $K = \{W_0 \in \mathbb{F}_{p^6}[X]_{<1024} : W_0(\pm x_i) = 0\ \forall i\}$ (dimension $958$, spanned by $V_Q(X)\cdot X^k$ for $V_Q(X) = \prod_{i=0}^{32}(X^2 - x_i^2)$) be the space of witness-dependent round-0 polynomials invisible at $D_0$ queries, with joint FRI image matrix $A_K$. Then $\operatorname{rank}(A_M) = 197$ and $\operatorname{rank}([A_M \mid A_K]) = 197$ proves $\operatorname{Im}(A_K) \subseteq \operatorname{Im}(A_M)$ identically—so **0 bits of witness information leak jointly** across $M(z)$, $M(\pm x_i)$, all FRI rounds $r = 1..6$, and `finalPoly`. $\square$

*Automated Exact Rank Verification (`prover-zk/src/lib.rs`, `test_zk_3layer_surjectivity_and_opus11_joint_layer3_rank`):* Exact Gaussian elimination over $\mathbb{F}_p$ and $\mathbb{F}_{p^6}$ verifies simultaneously for v0.2 `5/7/33/20` ($q = 33$): **Layer 1 exact $\mathbb{F}_p$ rank `144/144`**, **Layer 2 exact $\mathbb{F}_{p^6}$ rank `67/67`**, **Layer 3 joint `273 × 1024` matrix `rank(A_M) == 197/197`**, and **augmented `273 × 1982` witness-kernel inclusion `rank([A_M | A_K]) == 197`** (closing `OPUS-11`).

### 3.4 Keccak-256 Fiat-Shamir Transcript & RFC-6962 Merkle Commitments

- **Transcript (`KeccakTranscript.sol` / `transcript.rs`):** Matches Plonky3's `SerializingChallenger32<KoalaBear, HashChallenger<u8, Keccak256Hash, 32>>` byte-for-byte. Base elements are absorbed as 4 little-endian bytes, $\mathbb{F}_{p^6}$ as 24 LE bytes (`6 × u32 LE`), `bytes32`/`uint256` big-endian, `address` as 20 raw bytes. All 8 verifier config constants are absorbed immediately after `DOMAIN_SEPARATOR = "STARK_ETH_POOL_KOALABEAR_EXT6_V0_2"` and before public inputs (`R2-04`). Squeezing hashes the input buffer with `keccak256`, seeds the next state with the 32-byte digest, and pops 4-byte words with unbiased rejection sampling (`word & 0x7fffffff < 0x7f000001`).
- **Full OOD Domain Exclusion (`C-05`):** Both Rust and Solidity explicitly reject $z = 0$, $z \in H$ ($z^{1024} = 1$), $z \in D_0$ ($(z \cdot \text{shift}^{-1})^{|D_0|} = 1$), and $gz \in D_0$.
- **Johnson Query+PoW Constructor Floor (`OPUS-07` / `OPUSV2-06`):** `StarkVerifier`'s constructor enforces Johnson query+PoW $\ge 100$ bits (`(friNumQueries * logBlowup + 2 * friPowBits) >= 200`, excluding slack and commit phase) and strict `effectiveDigestBytes == 32`.
- **RFC-6962 Merkle Trees:** Every leaf is hashed as $\operatorname{Keccak256}(\texttt{0x00} \mathbin{\|} \text{be\_u32\_limbs})$ after canonicality validation (`< 0x7f000001`), and every internal node as $\operatorname{Keccak256}(\texttt{0x01} \mathbin{\|} \text{left} \mathbin{\|} \text{right})$ with strict 32-byte digests (128-bit classical collision / 128-bit PQ preimage resistance).

---

## 4. Formal Security & Soundness Analysis

### 4.1 Exact Union-Bound Soundness Decomposition

Let $F = |\mathbb{F}_{p^k}|$ be the challenge extension field size ($F = p^6 \approx 2^{185.93}$ in `v0.2`), $\rho = 2^{-\text{logBlowup}}$ the Reed-Solomon code rate, $|D_0| = N/\rho$ the LDE domain size, $R$ the number of radix-2 FRI folding rounds (`R = 7`, `FINAL_POLY_LEN = 8`, $\rho = 1/32$, $|D_0| = 32{,}768$ in the active v0.2 `5/7/33/20` default), $M_{\text{AIR}} = 186$ AIR constraints of max numerator degree $d_{\max} = 5084$, $L = 2W + \text{QUOTIENT\_COLS} - 1 = 59$ the DEEP $\gamma$-curve degree, $q$ the FRI query count, and $w = \text{FRI\_POW\_BITS}$ the PoW grinding bits.

We evaluate three standard soundness regimes in the Interactive Oracle Proof (IOP) + ROM model:

1. **Conjectured Capacity Bound (ethSTARK Conjecture 2.3, proximity parameter $\delta \to 1 - \rho$):**
   $$\varepsilon_{\text{conj}} \;=\; \underbrace{\frac{(M_{\text{AIR}} - 1) + d_{\max}}{F}}_{\text{AIR } \alpha\text{-fold} + \text{OOD } z} \;+\; \underbrace{\frac{L + R}{F}}_{\text{DEEP } \gamma + \text{FRI commit}} \;+\; \underbrace{2^{-w} \cdot \rho^q}_{\text{FRI query} + \text{PoW}}.$$
2. **Proven Johnson Query + PoW Bound (proximity parameter $\delta \to 1 - \sqrt{\rho}$):**
   $$\lambda_{\text{Johnson-Q}} \;=\; q \cdot \frac{\text{logBlowup}}{2} + w.$$
3. **Strict Proven BCIKS20 Parameterized-Curve Johnson Union Bound (BCIKS20 Theorems 1.4, 1.5, 7.2):** Optimizing integer $m \ge 3$ with $1 - \delta = \sqrt{\rho}\bigl(1 + \frac{1}{2m}\bigr)$ and Johnson list size $\mathcal{L} \le \frac{m + 1/2}{\sqrt{\rho}}$:
   $$\varepsilon_{\text{BCIKS20}} \;=\; \underbrace{\frac{\mathcal{L}\,d_{\max} + (M_{\text{AIR}} - 1)}{F}}_{\text{OOD list-decoding} + \text{AIR}} \;+\; \underbrace{\frac{(m + \tfrac{1}{2})^7\bigl(L\,|D_0|^2 + \sum_{r=0}^{R-1} |D_r|^2\bigr)}{3\,\rho^{3/2}\,F}}_{\text{DEEP } \gamma\text{-CA} + \text{FRI commit}} \;+\; \underbrace{2^{-w}\Bigl(\sqrt{\rho}\bigl(1 + \tfrac{1}{2m}\bigr)\Bigr)^q}_{\text{FRI query} + \text{PoW}}.$$

### 4.2 Concrete Security Table (Active v0.2 `Ext6` `5/7/33/20` vs. v0.1 & Alternative Profiles)

All figures below are exact union-bound optimizations ($-\log_2 \varepsilon$):

| Profile & Extension Field | $\rho$ (`logB`, $R$) | $q$ | PoW $w$ | Conjectured (Classical / QROM PQ*) | Proven Johnson Q+PoW (Classical) | Strict Proven BCIKS20 (Classical / QROM PQ*) | Dominant Bottleneck / Status |
|---|---|---|---|---:|---:|---:|---|
| **Active v0.2 L1-P2P `5/7/33/20` ($\mathbb{F}_{p^6}$, `Deploy.s.sol`)** | **$1/32$ (`5`, $R=7$)** | **33** | **20** | **173.55 / ~87 b** | **102.50 b** | **101.87 / ~51 b** | **Active v0.2 Default (`124,124 B`, `< 128 KiB` L1 P2P); `>= 100b` classical proven (`92.23b` PoW-halving only)** |
| Active v0.2 Rate-8 `3/8/54/20` ($\mathbb{F}_{p^6}$, local/L2) | $1/8$ (`3`, $R=8$) | 54 | 20 | 173.55 / ~86 b | 101.00 b | **100.53 / ~50 b** | Local/L2 only (`185.4 KB` > L1 P2P cap; `90.80b` PoW-halving only) |
| *Historical* v0.1 Sepolia `5/7/34/20` ($\mathbb{F}_{p^4}$, $2^{123.95}$) | $1/32$ (`5`, $R=7$) | 34 | 20 | 111.57 / ~56 b | 105.00 b | 69.47 / ~35 b | Superseded by v0.2 $\mathbb{F}_{p^6}$ ($\mathbb{F}_{p^4}$ commit ceiling) |
| *Historical* Pre-Sepolia Wave 2A `4/8/40/20` ($\mathbb{F}_{p^4}$) | $1/16$ (`4`, $R=8$) | 40 | 20 | 111.57 / ~56 b | 100.00 b | 72.97 / ~36 b | Superseded (blocked by 128 KiB L1 P2P cap) |
| *Historical* Pre-Fix A ($\mathbb{F}_{p^4}$, $2^{123.95}$) | $1/16$ (`4`, $R=8$) | 21 | 16 | 100.00 / ~50 b | 58.00 b | 56.64 / ~28 b | Retired pre-audit profile |
| Future v2 WHIR/L2 `5/7/48/24` ($\mathbb{F}_{p^6}$, $2^{185.93}$) | $1/32$ (`5`, $R=7$) | 48 | 24 | 173.55 / ~87 b | 144.00 b | **131.10 / ~66 b** | High-security L2 / WHIR target (`179.7 KB` in FRI) |

*\*QROM PQ figures reflect the conservative quadratic loss (~half the classical bits) for non-interactive Fiat-Shamir / BCS STARKs under Chiesa–Manohar–Spooner (TCC 2019), rather than halving PoW alone.*

### 4.3 Post-Quantum Soundness (QROM), Hash & Field-Size Margins

- **Conservative QROM Post-Quantum Soundness (`OPUSV2-03`):** ZeroCurve eliminates 100% of elliptic curves and is completely immune to Shor's algorithm. Under the active v0.2 `5/7/33/20` L1-P2P profile over $\mathbb{F}_{p^6}$ ($q = 33, w = 20, \rho = 1/32$), **classical BCIKS20 proven soundness is `101.87 bits`** (`173.55 bits` conjectured capacity; `102.50 bits` Johnson query+PoW). Under conservative Quantum Random Oracle Model (QROM) analysis of non-interactive Fiat-Shamir / BCS STARKs (Chiesa–Manohar–Spooner, TCC 2019), a quantum prover can run generic Grover search not only over the $w$-bit PoW ($20 \to 10$ bits) but also over its free transcript/query choices, incurring a quadratic loss across the non-interactive argument and yielding **`~51 bits` proven PQ soundness** (roughly half the classical proven bound; the `92.23 bits` figure reflects only halving the 20-bit PoW without QROM query-search loss). Reaching $\ge 100$ bits under conservative QROM requires roughly twice the query+PoW budget or recursion, which conflicts with the 128 KiB L1 P2P cap in direct FRI and is tracked for `v2.0` WHIR / recursion research.
- **Keccak-256 & Poseidon2 Hash Security (`OPUS-10`):** Full 32-byte Keccak-256 digests retain 128-bit post-quantum preimage resistance under Grover and 128-bit classical collision resistance (and ~85-bit naive BHT / ~102-bit cost-realistic CNS quantum collision security). Poseidon2-KoalaBear16 outputs 8 canonical limbs ($\approx 248$ bits), providing generic **`~2^124` classical / `~2^83` quantum (BHT, ignoring qRAM)** collision and meet-in-the-middle preimage bounds.
- **How $\mathbb{F}_{p^6}$ Closed the $\mathbb{F}_{p^4}$ Commit Ceiling (`OPUS-06` / `C-02`):** Over v0.1's $\mathbb{F}_{p^4}$ ($|\mathbb{F}_{p^4}| \approx 2^{123.95}$), the conservative BCIKS20 parameterized-curve commit term $\frac{L(m+1/2)^7 |D_0|^2}{3\rho^{3/2} F}$ capped strict proven soundness at `69.47 bits` regardless of $q$. Migrating to sextic cyclotomic $\mathbb{F}_{p^6}$ ($|\mathbb{F}_{p^6}| \approx 2^{185.93}$, a $2^{+62}$ increase in challenge space) eliminates that ceiling and achieves **`101.87 bits` complete proven BCIKS20 soundness** at $m = 43$ while remaining `+6,548 B` strictly beneath Ethereum's `131,072 B` DevP2P cap.
- **Ethereum EOA secp256k1 Caveat:** Eliminating elliptic curves from `StarkPool` protects the pool against proof forgery and commitment breaks, but Ethereum L1 EOAs still use secp256k1 ECDSA. Users should withdraw to **fresh, never-spent addresses** (whose public keys remain hidden behind Keccak-160 address hashes until first spend) until Ethereum L1 adopts native post-quantum Account Abstraction.

---

## 5. Privacy Parity Analysis vs. Original Tornado Cash Classic

### 5.1 Side-by-Side Comparison Table

| Property | Original Tornado Cash Classic (BN254 Groth16) | ZeroCurve `v0.2` (`Ext6` `5/7/33/20`) |
|---|---|---|
| **Elliptic Curves / Pairings** | BN254 (`0x06`/`0x07`/`0x08`) + BabyJubjub | **Zero** (pure hash-based KoalaBear + $\mathbb{F}_{p^6}$ + Keccak-256) |
| **Trusted Setup Ceremony** | Required (Groth16 per-circuit SRS) | **Zero** (transparent) |
| **Classical AI / Quantum Soundness** | **Exposed** (BN254 deprecated Dec 6, 2026; broken by Shor) | **Curve-free hash/FRI soundness** (**`101.87b` classical proven BCIKS20** / `173.55b` conj.; **`~51b` proven PQ in QROM** [Chiesa–Manohar–Spooner TCC 2019], immune to Shor; `~2^124` cl. / `~2^83` q. BHT 248-bit Poseidon2 digests) |
| **Retroactive DLog Anonymity Degradation** | **$\approx 7\times$ anonymity-set shrinkage** (Baby Jubjub Pedersen $C - N$ + 248-bit range filtering; [`ethresear.ch/t/26329`](https://ethresear.ch/t/26329)) | **$1\times$ (zero degradation / 100% immune)** — non-linear Poseidon2 sponge + Davies-Meyer nullifier over full $[0, p)^8$ |
| **Proof Zero-Knowledge** | Perfect ZK (256-byte Groth16 proof) | **Statistical/Perfect HVZK / ROM NIZK** (3-layer blinding, $q = 33 \le 63$, automated joint Layer-3 rank proof `197/197`) |
| **Proof Size Witness Independence** | Constant (`256 B`) | **Strictly constant** (**`124,124 B`** proof, `~124,524 B` RLP tx `+6,548 B` < `128 KiB` L1 P2P cap) |
| **L1 Verification Gas Witness Independence** | Witness-independent (`~220k–300k` gas) | **Witness-independent** (`11.18M` Foundry exec / `~13.19M` Prague L1 tx gas; 0 bits leaked on witness) |
| **On-Chain `Deposit` / `Withdrawal` Events** | `Deposit(commitment, leafIndex, timestamp)` / `Withdrawal(to, nullifierHash, relayer, fee)` | **Identical 1:1 event signatures** + `ROOT_HISTORY_SIZE = 100` + `OPUS-01` pull-payment fallback |
| **Cross-Chain / Cross-Pool Nullifier Isolation** | None (`Pedersen(nullifier)` identical across forks) | **Domain-separated** (`chainId`, `poolAddress` bound inside `nullifierHash`) |
| **Anti-Frontrun & Config Binding** | Quadratic dummy constraints in R1CS | **Full Fiat-Shamir transcript absorption** of all 8 verifier config immutables + all 7 public inputs (`R2-04`) |
| **Admin / Upgrade Keys** | Immutable (after ceremony burn) | **Zero admin/owner/pause/proxy keys from genesis** |
| **Client-Side Proving & Relayer** | Browser WASM/snarkjs (`~1–3 s`) + relayer | **Browser WASM Web Worker** (`~563 KiB` raw / `~184 KiB` gzip) + zero-log HTTP/`.onion` relayer (`< 2 ms` local WASM pre-check) |

### 5.2 Formal Privacy Properties & Network / AI-Heuristic Threat Model

Our companion audit (`docs/audits/PRIVACY_PARITY_AUDIT.md`) confirms that at the **cryptographic and smart-contract layer**, ZeroCurve achieves **at least full privacy parity** with Tornado Cash Classic:
- **Deposit/Withdrawal Unlinkability:** Follows directly from Theorem 1 (3-layer ZK proof simulatability + automated `OPUS-11` Layer-3 joint rank proof) and the 248-bit hidden `secret` inside the domain-separated Poseidon2 sponge commitment.
- **Proof-Size & Gas Independence:** Strictly constant **`124,124 B`** proof length (`124,356 B` ABI calldata) in v0.2 (`120,756 B` in live v0.1 Sepolia) and zero witness-dependent EVM branches. Across all 7 live v0.1 Sepolia withdrawals (`0.01 / 0.1 / 1 ETH` pools, leaves `0..4`, native Rust + browser WASM), proof lengths had **0 bytes of variance** and warm-recipient withdrawal gas varied by only **`3,524 gas` (`0.045%`, `7,894,717–7,898,241 gas`)**, attributable solely to random zero-byte density in FRI/Merkle bytes.
- **Relayer Neutrality:** Relayer address and fee are bound inside the Fiat-Shamir transcript before challenge generation, preventing relayers from redirecting funds or altering fees.

However, **protocol-level cryptography alone does not defeat network-layer or AI-era behavioral deanonymization**:
- **Timing & Graph Heuristics:** Withdrawing immediately after depositing, reusing correlated gas patterns, or linking funding/destination addresses collapses the effective anonymity set. ZeroCurve's UI includes a built-in **Privacy Hygiene Coach** warning whenever `< 5` subsequent deposits exist.
- **Client RPC & Relayer Hygiene (Closed in Wave 2B, `PRIV-WEB-01..07`):** Our 21-file audit of `web/src/` originally uncovered two HIGH client privacy leaks—unbatched per-note `nullifierHashes(nullifierHash)` RPC calls on paste and lack of a wallet-less relayer export flow. Both (along with `PRIV-WEB-03..07`) were closed via bulk local `Withdrawal` event-log syncing, AES-256-GCM encrypted note backups, offline `zerocurve-withdraw-v0.1` JSON payload export, and a companion minimal zero-IP-logging HTTP/`.onion` reference relayer (`relayer/`).

### 5.3 Immunity to 7× Retrospective Anonymity Shrinkage (`ethresear.ch/t/26329`)

Elliptic-curve risk in legacy privacy pools is not limited to BN254 proof forgery. As demonstrated in [*A quantum adversary shrinks Tornado Cash anonymity set by 7x*](https://ethresear.ch/t/26329), classic Tornado Cash's **Baby Jubjub Pedersen commitments** suffer **$\approx 7\times$ retroactive anonymity-set shrinkage** against any discrete-logarithm adversary (quantum via Shor's algorithm, or classical if Baby Jubjub discrete logs weaken):

- **Root Cause in Classic Tornado Cash:** Tornado Cash represents `secret` and `nullifier` as 248-bit values (31 bytes each), falling $\approx 2.5$ bits short of Baby Jubjub's $\approx 250.6$-bit prime-order subgroup. Because Pedersen commitments are additively homomorphic in the Baby Jubjub group, an adversary observing a spent nullifier point $N$ and candidate deposit commitments $C$ can compute the linear group subtraction $C - N$, solve discrete logarithms in the subgroup, and filter out candidate deposits whose resulting scalar falls outside the valid 248-bit range—retroactively eliminating roughly $6/7$ of decoy deposits and shrinking the anonymity set by $\approx 7\times$.
- **Why ZeroCurve Is 100% Immune ($1\times$ Shrinkage / Zero Degradation):**
  1. *Non-Linear Sponge Commitment:* Note commitments are computed via a non-linear, domain-separated 2-permutation Poseidon2-16 sponge initialized with `IV_COMMIT` ($\operatorname{commit}_{\text{note}}$, Section 2.2), with no underlying elliptic-curve or additive group structure.
  2. *Independent Domain-Separated Davies-Meyer Nullifier:* `nullifierHash` is computed via an independent domain-separated Davies-Meyer compression $\operatorname{compress}_{\text{FF}}(\text{nullifier}, \operatorname{domainTag}(\text{chainId}, \text{poolAddress}))$. There is no additive group homomorphism relating commitment $C$ and nullifier hash $N$, and no algebraic cancellation analogous to $C - N$.
  3. *Uniform Full Canonical Field Sampling:* Both `secret` and `nullifier` are sampled uniformly across the exact full canonical KoalaBear space $[0, p)^8$ (`8` independent limbs in $[0, p)$), leaving zero subgroup-order gap or range-filtering bias and using zero elliptic curves anywhere in the protocol.
- **Architectural Implication:** Combined with the December 6, 2026 Ethereum Foundation BN254 advisory (which exposes BN254 verifiers to single-block proof-forgery theft), [`ethresear.ch/t/26329`](https://ethresear.ch/t/26329) proves that **replacing only the SNARK verifier is insufficient**: commitments, Merkle trees, nullifiers, and zero-knowledge proofs must *all* be curve-free.

---

## 6. Implementation, Live Sepolia Verification, Audits & Hardening Agenda

### 6.1 Ethereum L1 Verifier & Browser WASM Engineering

- **Pure Solidity L1 Verifier (`solc 0.8.28`, `via_ir = true`, `optimizer_runs = 200`, `evm_version = cancun`):**
  - *Direct DEEP-to-FRI Round 0:* Eliminates an entire LDE Merkle tree commitment by recomputing pole-free `(1 + lambdaDeg * X) * D(X)` DEEP evaluations directly from opened trace and quotient coset pairs on the fly.
  - *Zero-Copy Calldata Evaluation:* `_hashCalldataLimbsLeaf`, `_verifyMerklePathCalldata`, and `_computeDeepFromCalldata` stream canonical limbs straight from calldata via `calldataload` with zero heap allocation.
  - *Factored DEEP & Single Batch Inversion:* Precomputes $\sum_j \gamma^{2j} T_j(z) + \sum_k \gamma^{54+k} Q_k(z)$ and $\sum_j \gamma^{2j+1} T_j(gz)$ once per proof, reducing per-query DEEP work to 7 $\mathbb{F}_{p^6}$ multiplications + 1 batch inversion of $(x-z)(x-gz)$ + 1 degree-tightening multiply by $(1 + \lambda_{\text{deg}} x)$. All 41 periodic/boundary AIR selectors share 1 Montgomery batch inversion in $\mathbb{F}_{p^6}$.
  - *EIP-170 Compliance (`v0.2`):* Runtime bytecode sizes are **`21,802 B`** for `StarkVerifier` (**`2,774 B`** margin under the `24,576 B` EIP-170 ceiling; `23,093 B` initcode) and **`12,275 B`** for `StarkPool` (**`12,301 B`** margin; `14,325 B` initcode, including `OPUS-01` pull-payment and `ROOT_HISTORY_SIZE = 100`), with **`0`** occurrences of `extract_returndata` in `StarkPool` optimized Yul IR (`S-04` verified). Dead `WhirVerifier.sol` research code is removed.
- **Browser & Node WASM Prover/Verifier (`prover-wasm/` + `web/` + `relayer/`):**
  - Compiled with `wasm-pack` (`opt-level = 3`, `lto = true`, `wasm-opt -O3`) to **`576,660 B` raw (`~563 KiB`) / `188,467 B` (`~184 KiB`) gzipped**, executing inside an off-main-thread Web Worker within a 100% static, zero-CDN, IPFS-ready (`base: './'`) Vite bundle, and embedded as a Node WASM module in `relayer/` (`localVerifier.ts`) to execute `< 2 ms` local `verify_proof_bytes` pre-checks before upstream `eth_call` and global relay rate-limit buckets (`R3-04` / `G4-01`).

### 6.2 Lessons from Live Sepolia Testing (128 KiB DevP2P Cap) & Verification Results

#### 6.2.1 Critical Live L1 Engineering Lesson: Ethereum's 128 KiB (`131,072 B`) DevP2P `txMaxSize` Cap

During our initial live Ethereum Sepolia deployment using the historical Wave 2A `4/8/40/20` profile (`140,516 B` proof), all 5 contracts deployed cleanly, verified `5/5 exact_match` on Sourcify, and verified real withdrawal proofs cleanly via on-chain `eth_call`. However, live broadcast via `eth_sendRawTransaction` was immediately rejected by the public Ethereum Sepolia P2P mempool (`oversized data: transaction size 140890, limit 131072`). Because local Anvil does not enforce DevP2P `txMaxSize = 128 KiB (131,072 B)`—enforced universally across Geth, Reth, Nethermind, and Besu—this hard L1 constraint only surfaced on a real Ethereum network.

**Zero-Contract-Change Remediation (`5/7/34/20`):** Because `StarkVerifier.sol` is parameterized at construction, switching from historical `logBlowup = 4, friRounds = 8, queries = 40` to **`logBlowup = 5` ($\rho = 1/32$), `friRounds = 7` (`finalPolyLen = 8`), `queries = 34`, `pow = 20`** required **zero Solidity contract code changes** while simultaneously:
1. Shrinking the constant proof by `-19,760 B` (`140,516 B -> 120,756 B`), bringing ABI calldata to `120,996 B` and the full signed EIP-1559 RLP transaction to **`~121,114 B` (`~121.1 KiB`)**—**`~9,958 B` strictly beneath Ethereum L1's `131,072 B` P2P cap**.
2. Cutting L1 `StarkPool.withdraw()` gas by **`-1.30M gas`** (`9.18M -> 7.87M` Foundry; **`7.89M` warm / `8.08M` cold live on Sepolia**).
3. Raising proven Johnson query+PoW soundness by **`+5.0 bits`** (`100.0 b -> 105.0 b`, `95.0 b` post-quantum) while keeping conjectured security pinned at **`111.57 b`**.

Permanent regression guards (`test_alpha_default_withdrawal_rlp_tx_strictly_under_ethereum_p2p_128kib_cap` in Rust and `testWithdrawalRlpTxSizeStrictlyUnderEthereumP2p128KiBLimit` in Foundry) now enforce the `131,072 B` L1 P2P ceiling on every build.

#### 6.2.2 Live Sepolia Verification & 42,500+ Deep Fuzz / Stateful Invariant Suite

Full empirical verification spans both **live Ethereum Sepolia** (`docs/audits/SEPOLIA_LIVE_VERIFICATION.md`, blocks `12285790`–`12285855`) and our **42,500+ run deep cryptographic fuzzing & stateful invariant suite** (`docs/audits/DEEP_FUZZ_REPORT.md`):
- **Live Sepolia Contracts (`5/7/34/20`, 5/5 Sourcify `exact_match`):** `StarkVerifier` `0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b` + immutable `0.01 / 0.1 / 1 / 10 ETH` `StarkPool` contracts (`0x0B8D...A92a`, `0xB939...8412`, `0x8275...b14E`, `0xE25B...3577`).
- **Live Sepolia E2E & Red-Team Results:** **7/7** deposits matched CLI & WASM Poseidon2 depth-20 roots bit-for-bit; **7/7** live withdrawals settled with exact wei parity (including leaf `1` proved completely inside browser `prover-wasm` and relayed to a fresh zero-ETH EOA, with strictly constant `120,756 B` proof size and `0.045%` warm-recipient gas spread across `7,894,717–7,898,241 gas`, and `8,072,225–8,088,077 gas` on cold brand-new EOAs); **6/6** live on-chain red-team attack classes (**7 reverted Sepolia transactions**: non-canonical commitment, recipient front-run, `+1 wei` fee tamper, relayer substitution, 1-bit proof flip, unknown root, double-spend replay) reverted with exact Solidity custom errors.
- **Deep Cryptographic Fuzzing & Stateful Invariants (`DEEP_FUZZ_REPORT.md`, 0 bugs found):** **30,000** Foundry stateless crypto/verifier fuzz runs (`6 × 5,000` runs across `KoalaBear`, `KoalaBearExt4`, `Poseidon2KoalaBear16`, and real proof/public-input mutations), **12,500** stateful `StarkPool` invariant handler calls (`500 sequences × 25 calls`, `fail-on-revert = true`) + 105-leaf 3.5× ring-buffer rollover soak, **2,317** systematic Rust `5/7/34/20` wire-format mutations (`100.00%` rejected, 0 false accepts), **1,272** non-canonical limb rejections, **729** boundary/random Poseidon2 pairs + **703** single-bit flips, and **16** independent same-witness ZK unlinkability proofs (`0` cross-proof leaf collisions, `0.412%` byte overlap matching random expectation).

#### 6.2.3 End-to-End Benchmark Ledger (`v0.2` `Ext6` vs. Live v0.1 Sepolia Baseline)

| Metric | **Active v0.2 `Ext6` `5/7/33/20` (Canonical L1-P2P Default)** | v0.2 `Ext6` Rate-8 `3/8/54/20` (Local/L2) | *Historical* Live Sepolia v0.1 `Ext4` `5/7/34/20` |
|---|---:|---:|---:|
| Extension Field | **$\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6-X^3+1)$** | $\mathbb{F}_{p^6}$ | $\mathbb{F}_{p^4} = \mathbb{F}_p[X]/(X^4-3)$ |
| Trace Width / Quotient+Mask Cols | **`27` / `6`** | `27` / `6` | `27` / `6` |
| ZK Blinding & Proof | **3-Layer + `OPUS-11` joint `197/197`** | 3-Layer | 3-Layer |
| Security (Proven BCIKS20 / Johnson / Conj) | **`101.87 b` / `102.50 b` / `173.55 b`** | `100.53` / `101.00` / `173.55 b` | `69.47` / `105.00` / `111.57 b` |
| Exact Proof Size (bytes) | **`124,124 B` (RLP `~124,524 B`, `+6,548 B` < `128 KiB`)** | `185,428 B` (`185,668 B` calldata) | `120,756 B` (RLP `~121.1 KiB`) |
| Native Rust Prove Time (`--release`) | **`396 ms`** (`~0.33–1.31 s` PoW range) | `170 ms` | `~1.2 s` |
| `StarkVerifier` Runtime / Initcode | **`21,802 B` / `23,093 B` (`2,774 B` EIP-170 margin)** | `21,802 B` / `23,093 B` | `18,670 B` / `19,876 B` |
| `StarkPool` Runtime / Initcode | **`12,275 B` / `14,325 B` (`12,301 B` EIP-170 margin)** | `12,275 B` / `14,325 B` | `11,866 B` / `13,916 B` |
| L1 `StarkPool.deposit()` Gas (Depth 20) | **`2,168,277`** (Foundry) | `2,168,277` (Foundry) | `2.45M–2.56M` Sepolia (`2.17M` Foundry) |
| L1 `StarkVerifier.verifyProof()` Gas | **`9,022,390`** (Foundry) | `13,624,174` (Foundry) | `5,767,377` (Foundry) |
| L1 `StarkPool.withdraw()` Gas | **`11,183,835`** Foundry exec (**`~13.19M`** Prague L1 tx) | `16,810,686` Foundry exec | `7.89M–8.08M` Sepolia (`7.87M` Foundry) |
| Browser/Node WASM Artifact (`prover-wasm`) | **`576.7 KB` raw (`~184 KiB` gzip; `< 2 ms` relayer verify)** | Same bundle | `435 KB` raw (`~145 KB` gzip) |

*Note on L1 Block Gas Budget, EIP-7825 & Prague EIP-7623:* At **`11.18M` Foundry execution gas / `~13.19M` Prague L1 tx gas**, a full ZeroCurve v0.2 `Ext6` `5/7/33/20` withdrawal remains **`+3.59M` gas strictly below Ethereum's `16,777,216` EIP-7825 per-tx cap**, fits comfortably inside Ethereum L1's 30M–36M block gas limit, and propagates freely across standard L1 P2P mempools (`~124,524 B <= 131,072 B`, `+6,548 B` headroom). Under EIP-7623, early-revert calldata floor gas (`~4.97M` gas for `124,356 B` calldata) still applies to raced reverts (`NullifierAlreadySpent`, `UnknownMerkleRoot`), so ZeroCurve's Mainnet relayer gate pairs `OPUS-01` pull-payment and `< 2 ms` local WASM proof pre-checks (`R3-04`/`G4-01`) with code-enforced revert-protected private block-builder submission (`OPUS2-03`).

### 6.3 Transparent Internal Red-Team Audit Ledger (28 / 28 Closed)

Before deploying to Ethereum Sepolia, we conducted four adversarial internal audits: Cryptographic & Soundness (`CRYPTO_AUDIT.md`, `C-01..C-11`), Solidity & Yul Assembly (`SOLIDITY_AUDIT.md`, `S-01..S-09`), Prover & Live Prague Soak (`PROVER_STRESS_REPORT.md`, `CLI-01`), and Privacy Parity (`PRIVACY_PARITY_AUDIT.md`, `PRIV-WEB-01..07`). All **28 / 28** internal findings are closed and cross-referenced in `docs/audits/FINAL_REAUDIT_SIGNOFF.md` and `docs/audits/REMEDIATION_SUMMARY.md`:

| ID | Severity | Audit | Finding Summary | Resolution & Verification Proof |
|---|---|---|---|---|
| **C-01** | **CRITICAL** | Crypto | Raw truncated `Poseidon2_16(L \|\| R)[0..8]` invertible in `< 50 µs` -> 100% pool drain | **VERIFIED FIXED:** Davies-Meyer feed-forward (`+ L + R`) for Merkle & nullifier, 2-perm sponge (`IV_COMMIT`) for commitments, nothing-up-my-sleeve `ZERO_VALUE`, 27-col AIR |
| **C-02** | **HIGH** | Crypto | Pre-audit proven BCIKS20 soundness was 56.6–62.9b; v0.1 $\mathbb{F}_{p^4}$ capped proven BCIKS20 at 69.5b | **VERIFIED FIXED (v0.2):** Upgraded to sextic $\mathbb{F}_{p^6}$ `5/7/33/20` (**`101.87b` complete proven BCIKS20** / `102.50b` Johnson / `173.55b` conj., `124,124 B` `< 128 KiB` P2P) |
| **C-03** | **HIGH** | Crypto | Unblinded quotient chunks & unblinded FRI layers broke ZK simulatability | **VERIFIED FIXED:** 3-layer ZK (288 trace rows + 716 random `path_bit` rows + 5 overlapping quotient chunks with $B_0..B_3$ + full-degree FRI mask $M(X)$); verified by `test_zk_3layer_surjectivity_exact_fp_rank` (live `q=34`: `144/144`, `276/276`, full 7-round FRI Vandermonde) |
| **C-04** | **MEDIUM** | Crypto | No domain separation across commitment, Merkle node, and nullifier hash | **VERIFIED FIXED:** Distinct 240-bit tags `IV_COMMIT`, `domainTag(chainId, poolAddress)`, `ZERO_VALUE`, and `compress_ff` (`commit_note(a,b) != compress(a,b)` KAT) |
| **C-05** | **MEDIUM** | Crypto | Incomplete OOD exclusion (`z == 0`, `z in D_0`, `gz in D_0` unchecked) | **VERIFIED FIXED:** Full OOD domain exclusion in `StarkVerifier.sol` (`_isInLdeDomain`) and `prover.rs` (`is_valid_ood_point`) |
| **C-06** | **MEDIUM** | Crypto | Unused `WhirVerifier.sol` mixed hypercube/monomial basis & `powBits = 0` | **VERIFIED FIXED & REMOVED (v0.2):** Patched in v0.1 and dead `WhirVerifier.sol` removed entirely in v0.2 |
| **C-07 / S-02** | **HIGH/MED** | Crypto/Sol | Unused `FriWhirCore.verifyFri` lacked Merkle path depth check (`StarkVerifier` unaffected) | **VERIFIED FIXED:** Enforced `merklePaths[r].length == curLogSize - 1` (`test_AuditFix_S02_FriWhirCoreEnforcesExactMerklePathDepth`) |
| **C-08 / S-03** | **HIGH/LOW** | Crypto/Sol | `StarkPool` allowed arbitrary tree depth `1..31` vs. hardcoded depth-20 verifier | **VERIFIED FIXED:** `IStarkVerifier.MERKLE_TREE_LEVELS()`, code-existence & depth-20 checks in `StarkPool` constructor & `Deploy.s.sol` |
| **C-09 / S-05** | **MED/LOW** | Crypto/Sol | Missing `domainShift` coset-disjointness check & `friPowBits == 0` proof malleability | **VERIFIED FIXED:** Constructor enforces `pow(domainShift, 1 << logLde) != 1`, `friPowBits > 0`, and `>= 80`-bit floor |
| **C-10** | **LOW** | Crypto | Off-by-one degree slack in DEEP-ALI allowed degree-$N$ polynomials | **VERIFIED FIXED:** Degree-tightened DEEP oracle $D'(X) = X \cdot D(X)$ in Rust & Solidity |
| **C-11 / S-01** | **MED/INFO** | Crypto/Sol | Wrong hardcoded inline-assembly selector `0xf512b678` vs. `0xaf036cfb` | **VERIFIED FIXED:** Corrected to `0xaf036cfb` in `StarkVerifier.sol` & `KeccakMerkleVerifier.sol` |
| **S-04** | **MEDIUM** | Solidity | `solc 0.8.28 --via-ir` `extract_returndata()` memory bomb on `withdraw` ETH calls | **VERIFIED FIXED:** Returndata-free assembly `_safeTransferEth`; `0` `extract_returndata` in IR; 200KB bomb gas cut by `-114,783` gas |
| **S-06** | **MEDIUM** | Solidity | Missing calldata bounds checks in unused `KeccakTranscript.observeBytesCalldata` | **VERIFIED FIXED:** Added `CalldataOutOfBounds` bounds check |
| **S-07 / S-08** | **LOW** | Solidity | Non-canonical helper hazards & auxiliary lib consistency (`KeccakMerkleVerifier`/`WhirVerifier`) | **VERIFIED FIXED:** Hardened `KoalaBearExt4.inv`, `verifySumcheckRounds`, sibling masking, exact `finalPolyCoeffs.length`, and `rc.numVariables` bounds |
| **S-09** | **INFO** | Solidity | Post-interaction `Withdrawal` event, `bytes32(0)` deposit, minor hygiene | **VERIFIED FIXED:** `emit Withdrawal` moved pre-interaction; `bytes32(0)` & `ZERO_VALUE` rejected; `mload` masked; dead errors removed |
| **CLI-01** | **HIGH** | Prover | `prover-zk/src/main.rs` CLI hardcoded `leaf_index = 0` single-leaf tree | **VERIFIED FIXED:** Added `--commitments <CSV_OR_FILE>`, `--leaf-index <U32>`, and `root` subcommand (100% live Sepolia & Anvil soak) |
| **PRIV-WEB-01..02** | **HIGH** | Privacy | UI fired per-note `nullifierHashes` RPC call on paste; no relayer/export flow | **VERIFIED FIXED:** Bulk local `Withdrawal` log sync + offline `zerocurve-withdraw-v0.1` JSON payload export + zero-log HTTP/`.onion` reference relayer (`relayer/`) |
| **PRIV-WEB-03..07** | **MED/LOW** | Privacy | Passive `eth_accounts` + `getBalance`, denomination auto-switch, plaintext backup filename, public RPCs, client hash sync | **VERIFIED FIXED:** Explicit wallet opt-in, AES-256-GCM encrypted note backups, manual pool selection, custom RPC support, and live-Sepolia-verified `5/7/34/20` `prover-wasm` |

### 6.4 Open Research & Pre-Mainnet Hardening Agenda

ZeroCurve `v0.2` closes the extension-field strict proven soundness upgrade ($\mathbb{F}_{p^6}$ `5/7/33/20`, `101.87b` complete proven BCIKS20, `OPUS-06`/`C-02`), non-reverting gas-bounded pull-payment fallback (`OPUS-01`), `ROOT_HISTORY_SIZE = 100` (`R3-06`/`B-06`), randomized pole-free DEEP-ALI (`R2-03`), 8-constant config transcript binding + strict Johnson constructor floor + dead `WhirVerifier.sol` removal (`R2-04`/`OPUS-07`), relayer `< 2 ms` local WASM proof pre-check (`R3-04`/`G4-01`), and automated Layer-3 joint ZK full-rank proof (`OPUS-11`). Three mandatory pre-mainnet gates and two future `v2` research directions remain before lifting the Mainnet safety lock:

1. **Independent External Human Audits & Public Bug Bounty:**
   - Minimum **two independent external human audits** covering (a) v0.2 $\mathbb{F}_{p^6}$ STARK soundness, Poseidon2 AIR completeness (including $R_P = 20$ vs `22–26` round margin), and automated 3-layer ZK joint rank proof, and (b) Solidity/Yul assembly (`KoalaBearExt6.sol`, `StarkVerifier.sol`, `StarkPool.sol` pull-payment & `100`-root buffer) and EIP-170/EIP-7623/EIP-7825 edge cases—paired with a funded public bug bounty.
2. **Revert-Protected Private Block-Builder Submission (`OPUS2-03`) & Reproducible Release OpSec (`B-11`):**
   - Code-enforced revert-protected private block-builder submission (Flashbots Protect / MEV-Share) in Mainnet relayers to neutralize EIP-7623 `~4.97M` early-revert calldata-floor gas on raced reverts (`NullifierAlreadySpent`, `UnknownMerkleRoot`).
   - Hermetic reproducible builds (`rust-toolchain.toml`, `--remap-path-prefix`, Nix/Docker bytecode/WASM manifests), out-of-band PGP fingerprint anchoring, DNSSEC/CAA/HSTS preload, and origin-isolated IPFS distribution.
3. **v0.2 Sepolia Redeployment & Soak:**
   - Deploy and verify (`exact_match` on Sourcify) the v0.2 `Ext6` `5/7/33/20` verifier and 5-pool suite on Ethereum Sepolia alongside the local-WASM-gated relayer.
4. **Future `v2` Research — LeanIMT Deposit Gas Reduction, WHIR/STIR Compression & Optional Association Sets:**
   - Replacing fixed-depth-20 empty-branch recomputation on deposit with a **Lean Incremental Merkle Tree (LeanIMT)** (hashing only active height $\lceil \log_2(\text{nextIndex} + 1) \rceil$) and evaluating clean-room audited **WHIR / STIR** folding for `< 60–80 KiB` proofs and lower L1 calldata gas.
   - Strictly opt-in, separate immutable `v2` deployments supporting **Privacy Pools Association Sets** (Buterin et al.) inside the curve-free Poseidon2 AIR alongside native Ethereum post-quantum Account Abstraction as it ships on L1.

---

## 7. Conclusion

ZeroCurve `v0.2` demonstrates that an **emergency, curve-free fork of Tornado Cash Classic achieving `>= 100`-bit complete proven BCIKS20 soundness verified natively on Ethereum L1** is practical today—requiring zero BN254 pairings, zero trusted setup ceremonies, zero admin keys, `21,802 B` immutable L1 verifier bytecode over $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$, a strictly constant **`124,124 B`** proof (`~124,524 B` signed EIP-1559 RLP tx, `+6,548 B` beneath Ethereum's `131,072 B` DevP2P cap), **`101.87 bits` complete proven BCIKS20 total soundness** (`173.55b` conjectured), automated Layer-3 joint ZK full-rank verification, pull-payment relayer griefing resistance, a 100-root history buffer, and a `~184 KiB` gzipped static browser/Node WASM prover/verifier. Once independent external human audits, Mainnet revert-protected private builder submission, and reproducible release packaging are completed, ZeroCurve offers a minimal, immutable path for Ethereum L1 privacy beyond elliptic curves.

---

## References

1. Ethereum Foundation Security Advisory, *Deprecating BN254 (`alt_bn128`) for Long-Term High-Value Zero-Knowledge Applications*, December 6, 2026.
2. J. Drake, *Cryptographic War Mode: AI-Assisted Classical Cryptanalysis and Elliptic-Curve Timelines*, December 3, 2026.
3. A. Pertsev, R. Semenov, and R. Storm, *Tornado Cash Privacy Solution (v1.4)*, 2019.
4. E. Ben-Sasson, D. Carmon, Y. Ishai, S. Kopparty, and S. Saraf, *Proximity Gaps for Reed-Solomon Codes* (**BCIKS20**), FOCS 2020 / JACM 2023.
5. StarkWare Team, *ethSTARK Documentation (v1.2)*, ePrint 2021/582 (DEEP-ALI, Conjecture 2.3, §5.10 ZK masking).
6. L. Grassi, D. Khovratovich, and M. Schofnegger, *Poseidon2: A Faster Version of the Poseidon Hash Function*, AFRICACRYPT 2023; Plonky3 `p3_koala_bear` reference implementation.
7. U. Haböck, *A Summary on the FRI Low Degree Test*, ePrint 2022/1216; *Zero-Knowledge for FRI-based STARKs*, 2024.
8. V. Buterin, J. Illum, M. Nadler, F. Schär, and A. Soleimani, *Blockchain Privacy and Regulatory Compliance: Towards a Practical Equilibrium (Privacy Pools)*, 2024.
9. RFC 6962, *Certificate Transparency* (Merkle Tree Hash `0x00`/`0x01` domain separation); EIP-170 & EIP-7623 (Ethereum L1 contract size and calldata floor gas).
10. Ethereum Research, *A quantum adversary shrinks Tornado Cash anonymity set by 7x*, [https://ethresear.ch/t/26329](https://ethresear.ch/t/26329).
