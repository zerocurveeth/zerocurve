# ZeroCurve v0.2 (`Ext6` `5/7/33/20`) — Consolidated Master Red-Team & External Auditor Handoff Dossier

- **System:** ZeroCurve (`zerocurve-eth` **v0.2**) — Curve-Free, Post-Quantum Ethereum L1 ZK-STARK Privacy Pool
- **Target Audience:** Independent external human cryptography, Solidity/Yul, relayer, and privacy auditors
- **Active v0.2 Profile:** **`Ext6` `5/7/33/20`** L1-P2P Default (**`101.87-bit` complete proven BCIKS20 total soundness** / `173.55b` conj.; **`124,124 B`** proof / `124,356 B` ABI calldata / `~124,524 B` signed EIP-1559 RLP tx — `+6,548 B` strictly below Ethereum's `131,072 B` DevP2P cap)
- **Cryptographic Assumption:** Pure hash-based (Keccak-256 + Poseidon2-KoalaBear16). **Zero elliptic curves, zero pairings, zero BN254/BLS12-381 precompiles (`0x06`/`0x07`/`0x08`), zero trusted setup, zero admin/owner/upgrade keys.**
- **Consolidated Audit Lineage:** Incorporates and reconciles all 17 internal & independent dual-model audit, fuzzing, QA, and live-network reports (`CRYPTO_AUDIT.md`, `SOLIDITY_AUDIT.md`, `PROVER_STRESS_REPORT.md`, `PRIVACY_PARITY_AUDIT.md`, `REMEDIATION_SUMMARY.md`, `FINAL_REAUDIT_SIGNOFF.md`, `DEEP_FUZZ_REPORT.md`, `SEPOLIA_LIVE_VERIFICATION.md`, `REDTEAM_ROUND2.md`, `BLUETEAM_AUDIT.md`, `UI_UX_AUDIT.md`, `ROUND3_ADVERSARIAL_PRIVACY_AUDIT.md`, `OPUS_INDEPENDENT_AUDIT.md`, `GEMINI4_NEON_REAUDIT.md`, `OPUS_ROUND2_REAUDIT.md`, plus the **`v0.2` Dual Independent Audits** `GEMINI4_V02_AUDIT.md` and `OPUS_V02_AUDIT.md`), alongside ZeroCurve **v0.2** hardening (`OPUS-01`, `OPUS-06`/`C-02`, `OPUS-07`, `OPUS-11`, `R2-03`, `R2-04`, `R3-04`/`G4-01`, `R3-06`/`B-06`, dead `WhirVerifier.sol` removal).
- **Pre-Mainnet Status:** **PRE-EXTERNAL-AUDIT (`alphaLocked: true` on Mainnet; live on Ethereum Sepolia `v0.2` `Ext6` `5/7/33/20`, blocks `12289788`–`12289795`, 6/6 Sourcify `exact_match`).** Zero independent external human audits have been completed yet; external human audits, revert-protected private builder enforcement (`OPUS2-03`), and reproducible builds (`B-11`) remain mandatory gates prior to any Ethereum Mainnet deployment.

---

## 1. Executive Overview & Scope Matrix

### 1.1 Exact Protocol & Cryptographic Parameters (ZeroCurve v0.2 `Ext6` `5/7/33/20`)

| Parameter | Exact Value / Specification | Verification Source |
| :--- | :--- | :--- |
| **Base Field $\mathbb{F}_p$** | **KoalaBear:** $p = 2^{31} - 2^{24} + 1 = \texttt{0x7f000001} = 2{,}130{,}706{,}433$ ($\approx 2^{30.9887}$), 2-adicity `24`, multiplicative generator `3`, primitive $2^{24}$-th root `0x6ac49f88` | `KoalaBear.sol`, `prover-zk/src/field.rs` (matches Plonky3 `p3_koala_bear`) |
| **Extension Field $\mathbb{F}_{p^6}$ (`OPUS-06`)** | **Sextic cyclotomic extension** $\mathbb{F}_p[X]/(X^6 - X^3 + 1)$ ($|\mathbb{F}_{p^6}| \approx 2^{185.9321}$, $p \equiv 11 \pmod{18} \implies \Phi_{18}(X)$ irreducible; zero-mul reduction $X^6 = X^3 - 1, X^9 = -1$ and zero-mul Frobenius $\phi, \phi^3$; `6 × 32 = 192` bits packed in low 192 bits of a single EVM `uint256`, `EXT_BYTES = 24`) | `KoalaBearExt6.sol`, `prover-zk/src/field.rs` |
| **In-Circuit Hash Permutation $P$** | **Poseidon2-KoalaBear16** (Plonky3 `default_koalabear_poseidon2_16()`): width $t = 16$, S-box $x \mapsto x^3$, $R_F = 8$ (4 initial + 4 final external rounds with initial MDS light layer), $R_P = 20$ internal rounds with $I + \mathbf{1}\mathbf{1}^T + \operatorname{Diag}(V)$ (exact Grain LFSR round constants) | `Poseidon2KoalaBear16.sol`, `Poseidon2Air.sol`, `prover-zk/src/poseidon2.rs` |
| **Merkle & Nullifier Compression (`compress_ff`)** | **Davies-Meyer feed-forward 2-to-1** (`C-01`): $\operatorname{compress}(L, R)[i] = (P(L \mathbin{\|} R)[i] + L[i] + R[i]) \bmod p$, $i \in \{0..7\}$ (8 canonical 31-bit limbs packed big-endian into `bytes32`, 247.91 bits; generic collision & preimage bounds `~2^124` classical / `~2^83` quantum BHT, `OPUS-10`) | `Poseidon2KoalaBear16.sol`, `prover-zk/src/poseidon2.rs` |
| **Note Commitment Sponge (`commit_note`)** | **Domain-separated 2-permutation sponge** (`C-01`, `C-04`): $s_1 = P(\text{secret} \mathbin{\|} \text{IV\_COMMIT})$, $\text{commitment} = P((s_1[0..8] + \text{nullifier}) \mathbin{\|} s_1[8..16])[0..8]$ (`~2^124` classical / `~2^83` quantum BHT collision & meet-in-the-middle preimage bounds, `OPUS-10`) | `Poseidon2Air.sol`, `prover-zk/src/poseidon2.rs` |
| **Fiat-Shamir & IOP Commitments (`R2-04`)** | Pure **Keccak-256**: `DOMAIN_SEPARATOR = "STARK_ETH_POOL_KOALABEAR_EXT6_V0_2"` + **all 8 verifier config immutables** absorbed before all 7 public inputs; Plonky3 `SerializingChallenger32` byte layout (`Ext6` = 24 LE bytes); RFC-6962 binary Merkle trees (`0x00` leaf / `0x01` internal node), strict `32 B` digests (`128b` classical collision / `128b` PQ preimage) | `KeccakTranscript.sol`, `StarkVerifier.sol`, `prover-zk/src/{transcript,merkle}.rs` |
| **AIR Trace Geometry** | $N = 1024$ (`LOG_TRACE_LEN = 10`), width $W = 27$ columns (`state[0..15]`, `aux[0..7]`, `path_bit`, `active`, `is_merkle`), `186` $\alpha$-folded constraints, max numerator degree `5084` ($\deg(Q) \le 4060$), `736` active rows (23 blocks of 32) + `288` CSPRNG ZK blinding rows (`736..1023`) | `Poseidon2Air.sol`, `prover-zk/src/air.rs` |
| **PCS / FRI Profile (`5/7/33/20`, `R2-03`, `OPUS-07`, `OPUSV2-06`)** | `LOG_BLOWUP = 5` ($\rho = 1/32$, $|D_0| = 32{,}768$), `DOMAIN_SHIFT = 3`, `FRI_NUM_ROUNDS = 7` (`FINAL_POLY_LEN = 8`), `FRI_NUM_QUERIES = 33`, `FRI_POW_BITS = 20`, pole-free DEEP-ALI `(1 + lambdaDeg * X) * D(X)` (`zero 1/X pole`), Johnson query+PoW `>= 100 bits` constructor floor (`q * logBlowup + 2 * pow >= 200`, excluding slack and commit phase), `QUOTIENT_CHUNKS = 5` + FRI mask $M(X)$ (`QUOTIENT_COLS = 6`) | `StarkVerifier.sol`, `Deploy.s.sol`, `prover-zk/src/prover.rs` |
| **Soundness Breakdown (`5/7/33/20`, `OPUS-06` CLOSED, `OPUSV2-03`)** | **`101.87 bits` classical BCIKS20 proven soundness** on $\mathbb{F}_{p^6}$ ($m=43$) · **`102.50 bits`** Johnson query+PoW ($33 \times 2.5 + 20$) · **`173.55 bits`** conjectured capacity — zero elliptic curves (immune to Shor). **QROM PQ (`OPUSV2-03`):** **`~51 bits` proven PQ soundness** under conservative QROM analysis of non-interactive Fiat-Shamir / BCS STARKs (Chiesa–Manohar–Spooner TCC 2019; `92.23b` reflects PoW-halving only without QROM query-search loss). 248-bit Poseidon2 digests: `~2^124` classical / `~2^83` quantum (BHT); 32-byte Keccak-256 digests: `128b` classical / `~85b` BHT collision & `128b` PQ preimage. | `SPEC-ZK.md`, `prover-zk/src/prover.rs`, `test-vectors/e2e_withdraw.json` |
| **Zero-Knowledge Budget (`5/7/33/20`, `OPUS-11` CLOSED)** | **3-Layer Perfect HVZK in ROM (Automated Joint Proof):** Layer 1: $4(33)+12 = 144 < 288$ $\mathbb{F}_p$ DoF/col (`144/144` exact rank); Layer 2: $2(33)+1 = 67 < 128$ $\mathbb{F}_{p^6}$ DoF/boundary (`67/67` exact $\mathbb{F}_{p^6}$ rank); Layer 3: joint `273 × 1024` matrix $A_M$ achieves exact full valid-subspace rank **`197/197`** over $\mathbb{F}_{p^6}$ with strict witness-kernel inclusion `rank([A_M \| A_K]) == 197` (`0` bits leaked) | `prover-zk/src/lib.rs` (`test_zk_3layer_surjectivity_and_opus11_joint_layer3_rank`) |
| **Wire / Calldata / RLP Sizes** | Compact proof: **`124,124 B`** (`1,892 B` header + `33 * 3,704 B` queries) · `withdraw()` ABI calldata: **`124,356 B`** · Signed EIP-1559 RLP tx: **`~124,524 B`** (**`+6,548 B` strictly below Ethereum `131,072 B` DevP2P cap**) | `StarkVerifier.sol`, `prover-zk/src/lib.rs`, `EndToEndPoolWithdraw.t.sol` |
| **L1 Execution & Calldata Gas (`v0.2`)** | `deposit()`: **`2,168,277 gas`** (Foundry) · `StarkVerifier.verifyProof()`: **`9,022,390 gas`** (Foundry) · `StarkPool.withdraw()`: **`11,183,835 gas`** Foundry exec / **`~13.19M gas`** Prague L1 tx (`+3.59M` below EIP-7825 `16,777,216` cap; Pectra EIP-7623 early-revert floor `~4.97M` gas) | `EndToEndPoolWithdraw.t.sol` (`e2e_withdraw.json`), `SPEC-ZK.md` |
| **Pool Hardening (`OPUS-01`, `R3-06`, `OPUSV2-01`/`02`)** | `ROOT_HISTORY_SIZE = 100` circular ring buffer (`IncrementalMerkleTree.sol`); non-reverting gas-bounded (`RECIPIENT_TRANSFER_GAS_LIMIT = 100_000`) pull-payment fallback `pendingWithdrawals[recipient]` + `claimPendingWithdrawal()` (`StarkPool.sol`); `0` `extract_returndata` in compiled Yul IR. *(Trade-off: ETH-rejecting contracts unable to call `claimPendingWithdrawal()` permanently lock funds via self-relay/contract-allowing relayers; credited recipients need gas to claim; default relayer keeps `ALLOW_CONTRACT_RECIPIENTS=false` and web self-relay warns/guards against contract recipients.)* | `StarkPool.sol`, `IncrementalMerkleTree.sol`, `forge inspect StarkPool irOptimized` |
| **Deployed Contract Bytecode (EIP-170)** | `StarkVerifier`: **`21,802 B`** runtime (`2,774 B` margin under `24,576 B`), `23,093 B` initcode · `StarkPool`: **`12,275 B`** runtime (`12,301 B` margin), `14,325 B` initcode (`solc 0.8.28`, `via_ir = true`, `optimizer_runs = 200`, `evm_version = cancun`) | `forge build --sizes --skip test --skip script`, `EndToEndPoolWithdraw.t.sol` |

#### Exact Canonical Domain-Separation Constants (`SPEC-ZK.md` §1)

All 8-limb tags unpack `keccak256(tag)` as 8 big-endian `uint32` lanes masked with `& 0x3fffffff` (`< 2^30 < p`, 240-bit domain-tag space / 120-bit classical collision resistance; 248-bit Poseidon2 digests provide `~2^124` classical / `~2^83` quantum BHT collision & preimage bounds per `OPUS-10`):

| Constant | Derivation | Packed `bytes32` |
| :--- | :--- | :--- |
| `IV_COMMIT` | `keccak256("STARK-ETH-POOL-COMMITMENT-V0.1")` `& 0x3fffffff` | `0x1ee08a2c14c4972a38791a0c29de3aa11db90dca0fff86831729a3121d9ef107` |
| `ZERO_VALUE` (`zeros(0)`) | `keccak256("STARK-ETH-POOL-ZERO-LEAF-V0.1")` `& 0x3fffffff` | `0x3169f040372541523d06101e1fb511d22a8be64209d0ece11a36b5712c816858` |
| `zeros(1)` | `compress_ff(ZERO_VALUE, ZERO_VALUE)` | `0x46c112403b983fdd7e171f2b7806296a21866f717ee339f867f8728f3f95593f` |
| `zeros(20)` (empty root) | 20-level Davies-Meyer tree of `ZERO_VALUE` | `0x2612446c621ea39f594b1db8096010342e5949594f7cfc1978fc5f8f1a1dacf0` |
| `domainTag(chainId, pool)` | `keccak256("STARK-ETH-POOL-NULLIFIER-V0.1" \|\| uint256(chainId) \|\| address(pool))` `& 0x3fffffff` | Dynamic per `(chainId, poolAddress)` |

---

### 1.2 Live Ethereum Sepolia Deployment & Infrastructure Registry (`v0.2` `Ext6` `5/7/33/20`)

All **6** canonical live Sepolia **`v0.2`** contracts (`chainId = 11155111`, `Ext6` `5/7/33/20`, `124,124 B` proof, `101.87b` complete proven BCIKS20, `ROOT_HISTORY_SIZE = 100`, pull-payment `StarkPool`) share the single immutable `5/7/33/20` `StarkVerifier`, initialize to empty root `0x2612446c621ea39f594b1db8096010342e5949594f7cfc1978fc5f8f1a1dacf0`, have zero admin/owner/proxy roles, and are verified **`exact_match`** (`creationMatch` + `runtimeMatch`) on Sourcify.

| Component | Denomination / Role | Sepolia Address | Deploy Block | Deploy Tx / Verification |
| :--- | :--- | :--- | :---: | :--- |
| **`StarkVerifier`** (`v0.2` `Ext6` `5/7/33/20`, `124,124 B`) | Shared immutable verifier (`MERKLE_TREE_LEVELS = 20`) | `0x4fb874ad87106da26A9504bE0fF2408744357623` | `12289788` | `0x130e015a...4fe4bf` · Sourcify `exact_match` (`#61104611`) |
| **`StarkPool 0.01 ETH`** (`v0.2`) | `10000000000000000` wei (`0.01 ETH`) | `0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587` | `12289789` | `0x8115350f...a492d8` · Sourcify `exact_match` (`#61104618`) |
| **`StarkPool 0.1 ETH`** (`v0.2`) | `100000000000000000` wei (`0.1 ETH`) | `0x7373FA9630f67d56C45663dA8db31cC9c008A6cb` | `12289792` | `0x1ae0a93e...073537` · Sourcify `exact_match` (`#61104594`) |
| **`StarkPool 1 ETH`** (`v0.2`) | `1000000000000000000` wei (`1 ETH`) | `0x1C11793231E6B2d25F51087c07dBbd1c62b57663` | `12289793` | `0x13381e58...e897ea` · Sourcify `exact_match` (`#61104597`) |
| **`StarkPool 10 ETH`** (`v0.2`) | `10000000000000000000` wei (`10 ETH`) | `0x73AdC5e46839A91EE8D28d64d3DE91D421e64475` | `12289794` | `0xad0af37a...c65bc2` · Sourcify `exact_match` (`#61104596`) |
| **`StarkPool 100 ETH`** (`v0.2`) | `100000000000000000000` wei (`100 ETH`) | `0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918` | `12289795` | `0x33e3dc48...8e820` · Sourcify `exact_match` (`#61104617`) |
| **Live Zero-Log Sepolia Relayer (`v0.2`)** | Stateless HTTP `GET /status`, `POST /relay` (`https://relay-sepolia.zerocurve.org`); local `< 2 ms` Node WASM `verify_proof_bytes` enabled | Relayer EOA `0xC92dCFE401CCD2888EEA5a8aC643B334524fbc14` | — | Open-source `relayer/` |

*Superseded historical deployments:* Prior `v0.1.2-alpha` `Ext4` `5/7/34/20` Sepolia contracts (blocks `12285790`–`12285794` and `12288954`: `StarkVerifier` `0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b`, pools `0x0B8D...`, `0xB939...`, `0x8275...`, `0xE25B...`, `0x8394...`) and pre-fix `4/8/40/20` contracts (blocks `12285655`–`12285659`) are archived as superseded historical baselines in `docs/audits/SEPOLIA_LIVE_VERIFICATION.md`.

---

### 1.3 Complete Codebase Map & Audit Scope Boundary

#### Smart Contracts (`contracts/` — ZeroCurve v0.2)

| File | LOC | Scope Status | Trust Boundary / Responsibility |
| :--- | :---: | :--- | :--- |
| `contracts/src/pool/StarkPool.sol` | 227 | **IN-SCOPE (v0.2)** | Immutable ETH custody, `deposit`/`withdraw`/`claimPendingWithdrawal`, CEI + `_reentrancyLock`, non-reverting gas-bounded (`100k` gas) pull-payment fallback (`OPUS-01`, 2 Yul blocks, `0` `extract_returndata`), `chainId`/`poolAddress` injection, `MERKLE_TREE_LEVELS` match |
| `contracts/src/pool/IncrementalMerkleTree.sol` | 171 | **IN-SCOPE (v0.2)** | Depth-20 incremental Poseidon2 Merkle tree, **`ROOT_HISTORY_SIZE = 100`** circular buffer (`R3-06`/`B-06`), precomputed `zeros(0..31)`, zero-root rejection |
| `contracts/src/pool/Poseidon2KoalaBear16.sol` | 504 | **IN-SCOPE (v0.2)** | Width-16 Poseidon2 over KoalaBear, 8 `memory-safe` Yul blocks, Davies-Meyer `compress`/`compressBytes32`, canonicality checks |
| `contracts/src/interfaces/IStarkVerifier.sol` | 35 | **IN-SCOPE (v0.2)** | Verifier interface (`PublicInputs`, `verifyProof`, `MERKLE_TREE_LEVELS`) |
| `contracts/src/verifier/StarkVerifier.sol` | 631 | **IN-SCOPE (v0.2)** | Main on-chain STARK verifier: zero-copy calldata parsing, 8-constant config transcript binding (`R2-04`), Johnson query+PoW `>= 100 bits` constructor floor (`q * logBlowup + 2 * pow >= 200`, excluding slack & commit phase; `OPUS-07`/`OPUSV2-06`), OOD exclusion, pole-free DEEP-ALI `(1 + lambdaDeg * X) * D(X)` (`R2-03`), radix-2 FRI & Keccak Merkle checks (6 Yul blocks) |
| `contracts/src/verifier/Poseidon2Air.sol` | 674 | **IN-SCOPE (v0.2)** | 27-column AIR OOD constraint evaluator over $\mathbb{F}_{p^6}$ (186 $\alpha$-folded constraints), single 41-denom Montgomery batch inversion, `IV_COMMIT` & `domainTag` derivation |
| `contracts/src/verifier/KoalaBear.sol` | 121 | **IN-SCOPE (v0.2)** | $\mathbb{F}_p$ arithmetic, modular exponentiation (1 Yul block), Fermat inverse, all 25 two-adic generators |
| `contracts/src/verifier/KoalaBearExt6.sol` | 348 | **IN-SCOPE (v0.2)** | Packed 192-bit SIMD $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$ arithmetic (5 Yul blocks), zero-mul reduction & Frobenius $\phi$/$\phi^3$, norm inverse |
| `contracts/src/verifier/KeccakTranscript.sol` | 355 | **IN-SCOPE (v0.2)** | Keccak-256 Fiat-Shamir duplex sponge matching Plonky3 `SerializingChallenger32` over `Ext6` (12 Yul blocks, uses Cancun `mcopy`) |
| `contracts/src/verifier/FriWhirCore.sol` | 53 | **IN-SCOPE (v0.2)** | Minimal radix-2 FRI `friFoldPair` and Horner `evalPolyAtBase`/`evalPolyAtExt6` primitives (legacy unused sumcheck/FRI code pruned) |
| `contracts/script/Deploy.s.sol` | 260 | **IN-SCOPE (DEPLOY)** | Deterministic v0.2 `5/7/33/20` verifier and pool suite deployment scripts |
| `contracts/src/verifier/KeccakMerkleVerifier.sol` | 327 | **AUXILIARY (UNUSED BY LIVE VERIFIER)** | Standalone Keccak Merkle helper library (3 Yul blocks); `StarkVerifier` uses its own inlined calldata verifier |
| *Removed in v0.2:* `KoalaBearExt4.sol`, `WhirVerifier.sol` | — | **REMOVED** | `KoalaBearExt4.sol` replaced by `KoalaBearExt6.sol` (`OPUS-06`); dead research `WhirVerifier.sol` deleted (`R2-04`) |

#### Native Prover (`prover-zk/`) & Browser/Node WASM Prover (`prover-wasm/`)

| File | LOC | Scope Status | Trust Boundary / Responsibility |
| :--- | :---: | :--- | :--- |
| `prover-zk/src/field.rs` | 555 | **IN-SCOPE (v0.2)** | KoalaBear $\mathbb{F}_p$, sextic cyclotomic $\mathbb{F}_{p^6}$, batch inversion, radix-2 NTT/INTT, coset LDE |
| `prover-zk/src/poseidon2.rs` | 354 | **IN-SCOPE (v0.2)** | Plonky3-exact Poseidon2-KoalaBear16, `compress` (Davies-Meyer), `commit_note` (2-perm sponge), `hash_nullifier`, incremental Merkle path builder |
| `prover-zk/src/air.rs` | 555 | **IN-SCOPE (v0.2)** | 27-column blinded trace builder (288 CSPRNG rows + 716 random `path_bit` bits) and $\mathbb{F}_{p^6}$ AIR constraint evaluator |
| `prover-zk/src/prover.rs` | 925 | **IN-SCOPE (v0.2)** | 3-layer ZK STARK prover over $\mathbb{F}_{p^6}$ (`5/7/33/20`, 8-constant config binding, pole-free `(1 + lambdaDeg * X) * D(X)`, 5 overlapping quotient chunks + $M(X)$ FRI mask), parallel PoW grinding, compact `124,124 B` wire encoder, and Rust verifier |
| `prover-zk/src/transcript.rs` | 174 | **IN-SCOPE (v0.2)** | Keccak-256 Fiat-Shamir challenger over `Ext6` matching `KeccakTranscript.sol` byte-for-byte |
| `prover-zk/src/merkle.rs` | 91 | **IN-SCOPE (v0.2)** | RFC-6962 Keccak-256 binary Merkle tree commitment & path proofs |
| `prover-zk/src/lib.rs` | 606 | **IN-SCOPE (v0.2)** | Crate exports + unit tests (KATs, transcript parity, tamper rejection, automated Layer-3 joint ZK rank proof `OPUS-11`, `< 128 KiB` RLP guard) |
| `prover-zk/src/main.rs` | 354 | **IN-SCOPE (CLI)** | Local CLI (`note`, `root`, `prove`, `verify`) with multi-leaf `--commitments` & `--leaf-index` |
| `prover-wasm/src/lib.rs` | 1,266 | **IN-SCOPE (v0.2)** | `wasm-bindgen` browser & Node wrapper around `prover-zk` (`generate_note`, `parse_note`, `build_merkle_root`, `prove_withdraw_profile`, `verify_proof_bytes` for relayer `< 2 ms` pre-check), browser `getrandom` CSPRNG |

#### Zero-Log Relayer (`relayer/`), Browser Client (`web/`) & Static Sites (`site/`, `docs-site/`)

| File | LOC | Scope Status | Trust Boundary / Responsibility |
| :--- | :---: | :--- | :--- |
| `relayer/src/server.ts` | 1,061 | **IN-SCOPE (LIVE)** | HTTP `GET /status`, `GET /health`, `POST /relay`; EOA code gate, root freshness gate, simulation, margined fee check, serialized broadcast, receipt watcher, graceful shutdown |
| `relayer/src/chain.ts` | 446 | **IN-SCOPE (LIVE)** | Viem RPC client, `applyPriorityFeeFloor` (`R3-08`), `eth_getCode`, `isKnownRoot`, root-ring freshness scan, `simulateWithdraw`, `estimateWithdrawGas`, raw tx broadcast |
| `relayer/src/config.ts` | 368 | **IN-SCOPE (LIVE)** | Strict env parser (`MIN_PRIORITY_FEE_WEI`, `ALLOW_CONTRACT_RECIPIENTS`, `MIN_ROOT_FRESHNESS_MARGIN`, `TRUST_PROXY`, `MAX_WITHDRAW_GAS`, timeouts) |
| `relayer/src/queue.ts` | 298 | **IN-SCOPE (LIVE)** | FIFO `NonceQueue` with mempool-drop staleness reconciliation + `EphemeralNullifierGuard` (`in_flight` + `quarantined` states, fail-closed capacity cap) |
| `relayer/src/localVerifier.ts` | 121 | **IN-SCOPE (v0.2)** | Synchronous `< 2 ms` Node WASM `verify_proof_bytes` local proof pre-check (`R3-04` / `G4-01`) with startup JIT warmup, executing before upstream `eth_call` and global relay rate-limit buckets |
| `relayer/src/validation.ts` | 253 | **IN-SCOPE (v0.2)** | Zero-RPC schema, pool allowlist, relayer binding, proof length (`124,124 B` v0.2), and `<= 131,072 B` DevP2P tx size validation |
| `relayer/src/{abi,fees,rateLimit,logger,index}.ts` | 532 | **IN-SCOPE (LIVE)** | ABI encode/decode (`166`), fee quote math (`97`), HMAC-keyed FIFO rate limiter (`127`), allowlisted zero-PII JSON logger (`88`), process guards & entrypoint (`54`) |
| `web/src/crypto/{note,poseidon2,withdrawalPayload}.ts` | 1,141 | **IN-SCOPE (LIVE)** | Unbiased CSPRNG note gen, AES-256-GCM/PBKDF2 (`600k` iters) backups, TS Poseidon2/Merkle, bounded relayer HTTP client (`45s` timeout, `64 KiB` body cap) |
| `web/src/hooks/{usePoolState,useWallet}.ts` | 983 | **IN-SCOPE (LIVE)** | Uniform unfiltered bulk `Deposit`+`Withdrawal` sync across all pools with contiguity/canonicality checks & `syncSeqRef`; EIP-6963 wallet hook (no passive auto-connect, no Withdraw `getBalance`) |
| `web/src/prover/{proverClient,wasmAdapter}.ts` + `workers/prover.worker.ts` | 560 | **IN-SCOPE (LIVE)** | Isolated Web Worker proving with pre-prove Merkle root integrity abort (`B-03`) |
| `web/src/components/{WithdrawTab,DepositTab,Header,SettingsDrawer,SecurityPanel,AlphaBanner}.tsx` + `App.tsx`, `main.tsx`, `config/*` | 3,785 | **IN-SCOPE (LIVE)** | Full UI, quantized relayer quotes (`R3-02`), bulk-log recipient+txHash verification (`R3-03`), sanitized `ErrorBoundary`, transport URL validation |
| `site/build.py` / `docs-site/build.py` | 1,749 / 2,956 | **AUXILIARY (STATIC)** | Zero-JS static site generators (`zerocurve.org` / `docs.zerocurve.org`); both ship strict `<meta http-equiv="Content-Security-Policy">` (`R3-05` FIXED) |

---

## 2. Complete Unified Finding Registry (All Rounds)

Status key:
- **`FIXED & VERIFIED`**: Patched in source code and covered by automated regression tests (and/or live Sepolia verification).
- **`VERIFIED (CONTROL)`**: Audited positive security control or informational baseline check with zero vulnerability found.
- **`NON-EXPLOITABLE LIVE`**: Formally proven non-exploitable on live `5/7/34/20` contracts; scheduled for v0.2 defense-in-depth refactor.
- **`PARTIAL (DOC/SITE)`**: Code fix landed; non-runtime documentation or static-site copy/header update remaining.
- **`OPEN FOR v0.2/MAINNET`**: Explicitly tracked pre-mainnet or v0.2 hardening item (not a live Sepolia Alpha exploit).

### 2.1 Round 1 — Cryptographic (`C-01..C-11`), Solidity (`S-01..S-09`), CLI (`CLI-01`) & Privacy Parity (`PRIV-WEB-01..07`)

| ID | Sev | Component | Root Cause | Exact Fix / Proof of Non-Exploitability | Regression Test Location | Status |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- |
| **`C-01`** | **CRIT** | Poseidon2 / Pool / AIR | Raw truncated permutation `P(L \|\| R)[0..8]` had no feed-forward or capacity; $P^{-1}$ inverted in `<50 us` to forge preimages for `ZERO_VALUE` or victim commitments and drain 100% of pool ETH. | Switched Merkle & nullifier compression to Davies-Meyer `(P(L\|\|R)+L+R)[0..8]`; switched commitments to 2-perm sponge with 240-bit `IV_COMMIT`; replaced `ZERO_VALUE` with keccak-derived constant & recomputed `zeros(0..31)`; rejected `0` & `ZERO_VALUE` on deposit; upgraded AIR to 27 cols. | `prover-zk/src/lib.rs` (`test_poseidon2_plonky3_official_kat_and_merkle_zeros_parity`), `prover-zk/tests/deep_fuzz.rs`, `DeepInvariant.t.sol`, `EndToEndPoolWithdraw.t.sol` | **`FIXED & VERIFIED`** |
| **`C-02`** | **HIGH** | Verifier / Prover / Spec | Proven BCIKS20 Johnson soundness was `56.6–62.9b` pre-audit and `69.47b` on v0.1 $\mathbb{F}_{p^4}$ due to the $\mathbb{F}_{p^4}$ commit-phase ceiling. | **CLOSED IN v0.2 (`OPUS-06`):** Upgraded extension field to sextic cyclotomic $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$ (`5/7/33/20`), achieving **`101.87 bits` complete proven BCIKS20 total soundness** (`>= 100b` strict proven; `102.50b` Johnson; `173.55b` conj.) at `124,124 B` (`< 128 KiB` DevP2P cap). | `prover-zk/src/lib.rs` (`test_v0_2_default_withdrawal_rlp_tx_strictly_under_ethereum_p2p_128kib_cap`), `EndToEndPoolWithdraw.t.sol` | **`FIXED & VERIFIED (v0.2)`** |
| **`C-03`** | **HIGH** | Prover ZK / Spec | Quotient chunks `Q_0..Q_3` and FRI/DEEP layers were unblinded; `2q+2 < 320` undercounted leakage by ~3x and broke ZK simulatability; unused `path_bit` rows were deterministic `0`. | Implemented **3-layer perfect ZK**: (1) `288` CSPRNG trace rows + `716` random active `path_bit` bits, (2) `5` overlapping quotient chunks (stride `896`, overlap `128`) blinded by 4 uniform `B_0..B_3`, (3) dedicated degree-`<1024` FRI/DEEP mask `M(X)` (`QUOTIENT_COLS=6`, $\gamma^{59}$). | `prover-zk/src/lib.rs` (`test_zk_3layer_surjectivity_exact_fp_rank`), `prover-zk/tests/deep_fuzz.rs` (`test_zk_statistical_unlinkability_8_proofs_*`) | **`FIXED & VERIFIED`** |
| **`C-04`** | **MED** | Poseidon2 / AIR | Note commitment, Merkle internal node, and nullifier hash used identical un-tagged `P(L\|\|R)[0..8]`. | Distinct 240-bit keccak domain tags (`IV_COMMIT`, `domainTag(chainId, pool)`, `ZERO_VALUE`) plus structural sponge vs. Davies-Meyer separation. | `prover-zk/tests/deep_fuzz.rs` (`test_poseidon2_boundary_domain_separation_and_edge_cases`, 729 pairs + 24 tags) | **`FIXED & VERIFIED`** |
| **`C-05`** | **MED** | StarkVerifier / Prover | Incomplete OOD exclusion (`z == 0`, `z in D_0`, `g*z in D_0` unchecked in Solidity; none checked in Rust verifier). | Enforced `z == 0 \|\| z in H \|\| z in D_0 \|\| g*z in D_0` rejection in both `StarkVerifier.sol` (`_isInLdeDomain`) and `prover-zk/src/prover.rs` (`is_valid_ood_point`). | `prover-zk/src/lib.rs` (`test_e2e_rust_prove_verify_and_tamper_rejection`), `deep_fuzz.rs` | **`FIXED & VERIFIED`** |
| **`C-06`** | **MED** | `WhirVerifier.sol` *(unused)* | Basis mismatch (`evaluateHypercube` vs `evalPolyAtBase`) on `finalPoly` and hardcoded `powBits = 0` in final sumcheck. | Passed `cfg.finalRound.foldingPowBits` and added `KoalaBearExt4.evalMultilinearCoeffs` for consistent monomial basis. | `contracts/test/verifier/WhirVerifier.t.sol` | **`FIXED & VERIFIED`** *(unused in live v0.1)* |
| **`C-07` / `S-02`** | **HIGH** | `FriWhirCore.sol` *(unused)* | Standalone `FriWhirCore.verifyFri` did not enforce `qp.merklePaths[r].length == curLogSize - 1`, allowing Merkle depth equivocation. (`StarkVerifier.sol` unaffected.) | Added explicit `InvalidMerklePathLength` check in `FriWhirCore.verifyFri`. | `SecurityStress.t.sol` (`test_AuditFix_S02_FriWhirCoreEnforcesExactMerklePathDepth`) | **`FIXED & VERIFIED`** |
| **`C-08` / `S-03`** | **HIGH** | `StarkPool.sol` / `Deploy.s.sol` | `StarkPool` allowed any `MERKLE_TREE_LEVELS` `1..31` and EOA/empty verifiers while `Poseidon2Air` hardcoded depth `20` (permanent ETH lock footgun). | Added `MERKLE_TREE_LEVELS()` to `IStarkVerifier`, enforced `code.length > 0` (`VerifierHasNoCode`) and depth match (`IncompatibleVerifierDepth`) in `StarkPool` constructor, and locked `Deploy.s.sol` to depth `20`. | `SecurityStress.t.sol` (`test_AuditFix_S03_MismatchedDepthAndNoCodeVerifierRejected`), `StarkPool.t.sol` | **`FIXED & VERIFIED`** |
| **`C-09` / `S-05`** | **MED** | `StarkVerifier.sol` | Constructor allowed `domainShift` inside LDE subgroup (`domainShift = 1`) and `friPowBits == 0` allowed $2^{32}$-way `powWitness` malleability. | Enforced `KoalaBear.pow(domainShift, 1 << logLde) != 1`, `friPowBits > 0`, `>= 80b` conjectured floor, and defensive `powWitness == 0` guard in Rust/Solidity. *(See `R2-04` for v0.2 Johnson floor upgrade.)* | `SecurityStress.t.sol` (`test_AuditFix_S05_DomainShiftInSubgroupAndZeroPowConfigRejected`), `StarkVerifier.t.sol` | **`FIXED & VERIFIED`** |
| **`C-10`** | **LOW** | `StarkVerifier.sol` / Prover | Off-by-one DEEP-ALI degree slack allowed degree-$N$ (`1024`) polynomials. | Multiplied DEEP polynomial by `X` (`D'(X) = X * D(X)`) in Rust and Solidity. *(Later analyzed in `R2-03`: opens benign `c/X` Laurent pole; v0.2 upgrades to `(1 + lambda*X)*D(X)`.)* | `EndToEndPoolWithdraw.t.sol`, `prover-zk/tests/adversarial_tests.rs` | **`FIXED & VERIFIED`** *(refined in `R2-03`)* |
| **`C-11` / `S-01`** | **MED** | `StarkVerifier.sol` / `KeccakMerkleVerifier.sol` | Inline assembly hardcoded stale selector `0xf512b678` instead of `FieldElementOutOfRange(uint256)` (`0xaf036cfb`). | Updated selector literal to `0xaf036cfb` in both contracts. | `SecurityStress.t.sol` (`test_AuditFix_S01_CorrectErrorSelectorInAssembly`) | **`FIXED & VERIFIED`** |
| **`S-04`** | **MED** | `StarkPool.sol` | High-level `.call{value: ...}("")` under `solc 0.8.28 --via-ir` emitted `pop(extract_returndata())`, enabling returndata-bomb memory expansion (`+185k` gas at 200KB, OOG at 500KB). | Replaced with `_safeTransferEth` using `assembly ("memory-safe") { ok := call(gas(), to, amount, 0, 0, 0, 0) }`; verified **`0`** `extract_returndata` occurrences in `irOptimized`. | `SecurityStress.t.sol` (`test_AuditFix_S04_ReturndataBombEliminated`), `forge inspect StarkPool irOptimized` | **`FIXED & VERIFIED`** |
| **`S-06`** | **MED** | `KeccakTranscript.sol` *(aux helper)* | `observeBytesCalldata` lacked `offset + len <= data.length` bounds check. | Added `CalldataOutOfBounds` check before `calldatacopy`. | `SecurityStress.t.sol` (`test_AuditFix_S06_TranscriptObserveBytesCalldataOutOfBoundsReverts`) | **`FIXED & VERIFIED`** |
| **`S-07`** | **LOW** | `KoalaBear*.sol` / `FriWhirCore.sol` | Non-canonical inputs to unchecked SIMD helpers could underflow/carry across lanes; `Ext4.inv(PACKED_MODULUS)` bypassed `ZeroExt4Inverse`. | Hardened `KoalaBearExt4.inv` to revert `ZeroExt4Inverse()` on zero upper-128 bits or zero norm; validated `claimedEval` in `FriWhirCore.verifySumcheckRounds`. | `SecurityStress.t.sol` (`test_KoalaBearExt4_EdgesAndNonCanonicalHazards`) | **`FIXED & VERIFIED`** |
| **`S-08`** | **LOW** | Auxiliary Verifier Libs | Unmasked siblings when `effectiveDigestBytes < 32`, variable-length `finalPolyCoeffs` grinding in `FriWhirCore`, unchecked `totalVars - nVars` in `WhirVerifier`. | Added `UnmaskedSiblingDigest` rejection, fixed `finalPolyCoeffs.length == maxFinalPolyLen`, validated `rc.numVariables <= cfg.numVariables` & root masking. | `TranscriptAndMerkle.t.sol`, `FriWhirCore.t.sol`, `WhirVerifier.t.sol` | **`FIXED & VERIFIED`** |
| **`S-09`** | **INFO** | `StarkPool.sol` / `Poseidon2KoalaBear16.sol` | Post-interaction `Withdrawal` event order, unmasked `mload` in `packDigest`, dead custom errors, `bytes32(0)` deposit allowed. | Emitted `Withdrawal` before ETH calls, masked `mload` with `0xffffffff`, removed dead errors, rejected `0` & `ZERO_VALUE` on deposit. | `StarkPool.t.sol` (20/20), `Poseidon2KoalaBear16.t.sol` (6/6) | **`FIXED & VERIFIED`** |
| **`CLI-01`** | **HIGH** | `prover-zk/src/main.rs` | `prove` CLI hardcoded single-leaf tree at `leaf_index = 0`. | Added `--commitments <CSV_OR_FILE_OR_JSON>`, `--leaf-index <U32>`, and `root --commitments` subcommand. | `scripts/alpha-e2e-anvil.sh` (8-leaf roots + leaves `0,1,5,7` CLI proofs) | **`FIXED & VERIFIED`** |
| **`PRIV-WEB-01`** | **HIGH** | `web/` (`WithdrawTab.tsx`, `usePoolState.ts`) | Pasting a note immediately sent `nullifierHashes(nullifierHash)` `eth_call` to centralized public RPC, linking `(IP, nullifierHash)`. | Removed single-nullifier RPC call completely; bulk-synced all `Withdrawal` logs locally in `usePoolState.ts` and checked `spentNullifiers.has(...)` locally (`0` RPCs on paste). | `web/tests/e2e-ui-audit.mjs` (`T3.3`, `T3.6`, `T4.4`: `0` forbidden RPCs across 416+ calls) | **`FIXED & VERIFIED`** |
| **`PRIV-WEB-02`** | **HIGH** | `web/` (`WithdrawTab.tsx`, `withdrawalPayload.ts`) | No relayer submission transport or raw payload export; forced direct wallet EOA submission. | Implemented default wallet-less **Relayer HTTP** mode (`credentials: 'omit'`, `referrerPolicy: 'no-referrer'`), **Raw Calldata/JSON Export** mode, and discrete `0.25%/0.50%/1.00%` fee presets. | `web/tests/e2e-ui-audit.mjs` (`T3.5` Mode A, `T3.7` Mode B, `T3.8` Mode C) | **`FIXED & VERIFIED`** |
| **`PRIV-WEB-03`** | **MED** | `web/` (`useWallet.ts`, `WithdrawTab.tsx`) | Passive `eth_accounts` auto-reconnect + immediate `getBalance` linked depositor EOA to Withdraw session. | Disabled passive auto-connect on boot, suppressed `eth_getBalance` on Withdraw tab, tracked session depositor EOA and blocked/warned on self-relay EOA reuse. | `web/tests/e2e-ui-audit.mjs` (`T1.2`, `T3.0`, `T3.8`) | **`FIXED & VERIFIED`** |
| **`PRIV-WEB-04`** | **MED** | `web/` (`WithdrawTab.tsx`, `usePoolState.ts`) | Pasting a note switched pools and fired a targeted `eth_getLogs` scan for that denomination. | Uniformly bulk-syncs `Deposit` + `Withdrawal` logs across all configured pools on load/refresh; note paste triggers `0` RPC calls. | `web/tests/e2e-ui-audit.mjs` (`T3.3`, `T4.4`) | **`FIXED & VERIFIED`** |
| **`PRIV-WEB-05`** | **MED** | `web/` (`note.ts`, `DepositTab.tsx`) | Backup filename leaked commitment prefix & chain ID; OS clipboard never cleared. | Added PBKDF2-SHA256 (`600k` iters) + AES-256-GCM `.enc.json` export with generic metadata-free filenames (`zerocurve-backup.enc.json`, `zerocurve-note.txt`) and 60s clipboard auto-clear. | `web/tests/e2e-ui-audit.mjs` (`T2.2`, `T3.2`) | **`FIXED & VERIFIED`** |
| **`PRIV-WEB-06`** | **MED** | `web/` (`deployments.ts`, `DepositTab`, `WithdrawTab`) | Centralized `publicnode.com` default RPC and clickable Etherscan links enabled cross-tx IP correlation. | Added RPC privacy classification badge and hid Etherscan links behind explicit opt-in toggle (`revealExplorerLink`, disabled by default). | `web/tests/e2e-ui-audit.mjs` (`T2.4`, `T4.3`) | **`FIXED & VERIFIED`** |
| **`PRIV-WEB-07`** | **LOW** | `web/` & `prover-wasm/` | Client TS & WASM hash primitives lagged Wave 2A Davies-Meyer/sponge remediation. | Synchronized `web/src/crypto/poseidon2.ts` and `prover-wasm/src/lib.rs` to exact `5/7/34/20` Davies-Meyer/sponge spec; verified live WASM withdrawal on Sepolia (`block 12285831`). | `prover-wasm/src/lib.rs` (5/5 tests), `SEPOLIA_LIVE_VERIFICATION.md` §5 | **`FIXED & VERIFIED`** |
| **`L1-P2P-01`** | **HIGH** *(live)* | Protocol Profile (`4/8/40/20` -> `5/7/34/20`) | Initial Sepolia `4/8/40/20` proof (`140,516 B`) produced `140,890 B` EIP-1559 RLP tx, hard-rejected by Ethereum DevP2P `131,072 B` (128 KiB) mempool cap (`-32000 oversized data`). | Migrated default config (zero Solidity code change) to `5/7/34/20`: **`120,756 B`** proof, `~121,114 B` RLP tx (`9.9 KiB` margin), higher Johnson security (`105.0b` vs `100.0b`), lower L1 gas (`~7.87M` vs `~9.18M`). Redeployed & verified `6/6` live Sepolia contracts + 7/7 withdrawals. | `prover-zk/src/lib.rs` (`test_alpha_default_withdrawal_rlp_tx_strictly_under_ethereum_p2p_128kib_cap`), `StarkVerifier.t.sol`, `Round3Adversarial.t.sol` | **`FIXED & VERIFIED`** |

---

### 2.2 Round 2 — Red-Team (`R2-01..R2-10`), Blue-Team (`B-01..B-17`) & UI/UX QA (`UI-01..UI-14`)

| ID | Sev | Component | Root Cause | Exact Fix / Proof of Non-Exploitability | Regression Test Location | Status |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- |
| **`R2-01`** | **HIGH** | `relayer/` / `StarkPool.sol` | Malicious contract recipient could pass `eth_call` on block $N$, burn gas & revert on block $N+1$ (zero-cost relayer ETH drain); fees priced on unmargined `estimatedGas`; oldest root slots vulnerable to eviction drain; 120s nullifier lock too short. | **CLOSED IN v0.2 (`OPUS-01`):** `StarkPool.sol` now pays `relayer` first and uses a non-reverting gas-bounded (`100k` gas) pull-payment fallback (`pendingWithdrawals[recipient]` + `claimPendingWithdrawal()`), so CREATE2/EIP-7702 recipient reverts settle cleanly and cannot drain relayer ETH; combined with `ROOT_HISTORY_SIZE = 100`, margined fees, and `1h` nullifier quarantine. *(Mainnet still requires revert-protected private builders for `OPUS2-03` early-revert EIP-7623 floors.)* | `StarkPool.t.sol`, `relayer/test/unit.test.ts` (`R2-01`), `relayer/test/e2e.anvil.test.ts` | **`FIXED & VERIFIED (v0.2)`** |
| **`R2-02`** | **HIGH** | `web/` (`WithdrawTab.tsx`) | After relayer broadcast returned `txHash`, browser called `publicClient.waitForTransactionReceipt(txHash)` directly against user's centralized RPC, leaking `(IP, txHash)` and breaking relayer anonymity. | Removed `waitForTransactionReceipt` from relayer mode. Initial Round 2 bulk `refreshAll()` polling introduced a 5–9s RPC timing burst (`OPUS-03`); replaced in `OPUS-03` with polling ONLY relayer `GET /job/:txHash` (`0` receipt RPCs AND `0` post-relay RPC burst) + manual on-chain Verify button. | `web/tests/e2e-ui-audit.mjs` (`T3.5`, `T4.4`: `0` `eth_getTransactionReceipt` & `0` post-relay RPC burst) | **`FIXED & VERIFIED`** *(hardened via `OPUS-03`)* |
| **`R2-03`** | **MED -> LOW** | `StarkVerifier.sol` / `prover-zk/` | `X * D(X)` accepted 1025-dim Laurent space $A(X) + c/X$ (simple pole at $X=0$) because FRI does not enforce $D'(0) = 0$. | **CLOSED IN v0.2:** Replaced `X * D(X)` with randomized pole-free DEEP-ALI degree adjustment **`(1 + lambdaDeg * X) * D(X)`** (`lambdaDeg != 0` sampled from transcript after `gamma`), eliminating the `1/X` pole completely in both Rust and Solidity. | `StarkVerifier.sol:507-509`, `prover-zk/src/prover.rs`, `EndToEndPoolWithdraw.t.sol` | **`FIXED & VERIFIED (v0.2)`** |
| **`R2-04`** | **MED -> LOW** | `StarkVerifier.sol` / `WhirVerifier.sol` | Verifier config immutables omitted from transcript; constructor checked `>= 80b` conjectured instead of Johnson; unused `WhirVerifier.sol` did not observe `statement.points`/`evaluations`. | **CLOSED IN v0.2:** `StarkVerifier` absorbs **all 8 verifier config immutables** immediately after `DOMAIN_SEPARATOR = "STARK_ETH_POOL_KOALABEAR_EXT6_V0_2"` and before public inputs (`_absorbConfig`), enforces the Johnson query+PoW `>= 100 bits` floor (`q * logBlowup + 2 * pow >= 200`, excluding slack and commit phase; `OPUS-07` / `OPUSV2-06`), and **dead `WhirVerifier.sol` is deleted**. | `StarkVerifier.sol:95-105,253-262`, `prover-zk/src/lib.rs` (config mismatch test) | **`FIXED & VERIFIED (v0.2)`** |
| **`R2-05`** | **MED** | `relayer/` (`server.ts`, `queue.ts`) | Stale `gasPrices` fetched pre-simulation caused head-of-line nonce stalls; blind `resetNonce()` risked nonce collision; 120s nullifier TTL allowed duplicate broadcast; `.clear()` wiped active locks. | Re-fetches `gasPrices` & re-verifies fee inside `nonceQueue.runExclusive`; tracks pending txs with safe RPC pending/latest reconciliation; holds `in_flight` up to 10m; fail-closed capacity cap. | `relayer/test/unit.test.ts` (`B-02 / R2-05`) | **`FIXED & VERIFIED`** |
| **`R2-06`** | **MED** | `relayer/` (`server.ts`, `rateLimit.ts`) | Unrate-limited `/status` fired 2 uncached RPCs; proxy/Tor shared `127.0.0.1` bucket; no cheap pre-sim `isKnownRoot` gate. | Added 10s `/status` cache with request coalescing & dedicated rate limiter, `TRUST_PROXY=false` default + Tor `RATE_LIMIT_PER_CLIENT_MAX=0` mode, FIFO bucket eviction, and cheap `isNullifierSpent`/`isKnownRoot` checks before `simulateWithdraw`. *(Local proof pre-check tracked as `R3-04`.)* | `relayer/test/unit.test.ts` (`R2-01 / R2-06`, `R2-06 / B-07 / R2-08`) | **`FIXED & VERIFIED`** *(see `R3-04`)* |
| **`R2-07` / `UI-04`** | **HIGH / MED** | `web/` (`WithdrawTab.tsx`) | Profile auto-align still checked legacy `4/8/40/20` and `verifierMismatchWarning` ignored `friNumRounds`. | Updated auto-align and mismatch check to exact `5/7/34/20` (`logBlowup=5, friNumRounds=7, friNumQueries=34, friPowBits=20, expectedProofLen=120756`). | `web/tests/e2e-ui-audit.mjs` (`T4.3`) | **`FIXED & VERIFIED`** |
| **`R2-08`** | **LOW** | `relayer/` (`server.ts`, `fees.ts`) | `0.01` / `0.1 ETH` pools become unrelayable on L1 above `~1.0` / `~9.6` gwei (`minFeeWei > DENOMINATION`). | Added explicit `relayable: quote.minFeeWei <= pool.denominationWei` per pool in `GET /status`; documented mainnet recommendation (`>= 1 ETH` pools until gas decreases). | `relayer/test/unit.test.ts` (`R2-06 / B-07 / R2-08`, `100 ETH` economics) | **`FIXED & VERIFIED`** |
| **`R2-09` / `UI-05`** | **MED / LOW** | `web/` (`DepositTab.tsx`) / `prover-zk/` | Deposit button stayed enabled after confirmation (risking duplicate-commitment revert); cross-pool commitment reuse links deposits. | Disabled Deposit CTA after confirmation until `New` is clicked and surfaced `CommitmentAlreadySubmitted` front-run warning. Cross-pool `IV_COMMIT` scoping tracked for v0.2. | `web/tests/e2e-ui-audit.mjs` (`T2.4`) | **`FIXED & VERIFIED`** *(v0.2 note)* |
| **`R2-10`** | **INFO** | `prover-zk/`, `web/`, `StarkVerifier.sol` | Minor `M_AIR` constant drift (`175` vs `185`, `<0.003b` effect), stale `4/8/40/20` comments, CLI `note` missing `~2^-247` zero-leaf loop. Verified `0` `fee`/`chainId` aliasing. | Updated `web/src/crypto/poseidon2.ts` constraint count; remaining comment/CLI polish tracked in `R3-07`. | `REDTEAM_ROUND2.md` §R2-10 | **`OPEN FOR v0.2/MAINNET`** *(cosmetic)* |
| **`B-01`** | **HIGH** | `relayer/` (`server.ts`, `index.ts`) | Unhandled RPC promise rejections in `handleRelay` could crash Node `>=22`; raw fatal stderr risked leaking `RPC_URL` credentials. | Wrapped all HTTP handlers & background receipt tracker with catch-all HTTP `503` + allowlisted logger; added sanitized `unhandledRejection`/`uncaughtException` guards in `index.ts`. | `relayer/test/unit.test.ts` (`B-01`) | **`FIXED & VERIFIED`** |
| **`B-02`** | **HIGH** | `relayer/` (`queue.ts`, `server.ts`) | `NonceQueue` wedged permanently if an earlier broadcast tx was evicted/dropped from upstream mempool. | Added pending-tx tracking, bounded receipt timeout, and staleness nonce reconciliation against RPC `pending`/`latest`. | `relayer/test/unit.test.ts` (`B-02 / R2-05`) | **`FIXED & VERIFIED`** |
| **`B-03`** | **HIGH** | `web/` (`usePoolState.ts`, `prover.worker.ts`) | Hostile/pruned RPC `Deposit` logs lacked contiguity/canonicality checks; worker kept proving even when local Merkle root mismatched `getLastRoot()`. | Enforced strict `logs.deposits.length === expectedCount`, `leafIndex === i`, and `isCanonicalDigestHex(commitment)` in `usePoolState.ts`; hard-aborted proving on root mismatch in `prover.worker.ts`. | `web/src/hooks/usePoolState.ts`, `web/src/workers/prover.worker.ts`, `e2e-ui-audit.mjs` | **`FIXED & VERIFIED`** |
| **`B-04`** | **HIGH** | `web/` (`withdrawalPayload.ts`, `WithdrawTab.tsx`) | `submitToRelayerHttp` had no `AbortController` timeout or response byte cap; relayer `txHash` was trusted without checking `Withdrawal` log match. | Added `45s` `AbortController` timeout, `64 KiB` bounded response reader, sanitized `jobId` cap (`64` chars), and bulk-log `Withdrawal` verification (further hardened in `R3-03`). | `web/src/crypto/withdrawalPayload.ts`, `web/tests/e2e-ui-audit.mjs` (`T3.5`) | **`FIXED & VERIFIED`** |
| **`B-05`** | **HIGH** | `WithdrawTab.tsx`, `THREAT_MODEL.md`, `ROADMAP.md` | Stale `4/8/40/20` (`140,516 B`) parameters in UI auto-align and legacy threat-model/roadmap docs. | **CLOSED IN v0.2:** UI, `SPEC-ZK.md`, `README.md`, `ZEROCURVE_PAPER.md`, `ZEROCURVE_LITEPAPER.md`, `THREAT_MODEL.md`, `ROADMAP.md`, and static sites all synchronized to v0.2 `Ext6` `5/7/33/20` (`124,124 B`). | `SPEC-ZK.md`, `docs/THREAT_MODEL.md`, `docs/ROADMAP.md` | **`FIXED & VERIFIED (v0.2)`** |
| **`B-06`** | **MED** | `contracts/` / L1 Hardforks | Post-Pectra calldata-floor repricing amplifies 30-root eviction griefing, and live Sepolia deploy gas (`29.1M`/`21.0M`) exceeds EIP-7825 `16.77M` cap under state-creation repricing. | **PARTIALLY CLOSED IN v0.2:** Expanded `ROOT_HISTORY_SIZE` `30 -> 100` (`R3-06`); v0.2 `withdraw()` (`~13.19M` Prague tx gas) fits cleanly under EIP-7825 `16.77M`. Target-hardfork deploy-gas dry-run and v2 WHIR proof compression remain pre-Mainnet/v2 items. | `IncrementalMerkleTree.sol:19`, `EndToEndPoolWithdraw.t.sol` | **`PARTIAL (v0.2 100-root CLOSED; deploy dry-run OPEN)`** |
| **`B-07`** | **MED** | `relayer/` (`server.ts`, `queue.ts`, `rateLimit.ts`) | Abrupt `closeAllConnections()` killed in-flight broadcasts on `SIGTERM`; `.clear()` on 4096 cap wiped active rate-limit and nullifier guards. | Added graceful shutdown drain (`15s` default) waiting for active HTTP/broadcast slots; switched rate limiter to FIFO oldest-key eviction and nullifier guard to fail-closed capacity cap. | `relayer/test/unit.test.ts` (`R2-06 / B-07 / R2-08`) | **`FIXED & VERIFIED`** |
| **`B-08`** | **MED** | `relayer/` (`server.ts`, `config.ts`, `chain.ts`) | `+15%` gas limit vs `+10%` fee quote created recipient griefing asymmetry; `30s` RPC timeout stacked across 6 calls. | Priced exact fee against `gasBudget.gasLimit`; tightened `MAX_WITHDRAW_GAS` to `10,500,000n` and default RPC timeout to `12s`. | `relayer/test/unit.test.ts` (`R2-01 / B-08`) | **`FIXED & VERIFIED`** |
| **`B-09`** | **MED** | `web/index.html`, `docs-site/build.py`, `site/build.py` | Missing `<meta http-equiv="Content-Security-Policy">` across IPFS web app and zero-JS static sites. | Embedded strict `<meta http-equiv="Content-Security-Policy">` in `web/index.html`, `docs-site/build.py`, and `site/build.py:755` (`R3-05` closed). | `web/tests/e2e-ui-audit.mjs` (`T1.1` CSP check), `site/build.py:755`, `docs-site/build.py:2806` | **`FIXED & VERIFIED`** |
| **`B-10`** | **MED** | `web/` (`DepositTab.tsx`, `WithdrawTab.tsx`) | Clipboard auto-clear failed silently when tab lacked focus; passphrase/recipient inputs lacked `autoComplete="off"`. | Added `pendingClipboardClearRef` with `window.focus` retry + visible warning banner; set `autoComplete="off"` and `data-lpignore="true"` across sensitive inputs (`R3-07` closed `#zc-export-fee`). | `web/src/components/{DepositTab,WithdrawTab}.tsx` | **`FIXED & VERIFIED`** |
| **`B-11`** | **MED** | Release OpSec / `site/canary.txt` / `prover-wasm/` | Canary verification instructions fetch both `pgp.txt` and `canary.txt` from same origin; missing offline GPG revocation doc, DNSSEC/CAA/HSTS, deterministic IPFS CAR, and pinned `rust-toolchain.toml` + `--remap-path-prefix`. | Canary is live and Ethereum-block-anchored; full reproducible-build pinning (`rust-toolchain.toml`, Nix/Docker manifest), multi-channel out-of-band fingerprint anchoring, DNSSEC/CAA/HSTS preload, and multi-pinner CAR distribution remain pre-mainnet release gates. | `docs/LAUNCH_PLAN.md` | **`OPEN FOR v0.2/MAINNET`** |
| **`B-12`** | **LOW** | `web/` (`usePoolState.ts`) | Rapid network switches raced and could overwrite active pool state with stale responses. | Added monotonic `syncSeqRef` generation counter; stale responses discard cleanly. | `web/src/hooks/usePoolState.ts:499-589` | **`FIXED & VERIFIED`** |
| **`B-13`** | **LOW** | `web/` (`note.ts`) | `decryptNoteBackup` lacked upper bound on PBKDF2 `iterations` (tab freeze DoS) and salt/IV/ciphertext length checks. | Enforced `Number.isSafeInteger`, `100_000 <= iterations <= 2_000_000`, and exact `salt=16 B, iv=12 B, ciphertext>=16 B`. | `web/src/crypto/note.ts:250-265` | **`FIXED & VERIFIED`** |
| **`B-14`** | **LOW** | `docs-site/build.py`, `site/build.py` | Predictable placeholder tokens, missing explicit URL scheme allowlist, external image hotlinking risk in static Markdown renderers. | Fixed in `docs-site/build.py` (random `secrets.token_hex(6)` stash prefix, explicit scheme allowlist rejecting `javascript:`/`vbscript:`/`data:`, `noopener noreferrer`). Remaining `site/build.py` math-placeholder & image-rule hardening deferred to next static-site pass alongside `R3-05`. | `docs-site/build.py:903-966` | **`PARTIAL (DOC/SITE)`** |
| **`B-15`** | **LOW** | `web/` (`main.tsx`, `deployments.ts`, `withdrawalPayload.ts`) | Missing top-level React `ErrorBoundary`; silent acceptance of cleartext `http://` public relayer/RPC URLs. | Added sanitized `AppErrorBoundary` in `web/src/main.tsx`; enforced `validateTransportUrl` rejecting `http://` except `localhost`, `127.0.0.1`, `::1`, or `.onion`. | `web/src/main.tsx`, `web/src/config/deployments.ts:162` | **`FIXED & VERIFIED`** |
| **`B-16`** | **INFO** | `contracts/` | EVM opcode & hardfork compatibility check (`solc 0.8.28`, `cancun`). | Verified zero deprecated opcodes (`SELFDESTRUCT`, `CALLCODE`, `DIFFICULTY`), zero curve precompiles (`0x06–0x08`), `PUSH0`/`MCOPY` Cancun+ compatibility, overflow-free `nextIndex`. | `BLUETEAM_AUDIT.md` §B-16 | **`VERIFIED (CONTROL)`** |
| **`B-17`** | **INFO** | `relayer/src/logger.ts`, `web/`, lockfiles | Positive control audit of zero-PII logging, zero secret storage leaks, and dependency lockfiles. | Verified `ALLOWED_FIELD_KEYS` allowlisted logger, zero `console.*` in `web/src/` and `relayer/src/`, zero secret writes to web storage, minimal locked deps (`1` runtime dep `viem` in relayer, `4` in web). | `BLUETEAM_AUDIT.md` §B-17 | **`VERIFIED (CONTROL)`** |
| **`UI-01`** | **HIGH** | `web/` (`Header.tsx`) | Mobile `360x800` & `390x844` header overflowed (`+35px` to `+99px`) when wallet connected / chain mismatched, clipping `Config` & `Disconnect`. | Shortened mobile address pill, moved chain-mismatch `Switch` to dedicated mobile sub-bar (`sm:hidden`); verified `0 px` overflow across all 7 states at `360x800` and `390x844`. | `web/tests/e2e-ui-audit.mjs` (`T1.3a`, `T1.3b`: PASS) | **`FIXED & VERIFIED`** |
| **`UI-02`** | **HIGH** | `web/` (`DepositTab.tsx`) | AES-256-GCM encrypted backup had no "Confirm passphrase" input (single typo permanently locked backup). | Added `confirmPassphrase` input, inline mismatch error, and button gating until passphrases match (`>= 8` chars). | `web/tests/e2e-ui-audit.mjs` (`T2.2`) | **`FIXED & VERIFIED`** |
| **`UI-03`** | **HIGH** | `web/` (`WithdrawTab.tsx`) | Relayer mode never queried `GET /status` and allowed proving with `relayer = 0x0`, failing `HTTP 400` after full WASM proof. | Added explicit `"Fetch Quote"` button querying `GET /status` (`credentials: 'omit'`, `no-referrer`) to populate `relayerAddress` & quantized fee, and gated proving on non-zero relayer in relayer mode. | `web/tests/e2e-ui-audit.mjs` (`T3.5`) | **`FIXED & VERIFIED`** |
| **`UI-06`** | **MED** | `web/` (`WithdrawTab.tsx`) | Instructed `"click Sync for local Anvil"` without rendering a `Sync` button on Withdraw tab. | Added inline `Sync` button calling `allPoolsState.refreshAll()` in `WithdrawTab`. | `web/tests/e2e-ui-audit.mjs` (`T1.1`, `T3.3`) | **`FIXED & VERIFIED`** |
| **`UI-07`** | **MED** | `web/` (`withdrawalPayload.ts`, `WithdrawTab.tsx`) | Posting to base relayer URL without `/relay` returned `HTTP 404` after proof generation. | Normalized bare-origin relayer URLs (`pathname === '/'`) to `<origin>/relay` while preserving explicit paths (`/relay`, `/v1/withdraw`). | `web/tests/e2e-ui-audit.mjs` (`T3.5`) | **`FIXED & VERIFIED`** |
| **`UI-08`** | **MED** | `web/` (`deployments.ts`, `usePoolState.ts`) | `DEFAULT_DEPLOYMENTS.anvil` targeted legacy 3-pool nonces instead of 4-pool `deploySepoliaSuite()`. | Aligned Anvil defaults to `deploySepoliaSuite()` nonces (`0.01/0.1/1/10 ETH`) and added on-chain `DENOMINATION()` sanity check. | `web/tests/e2e-ui-audit.mjs` (`T2.1`, `T2.4`) | **`FIXED & VERIFIED`** |
| **`UI-09`** | **MED** | `web/` (`WithdrawTab.tsx`) | Profile mismatch warning still left `Withdraw` / `Prove` button enabled. | Gated `canProve` on `!verifierMismatchWarning` with one-click align action. | `web/tests/e2e-ui-audit.mjs` (`T4.3`) | **`FIXED & VERIFIED`** |
| **`UI-10`** | **MED** | `web/` (`App.tsx`) | Switching Deposit/Withdraw tabs unmounted component and discarded unsubmitted note/proof. | Kept both tabs mounted via CSS `block`/`hidden` while preserving `allowBalanceFetch = false` on Withdraw tab. | `web/src/App.tsx:187-199`, `e2e-ui-audit.mjs` | **`FIXED & VERIFIED`** |
| **`UI-11`** | **LOW** | `web/` (`DepositTab.tsx`) | Clicking `New` did not reset `showEncryptBox`, `backupPassphrase`, `txStage`, or `revealExplorerLink`. | Updated `handleGenerateNote()` to reset all encrypt, receipt, explorer-toggle, and tx state cleanly. | `web/tests/e2e-ui-audit.mjs` (`T2.4`) | **`FIXED & VERIFIED`** |
| **`UI-12`** | **LOW** | `web/` (`SettingsDrawer.tsx`) | Drawer lacked `Escape` key close, backdrop click close, and `role="dialog"` / `aria-modal="true"`. | Added `Escape` keydown listener, backdrop click handler, and proper dialog ARIA attributes. | `web/tests/e2e-ui-audit.mjs` (`T4.1`) | **`FIXED & VERIFIED`** |
| **`UI-13`** | **LOW** | `web/` (`DepositTab.tsx`, `SecurityPanel.tsx`) | Singularization glitch displayed `"1 deposits"` and `"1 Withdrawal logs"`. | Fixed singular/plural formatting across deposit and withdrawal log counters. | `web/tests/e2e-ui-audit.mjs` (`T2.4`, `T4.3`) | **`FIXED & VERIFIED`** |
| **`UI-14`** | **LOW** | `web/` (`AlphaBanner.tsx`) | Banner statically displayed `"Sepolia Alpha"` even on Anvil or Mainnet (locked). | Parameterized banner copy with `deployment.shortName` and locked-network notice. | `web/tests/e2e-ui-audit.mjs` (`T4.2`) | **`FIXED & VERIFIED`** |

---

### 2.3 Round 3 — Adversarial Privacy, `100 ETH` Pool & Live Sepolia Findings (`R3-01..R3-08`)

| ID | Sev | Component | Root Cause | Exact Fix / Proof of Non-Exploitability | Regression Test Location | Status |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- |
| **`R3-01`** | **MED** | `relayer/src/server.ts` | On ambiguous `broadcastWithdraw` RPC timeout where the upstream node actually accepted the tx, `finally` released `nullifierGuard`, permitting an immediate retry to double-broadcast at `nonce + 1` (burning `~1.93M–7.76M` revert gas). | Checks `postPending > nonce` (commits nonce and retains `in_flight` lock) and applies bounded quarantine when post-error nonce state is ambiguous. | `relayer/test/unit.test.ts` (`R3-01: holds nullifier lock when broadcastWithdraw throws after upstream mempool accepted nonce`) | **`FIXED & VERIFIED`** |
| **`R3-02`** | **MED** | `web/src/components/WithdrawTab.tsx` | `"Fetch Quote"` computed `minFeeWei * 1.05`, producing a unique 15-decimal wei fee (e.g. `0.025260152014314 ETH`) fingerprinting exact 12s block `maxFeePerGas` quote timing. | Quantizes buffered quotes upward onto a coarse discrete ETH grid (`0.0005` / `0.001` / `0.005 ETH`, capped at denomination). Verified live in Playwright (`+0.973 ETH`). | `web/tests/e2e-ui-audit.mjs` (`T3.5`), `WithdrawTab.tsx:451-470` | **`FIXED & VERIFIED`** |
| **`R3-03`** | **LOW-MED** | `web/` (`usePoolState.ts`, `WithdrawTab.tsx`) | Bulk-synced `Withdrawal` logs discarded `to` and `transactionHash`; UI trusted relayer-supplied `txHash` once `nullifierHash` appeared spent without checking recipient match. | Retained `withdrawalByNullifier` (`{ to, txHash }`) at zero extra RPC cost; verifies `Withdrawal.to == validRecipient` and renders canonical on-chain event `txHash`. | `web/src/hooks/usePoolState.ts:191`, `WithdrawTab.tsx:586`, `e2e-ui-audit.mjs` (`T3.5`) | **`FIXED & VERIFIED`** |
| **`R3-04`** | **MED** | `relayer/src/server.ts`, `relayer/src/localVerifier.ts` | Relayer did not run local Rust/WASM `verify_proof_bytes` (`< 2 ms`) before forwarding proofs to upstream `eth_call` (`simulateWithdraw`), leaving upstream RPC compute and global-bucket amplification within rate limits. | **CLOSED IN v0.2 (`G4-01`):** Embedded synchronous local `< 2 ms` Node WASM `verify_proof_bytes` pre-check (`relayer/src/localVerifier.ts`, eager startup JIT warmup) executing **before** upstream `eth_call` and **before** charging the global relay rate-limit bucket. | `relayer/src/localVerifier.ts`, `relayer/src/server.ts` | **`FIXED & VERIFIED (v0.2)`** |
| **`R3-05`** | **LOW** | `site/build.py` (`zerocurve.org`) | `site/dist/index.html` previously omitted `<meta http-equiv="Content-Security-Policy">` (whereas `web/index.html` and `docs-site/build.py` shipped strict CSP meta tags). | Embedded strict `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none';">` in `site/build.py` and replaced markdown-it inline table styles with CSP-safe classes (`0` inline styles, `0` `<script>` tags). | `site/build.py`, `OPUS_INDEPENDENT_AUDIT.md` (`OPUS-12`) | **`FIXED & VERIFIED`** |
| **`R3-06`** | **LOW** | `IncrementalMerkleTree.sol`, `web/src/config/denominations.ts` | `ROOT_HISTORY_SIZE = 30` matched Tornado Cash Classic 1:1, but larger revert floors raise eviction griefing cost; `web/` originally exposed 4 denominations before `100 ETH` Sepolia wiring. | **CLOSED IN v0.2:** `100 ETH` pool is deployed & wired into `web/` (`0.01/0.1/1/10/100 ETH`) AND `IncrementalMerkleTree.ROOT_HISTORY_SIZE` is expanded **`30 -> 100`** (`bytes32[100] public roots`). | `IncrementalMerkleTree.sol:19,29`, `IncrementalMerkleTree.t.sol` | **`FIXED & VERIFIED (v0.2)`** |
| **`R3-07`** | **LOW / INFO** | `WithdrawTab.tsx`, `relayer/src/server.ts`, `prover-zk/src/main.rs` | (a) No high-fee warning above `10%` of denomination; (b) `#zc-export-fee` lacked `autoComplete="off"`; (c) relayer balance check ignores in-flight pending tx gas budgets; (d) CLI `note` omits `~2^-247` zero-leaf rejection loop. | **(a)–(b) FIXED** in `WithdrawTab.tsx`; **(c)–(d) OPEN** for v0.2 relayer/CLI polish. | `WithdrawTab.tsx`, `ROUND3_ADVERSARIAL_PRIVACY_AUDIT.md` §5 | **`PARTIAL`** *(UI fixed; relayer/CLI v0.2)* |
| **`R3-08`** | **MED** *(live Sepolia)* | `relayer/src/{chain,config}.ts` | During live Sepolia relayer operation, upstream EIP-1559 `estimateFeesPerGas()` returned `maxPriorityFeePerGas = 2 wei`, causing large `~121 KiB` / `~9.4M gas` withdrawal transactions to stall unmined in public mempools. | Added `MIN_PRIORITY_FEE_WEI` config (default **`100_000_000n` = `0.1 gwei`**) and `applyPriorityFeeFloor()` in `relayer/src/chain.ts`, enforcing `maxPriorityFeePerGas >= floor` and `maxFeePerGas >= 2 * maxPriorityFeePerGas` across both EIP-1559 and legacy fallback paths. | `relayer/test/unit.test.ts` (`enforces MIN_PRIORITY_FEE_WEI floor in config parsing and getGasPrices() (prevents Sepolia 2 wei stall)`) | **`FIXED & VERIFIED`** |

---

### 2.4 Independent Second-Model Audit (`OPUS-01..OPUS-14`, `OPUS_INDEPENDENT_AUDIT.md`)

Independent line-by-line review of Solidity/Yul, Rust, WASM, Relayer, and Browser client (found **0 Critical / 0 High** issues; confirmed `C-01`, `R2-03`, `R2-04`, all 186 AIR constraints, and all 36 live Yul blocks; identified 14 Medium/Low/Info findings):

| ID | Sev | Component | Summary | Status / Remediation |
| :--- | :---: | :--- | :--- | :--- |
| **`OPUS-01`** | **MED** | `relayer/` & `StarkPool.sol` | `R2-01` `eth_getCode` gate is time-of-check only: CREATE2 deployment or EIP-7702 delegation ordered ahead of relayer tx could revert recipient payout and burn relayer gas while leaving note unspent. | **`FIXED & VERIFIED (v0.2)`:** `StarkPool.withdraw()` pays `relayer` first, then executes a gas-bounded (`RECIPIENT_TRANSFER_GAS_LIMIT = 100_000`) non-reverting push to `recipient`, falling back to pull-payment `pendingWithdrawals[recipient]` + `claimPendingWithdrawal()` (`web/src/components/PendingWithdrawalBanner.tsx`). *(Mainnet still requires revert-protected private builders for `OPUS2-03` early-revert EIP-7623 floors.)* |
| **`OPUS-02`** | **MED** | `relayer/` (`server.ts`, `rateLimit.ts`, `localVerifier.ts`, `README.md`) | Rate-limit tokens consumed before zero-RPC schema validation; `TRUST_PROXY=false` collapsed reverse-proxy users into one `127.0.0.1` bucket; leftmost `XFF` spoofable; IPv6 `/128` bucketing; invalid proofs consumed global bucket. | **`FIXED & VERIFIED (v0.2)`:** Rightmost-hop `XFF` + IPv6 `/64` + pre-parse isolation + dedicated `/job` limiter (`G4-03`) + Caddy `X-Forwarded-For` proxy recipe (`OPUS2-01`) + local `< 2 ms` Node WASM `verify_proof_bytes` pre-check before `eth_call` and global relay bucket (`R3-04`/`G4-01`). |
| **`OPUS-03`** | **MED** *(privacy)* | `web/` (`WithdrawTab.tsx`, `withdrawalPayload.ts`) & `relayer/` | Post-relay `refreshAll()` 5–9s burst polling (~70 RPC requests/poll) leaked client IP ↔ withdrawal timing to default public RPC (`publicnode.com`). | **`FIXED & VERIFIED`:** Removed post-relay `refreshAll()` burst completely; client polls ONLY relayer `GET /job/:txHash` (`0` receipt RPCs, `0` post-relay RPC burst) with graceful `404` fallback, honest unverified relayer status (`G4-05`), and manual `Verify on-chain` button; added public-RPC Tor/own-node notice in Withdraw panel. |
| **`OPUS-04`** | **MED** *(cond.)* | `web/` (`deployments.ts`, `SettingsDrawer.tsx`, `App.tsx`) | Unvalidated `localStorage` deployment overrides + shared-origin path-style IPFS gateways (`/ipfs/<cid>`) enabled silent pool/verifier/RPC/relayer substitution. | **`FIXED & VERIFIED` (`OPUS2-02` / `G4-02`):** `zerocurve.deployments.v4` strictly re-validates every field on load & resolve; public networks (`chainId 1 / 11155111`) NEVER load or persist `pools`/`verifierAddress`/`deployBlock` in `localStorage` (`allowCustomContracts` flag removed; Settings contract edits are React tab-session-only); persistent top banners for custom contracts, custom RPC, custom relayer URL, and path-style IPFS gateways. |
| **`OPUS-05`** | **LOW** | `web/` (`WithdrawTab.tsx`, `withdrawalPayload.ts`) & `relayer/` | Actively malicious RPC can serve a self-consistent stale prefix + known historical root to tag a user session. | **`FIXED & VERIFIED`:** Client compares optional `pools[i].latestRoot` from relayer `GET /status` against RPC `lastRoot` and warns prominently before proving on mismatch. |
| **`OPUS-06`** | **LOW** *(Alpha)* / **BLOCKER** *(Mainnet)* | `KoalaBearExt6.sol`, `StarkVerifier.sol`, `prover-zk/`, `SPEC-ZK.md`, `site/`, `docs/` | v0.1 $\mathbb{F}_{p^4}$ capped complete proven BCIKS20 soundness at `~69.5 bits`, below the `>= 100b` strict proven Mainnet threshold. | **`FIXED & VERIFIED (v0.2)`:** Migrated all verifier & prover challenges to sextic cyclotomic **$\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$** (`5/7/33/20`), reaching **`101.87 bits` complete proven BCIKS20 total soundness** (`>= 100b` strict proven; `173.55b` conj.) at constant `124,124 B` (`< 128 KiB` DevP2P cap). |
| **`OPUS-07`** | **LOW** | `StarkVerifier.sol:95-105` | Constructor floor `q*logBlowup + pow >= 80` used conjectured rather than proven Johnson formula. | **`FIXED & VERIFIED (v0.2)` (`OPUSV2-06`):** Constructor now enforces the **Johnson query+PoW `>= 100 bits` floor (`(friNumQueries * logBlowup + 2 * friPowBits) >= 200`, excluding slack and commit phase)** and strict `effectiveDigestBytes == 32`. |
| **`OPUS-08`** | **LOW** *(privacy)* | `web/src/components/WithdrawTab.tsx` | `R3-02` residual: when upward-quantized fee exceeded denomination, quote fell back to unquantized exact-wei `buffered` fee. | **`FIXED & VERIFIED`:** Removed exact-wei fallback; tries floor-to-grid strictly below denomination (`>= minFeeWei`), otherwise refuses auto-fill with clear error. |
| **`OPUS-09`** | **LOW** | `relayer/` (`queue.ts`, `server.ts`) | Load-balanced upstream RPC can return stale `pending` nonce during reconciliation. | **`FIXED & VERIFIED` (`G4-06`):** `eth_getTransactionByHash` verification before stale/timed-out nonce reuse, serialized timeout reconciliation inside `nonceQueue.runExclusive`, and monotonic post-gap nonce skip; sticky/self-hosted node still recommended for Mainnet. |
| **`OPUS-10`** | **INFO** | `SPEC-ZK.md`, `README.md`, `docs/` | Generic collision/preimage bounds of 248-bit Poseidon2 digests (`~2^124` classical / `~2^83` quantum BHT) should be stated precisely instead of "240-bit". | **`FIXED & VERIFIED`:** Stated precisely across `SPEC-ZK.md`, `README.md`, whitepaper, litepaper, threat model, dossier, and static sites. |
| **`OPUS-11`** | **INFO** | `prover-zk/src/lib.rs` | Layer-3 ZK `M(X)` full rank checked per-round rather than as a single joint linear system. | **`FIXED & VERIFIED (v0.2)`:** Automated exact $\mathbb{F}_{p^6}$ Gaussian-elimination joint rank proof (`test_zk_3layer_surjectivity_and_opus11_joint_layer3_rank`) proves full valid-subspace rank `197/197` across `M(z)`, `M(±x_i)`, all FRI rounds `r=1..6`, and `finalPoly`, plus strict witness-kernel inclusion `Im(A_K) <= Im(A_M)` (`0` bits leaked). |
| **`OPUS-12`** | **INFO** | `docs/`, `site/`, `docs-site/`, `contracts/` | Doc & citation drift (`R3-05` already shipped; stale `4/8/40/20` NatSpec; `100 ETH` not in `Deploy.s.sol`; homepage "BN254 classically broken" overstatement). | **`FIXED IN DOCS & SITES`:** Synced dossier (`R3-05` FIXED, `R2-01` updated), added `OPUS_INDEPENDENT_AUDIT.md` & dossier to `site/` & `docs-site/`, softened/cited homepage BN254 & `t/26329` text. (Contract NatSpec/script tracked for v0.2.) |
| **`OPUS-13`** | **INFO** | Hosting / HTTP headers | `<meta CSP>` cannot set `frame-ancestors`; clickjacking defense relies on host HTTP headers. | **DOCUMENTED:** Serve `X-Frame-Options: DENY` / HTTP `CSP frame-ancestors 'none'` at hosting edge (Caddy). |
| **`OPUS-14`** | **INFO** | `web/` / `prover-wasm/` | Clipboard history managers & JS/WASM heap zeroization limits; keep parse paths returning `Err` instead of panicking. | **DOCUMENTED:** Inherent browser/WASM platform boundary; air-gapped CLI recommended for high-value Mainnet use. |

---

### 2.5 Dual-Model Re-Audit Follow-Up (`GEMINI4_NEON_REAUDIT.md` & `OPUS_ROUND2_REAUDIT.md`)

Both independent re-auditors confirmed **0 Critical / 0 High** issues and **SHIP for Sepolia Alpha** (and independently verified exact Layer-3 joint ZK algebraic rank for `OPUS-11`). Surgical follow-up fixes closed every immediate relayer/client item and recorded the new Mainnet revert-floor gate:

| ID | Sev | Component | Summary & Resolution | Status |
| :--- | :---: | :--- | :--- | :---: |
| **`OPUS2-02` / `G4-02`** | **MED** | `web/` (`deployments.ts`, `SettingsDrawer.tsx`, `App.tsx`) | Public networks (`chainId 1 / 11155111`) now completely ignore persisted `pools`/`verifierAddress`/`deployBlock` in `localStorage` (`allowCustomContracts` flag removed; Settings edits are React tab-session-only), and custom `relayerUrl` overrides render the top warning banner. | **`FIXED & VERIFIED`** |
| **`G4-03` / `OPUS2-04`** | **MED / LOW** | `relayer/src/server.ts` | Gave zero-RPC `GET /job/:txHash` its own lightweight in-memory rate limiter (`120/min` per client, `600/min` global) and validated hash format before charging quota so withdrawal polling cannot 429 `GET /status`. | **`FIXED & VERIFIED`** |
| **`OPUS2-01` / `G4-01`** | **MED** | `relayer/README.md`, `relayer/src/localVerifier.ts` | Fixed Caddy reverse-proxy config (`header_up X-Forwarded-For {remote_host}` with `log { output discard }`) AND closed `R3-04`/`G4-01` in v0.2 via local `< 2 ms` Node WASM `verify_proof_bytes` pre-check before `eth_call` and global relay bucket. | **`FIXED & VERIFIED (v0.2)`** |
| **`G4-04` / `OPUS2-05`** | **LOW-MED** | `relayer/src/server.ts` | On an on-chain revert, `EphemeralRecipientGuard` now quarantines `recipient` ONLY if post-revert `getAddressCode(recipient) !== '0x'` (proving CREATE2/EIP-7702 TOCTOU), never quarantining innocent EOAs on unrelated reverts. | **`FIXED & VERIFIED`** |
| **`G4-05` / `OPUS2-06`** | **LOW-MED** | `web/src/components/WithdrawTab.tsx` | Relayer `/job/:txHash` `confirmed` no longer marks the note spent in-session or swaps `txHash`; displays honest `"Relayer Reported Confirmed (Unverified)"` + note-retention notice until on-chain `Withdrawal` logs confirm via manual `"Verify on-chain"`. | **`FIXED & VERIFIED`** |
| **`G4-06` / `G4-07`** | **LOW** | `relayer/src/{queue,server}.ts`, `WithdrawTab.tsx` | Serialized timeout nonce reconciliation inside `nonceQueue.runExclusive`, made `commitNonce` monotonically skip still-pending nonces after gap fill, recorded `'timeout'` in `recentJobs`, and exited client polling cleanly on `'unknown'`. | **`FIXED & VERIFIED`** |
| **`OPUS2-03`** | **MED** *(Mainnet)* | L1 Pectra / `StarkPool.sol` / `relayer/` | Measured on Prague EVM: any early revert carrying a full withdrawal proof (`NullifierAlreadySpent` or `UnknownMerkleRoot`) burns EIP-7623 calldata-floor gas (`~4.97M` gas for v0.2 `124,124 B` proofs; `~4.83M` on v0.1) — which v0.2 pull-payment alone does not eliminate. Requires **revert-protected private block-builder submission** (code-enforced on Mainnet) alongside v0.2 pull-payment. | **`OPEN FOR MAINNET`** |

---

### 2.6 v0.2 Dual Independent Audits (`GEMINI4_V02_AUDIT.md` & `OPUS_V02_AUDIT.md`)

Following the `v0.2` (`Ext6` `5/7/33/20`, commit `7584862`) release and live Sepolia deployment, two independent models conducted full-stack read-only audits (`GEMINI4_V02_AUDIT.md` by Gemini 4 High; `OPUS_V02_AUDIT.md` by Claude Opus 5.5 High):

- **Headline Result:** **0 Critical / 0 High** across both models; **0 Medium** from Opus 5.5 (`OPUSV2-01..08`: 3 Low, 5 Info); single **`G4V2-01` Medium** from Gemini 4 (web UI `PendingWithdrawalBanner` denomination-leak RPC on note paste — patched). Both auditors independently verified the $\mathbb{F}_{p^6}$ field/Frobenius/Yul packing, `101.87b` classical BCIKS20 soundness, `(1 + lambdaDeg * X) * D(X)` pole-free DEEP-ALI, 8-constant config transcript binding, `OPUS-01` pull-payment gas bounds (including 63/64 sweep PoC), 100-root ring buffer, and automated Layer-3 joint ZK rank proof (`197/197`).

| ID | Sev | Component | Summary & Resolution | Status |
| :--- | :---: | :--- | :--- | :---: |
| **`G4V2-01`** | **MED** | `web/` (`PendingWithdrawalBanner.tsx`, `WithdrawTab.tsx`) | Mounted `PendingWithdrawalBanner` fired a targeted single-pool `pendingWithdrawals(wallet)` `eth_call` when a connected user pasted a note switching denominations (`PRIV-WEB-04` regression). | **`PATCHED`** |
| **`OPUSV2-01` / `OPUSV2-02`** | **LOW** | `StarkPool.sol`, `web/`, `docs/` | `OPUS-01` pull-payment burns the note and permanently locks ETH if withdrawn to an ETH-rejecting contract unable to call `claimPendingWithdrawal()` via self-relay or a contract-allowing relayer; credited recipients must fund their own `claimPendingWithdrawal()` tx (needing gas). Default relayer keeps `ALLOW_CONTRACT_RECIPIENTS=false`, web self-relay warns/guards against contract recipients, and trade-off is explicitly documented in `docs/THREAT_MODEL.md` and this dossier. | **`DOCUMENTED / GUARDED`** |
| **`OPUSV2-03`** | **LOW** | `README.md`, `SPEC-ZK.md`, `docs/`, `site/`, `docs-site/` | Published `92.23b` PQ figure halved only the 20-bit PoW without generic QROM Grover transcript/query-search loss (Chiesa–Manohar–Spooner, TCC 2019). All docs and static sites updated to state **`101.87 bits` classical proven BCIKS20** (`173.55b` conj., immune to Shor) and **`~51 bits` proven PQ soundness in QROM** (noting `92.23b` reflects PoW-halving only). | **`FIXED IN DOCS`** |
| **`G4V2-02`** | **LOW** | `relayer/src/server.ts` | `broadcastWithdraw` catch block unconditionally quarantined EOA recipients on transient RPC errors, and `isQuarantined` ran before `localProofVerifier` (quarantine-status oracle). | **`TRACKED / RELAYER`** |
| **`G4V2-03` / `OPUSV2-07`** | **LOW / INFO** | `relayer/src/chain.ts`, `prover-wasm/` | Relayer startup checked `EXPECTED_PROOF_LEN` but not all 8 verifier immutables (`FRI_POW_BITS`, `DOMAIN_SHIFT`) against the compiled WASM `5/7/33/20` profile. | **`TRACKED / RELAYER`** |
| **`OPUSV2-04` / `OPUSV2-05`** | **INFO** | `web/tests/e2e-ui-audit.mjs`, `relayer/test/e2e.anvil.test.ts` | Stale v0.1 Sepolia literal in Playwright `T1.1b` (`25/26` -> `26/26` once updated) and host-dependent `< 20 ms` HTTP latency assertion (`~0.5 ms` typical junk / `~5.5–6 ms` worst-case PoW-passing local WASM verify). | **`TRACKED / TESTS`** |
| **`OPUSV2-06`** | **INFO** | `StarkVerifier.sol`, `docs/` | Constructor floor `(q * logBlowup + 2 * pow >= 200)` checks **Johnson query+PoW `>= 100 bits` (excluding slack and commit phase)**, not complete BCIKS20 total soundness. Labeled accurately across all docs. | **`FIXED IN DOCS`** |
| **`OPUSV2-08` / `G4V2-04`** | **INFO** | `docs/`, `prover-zk/`, `prover-wasm/`, `contracts/` | Observed v0.2 test counts (`93` Foundry, `5` `prover-zk` lib, `37+` relayer unit + `5` Anvil E2E, `26` Playwright) synced in dossier; `0.0011`-bit `C=186, L=60` BCIKS20 delta (`101.8640b` vs `101.8651b`); reproducible-build manifest (`B-11`) remains a Mainnet gate. | **`SYNCED / TRACKED`** |

---

## 3. Exhaustive Record of Attacks Already Executed & Defeated

External auditors do **not** need to re-derive or re-run basic hygiene, wire-mutation, or pool-accounting attacks unless spot-checking. Every attack class below has already been implemented, executed against the actual compiled stack (Rust, WASM, Solidity/Anvil, Relayer, Playwright Chromium, and/or Live Ethereum Sepolia), and defeated.

### 3.1 Cryptographic & Algebraic Attacks Executed & Defeated

1. **Davies-Meyer $P^{-1}$ Preimage Forgery (`C-01`):**
   - *Attack:* Invert Poseidon2-KoalaBear16 ($x^3 \to x^{1{,}420{,}470{,}955} \bmod p$, exact $M_E^{-1}$, Sherman-Morrison $M_I^{-1}$ since $1 + \sum V_i^{-1} \equiv 2{,}130{,}706{,}419 \not\equiv 0 \pmod p$) in `< 50 us` to forge preimages for empty leaves or victim commitments.
   - *Defense Verified:* All Merkle nodes and nullifier hashes now enforce Davies-Meyer feed-forward `(P(L || R) + L + R)[0..8]`; note commitments use a 2-permutation sponge with fixed 240-bit capacity `IV_COMMIT`; `ZERO_VALUE` is a nothing-up-my-sleeve keccak digest; `StarkPool.deposit` rejects `0` and `ZERO_VALUE`. Verified across 729 extreme boundary pairs (`all-0`, `all-(p-1)`, `IV_COMMIT`, `ZERO_LEAF`, alternating), 703 single-bit flips, 24 extreme `(chainId, poolAddress)` domain tags (`0` cross-role collisions), and 5,000 Foundry fuzz runs (`testFuzz_Poseidon2KoalaBear16_CanonicalAndDaviesMeyer`).
2. **AIR Transition, Boundary & Control-Column Mutations (`Poseidon2Air.sol` + `air.rs`):**
   - *Attacks:* Flipping OOD trace current/next evaluations (`cols[0..26]`), quotient chunks (`Q_0..Q_4`), FRI mask `M(z)`, `active` (`0..735` vs `736..1023`), `is_merkle` (`96..735`), `path_bit`, wrap-around rows (`735 -> 736`, `1023 -> 0`), and sponge capacity carry (`rows 61..64`).
   - *Defense Verified:* All 186 constraints, all 12 domain powers (`G_TRACE`, `OMEGA_32`, `G_29..G_1023`), all 148 Plonky3 Grain LFSR round constants, internal diagonal `V`, and 41-denominator Montgomery batch inversion independently cross-checked in Python and tested against canonical/non-canonical mutations across `adversarial_tests.rs` and `deep_fuzz.rs` (`0` false accepts).
3. **3-Layer Zero-Knowledge Surjectivity & Statistical Unlinkability (`C-03`):**
   - *Verification 1 (Exact Algebraic Rank):* `test_zk_3layer_surjectivity_exact_fp_rank` performs exact $\mathbb{F}_p$ Gaussian elimination over the real `5/7/34/20` evaluation maps:
     - Layer 1 (288 trace rows vs $4q + 8 = 144$ equations including shifted $T(gx)$ from $Q(x)$): exact full rank **`144/144`** (`144` spare $\mathbb{F}_p$ DoF/col).
     - Layer 2 (4 overlap polynomials $B_0..B_3 \in \mathbb{F}_{p^4}[X]_{<128}$ vs $2q + 1 = 69$ points): exact full rank **`276/276`** $\mathbb{F}_p$ equations per boundary (`59` spare $\mathbb{F}_{p^4}$ DoF).
     - Layer 3 ($M(X) \in \mathbb{F}_{p^4}[X]_{<1024}$): exact Vandermonde full rank across all 7 FRI rounds (`<= 235` observables vs `1,023` $\mathbb{F}_{p^4}$ DoF).
   - *Verification 2 (Empirical Multi-Proof Unlinkability):* `deep_fuzz.rs` generated **16 independent proofs** (`8` on `4/8/40/20` + `8` on `5/7/34/20`) for the **exact same witness** `(secret, nullifier, leafIndex=5, root, recipient, relayer, fee)`: `0 B` length variance (`120,756 B`), `8/8` distinct Merkle roots across all 8 commitment slots, `8/8` distinct OOD evals across all 60 slots, `8/8` distinct `finalPoly` coeffs across all 8 slots, `0` cross-proof opened query leaf collisions (`272/272` unique), and `0.4121%` mean pairwise byte overlap across 28 pairs (matching uniform random expectation `~0.39%`).
4. **KoalaBear Sampling Bias & `ethresear.ch/t/26329` BabyJubjub Shrinkage Immunity:**
   - *Check:* Tornado Cash Classic relies on BabyJubjub Pedersen commitments (cofactor-8 subgroup & curve discrete-log shrinkage / `t/26329` ~7x anonymity degradation under algebraic/DLOG attacks, plus BN254 pairing deprecation).
   - *Defense Verified:* ZeroCurve operates strictly in prime field $\mathbb{F}_p$ ($p = 2^{31}-2^{24}+1$) with zero curves, zero subgroups, and zero cofactors. All three note generators (`web/` `crypto.getRandomValues` `& 0x7fffffff` rejecting `>= p`, `prover-wasm/` `getrandom` `& 0x7fffffff` rejecting `>= p`, `prover-zk/` `rand 0.9` Lemire rejection) have **exact zero modulo bias** and `495.82 bits` of note entropy (`247.91b` secret + `247.91b` nullifier).
5. **Poseidon2 Algebraic / CICO Cryptanalysis Margin (`ePrint 2026/150`, `2025/950`, `2025/954`):**
   - *Threat Checked:* The strongest 2026 Ethereum Foundation Poseidon Cryptanalysis Initiative attack on KoalaBear Poseidon2 (Bak, Bariant et al., `ePrint 2026/150`) broke $R_F = 6, R_P = 4$ (**10 of 28 rounds**, 32-bit bounty) via bivariate resultant CICO-2 elimination; Graeffe-accelerated interpolation (`ePrint 2025/950`) showed memory/FFT costs scale $\ge N^{4/3}$.
   - *Current Safety Margin:* ZeroCurve uses full Plonky3 `default_koalabear_poseidon2_16` ($R_F = 8, R_P = 20 = 28$ rounds) — an **18-round safety margin** above 2026 practical attacks — reinforced by Davies-Meyer feed-forward (`C-01`), fixed Grain-LFSR round constants (immune to adaptive-MDS reset), and pure **Keccak-256** for all Fiat-Shamir and Merkle commitments outside the AIR. *(See Section 4 Priority 2 for v0.2 evaluation of bumping $R_P \to 22\text{–}26$ inside the existing 32-row block.)*
6. **Systematic Wire-Format Mutation Fuzzer (`4,603` Mutations, `0` False Accepts):**
   - *Scope (`prover-zk/tests/deep_fuzz.rs`):* Executed **`2,286` mutations** on `4/8/40/20` (`140,516 B`) + **`2,317` mutations** on `5/7/34/20` (`120,756 B`) = **`4,603` total wire mutations** covering header framing/roots (`140`), PoW `u32`/`u64`-spanning windows (`32`), every FRI layer root (`39`), **every single OOD limb** (`1,920` mutations: `+1 mod p`, `P`, `P+1`, `0xffffffff`), every `finalPoly` limb (`192`), 5 sampled query openings & auth paths (`1,170`), 66 truncations, 12 trailing-byte appends, 1,000 random single-bit flips, and 32 non-canonical public-input limbs. **100.00% rejected (`0` false accepts).** Plus `1,272` exhaustive non-canonical limb rejections (`>= 2,130,706,433`).
7. **Formal Non-Exploitability Proofs of `R2-03` & `R2-04` on Live `5/7/34/20`:**
   - *`R2-03` (`X * D(X)` simple pole $c/X$):* FRI constrains each column to $V = X^{-1}\mathbb{F}[X]_{\le 1024}$ rather than $\mathbb{F}[X]_{\le 1023}$; higher poles $c/X^k$ ($k \ge 2$) and degrees $\ge 1024$ are rejected. Because trace leaves on $D_0$ ($|D_0| = 32{,}768 \gg 1025$) are $\mathbb{F}_p$-enforced, $T_j(X) = A_j(X) + c_j/X$ has $A_j \in \mathbb{F}_p[X], c_j \in \mathbb{F}_p$. Clearing the max trace degree denominator $X^4$ produces a polynomial identity of degree $\le 5635$ (OOD soundness shift `< 0.002` bits). Because **$0 \notin H$** ($x^{1024} = 1 \implies x \neq 0$), all $T_j(x), Q_k(x)$ are regular on $H$ and $Z_H(x) = 0$ forces $C(T(x), T(gx), x, \alpha) = 0\ \forall x \in H$, extracting a 100% valid canonical $\mathbb{F}_p$ witness.
   - *`R2-04` (Config-less transcript & `WhirVerifier.sol`):* On-chain, each immutable `StarkPool` binds a single immutable `VERIFIER` and injects `(block.chainid, address(this))` into both `domainTag` and transcript; a shorter-query proof cannot be promoted to `q = 34`; `WhirVerifier.sol` is dead research code never imported by any live contract.

---

### 3.2 Smart Contract & EVM Attacks Executed & Defeated

1. **Large-Scale Fuzzing & Stateful Invariant Verification (`56,500` Total Fuzz/Invariant Executions, `0` Violations):**
   - **`DeepStatelessFuzzTest` (`30,000` runs, 6 × 5,000):** $\mathbb{F}_p$ & $\mathbb{F}_{p^4}$ axioms/Fermat/Frobenius, Davies-Meyer canonicality, arbitrary random proof bytes, mutations across all 9 regions of real `e2e_withdraw.json`, and mutations across all 7 public inputs — **`0` false accepts**.
   - **`SecurityStressTest` (`14,000` runs, 7 × 2,000):** Field ops, malformed/truncated/single-byte mutated proofs, fee & commitment boundaries — **`0` failures**.
   - **`DeepPoolInvariantTest` (`12,500` stateful calls: `500` sequences × `25` calls, `fail-on-revert = true`):** Randomly interleaved batch deposits (pushing past 30/60/100+ leaves), invalid/non-canonical/wrong-value deposits, valid/expired-root/double-spend/invalid-param withdrawals, and forced ETH (`selfdestruct` + `vm.deal`). Verified solvency (`balance == (deposits - withdrawals) * DENOM + forceSent`), `nextIndex`, zero-root rejection, permanent nullifier lock, exact 30-root ring buffer, and commitment monotonicity after every single call — **`0` violations**.
2. **`100 ETH` Pool Full Lifecycle & `99.99 / 100 ETH` Fee Boundaries (`Round3Adversarial.t.sol`):**
   - Verified real `5/7/34/20` Rust proofs (`round3_100eth_withdraw.json`, `round3_100eth_fee9999.json`) on a `100 ETH` `StarkPool`: wrong deposit values (`0`, `1`, `10`, `100 ETH ± 1 wei`) revert `InvalidDepositValue`; `fee = 0.5 ETH` (`99.5 / 0.5`), `fee = 99.99 ETH` (`0.01 / 99.99`), and `fee = 100 ETH` (`0 / 100`, skips recipient call) settle exact wei; `fee = 100 ETH + 1 wei` and `uint256.max` revert `FeeExceedsDenomination`; double-spend reverts `NullifierAlreadySpent`.
   - Confirmed `100 ETH` withdrawal RLP tx = **`121,156 B <= 131,072 B`** (`9,916 B` DevP2P headroom) and total Prague L1 gas = **`7,921,232` gas** (`8.86M` below EIP-7825 `16,777,216` cap; `+3.08M` above Pectra EIP-7623 `4.84M` floor).
3. **`ROOT_HISTORY_SIZE = 30` Ring-Buffer Wraparound (Foundry `105` Deposits + Live Sepolia `39` Deposits):**
   - *Foundry (`DeepInvariant.t.sol` & `Round3Adversarial.t.sol`):* Inserted **105 sequential deposits** (3.5× ring wraparound, roots `0..105`). Confirmed all 76 evicted roots `0..75` return `isKnownRoot == false` and revert `UnknownMerkleRoot`; all 30 retained roots `76..105` return `true` and settle withdrawals; the `106th` deposit evicts **exclusively** root `76` (`0` off-by-one error).
   - *Live Sepolia Verification (`39` Deposits):* Executed 39 live deposits on `StarkPool 0.01 ETH` (`0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a`), confirming the exact single-slot ring-buffer boundary: `prefix = 9` root (`0x0d77a4e56ce62d23354235311ae7171a563860d87874cb6546035d47408b3311`) was evicted (`isKnownRoot == false`), while `prefix = 10` root (`0x04f6a6bc481eb1e871540e264bd42fda02c921944e80b16860bcab13142733b0`) remained valid (`isKnownRoot == true`).
4. **Forced ETH & Balance-Accounting Isolation (`Round3Adversarial.t.sol`, `SecurityStress.t.sol`):**
   - Pre-funded deterministic pool address with `7.77 ETH` before deployment, confirmed direct `receive()` ETH transfers revert `DirectEthNotAccepted`, deposited `100 ETH`, and force-sent `13.37 ETH` via `selfdestruct`. Pool accounting never reads `address(this).balance`; withdrawal paid strictly `DENOMINATION` and left the `21.14 ETH` forced surplus un-siphonable.
5. **Leaf-Index Constant-Gas & Constant-Calldata Measurement (`leaf 0` vs `leaf 1` vs `leaf 15`):**
   - Using 3 real `5/7/34/20` proofs sharing a 16-leaf Merkle root (`round3_16leaves.json`): proof length = **`120,756 B`** (`0 B` spread), ABI calldata = **`120,996 B`** (`0 B` spread), `StarkPool` overhead (`withdraw - verifyProof`) = **`123,408` gas exact (`0 gas` spread)** across `0b0000`, `0b0001`, and `0b1111`; total cold `verifyProof` spread was `5,181 gas` (`0.087%`, attributable purely to random Fiat-Shamir `cosetIdx` Hamming weight).
6. **ABI Offset, Trailing-Bytes Malleability, Front-Running & Malicious Recipients (`Round3Adversarial.t.sol`):**
   - Single-bit flips on `recipient`, `relayer`, `fee`, `root`, `nullifierHash` all revert; `+1 B`/`+32 B`/`-1 B` proof mutations revert `InvalidProofLength`; raw ABI offset out-of-bounds, overlapping offset (`0x20`), and corrupted dynamic length (`120,757`) revert cleanly; trailing bytes appended after ABI calldata cannot alter any bound parameter and permanently lock `nullifierHash`.
   - Zero recipient (`ZeroRecipient`), zero relayer with `fee > 0` (`ZeroRelayerWithNonZeroFee`), reverting and gas-griefing recipients (`RecipientTransferFailed`, zero `extract_returndata` in compiled IR), and cross-function reentrancy (`withdraw -> withdraw`, `withdraw -> deposit`) hitting `ReentrancyDetected` (`_reentrancyLock == 2`) all verified.
7. **Live Ethereum Sepolia Red-Team Reverts & Multi-Engine Settlements (`SEPOLIA_LIVE_VERIFICATION.md`):**
   - **6 / 6 attack classes (7 live on-chain revert txs from `Attacker`, blocks `12285815`–`12285830`, all `status = 0x0`):** non-canonical commitment (`NonCanonicalCommitment`), front-run recipient swap (`AirConstraintMismatch`), fee `+1 wei` tamper (`AirConstraintMismatch`), relayer swap (`AirConstraintMismatch`), single-bit proof flip (`InvalidPowWitness`), forged root (`UnknownMerkleRoot`), and live double-spend replay (`NullifierAlreadySpent`).
   - **8 / 8 live withdrawals settled** across `0.01 / 0.1 / 1 ETH` pools using both native `prover-zk` and browser `prover-wasm` (`block 12285831`), direct & relayed — including a live withdrawal through `https://relay-sepolia.zerocurve.org` (`0.01 ETH` `leaf 9` -> brand-new `0 ETH` recipient `0x05b844e29574BbC58b0eFB869dA47E5FdCFF938b`, tx `0xd0d4acc17aaa9d4bcecc618149849b4f416d4a4a115bd07b3c0613081ad52bdd`, `status = 0x1`, `gasUsed = 8,082,540`, `isSpent == true`).

---

### 3.3 Relayer & Economic DoS Attacks Executed & Defeated

1. **Contract-Recipient Conditional-Revert Drain (`R2-01`, `OPUS-01`):**
   - *Attack:* Deploy recipient contract passing `eth_call` at block $N$ and burning gas + reverting at block $N+1$, draining relayer ETH while keeping the attacker's note unspent.
   - *Partially Mitigated (`OPUS-01` note):* `relayer/` rejects any pre-existing contract or EIP-7702 delegated EOA where `eth_getCode(recipient) != '0x'` (`ALLOW_CONTRACT_RECIPIENTS=false` default) with HTTP `400` *before* `simulateWithdraw`, verified in unit tests and live Anvil E2E (`e2e.anvil.test.ts`), and quarantines reverted nullifiers for `1h`. However, as demonstrated in `OPUS-01`, a CREATE2 deployment or EIP-7702 delegation ordered ahead of the relayer transaction in the same block can still cause `RecipientTransferFailed` after STARK verification (`~7.8M` gas burned). Root fix requires v0.2 pull-payment (`pendingWithdrawals[recipient]`) in `StarkPool.sol`, plus interim pre-broadcast code re-check, per-recipient quarantine, and revert-protected private builder submission on Mainnet.
2. **EIP-7702 Delegated EOA Rejection (`R2-01`):**
   - *Attack:* Point `recipient` to an EIP-7702 delegated EOA (`0xef0100<delegate>` bytecode) to bypass naive EOA assumptions and execute conditional revert code.
   - *Defeated:* `eth_getCode` returns the `23`-byte `0xef0100...` delegation designator (`!= '0x'`), rejected immediately with HTTP `400` and `0` gas spent (`relayer/test/unit.test.ts`).
3. **Near-Expiry 30-Root Eviction Drain (`R2-01` / `B-06`):**
   - *Attack:* Submit a proof bound to the oldest retained slot of `roots[30]` while racing a refundable deposit to evict it and burn relayer calldata floor gas (`4.84M–7.76M`).
   - *Defeated:* Relayer checks `isKnownRoot` AND ring-buffer age, rejecting proofs in the oldest `MIN_ROOT_FRESHNESS_MARGIN = 5` slots both pre-simulation and again inside `nonceQueue.runExclusive` (`unit.test.ts`).
4. **8× Concurrent Duplicate-Nullifier Flood (`Round 3`):**
   - *Attack:* Fire 8 parallel `POST /relay` requests for the exact same valid note simultaneously to induce double broadcast and `NullifierAlreadySpent` revert gas burn.
   - *Defeated:* `EphemeralNullifierGuard.tryAcquire()` + `NonceQueue` FIFO serialization guarantee **strictly 1 broadcast and 7 HTTP `400` rejections** (`unit.test.ts`).
5. **Ambiguous Broadcast Timeout (`R3-01`):**
   - *Attack / Failure Mode:* `eth_sendRawTransaction` times out after the upstream node accepted the tx; client retries immediately and broadcasts a duplicate at `nonce + 1`.
   - *Defeated:* Relayer reconciles `getPendingNonce()` after broadcast error; if `postPending > nonce`, it commits `nonce` and holds `in_flight`; if RPC state is ambiguous, it quarantines the nullifier (`unit.test.ts`).
6. **`100 ETH` Pool Economics Under Extreme Gas Spikes (`10–1,000 gwei`):**
   - *Verified:* At `10–1,000 gwei` (`serviceFee = 0.5 ETH`, `gasBudget = 1.15x`), `100 ETH` remains cleanly relayable (`relayable: true` up to `~9,590 gwei`), while `0.01`/`0.1 ETH` accurately expose `relayable: false` when L1 gas pushes `minFeeWei > DENOMINATION` (`unit.test.ts`).
7. **Live Sepolia `2 wei` Priority-Fee Mempool Stall (`R3-08`):**
   - *Discovery:* On live Sepolia, upstream `estimateFeesPerGas()` returned `maxPriorityFeePerGas = 2 wei`, causing `~121 KiB` / `~9.4M gas` withdrawal transactions to sit unmined in public mempools.
   - *Defeated:* `applyPriorityFeeFloor()` enforces `MIN_PRIORITY_FEE_WEI = 100_000_000n` (`0.1 gwei` default) and `maxFeePerGas >= 2 * maxPriorityFeePerGas` across EIP-1559 and legacy paths (`unit.test.ts`).

---

### 3.4 Browser Client & Tornado Cash Classic Privacy-Parity Matrix

| Privacy Dimension | Tornado Cash Classic (Baseline) | ZeroCurve v0.1 (`5/7/34/20`, Current State) | Parity Verdict |
| :--- | :--- | :--- | :---: |
| **Cryptographic Unlinkability & PQ Soundness (`ethresear.ch/t/26329`)** | Groth16/BN254 (perfect ZK, broken PQ soundness + Dec 2026 BN254 advisory + trusted setup) & BabyJubjub PedersenHash (cofactor-8 subgroup) | Curve-free KoalaBear/Ext4 STARK with **3-layer perfect ZK** (`288` trace rows + `5` overlapping quotient chunks + degree-`<1024` FRI mask $M$), zero trusted setup, zero curves/cofactors, unbiased `[0, p)` CSPRNG (`495.82b` note entropy), cross-chain domain-separated nullifier hash | **EXCEEDS** |
| **Wallet-Less Relayer Withdrawal (`app.zerocurve.org`)** | Relayer UI without MetaMask connection | Default **Relayer HTTP** mode & **Raw Calldata/JSON Export** mode generate WASM proofs & relay with **zero wallet connection**; zero passive `eth_accounts` auto-connect (`PRIV-WEB-03`) | **PARITY** |
| **Zero `eth_getTransactionReceipt` & Zero Post-Relay RPC Timing Burst (`R2-02`, `OPUS-03`, `PRIV-WEB-01/04`)** | Classic UIs polled relayer `/v1/jobs/:id` (or queried user RPC for `isSpent`/receipts) | **`0`** `nullifierHashes`/`isSpent`/`commitments` calls; **`0`** topic-filtered `eth_getLogs`; **`0`** `eth_getTransactionReceipt` / `eth_getTransactionByHash` AND **`0`** post-relay `refreshAll()` RPC burst in Relayer mode (polls ONLY relayer `GET /job/:txHash` with graceful 404 fallback + manual `Verify on-chain`); **`0`** `eth_getBalance` on Withdraw tab | **EXCEEDS** |
| **Fee-Timestamp Quantization (`R3-02`, `OPUS-08`)** | Exact dynamic wei fee quotes fingerprinted relayer & 12s block baseFee timestamp | `"Fetch Quote"` quantizes onto coarse discrete ETH grid (`0.0005` / `0.001` / `0.005 ETH`) with **zero** unquantized exact-wei fallback (`OPUS-08`), alongside discrete `0.25% / 0.50% / 1.00%` buttons | **EXCEEDS** |
| **Bulk-Log Recipient + `txHash` & Cross-Source Root Check (`R3-03`, `OPUS-05`)** | Relied on single RPC view | `usePoolState` retains `withdrawalByNullifier` (`{ to, txHash }`) for manual verification (`R3-03`); `WithdrawTab` cross-checks optional relayer `/status` `latestRoot` against RPC `lastRoot` and warns on mismatch (`OPUS-05`) | **EXCEEDS** |
| **Origin Isolation & Validated Config Overrides (`OPUS-04`)** | Static IPFS frontend (path gateways shared origin) | `zerocurve.deployments.v4` strictly re-validates every field on load; blocks silent pool/verifier overrides on public networks without explicit opt-in; renders persistent top warning banners for custom contracts, custom RPC, and path-style `/ipfs/` gateways | **EXCEEDS** |
| **Pre-Prove Merkle Root Integrity Gate (`B-03`)** | Vulnerable to stale/truncated RPC logs wasting proofs | `usePoolState` enforces contiguous `leafIndex === i` & canonical commitments; `prover.worker.ts` hard-aborts proving on local-vs-chain root mismatch | **EXCEEDS** |
| **Constant Proof Size & Witness-Independent Gas** | Fixed `256 B` Groth16 proof | Strictly constant **`120,756 B` proof / `120,996 B` calldata**; `0 gas` exact `StarkPool` overhead spread across `leaf 0/1/15` (`0.06–0.087%` random FRI `cosetIdx` jitter) | **PARITY** |
| **On-Chain Event & Storage Footprint** | `Deposit`, `Withdrawal`, 30-root history, zero depositor mapping (had DAO governance) | Exact 1:1 `Deposit` & `Withdrawal` events and storage; drops unused `_refund`; zero admin/owner/upgrade/DAO governance from genesis | **EXCEEDS** |
| **Zero-JS Static Sites & CSP (`B-09`, `R3-05`)** | IPFS frontend; static docs varied | `site/dist/` & `docs-site/dist/`: **`0` `<script>` tags** (Tor Browser Safest Mode), `0` inline styles, zero CDNs/fonts/analytics; strict CSP meta in `web/index.html`, `site/build.py`, and `docs-site/build.py` (`R3-05` FIXED) | **EXCEEDS** |
| **Zero-IP-Logging Caddy/Relayer & Tor `.onion`** | Relayer logging depended on operator | `relayer/src/logger.ts` enforces 12-key scalar allowlist & `>40`-hex redaction (0 IPs, 0 recipients, 0 nullifiers, 0 proofs); rotated 32-byte HMAC rate-limit keys; Caddy zero-access-log config; explicit `http://*.onion` transport support in `web/` + `RATE_LIMIT_PER_CLIENT_MAX=0` Tor mode | **EXCEEDS** |
| **Backup Hygiene & PGP Warrant Canary (`B-11`)** | Plaintext notes; no canary | AES-256-GCM + PBKDF2-SHA256 (`600k` iters, bounded `100k–2M`) encrypted `.enc.json` with metadata-free filename & focus-aware 60s clipboard clear; Ethereum-block-anchored PGP warrant canary (`zerocurve.org/canary.txt`, fingerprint `66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`; out-of-band fingerprint anchoring tracked in `B-11`) | **EXCEEDS** |

---

## 4. High-ROI Focus Guide for External Human Auditors ("Where to Attack First")

The areas below represent the **highest-impact, hardest remaining attack surfaces** where independent human cryptography and EVM auditors will add the most value before Mainnet. Do not spend day one checking reentrancy or basic calldata lengths — attack these five surfaces first.

### Priority 1 — Yul Inline Assembly & `solc 0.8.28 --via-ir` Safety (`contracts/src/verifier/*`, `Poseidon2KoalaBear16.sol`)

There are **37** `assembly ("memory-safe")` blocks in `contracts/src/` (`StarkVerifier.sol`: 6, `KoalaBearExt6.sol`: 5, `KoalaBear.sol`: 1, `KeccakTranscript.sol`: 12, `KeccakMerkleVerifier.sol`: 3, `Poseidon2KoalaBear16.sol`: 8, `StarkPool.sol`: 2):
- **`StarkVerifier.sol` (6 blocks, especially `_computeDeepFromCalldata`, `_hashCalldataLimbsLeaf`, `_verifyMerklePathCalldata`):**
  - Verify every `calldataload` offset calculation against `EXPECTED_PROOF_LEN` (`124,124 B` for `5/7/33/20`) for every valid constructor configuration (`LOG_BLOWUP`, `FRI_NUM_ROUNDS`, `FRI_NUM_QUERIES`).
  - Audit temporary scratch memory writes past `mload(0x40)` (without advancing the free-memory pointer) under `solc 0.8.28 --via-ir` optimizer passes: confirm the compiler never relies on unzeroed bytes past `mload(0x40)` across calls or inlined helpers.
  - Check accumulator overflow bounds in `_computeDeepFromCalldata` (`27` trace + `6` quotient/mask columns) and ensure no dirty upper-64 bits can leak into packed 192-bit `Ext6` words.
- **`KoalaBearExt6.sol` (5 SIMD blocks) & `KoalaBear.sol` (1 `pow` block):**
  - Verify `X^6 = X^3 - 1, X^9 = -1` reduction sign/offset constants (`M2_7`, `M2_5`, `M2_3`), Frobenius `frob`/`frob3` lane signs (`twoM`), norm dot-product `_normDot`, and confirm *no* reachable call path from `StarkVerifier.verifyProof` or `Poseidon2Air.evaluateConstraintsAtOod` can feed a non-canonical lane (`>= 0x7f000001` or non-zero top 64 bits) into SIMD `add`, `sub`, `mulBase`, `frob`, or `frob3` (`S-07`).
- **`Poseidon2KoalaBear16.sol` (8 blocks), `StarkPool.sol` (2 blocks) & `KeccakTranscript.sol` (12 blocks):**
  - Re-verify unreduced intermediate bounds across the external MDS light layer, $x^3$ S-box (`< (36p)^3 < 2^{111}`), internal `V[i]*s[i] + fullSum`, and Davies-Meyer feed-forward addition (`< 3p`).
  - Audit `StarkPool._tryTransferEthBounded` (`100_000` gas cap) and `claimPendingWithdrawal()` pull-payment state transitions (`OPUS-01`) alongside `0` `extract_returndata` in compiled IR.
  - Audit `KeccakTranscript.observeExt6` (24 LE bytes), `_ensureCapacity` (`mcopy` overlap semantics on Cancun+), and `_flush` squeeze alignment.

### Priority 2 — Formal AIR Soundness, Witness Extraction & $\mathbb{F}_{p^6}$ FRI Proximity Gap (`Poseidon2Air.sol`, `prover-zk/src/air.rs`)

- **27-Column AIR Under-Constraint Hunt (`Poseidon2Air.sol`, 186 constraints over $\mathbb{F}_{p^6}$):**
  - Independently derive the exact zero-locus of the `active` (`col 25`) and `is_merkle` (`col 26`) transition/boundary polynomials on $H$ (including wrap-around `1023 -> 0` and block transitions `29/30/31/32`, `61/62/63/64`, `95/96`, `734/735/736`) to verify no alternative non-intended selector assignment satisfies all constraints.
  - Verify the 2-permutation `IV_COMMIT` sponge capacity handoff at rows `61 -> 62 -> 63 -> 64` and confirm `L_734` checks the **post-feed-forward** root.
- **Formal Review of v0.2 $\mathbb{F}_{p^6}$ Soundness (`101.87b` Proven BCIKS20) & Pole-Free `(1 + lambdaDeg * X) * D(X)`:**
  - Independently verify the v0.2 BCIKS20 parameterized-curve union bound over $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$ (`101.87 bits` classical proven BCIKS20 at $m=43$, `~51 bits` proven PQ soundness under conservative QROM Fiat-Shamir analysis [Chiesa–Manohar–Spooner TCC 2019; `92.23 bits` reflects PoW-halving only], `173.55 bits` conjectured capacity) and confirm `(1 + lambdaDeg * X) * D(X)` eliminates `R2-03`'s Laurent pole with negligible $\lambda_{\text{deg}}$ soundness loss.
- **Poseidon2-KoalaBear16 Cryptanalysis Margin (`R_F = 8, R_P = 20`):**
  - Given `ePrint 2026/150` (10/28 rounds broken on KoalaBear 32-bit bounty), `ePrint 2025/954`, and `ePrint 2025/950`, advise whether an immutable Ethereum Mainnet pool should retain Plonky3's `R_F = 8, R_P = 20` or increase $R_P \to 22\text{–}26$ (note: up to `R_P = 22` fits within the existing 32-row block schedule with zero trace-length increase).

### Priority 3 — Formal 3-Layer Zero-Knowledge Simulator Proof (`prover-zk/src/{air,prover,lib}.rs`)

- Review the automated exact $\mathbb{F}_{p^6}$ Gaussian-elimination Layer-3 joint rank proof (`test_zk_3layer_surjectivity_and_opus11_joint_layer3_rank`, closing `OPUS-11`: `rank(A_M) == 197/197` and `rank([A_M | A_K]) == 197`) and formalize the end-to-end ROM simulator proof for `(traceRoot, quotientRoot, OOD evals, friRoots[1..6], finalPoly, powWitness, 33 query openings)` under `(1 + lambdaDeg * X) * D(X)`.
- Audit CSPRNG error-handling and blinding-reuse impossibility in `prover-wasm/src/lib.rs` across Chromium, Firefox, and Safari Web Workers.

### Priority 4 — Cross-Layer Rust <-> Solidity <-> WASM <-> TypeScript Edge Cases

- **Extreme Public Input Encoding:** Audit edge values of `fee` (`0`, `DENOMINATION`, `u128::MAX` vs Solidity `uint256`), `chainId` (`0`, `1`, `11155111`, `u64::MAX` vs JS `Number.MAX_SAFE_INTEGER` vs Solidity `uint256`), and zero-limb commitments/roots across `prover-zk`, `prover-wasm`, `web/src/crypto/`, `relayer/src/{abi,localVerifier}.ts`, and `StarkVerifier.sol`.
- **Hostile RPC & Malicious Relayer Client State Machines (`web/src/`):** Attack `usePoolState.ts` chunked log pagination (head-lag `-32602`, chain reorgs mid-sync, partial chunk failures), `WithdrawTab.tsx` bulk-log verification (`R3-03`), and `PendingWithdrawalBanner.tsx` pull-payment claim UX (`OPUS-01`).

### Priority 5 — Remaining Pre-Mainnet Hard-Gate Checklist (Post-v0.2)

ZeroCurve v0.2 closes Gates 2, 3 (contract), and 4 (local proof pre-check) from the v0.1 handoff (`OPUS-01`, `OPUS-06`/`C-02`, `OPUS-07`, `OPUS-11`, `R2-03`, `R2-04`, `R3-04`/`G4-01`, `R3-06`/`B-06`, dead `WhirVerifier.sol` removal). Before removing `alphaLocked: true` on Ethereum Mainnet, every remaining gate below must close:

| Gate | Status / Requirement | Related IDs |
| :--- | :--- | :--- |
| **1. External Human Audits & Bug Bounty** | **OPEN (MANDATORY):** Minimum two independent external human audits (ZK cryptography + Solidity/Yul + relayer/client) with all Critical/High/Medium findings closed + funded public bug bounty. | Pre-Mainnet Blocker 1 |
| **2. v0.2 Extension Field & Verifier Hardening** | **CLOSED IN v0.2:** $\mathbb{F}_{p^6}$ `5/7/33/20` (`101.87b` classical proven BCIKS20 / `~51b` QROM PQ / `173.55b` conj., `124,124 B` `< 128 KiB`), `(1 + lambdaDeg * X) * D(X)`, 8-constant config transcript binding, Johnson query+PoW `>= 100 bits` constructor floor (`q * logBlowup + 2 * pow >= 200`, excluding slack & commit phase), dead `WhirVerifier.sol` removed. *(External cryptographer review of Poseidon2 $R_P = 20$ vs `22–26` remains under Gate 1.)* | `C-02`, `OPUS-06`, `OPUS-07`, `OPUSV2-03`, `OPUSV2-06`, `R2-03`, `R2-04` |
| **3. Pull Payment, 100-Root Buffer & Revert-Protected Builder** | **CONTRACT CLOSED IN v0.2 / BUILDER OPEN:** `OPUS-01` gas-bounded (`100k` gas) pull-payment (`pendingWithdrawals` + `claimPendingWithdrawal()`) and `ROOT_HISTORY_SIZE = 100` (`R3-06`/`B-06`) landed. *(Fund-safety trade-off `OPUSV2-01`/`02`: ETH-rejecting contracts unable to call `claimPendingWithdrawal()` permanently lock funds via self-relay/contract-allowing relayers and credited recipients need gas; default relayer keeps `ALLOW_CONTRACT_RECIPIENTS=false` and web self-relay warns/guards.)* **Still required for Mainnet:** code-enforced revert-protected private block-builder submission (`OPUS2-03` EIP-7623 `~4.97M` early-revert calldata floor) + target-hardfork deploy-gas dry-run (EIP-7825). | `OPUS-01` (closed), `R3-06` (closed), `OPUSV2-01`/`02` (documented), `OPUS2-03` (open), `B-06` (deploy dry-run open) |
| **4. Relayer Local WASM Pre-Check & DoS Hardening** | **WASM PRE-CHECK CLOSED IN v0.2 / MAINNET OPS OPEN:** Local `< 2 ms` Node WASM `verify_proof_bytes` pre-check before `eth_call` and global relay bucket (`relayer/src/localVerifier.ts`) landed (`R3-04`/`G4-01`). **Still required for Mainnet:** in-flight pending tx gas budget deduction (`R3-07c`), sticky/self-hosted RPC (`OPUS-09`), revert-protected builder submission (`OPUS2-03`), and decentralized multi-operator relayers. | `R3-04` / `G4-01` (closed), `R3-07c`, `OPUS2-03` |
| **5. Layer-3 ZK Joint Proof & Reproducible Release OpSec** | **ZK PROOF CLOSED IN v0.2 / RELEASE OPSEC OPEN:** Automated Layer-3 joint ZK rank proof (`197/197` + `Im(A_K) <= Im(A_M)`, `OPUS-11`) and doc sync (`B-05`) landed. **Still required for Mainnet:** pin `rust-toolchain.toml` + `--remap-path-prefix` + Nix/Docker reproducible bytecode/WASM manifests, offline GPG revocation cert + out-of-band canary fingerprint anchoring, DNSSEC/CAA/HSTS preload, and origin-isolated IPFS distribution (`B-11`, `OPUS-04`). | `OPUS-11` (closed), `B-05` (closed), `B-11` (open) |

---

## 5. 100% Reproducible Verification Playbook

An independent auditor can reproduce every build, contract size, IR check, all automated tests across all 5 layers (observed v0.2 counts: **`93`** Foundry tests across 12 suites + **`5`** `prover-zk` lib tests [plus `5` adversarial + `5` deep fuzz = `15` `prover-zk`, plus `5` `prover-wasm`] + **`37+`** Relayer unit & **`5`** live Anvil E2E tests + **`26`** Playwright Chromium E2E tests, plus `1` ignored Anvil bridge helper), differential E2E Anvil soak, and live Ethereum Sepolia contract/Sourcify/relayer state from a clean clone.

### 5.1 Clean Clone & Prerequisites

Required toolchains: `git`, `rustc`/`cargo` (tested `1.100.1`), `wasm-pack`, Foundry (`forge`/`cast`/`anvil`, tested `1.10.1`, `solc 0.8.28`), `node >= 22` & `npm`, `curl`, `jq`.

```sh
git clone https://github.com/zerocurve-eth/zerocurve-eth.git
cd zerocurve-eth
git submodule update --init --recursive
```

### 5.2 Layer 1 — Native Rust Prover, 3-Layer ZK Rank Proof & 4,603-Mutation Deep Fuzz (`15/15` Pass)

```sh
cd prover-zk

# Full release suite: unit tests (5/5: KATs, transcript parity, tamper rejection,
# exact F_p-rank 3-layer ZK surjectivity, <128 KiB RLP cap) + adversarial (5/5) + deep fuzz (5/5)
cargo test --release -- --nocapture

# Standalone targeted checks:
cargo test --release --lib test_zk_3layer_surjectivity_and_opus11_joint_layer3_rank -- --nocapture
cargo test --release --lib test_v0_2_default_withdrawal_rlp_tx_strictly_under_ethereum_p2p_128kib_cap -- --nocapture
cargo test --release --test deep_fuzz -- --nocapture

cd ..
```

### 5.3 Layer 2 — Browser WASM Prover Parity & Rebuild (`5/5` Pass)

```sh
cd prover-wasm
cargo test -- --nocapture
wasm-pack build --target web --release -- --locked
cd ..
```

### 5.4 Layer 3 — Solidity Bytecode Sizes, IR Returndata Check & Full Foundry Suite (`93/93` Pass)

```sh
cd contracts

# 1. Verify EIP-170 runtime sizes (v0.2 StarkVerifier: 21,802 B; StarkPool: 12,275 B)
forge build --sizes --skip test --skip script

# 2. Verify S-04 returndata-bomb elimination (MUST print 0)
forge inspect StarkPool irOptimized | grep -c extract_returndata || true

# 3. Verify zero elliptic-curve precompiles (0x06/0x07/0x08) or admin/upgrade patterns
grep -rnE "ecAdd|ecMul|ecPairing|delegatecall|selfdestruct|onlyOwner" src/ || true

# 4. Run all 12 Foundry suites (93/93 tests, including Round3Adversarial.t.sol & DeepInvariant.t.sol)
forge test -vv

# 5. Deep stateless fuzzing (30,000 runs) + stateful invariant fuzzing (500 x 25 = 12,500 calls)
forge test --match-path test/audit/DeepInvariant.t.sol --fuzz-runs 5000 -vv

# 6. Security stress fuzzing (14,000 runs across S-01..S-06 regressions & pool boundaries)
forge test --match-path test/audit/SecurityStress.t.sol --fuzz-runs 2000 -vv

# 7. Round 3 adversarial suite (100 ETH pool, 105-leaf ring buffer, forced ETH, leaf 0/1/15 gas, ABI malleability)
forge test --match-path test/Round3Adversarial.t.sol -vv

cd ..
```

### 5.5 Layer 4 — Zero-Log Relayer Unit & Live Anvil E2E Suite (`37+` Unit + `5` Anvil E2E)

```sh
cd relayer
npm ci
npm run typecheck
npm run build
# Runs 37+ unit tests (incl. R2-01..08, B-01/02/07/08, R3-01, R3-04 local WASM pre-check, R3-08 2-wei floor, 100 ETH to 1000 gwei, 8x flood)
# plus 5 live Anvil E2E tests against real v0.2 5/7/33/20 proofs (incl. OPUS-01 pull-payment)
npm test
cd ..
```

### 5.6 Layer 5 — Web Client Build & Real Chromium Playwright Privacy/UI Audit (`26/26` Pass)

```sh
cd web
npm ci
npm run typecheck
npm run build
# Full headless Chromium E2E against live local Anvil + live relayer + real browser WASM worker
# Asserts 0 console/page errors, 0 forbidden RPCs, 0 receipt RPCs in relayer mode, quantized fee, mobile 0px overflow
node tests/e2e-ui-audit.mjs
cd ..
```

### 5.7 Live Anvil Prague Multi-User CLI E2E Soak

```sh
# Deploys Deploy.s.sol (5/7/34/20), runs 8 deposits with CLI root parity,
# 4 multi-leaf CLI withdrawals (leaves 0, 1, 5, 7), and 8 live attack revert checks
bash scripts/alpha-e2e-anvil.sh
```

### 5.8 Independent Live Ethereum Sepolia, Sourcify & Relayer Verification

```sh
export SEPOLIA_RPC="https://ethereum-sepolia-rpc.publicnode.com"

# 1. Verify immutable v0.2 StarkVerifier parameters on-chain (expect: 10, 5, 7, 33, 20, 124124, 20)
VERIFIER="0x4fb874ad87106da26A9504bE0fF2408744357623"
for fn in "LOG_TRACE_LEN()(uint256)" "LOG_BLOWUP()(uint256)" "FRI_NUM_ROUNDS()(uint256)" \
          "FRI_NUM_QUERIES()(uint256)" "FRI_POW_BITS()(uint256)" "EXPECTED_PROOF_LEN()(uint256)" \
          "MERKLE_TREE_LEVELS()(uint32)"; do
  printf "%-30s => %s\n" "$fn" "$(cast call --rpc-url "$SEPOLIA_RPC" "$VERIFIER" "$fn")"
done

# 2. Verify all 5 canonical v0.2 Sepolia pools bind the exact shared VERIFIER & expected DENOMINATION
for entry in \
  "0.01:0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587" \
  "0.1:0x7373FA9630f67d56C45663dA8db31cC9c008A6cb" \
  "1:0x1C11793231E6B2d25F51087c07dBbd1c62b57663" \
  "10:0x73AdC5e46839A91EE8D28d64d3DE91D421e64475" \
  "100:0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918"; do
  label="${entry%%:*}"
  addr="${entry#*:}"
  echo "Pool ${label} ETH ($addr):"
  echo "  VERIFIER     = $(cast call --rpc-url "$SEPOLIA_RPC" "$addr" 'VERIFIER()(address)')"
  echo "  DENOMINATION = $(cast call --rpc-url "$SEPOLIA_RPC" "$addr" 'DENOMINATION()(uint256)')"
  echo "  nextIndex    = $(cast call --rpc-url "$SEPOLIA_RPC" "$addr" 'nextIndex()(uint32)')"
done

# 3. Verify 6/6 v0.2 Sourcify exact_match status (creationMatch + runtimeMatch)
for addr in \
  0x4fb874ad87106da26A9504bE0fF2408744357623 \
  0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587 \
  0x7373FA9630f67d56C45663dA8db31cC9c008A6cb \
  0x1C11793231E6B2d25F51087c07dBbd1c62b57663 \
  0x73AdC5e46839A91EE8D28d64d3DE91D421e64475 \
  0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918; do
  printf "%s => " "$addr"
  curl -s "https://sourcify.dev/server/v2/contract/11155111/${addr}" \
    | jq -r '[.match, .creationMatch, .runtimeMatch] | join(" / ")'
done

# 4. Verify live zero-log Sepolia relayer /status
curl -s https://relay-sepolia.zerocurve.org/status | jq '{
  healthy,
  chainId,
  relayerAddress,
  allowContractRecipients,
  maxL1TxBytes,
  pools: (.pools | map({address, denominationWei, minFeeWei, relayable}))
}'
```
