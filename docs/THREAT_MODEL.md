# Threat Model & Security Checklist (ZeroCurve v0.2)

> **Status: PRE-EXTERNAL-AUDIT RELEASE CANDIDATE (`v0.2`, `Ext6` `5/7/33/20`) — DO NOT USE ON ETHEREUM MAINNET OR WITH REAL FUNDS.**
> This document defines the security model, cryptographic assumptions, verified invariants, and explicit pre-mainnet blockers for ZeroCurve `v0.2` (`zerocurve-eth`).

---

## 1. Motivation: Why BN254 Is Unsafe and Why This Stack Eliminates All Elliptic Curves

On **December 6, 2026**, the Ethereum Foundation issued a formal security warning against relying on the **BN254 (`alt_bn128`)** pairing-friendly elliptic curve for long-term and high-value zero-knowledge applications on Ethereum. Traditional privacy pools (Tornado Cash, Railgun, legacy Groth16/PLONK deployments) inherit three compounding risks from BN254:

1. **Sub-128-bit classical pairing security**: Tower Number Field Sieve (TNFS) and extended NFS attacks against pairing-friendly Barreto-Naehrig curves have steadily degraded BN254's concrete security margin well below the modern 128-bit target, making it increasingly hazardous for immutable, long-lived privacy sets whose historical proofs remain on-chain forever.
2. **Quantum break via Shor's algorithm**: Every elliptic-curve discrete-logarithm and pairing assumption (BN254, BLS12-381, BabyJubjub, Pasta) falls completely to a cryptographically relevant quantum computer (CRQC). For a privacy pool, a broken soundness assumption allows **unbounded counterfeit ETH minting/draining** from the pool (fake withdrawal proofs for unowned notes), and a broken hiding/curve commitment breaks historical anonymity retroactively ("harvest now, deanonymize later"; see also [`ethresear.ch/t/26329`](https://ethresear.ch/t/26329) on ~7× Baby Jubjub Pedersen shrinkage).
3. **Trusted setup ceremonies**: Groth16 and KZG-based SNARKs require structured reference strings (SRS). Toxic-waste compromise lets an attacker forge valid proofs silently without breaking any hardness assumption.

### How ZeroCurve `v0.2` Eliminates Curves & Trusted Setup

ZeroCurve `v0.2` contains **zero elliptic curves, zero pairings, and zero trusted setup**:

- **Zero BN254 / zero BLS12-381**: No calls to `ecAdd` (`0x06`), `ecMul` (`0x07`), `ecPairing` (`0x08`), or any curve arithmetic anywhere in `contracts/src/` or the prover.
- **Pure hash-based STARK / FRI verification**:
  - **Base field**: KoalaBear prime field $\mathbb{F}_p$, $p = 2^{31} - 2^{24} + 1 = \texttt{0x7f000001}$ (2-adicity 24).
  - **Extension field**: Sextic cyclotomic extension $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$ (`KoalaBearExt6.sol`), giving $|\mathbb{F}_{p^6}| \approx 2^{185.93}$ for out-of-domain (OOD), DEEP-ALI, and FRI challenges, packed into a single 192-bit EVM `uint256` with zero-multiplication reduction and zero-multiplication Frobenius endomorphisms.
  - **Merkle state & in-circuit hash**: Plonky3 `Poseidon2KoalaBear16` (width 16, S-box $x^3$, $R_F = 8, R_P = 20$, 8-element = 248-bit digest).
  - **Fiat-Shamir & PCS commitments**: Pure **Keccak-256** (`KeccakTranscript` matching Plonky3's `SerializingChallenger32`, and RFC-6962 `0x00`/`0x01` 32-byte Keccak Merkle commitments for trace, quotient+mask, and FRI oracle commitments).
  - **Proximity & constraint checking**: Randomized pole-free DEEP-ALI constraint evaluation (`Poseidon2Air`, `(1 + lambdaDeg * X) * D(X)`) coupled with radix-2 FRI (`FriWhirCore`, `StarkVerifier`; dead `WhirVerifier.sol` research code removed in `v0.2`).

---

## 2. Cryptographic Assumptions

Security of ZeroCurve `v0.2` rests on four explicit assumptions. If any of these fails, soundness or zero-knowledge fails.

| Component | Assumption | Notes & Caveats |
| --- | --- | --- |
| **Keccak-256** (Fiat-Shamir transcript + FRI Merkle trees) | Collision resistance, preimage resistance, and Random Oracle Model (ROM) / Quantum Random Oracle Model (QROM) for Fiat-Shamir with domain separator `"STARK_ETH_POOL_KOALABEAR_EXT6_V0_2"` followed by all 8 verifier config constants (`R2-04`) and all 7 public inputs. | 256-bit output retains 128-bit classical collision resistance, `~85-bit` BHT (`~102-bit` CNS) quantum collision resistance, and 128-bit post-quantum preimage resistance under Grover's algorithm. `StarkVerifier` strictly requires `effectiveDigestBytes == 32`. |
| **Poseidon2 over KoalaBear** (width 16, 8-limb digest) | Collision, preimage, and sponge indifferentiability of Plonky3's `default_koalabear_poseidon2_16()` with **Davies-Meyer feed-forward** `(P(L \|\| R) + L + R)[0..8]` for Merkle nodes & nullifier hashes and a **domain-separated 2-permutation sponge** (`IV_COMMIT`) for note commitments (Audit `C-01`, `C-04`). | Arithmetization-oriented hash functions have less cryptanalytic mileage than SHA-3/Keccak. An 8-limb 248-bit KoalaBear digest has generic `~2^124` classical / `~2^83` quantum (BHT, ignoring qRAM) collision and meet-in-the-middle preimage bounds (`OPUS-10`). Every on-chain digest limb is strictly validated canonical (`< 0x7f000001`), and `bytes32(0)` / `ZERO_VALUE` deposits are rejected. |
| **DEEP-ALI + FRI Proximity Soundness ($\mathbb{F}_{p^6}$)** | Proven BCIKS20 Johnson-regime proximity gap for Reed-Solomon codes of rate $\rho = 1/32$ (`logBlowup = 5`) over $\mathbb{F}_{p^6}$, combined with 20-bit PoW grinding, randomized pole-free DEEP degree tightening `(1 + lambdaDeg * X) * D(X)` (`R2-03`), full OOD exclusion (`z ∉ {0} ∪ H ∪ D_0 ∪ g^{-1}D_0`, `C-05`), and `friNumQueries = 33` independent openings. | Active `v0.2` L1-P2P profile (`5/7/33/20`) achieves **`101.87 bits` classical BCIKS20 proven soundness** (`>= 100b` strict proven), **`102.50 bits`** Johnson query+PoW, and **`173.55 bits`** conjectured capacity (closing `OPUS-06`/`C-02`) — with zero elliptic curves (immune to Shor's algorithm). **Post-Quantum QROM Honesty (`OPUSV2-03`):** Under conservative QROM analysis of non-interactive Fiat-Shamir / BCS STARKs (Chiesa–Manohar–Spooner, TCC 2019), generic Grover search over prover transcript/query choices incurs a quadratic loss, yielding **`~51 bits` proven PQ soundness** (roughly half the classical proven bound; `92.23 bits` reflects only halving the 20-bit PoW without QROM query-search loss). Constructor enforces **Johnson query+PoW `>= 100 bits` (`q * logBlowup + 2 * pow >= 200`, excluding slack and commit phase)** (`OPUS-07` / `OPUSV2-06`). |
| **3-Layer Zero-Knowledge (ZK) Blinding** | Perfect statistical zero-knowledge in the ROM via (1) 288 CSPRNG trace blinding rows + 716 randomized unused `path_bit` active rows, (2) 5 overlapping quotient chunks (stride 896, overlap 128) blinded by 4 independent degree-$<128$ $\mathbb{F}_{p^6}$ polynomials `B_0..B_3`, and (3) a dedicated uniform degree-$<1024$ FRI/DEEP masking polynomial `M(X)` (`C-03`). | Verified via automated exact Gaussian-elimination rank proofs (`test_zk_3layer_surjectivity_and_opus11_joint_layer3_rank`): Layer 1 exact $\mathbb{F}_p$ rank `144/144` ($4q+12 = 144 < 288$), Layer 2 exact $\mathbb{F}_{p^6}$ rank `67/67` ($2q+1 = 67 < 128$), and Layer 3 joint $\mathbb{F}_{p^6}$ full valid-subspace rank `197/197` with strict witness-kernel inclusion `Im(A_K) <= Im(A_M)` (`0` bits leaked, closing `OPUS-11`). |

---

## 3. What ZeroCurve `v0.2` Protects Against

### Smart Contract, Verifier & Relayer Guarantees (`StarkPool`, `IncrementalMerkleTree`, `StarkVerifier`, `relayer/`)

- **No trusted custodians or upgrade rugs**: Zero `owner`, `admin`, `guardian`, `pause`, or proxy upgrade paths. `DENOMINATION`, `VERIFIER`, `LEVELS`, and all `StarkVerifier` configuration constants are `immutable`.
- **No double-spending**: `nullifierHashes[nullifierHash]` is checked before verification and written before any external ETH call (Checks-Effects-Interactions).
- **No accidental duplicate-commitment ETH lock**: `commitments[commitment]` rejects duplicate deposits, and `Poseidon2KoalaBear16.isCanonicalDigest(commitment)` rejects non-canonical limbs (`>= 0x7f000001`) that could never be proven inside the KoalaBear circuit.
- **No recipient-revert relayer ETH drain (`OPUS-01`) — with explicit pull-payment fund-safety trade-off (`OPUSV2-01`, `OPUSV2-02`):** `StarkPool.withdraw()` pays `relayer` first, then executes a gas-bounded (`RECIPIENT_TRANSFER_GAS_LIMIT = 100_000`) zero-returndata ETH push to `recipient`. If `recipient` reverts or exhausts `100k` gas (e.g., CREATE2 or EIP-7702 TOCTOU griefing), the withdrawal still settles, consumes the nullifier, and credits `pendingWithdrawals[recipient]` (claimable via `claimPendingWithdrawal()`).
  - **Trade-off (`OPUSV2-01` / `OPUSV2-02`):** Unlike `v0.1` and Tornado Cash Classic (which reverted and left the note unspent), `v0.2` permanently burns the note when crediting `pendingWithdrawals[recipient]`. Contracts that reject ETH (no payable `receive`/`fallback`, token contracts, or pool/verifier addresses) and cannot call `claimPendingWithdrawal()` will **permanently lock funds** if withdrawn to via self-relay or a contract-allowing relayer (`ALLOW_CONTRACT_RECIPIENTS=true`). Furthermore, any credited recipient must send its own `claimPendingWithdrawal()` transaction (requiring ETH for gas and forfeiting relayer gas-free funding privacy). To protect users, the default relayer keeps `ALLOW_CONTRACT_RECIPIENTS=false` and the web client self-relay mode warns/guards against contract recipients.
- **No front-running, parameter substitution, or cross-chain/cross-pool replay (`R2-04`)**: `StarkVerifier` absorbs `DOMAIN_SEPARATOR`, all 8 verifier config immutables, and all 7 public inputs—`root`, `nullifierHash`, `recipient`, `relayer`, `fee`, `chainId`, and `poolAddress`—into `KeccakTranscript` *before* sampling any Fiat-Shamir challenge (`alpha`, `z`, `gamma`, `lambdaDeg`, FRI betas, PoW witness, or query indices). `StarkPool` supplies `block.chainid` and `address(this)` itself.
- **Reentrancy protection**: `deposit`, `withdraw`, and `claimPendingWithdrawal` share an explicit `nonReentrant` lock in addition to CEI ordering and zero-returndata assembly transfers (`0` `extract_returndata` in compiled IR). Direct ETH transfers to `receive()` revert with `DirectEthNotAccepted()`.
- **Concurrent-deposit liveness (`R3-06` / `B-06`)**: `IncrementalMerkleTree` retains a **100-root** sliding ring buffer (`ROOT_HISTORY_SIZE = 100`) and explicitly rejects `bytes32(0)` in `isKnownRoot`.
- **Relayer invalid-proof DoS protection (`R3-04` / `G4-01`)**: `relayer/` runs a local `< 2 ms` Node WASM `verify_proof_bytes` check before upstream `eth_call` (`simulateWithdraw`) and before charging the global relay rate-limit bucket, neutralizing unauthenticated invalid-proof compute/quota exhaustion.
- **EIP-170 & DevP2P L1 compliance**: Constant `v0.2` proof size is **`124,124 B`** (`124,356 B` ABI calldata, **`~124,524 B`** signed EIP-1559 RLP tx — `+6,548 B` strictly below Ethereum's `131,072 B` / 128 KiB DevP2P cap). Measured runtime bytecode sizes are **`12,275 B`** (`StarkPool`, `12,301 B` under EIP-170) and **`21,802 B`** (`StarkVerifier`, `2,774 B` under EIP-170).

### What ZeroCurve `v0.2` Explicitly Does NOT Solve By Itself

- External human audit sign-off (internal and independent dual-model audits are not a substitute for independent external human cryptographers and Solidity auditors).
- EIP-7623 early-revert calldata floor gas (`~4.97M` gas on `124,124 B` proofs if an attacker races `NullifierAlreadySpent` or `UnknownMerkleRoot` on public mempools — requires revert-protected private block-builder submission on Mainnet, `OPUS2-03`).
- Permanent fund lock for non-claiming ETH-rejecting contract recipients under `OPUS-01` pull-payment if a user withdraws via self-relay or a relayer with `ALLOW_CONTRACT_RECIPIENTS=true` (`OPUSV2-01`), or the gas-funding requirement for credited recipients calling `claimPendingWithdrawal()` (`OPUSV2-02`). Default relayers keep `ALLOW_CONTRACT_RECIPIENTS=false` and web self-relay warns/guards against contract recipients.
- Network-layer, timing-layer, and behavioral deanonymization.
- Post-quantum security of Ethereum L1 EOA secp256k1 transaction signatures.
- Proof-of-innocence / voluntary compliance filtering (deferred to separate opt-in `v2.0` Privacy Pools).

---

## 4. Explicit Pre-Mainnet Blockers

Do **not** deploy ZeroCurve to Ethereum Mainnet until every remaining blocker below is closed and verified:

### Blocker 1 — Independent External Human Cryptography & Solidity Verifier Audits
- Minimum **two independent external human audits** covering:
  - The v0.2 $\mathbb{F}_{p^6}$ AIR constraint system (`Poseidon2Air.sol` + `prover-zk/src/air.rs`), `5/7/33/20` (`101.87b` complete proven BCIKS20) soundness budget, `(1 + lambdaDeg * X) * D(X)` pole-free DEEP-ALI, Poseidon2 round margin ($R_F=8, R_P=20$), and automated Layer-3 joint ZK rank proof (`OPUS-11`).
  - Line-by-line review of all `assembly ("memory-safe")` Yul blocks across `StarkVerifier.sol`, `KoalaBearExt6.sol`, `KoalaBear.sol`, `KeccakTranscript.sol`, `Poseidon2KoalaBear16.sol`, `StarkPool.sol` (including `OPUS-01` pull-payment & `100`-root ring buffer), and `--via-ir` compiled IR.

### Blocker 2 — Revert-Protected Private Block-Builder Submission on Mainnet (`OPUS2-03`)
- While `OPUS-01` pull-payment eliminates recipient-revert relayer gas loss, any early revert on a `124,124 B` withdrawal tx (`NullifierAlreadySpent` or `UnknownMerkleRoot`) still incurs the Pectra EIP-7623 calldata floor (`~4.97M` gas).
- Mainnet relayers must enforce revert-protected private block-builder submission (e.g., Flashbots Protect / MEV-Share) alongside local `< 2 ms` WASM proof pre-checks (`R3-04` / `G4-01`) and sticky/self-hosted RPC nodes (`OPUS-09`).

### Blocker 3 — Hermetic Reproducible Builds & Release OpSec (`B-11`)
- Pin `rust-toolchain.toml` + `--remap-path-prefix` + Nix/Docker deterministic build manifests for `contracts/`, `prover-zk`, `prover-wasm/pkg`, and `web/dist/` IPFS bundles.
- Publish out-of-band PGP fingerprint anchoring, offline revocation certificate procedures, DNSSEC/CAA/HSTS preload, origin-isolated IPFS distribution only (`OPUS-04`), and a funded public bug bounty program.

### Blocker 4 — AI-Era Metadata, Timing Heuristics & Relayer Hygiene
Fixed denominations prevent naive value-matching, but modern ML/graph-analytics pipelines routinely deanonymize careless privacy-pool users via side channels:
- **Timing correlation**: Depositing and withdrawing within a short window or across low-activity periods collapses the effective anonymity set.
- **RPC & network leakage**: Querying a centralized RPC provider links IP/timing to sessions. ZeroCurve eliminates single-nullifier and post-relay receipt RPC leaks (`PRIV-WEB-01`, `R2-02`, `OPUS-03`), but users should still connect over Tor or a self-hosted Ethereum node.
- **Gas, funding, and behavioral fingerprints**: Withdrawing to an address that interacts with correlated dApps/CEX deposit addresses or making correlated multi-note actions enables clustering.
- **Relayer risks**: Production usage requires **multi-operator decentralized relayers** (HTTPS + Tor `.onion`) and randomized withdrawal delays.

### Blocker 5 — Ethereum EOA ECDSA Quantum Exposure
- Although `StarkPool` and `StarkVerifier` eliminate all elliptic curves, Ethereum L1 EOAs still rely on **secp256k1 ECDSA** for transaction signing. Once an EOA sends any outgoing transaction, its secp256k1 public key is permanently revealed on-chain and becomes vulnerable to key recovery by a future CRQC.
- Mitigation until Ethereum adopts native post-quantum Account Abstraction: withdraw to **fresh, never-spent addresses** (whose public keys stay hidden behind Keccak-160 address hashes until first spend) and migrate to PQ smart accounts as soon as Ethereum L1 supports them.

---

## 5. Pre-Mainnet Security Checklist

Use this checklist as a hard gate before any Ethereum Mainnet deployment:

### Cryptography & Circuit
- [x] Zero elliptic-curve ops or precompiles (`0x06`, `0x07`, `0x08`) verified across entire contract & prover codebase.
- [x] Extension field upgraded to $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$ (`5/7/33/20`) reaching **`101.87 bits` complete proven BCIKS20 soundness** (`>= 100b` strict proven, `173.55b` conj., `OPUS-06`/`C-02`).
- [x] Randomized pole-free DEEP-ALI `(1 + lambdaDeg * X) * D(X)` (`R2-03`), 8-constant config transcript binding (`R2-04`), and Johnson query+PoW `>= 100 bits` constructor floor (`q * logBlowup + 2 * pow >= 200`, excluding slack and commit phase; `OPUS-07` / `OPUSV2-06`) implemented; dead `WhirVerifier.sol` removed.
- [x] Automated 3-layer ZK surjectivity & Layer-3 joint $\mathbb{F}_{p^6}$ full-rank proof (`197/197` + `Im(A_K) <= Im(A_M)`, `OPUS-11`) verified in `prover-zk`.
- [x] Cross-implementation Known Answer Tests (KATs) verified between Rust (`Plonky3` / `prover-zk`) and Solidity (`Poseidon2KoalaBear16`, `KeccakTranscript`, `StarkVerifier`).
- [ ] Independent external human cryptography audit of `Poseidon2Air`, `5/7/33/20` soundness, Poseidon2 round margin, and 3-layer ZK simulator proof.

### Smart Contracts
- [x] Non-reverting gas-bounded (`100k` gas) pull-payment fallback (`pendingWithdrawals` + `claimPendingWithdrawal()`, `OPUS-01`) and `ROOT_HISTORY_SIZE = 100` (`R3-06`/`B-06`) implemented and tested.
- [x] Constant proof size `124,124 B` (`~124,524 B` RLP tx `< 131,072 B` DevP2P cap) and EIP-170 bytecode limits verified.
- [x] Fuzzing and stateful invariant test suites covering `StarkPool`, `IncrementalMerkleTree`, and `StarkVerifier` malformed-proof rejection passing with 0 violations.
- [ ] Two independent external human audits of Solidity/Yul contracts (`contracts/src/pool/*`, `contracts/src/verifier/*`) with all Critical/High/Medium findings resolved.
- [ ] Target-hardfork Mainnet deployment gas dry-run (including EIP-7825 per-tx cap check) and verified deterministic bytecode on Mainnet Etherscan & Sourcify.

### Client, Relayer & Operational Security
- [x] Local `< 2 ms` Node WASM `verify_proof_bytes` pre-check before `eth_call` and global relay bucket (`R3-04`/`G4-01`) implemented in `relayer/`.
- [x] Local full-tree bulk log sync, zero single-nullifier RPCs, zero post-relay receipt RPCs, quantized fee quotes, and strict `localStorage` isolation (`PRIV-WEB-01..07`, `OPUS-03..05`, `OPUS-08`, `OPUS2-02`).
- [ ] Code-enforced revert-protected private block-builder submission on Mainnet relayers (`OPUS2-03`).
- [ ] Hermetic reproducible builds (`rust-toolchain.toml`, `--remap-path-prefix`, Nix/Docker manifests, `B-11`), decentralized multi-operator relayers, and public bug bounty program live prior to lifting experimental warnings.
