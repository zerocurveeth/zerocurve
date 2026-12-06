# Threat Model & Security Checklist (`stark-eth-pool` v0.1)

> **Status: UNAUDITED PROTOTYPE — DO NOT USE ON ETHEREUM MAINNET OR WITH REAL FUNDS.**
> This document defines the security model, cryptographic assumptions, verified invariants, and explicit pre-mainnet blockers for `stark-eth-pool` v0.1.

---

## 1. Motivation: Why BN254 Is Unsafe and Why This Stack Eliminates All Elliptic Curves

On **December 6, 2026**, the Ethereum Foundation issued a formal security warning against relying on the **BN254 (`alt_bn128`)** pairing-friendly elliptic curve for long-term and high-value zero-knowledge applications on Ethereum. Traditional privacy pools (Tornado Cash, Railgun, legacy Groth16/PLONK deployments) inherit three compounding risks from BN254:

1. **Sub-128-bit classical pairing security**: Tower Number Field Sieve (TNFS) and extended NFS attacks against pairing-friendly Barreto-Naehrig curves have steadily degraded BN254's concrete security margin well below the modern 128-bit target, making it increasingly hazardous for immutable, long-lived privacy sets whose historical proofs remain on-chain forever.
2. **Quantum break via Shor's algorithm**: Every elliptic-curve discrete-logarithm and pairing assumption (BN254, BLS12-381, BabyJubjub, Pasta) falls completely to a cryptographically relevant quantum computer (CRQC). For a privacy pool, a broken soundness assumption allows **unbounded counterfeit ETH minting/draining** from the pool (fake withdrawal proofs for unowned notes), and a broken hiding/curve commitment breaks historical anonymity retroactively ("harvest now, deanonymize later").
3. **Trusted setup ceremonies**: Groth16 and KZG-based SNARKs require structured reference strings (SRS). Toxic-waste compromise lets an attacker forge valid proofs silently without breaking any hardness assumption.

### How `stark-eth-pool` Eliminates Curves & Trusted Setup

`stark-eth-pool` v0.1 contains **zero elliptic curves, zero pairings, and zero trusted setup**:

- **Zero BN254 / zero BLS12-381**: No calls to `ecAdd` (`0x06`), `ecMul` (`0x07`), `ecPairing` (`0x08`), or any curve arithmetic anywhere in `contracts/src/` or the prover.
- **Pure hash-based STARK / FRI / WHIR verification**:
  - **Base field**: KoalaBear prime field $\mathbb{F}_p$, $p = 2^{31} - 2^{24} + 1 = \text{0x7f000001}$ (2-adicity 24).
  - **Extension field**: Quartic binomial extension $\mathbb{F}_{p^4} = \mathbb{F}_p[X]/(X^4 - 3)$, giving $|\mathbb{F}_{p^4}| \approx 2^{124}$ for out-of-domain (OOD) and folding challenges.
  - **Merkle state & in-circuit hash**: Plonky3 `Poseidon2KoalaBear16` (width 16, S-box $x^3$, $R_F = 8, R_P = 20$, 8-element = 248-bit digest).
  - **Fiat-Shamir & PCS commitments**: Pure **Keccak-256** (`KeccakTranscript` matching Plonky3's `SerializingChallenger32`, and `KeccakMerkleVerifier` for trace, quotient, and FRI/WHIR oracle commitments).
  - **Proximity & constraint checking**: DEEP-ALI constraint evaluation (`Poseidon2Air`) coupled with radix-2 FRI (`FriWhirCore`, `StarkVerifier`) and modular WHIR verification primitives (`WhirVerifier`).

---

## 2. Cryptographic Assumptions

Security of `stark-eth-pool` rests on four explicit assumptions. If any of these fails, soundness or zero-knowledge fails.

| Component | Assumption | Notes & Caveats |
| --- | --- | --- |
| **Keccak-256** (Fiat-Shamir transcript + FRI/WHIR Merkle trees) | Collision resistance, preimage resistance, and Random Oracle Model (ROM) for Fiat-Shamir with domain separator `"STARK-ETH-POOL-V0.1-KOALABEAR-KECCAK"`. | 256-bit output retains 128-bit post-quantum preimage resistance under Grover's algorithm. Production deployments **must keep `effectiveDigestBytes = 32`** (do not truncate to 20 bytes in high-value deployments without explicit collision-security analysis). |
| **Poseidon2 over KoalaBear** (width 16, 8-limb digest) | Collision, preimage, and sponge indifferentiability of Plonky3's `default_koalabear_poseidon2_16()` with **Davies-Meyer feed-forward** `(P(L \|\| R) + L + R)[0..8]` for Merkle nodes & nullifier hashes and a **domain-separated 2-permutation sponge** (`IV_COMMIT`) for note commitments (Audit C-01, C-04). | Arithmetization-oriented hash functions have less cryptanalytic mileage than SHA-3/Keccak. An 8-limb KoalaBear digest has ~124-bit classical collision resistance (birthday bound). Every on-chain digest limb is strictly validated to be canonical (`< 0x7f000001`), and `bytes32(0)` / `ZERO_VALUE` deposits are rejected. |
| **DEEP-ALI + FRI / WHIR Proximity Soundness** | Proximity gap and list-decoding / Johnson-bound soundness for Reed-Solomon codes of rate $\rho = 2^{-\text{logBlowup}}$ over $\mathbb{F}_{p^4}$, combined with PoW grinding (`powBits`), degree-tightened DEEP (`X * D(X)`), full OOD exclusion (`z ∉ {0} ∪ H ∪ D_0 ∪ g^{-1}D_0`), and `friNumQueries` independent openings. | Alpha default (`logBlowup = 4`, `q = 40`, `powBits = 20`) achieves **111.57 bits** conjectured union-bound security, **100.00 bits** proven Johnson query+PoW security, and **72.97 bits** strict BCIKS20 parameterized-curve union-bound security (capped by the $\mathbb{F}_{p^4} \approx 2^{124}$ commit-phase ceiling). Lifting strict BCIKS20 security above 100 bits for mainnet requires migrating challenges to $\mathbb{F}_{p^5}$ or $\mathbb{F}_{p^6}$. |
| **3-Layer Zero-Knowledge (ZK) Blinding** | Perfect statistical zero-knowledge in the ROM via (1) 288 CSPRNG trace blinding rows + randomized unused `path_bit` active rows, (2) 5 overlapping quotient chunks (stride 896, overlap 128) blinded by 4 independent degree-$<128$ Ext4 polynomials, and (3) a dedicated uniform degree-$<1024$ FRI/DEEP masking polynomial `M(X)` (Audit C-03). | Verified via exact $\mathbb{F}_p$ Gaussian-elimination surjectivity rank tests (`test_zk_3layer_surjectivity_exact_fp_rank`) across all 3 layers for the Alpha default profile (`q = 40`). |

---

## 3. What v0.1 Protects Against

### Smart Contract & Protocol Guarantees (`StarkPool`, `IncrementalMerkleTree`, `StarkVerifier`)

- **No trusted custodians or upgrade rugs**: Zero `owner`, `admin`, `guardian`, `pause`, or proxy upgrade paths. `DENOMINATION`, `VERIFIER`, `LEVELS`, and all `StarkVerifier` configuration constants are `immutable`.
- **No double-spending**: `nullifierHashes[nullifierHash]` is checked before verification and written before any external ETH call (Checks-Effects-Interactions).
- **No accidental duplicate-commitment ETH lock**: `commitments[commitment]` rejects duplicate deposits, and `Poseidon2KoalaBear16.isCanonicalDigest(commitment)` rejects non-canonical limbs (`>= 0x7f000001`) that could never be proven inside the KoalaBear circuit.
- **No front-running or proof hijacking**: `StarkVerifier._absorbPublicInputs` absorbs all 7 public inputs—`root`, `nullifierHash`, `recipient`, `relayer`, `fee`, `chainId`, and `poolAddress`—into `KeccakTranscript` *before* sampling any Fiat-Shamir challenge (`alpha`, `z`, `gamma`, FRI betas, or query indices). Mutating `recipient`, `relayer`, `fee`, `chainId`, or `poolAddress` invalidates the proof.
- **No cross-chain or cross-pool replay**: `block.chainid` and `address(this)` are supplied by `StarkPool` itself into `IStarkVerifier.PublicInputs`, binding every withdrawal proof to a single chain and pool instance.
- **Reentrancy protection**: Both `deposit` and `withdraw` use an explicit `nonReentrant` lock in addition to CEI ordering. Direct ETH transfers to `receive()` revert with `DirectEthNotAccepted()`.
- **Concurrent-deposit liveness**: `IncrementalMerkleTree` keeps a 30-root sliding ring buffer (`ROOT_HISTORY_SIZE = 30`) and explicitly rejects `bytes32(0)` in `isKnownRoot`.
- **EIP-170 contract-size compliance**: Measured runtime sizes are `11,866 B` (`StarkPool`, returndata-bomb-free assembly payouts) and `18,670 B` (`StarkVerifier`, depth-20 verifier compatibility enforced), well below the `24,576 B` Ethereum L1 limit.

### What v0.1 Explicitly Does NOT Solve By Itself

- Unaudited AIR soundness (completeness and absence of under-constrained transitions in `Poseidon2Air` and the prover circuit).
- Network-layer, timing-layer, and behavioral deanonymization.
- Post-quantum security of Ethereum L1 EOA transaction signatures.
- Proof-of-innocence / compliance filtering (deferred to optional v0.2 Privacy Pools).

---

## 4. Explicit Pre-Mainnet Blockers

Do **not** deploy `stark-eth-pool` to Ethereum mainnet until every blocker below is closed and verified:

### Blocker 1 — External Cryptography & Solidity Verifier Audit
- Full independent audit of the AIR constraint system (`Poseidon2Air.sol` + Rust prover AIR) to verify there are **no under-constrained columns, unconstrained selector transitions, missing Poseidon2 round-constant bindings, or Merkle-path wiring bypasses** that would allow forging a withdrawal proof without knowing a valid preimage in the tree.
- Line-by-line audit of `StarkVerifier`, `FriWhirCore`, `WhirVerifier`, `KeccakTranscript`, `KeccakMerkleVerifier`, `KoalaBear`, `KoalaBearExt4`, `Poseidon2KoalaBear16`, `IncrementalMerkleTree`, and `StarkPool`.
- Formal soundness budget under conservative (ideally proven, not merely conjectured) FRI/WHIR proximity bounds, including exact `logBlowup`, `friNumQueries`, `friPowBits`, and `effectiveDigestBytes = 32`.

### Blocker 2 — Formal Review of Zero-Knowledge Blinding (`prover-zk`)
- Prove mathematically and verify in code that the Rust prover (`prover-zk`) blinds the execution trace, quotient chunks, and FRI/WHIR layers sufficiently for the exact query budget (`friNumQueries`) plus OOD evaluations.
- Confirm that blinded openings reveal zero statistical information about `(secret, nullifier, leafIndex, merklePath)` and that no side-channel or deterministic RNG reuse can leak note secrets.

### Blocker 3 — Client-Side Browser WASM Prover & Reproducible Builds
- Users must never send their note secrets to a remote proving service. A deterministic, open-source **browser WASM / local CLI prover** with reproducible build checksums and local note-backup encryption is required so everyday users can prove withdrawals without trusting a third party.

### Blocker 4 — AI-Era Metadata, Timing Heuristics & Relayer Hygiene
Fixed denominations prevent naive value-matching, but modern ML/graph-analytics pipelines routinely deanonymize careless privacy-pool users via side channels:
- **Timing correlation**: Depositing and withdrawing within a short window or across low-activity periods collapses the effective anonymity set.
- **RPC & network leakage**: Querying a centralized RPC provider for specific deposit events, leaf indices, or `isSpent(nullifierHash)` links your IP/API key to your note.
- **Gas, funding, and behavioral fingerprints**: Withdrawing to an address that immediately interacts with the same dApps/CEX deposit addresses, using unusual gas parameters, or making correlated multi-note deposits/withdrawals enables clustering.
- **Relayer risks**: A centralized relayer can log IPs, censor withdrawals, or correlate submissions. Production usage requires **decentralized relayers** (or Tor/mixnet submission + self-relay from an unrelated funded address) and client-side randomized withdrawal delays + full-tree local sync.

### Blocker 5 — Ethereum EOA ECDSA Quantum Exposure
- Although `StarkPool` and `StarkVerifier` eliminate all elliptic curves, Ethereum L1 Externally Owned Accounts (EOAs) still rely on **secp256k1 ECDSA** for transaction signing.
- Once an EOA sends any outgoing transaction, its secp256k1 public key is permanently revealed on-chain and becomes vulnerable to key recovery by a future CRQC.
- Mitigation until Ethereum adopts native post-quantum smart accounts (PQ AA / PQ signature precompiles): withdraw to **fresh, never-spent addresses** (whose public key stays hidden behind its 160-bit Keccak address hash until first spend) and plan migration to PQ smart accounts as soon as Ethereum L1 supports them.

### Blocker 6 — L1 Gas, Calldata Economics & Proof-Size Benchmarking
- Hash-based STARK proofs are orders of magnitude larger than Groth16 proofs. Under EIP-7623 (increased calldata floor gas) and L1 block gas limits, full depth-20 production parameters (`logTraceLen`, `logBlowup`, `friNumQueries`, `friPowBits`) must be benchmarked end-to-end on Anvil/Sepolia for both `deposit` (20-level Poseidon2 tree update) and `withdraw` (full STARK verification) to verify acceptable L1 gas cost and absence of block-gas-limit DoS.

### Optional v0.2 Roadmap — Privacy Pools Association Sets
- v0.1 deliberately ships only minimal, immutable `deposit` + `withdraw` primitives with zero governance.
- A future **v0.2** may add opt-in **Privacy Pools** (association-set membership proofs, allowing users to prove their withdrawal belongs to a user-selected subset of deposits without revealing which deposit) as a separate immutable deployment or companion verifier—preserving full non-custodial immutability with zero admin keys.

---

## 5. Pre-Mainnet Security Checklist

Use this checklist as a hard gate before any mainnet deployment:

### Cryptography & Circuit
- [ ] Zero elliptic-curve ops or precompiles (`0x06`, `0x07`, `0x08`) verified across entire contract & prover codebase.
- [ ] `Poseidon2Air` constraints formally reviewed against under-constrained witness / selector attacks (full depth-20 Merkle path + commitment + nullifier binding).
- [ ] Soundness parameters (`logTraceLen`, `logBlowup`, `friNumRounds`, `friNumQueries`, `friPowBits`, `effectiveDigestBytes = 32`) reviewed and locked to >= 100-bit (target 128-bit) post-quantum security margin.
- [ ] `prover-zk` zero-knowledge blinding mathematically proven and empirically tested (transcript / opening distribution independence).
- [ ] Cross-implementation Known Answer Tests (KATs) verified between Rust (`Plonky3` / `prover-zk`) and Solidity (`Poseidon2KoalaBear16`, `KeccakTranscript`, `KeccakMerkleVerifier`, `StarkVerifier`).

### Smart Contracts
- [ ] Two independent external audits of Solidity contracts (`contracts/src/pool/*`, `contracts/src/verifier/*`) with all High/Medium findings resolved.
- [ ] Fuzzing and invariant test suites covering `StarkPool`, `IncrementalMerkleTree` (including 30-root wrap-around and tree-full boundary), and `StarkVerifier` malformed-proof rejection.
- [ ] End-to-end L1 gas benchmarks under production security parameters confirmed safely within L1 block gas limits and acceptable user cost.
- [ ] Verified bytecode immutability: zero admin/owner/pause/upgrade functions, deterministic constructor args verified on Etherscan/Sourcify.

### Client, Prover & Operational Security
- [ ] Reproducibly built browser WASM / local CLI prover with audited CSPRNG note generation.
- [ ] Local full-tree sync (no single-leaf RPC queries that leak `leafIndex` or `nullifierHash`).
- [ ] Decentralized relayer integration + Tor/mixnet submission documentation + user guidance on timing delays and fresh recipient addresses.
- [ ] Public bug bounty program live prior to lifting experimental warnings.
