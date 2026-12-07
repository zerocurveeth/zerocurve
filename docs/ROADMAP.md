# ZeroCurve Development & Launch Roadmap

ZeroCurve (`zerocurve-eth`) follows a security-first, phased release path from audit-hardened Sepolia Alpha (`v0.1`) through the strict-proven $\mathbb{F}_{p^6}$ architecture (`v0.2`) to immutable Ethereum L1 Mainnet `v1.0` and beyond. Every phase enforces hard cryptographic, smart-contract, and operational privacy gates before advancing.

---

## Overview

| Phase | Milestone | Status | Primary Exit Gate |
|---|---|---|---|
| **Phase 1** | Alpha Security & Privacy Hardening (`v0.1.0–v0.1.2-alpha`) | **Complete** | All `C-01..C-11`, `S-01..S-09`, `CLI-01`, `PRIV-WEB-01..07`, Round 2/3 & dual-model re-audit fixes verified closed |
| **Phase 2** | Public Sepolia Alpha + "Break the Verifier" Challenge (`v0.1.2-alpha`) | **Live on Sepolia** | `6/6` Sourcify `exact_match` (`5/7/34/20` v0.1 deployment incl. `100 ETH` pool), live zero-log relayer, `6/6` attack reverts |
| **Phase 3** | ZeroCurve `v0.2` Hardening (`Ext6` `5/7/33/20`, `101.87b` Proven BCIKS20) | **Core Complete (Pre-Deploy)** | $\mathbb{F}_{p^6}$ `>= 100b` complete proven BCIKS20 soundness, pull-payment `StarkPool`, 100-root buffer, verifier hardening, relayer `< 2 ms` WASM pre-check, automated Layer-3 joint ZK rank proof |
| **Phase 4** | Pre-Mainnet Tooling, External Human Audits & Bug Bounty (`v1.0-rc`) | **Next** | Revert-protected private builder submission (`OPUS2-03`), reproducible builds, minimum two independent external human audits (ZK Crypto + Solidity) with 0 open Crit/High/Med findings + public bounty |
| **Phase 5** | Immutable Ethereum L1 Mainnet `v1.0` Launch | **Planned** | All `THREAT_MODEL.md` §5 gates green; immutable mainnet pools + decentralized relayers live |
| **Phase 6** | `v2.0` Privacy Pools Association Sets, PQ Wallets & L2s | **Future** | Opt-in curve-free association sets, ERC-4337/PQ AA integration, L2 deployments, LeanIMT & WHIR/STIR compression |

---

## Phase 1 — Alpha Hardening (`v0.1.0–v0.1.2-alpha`) — Complete

**Objective:** Close all critical/high cryptographic, Solidity, CLI, relayer, and client-privacy findings discovered during internal and independent dual-model red-teaming so the Alpha codebase is safe for public Sepolia testing.

### Completed (Verified across `docs/audits/FINAL_REAUDIT_SIGNOFF.md`, `ROUND3_ADVERSARIAL_PRIVACY_AUDIT.md`, `OPUS_INDEPENDENT_AUDIT.md`, `GEMINI4_NEON_REAUDIT.md`, `OPUS_ROUND2_REAUDIT.md`)
- **Hash & Commitment Cryptography (`C-01`, `C-04`):** Replaced raw truncated Poseidon2 permutation with Davies-Meyer feed-forward compression (`P(L || R) + L + R`) for Merkle nodes and nullifiers, 2-permutation sponge (`IV_COMMIT`) for note commitments, and nothing-up-my-sleeve `ZERO_VALUE`.
- **3-Layer Perfect Zero-Knowledge Blinding (`C-03`):** Implemented 288 trace blinding rows + 716 randomized unused `path_bit` rows, 5 overlapping quotient chunks (stride `896`, overlap `128`, 4 uniform masks `B_0..B_3`), and full-degree FRI/DEEP mask `M(X)`.
- **L1 P2P Cap Remediation (`L1-P2P-01`):** Discovered Ethereum's `131,072 B` (128 KiB) DevP2P `txMaxSize` cap on live Sepolia and migrated from `4/8/40/20` (`140,516 B`) to `5/7/34/20` (`120,756 B`), staying strictly below the L1 P2P ceiling.
- **Client Privacy, Relayer & Static Sites (`PRIV-WEB-01..07`, `R2-02`, `R3-01..03`, `R3-05`, `R3-08`, `OPUS-03..05`, `OPUS-08..09`, `OPUS2-01..06`, `G4-02..07`):** Eliminated per-note `nullifierHashes` and post-relay `eth_getTransactionReceipt` / `refreshAll()` RPC leaks; added bulk local `Withdrawal` log sync, quantized fee quotes, relayer `/job/:txHash` polling, strict `localStorage` isolation on public networks, zero-IP-logging HTTP/`.onion` relayer, and zero-JS Tor-Safest static sites with strict CSP.

---

## Phase 2 — Public Sepolia Alpha & "Break the Verifier" (`v0.1.2-alpha`) — Live

**Objective:** Battle-test immutable contracts, browser WASM proving, CLI workflows, and zero-log relaying on a live Ethereum network while inviting adversarial public review.

### Delivered on Live Ethereum Sepolia (`docs/audits/SEPOLIA_LIVE_VERIFICATION.md`)
- **6 / 6 Contracts Verified `exact_match` on Sourcify:** Shared immutable v0.1 `StarkVerifier` (`5/7/34/20`, `0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b`) + five fixed-denomination `StarkPool` contracts (`0.01`, `0.1`, `1`, `10`, `100 ETH`, blocks `12285790`–`12285794` & `12288954`).
- **Live Relayer & End-to-End Verification:** Live zero-log Sepolia relayer (`https://relay-sepolia.zerocurve.org`), settled browser-WASM and CLI relayed withdrawals to brand-new zero-ETH EOAs, 39-leaf on-chain ring-buffer rollover verification, and **6/6** live attack classes blocked (**7** reverted transactions).
- **Zero-JS Sites & Warrant Canary:** Published `zerocurve.org` (`site/`), `docs.zerocurve.org` (`docs-site/`), static IPFS app (`app.zerocurve.org`), and Ethereum-block-anchored Ed25519 clearsigned PGP warrant canary (`site/canary.txt`).

---

## Phase 3 — ZeroCurve `v0.2` Hardening (`Ext6` `5/7/33/20`) — Core Complete

**Objective:** Close every cryptographic, smart-contract, formal-ZK, and relayer-DoS gate identified across Round 2, Round 3, and independent dual-model audits so the codebase reaches `>= 100`-bit strict proven soundness under Ethereum's 128 KiB DevP2P cap.

### Completed in ZeroCurve `v0.2` Codebase
1. **Sextic Cyclotomic Extension Field $\mathbb{F}_{p^6}$ (`OPUS-06` / `C-02`):**
   - Migrated all OOD, quotient, DEEP-ALI, and FRI challenges from $\mathbb{F}_{p^4}$ (`69.47b` BCIKS20 ceiling) to **$\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$** over KoalaBear ($|\mathbb{F}_{p^6}| \approx 2^{185.93}$), packing all six 32-bit limbs into a single 192-bit EVM `uint256` with zero-multiplication reduction and zero-multiplication Frobenius endomorphisms (`KoalaBearExt6.sol`, `prover-zk/src/field.rs`).
   - Active **`5/7/33/20`** L1-P2P profile (`LOG_TRACE_LEN=10`, `LOG_BLOWUP=5` / rate `1/32`, `FRI_NUM_ROUNDS=7`, `FINAL_POLY_LEN=8`, `FRI_NUM_QUERIES=33`, `FRI_POW_BITS=20`, 32-byte Keccak digests) achieves **`101.87 bits` complete proven BCIKS20 total soundness** (`>= 100b` strict proven; `102.50b` proven Johnson query+PoW; `173.55b` conjectured capacity; `~2^124` classical / `~2^83` quantum BHT Poseidon2-KoalaBear16 digest bounds).
   - Constant proof size is **`124,124 B`** (`124,356 B` ABI calldata, **`~124,524 B`** signed EIP-1559 RLP tx — **`+6,548 B` strictly below Ethereum's `131,072 B` / 128 KiB DevP2P cap**).
2. **Non-Reverting Gas-Bounded Pull-Payment Fallback (`OPUS-01`):**
   - `StarkPool.withdraw()` pays `relayer` first, then executes a gas-bounded (`RECIPIENT_TRANSFER_GAS_LIMIT = 100_000`) zero-returndata ETH push to `recipient`. If the recipient reverts or consumes the cap (e.g., CREATE2 / EIP-7702 TOCTOU griefing), the withdrawal still settles, marks `nullifierHashes[nullifierHash] = true`, and credits `pendingWithdrawals[recipient]` (claimable via `claimPendingWithdrawal()`).
3. **100-Root Merkle History Buffer (`R3-06` / `B-06`):**
   - Expanded `IncrementalMerkleTree.ROOT_HISTORY_SIZE` from `30` to **`100`**, providing a `3.33×` wider concurrent-deposit liveness window and materially increasing root-eviction griefing cost.
4. **Verifier & Transcript Hardening (`R2-03`, `R2-04`, `OPUS-07`):**
   - Replaced `X * D(X)` with randomized pole-free DEEP-ALI degree adjustment **`(1 + lambdaDeg * X) * D(X)`** (`lambdaDeg != 0`), eliminating the `c/X` Laurent pole (`R2-03`).
   - Absorbed **all 8 verifier config constants** (`LOG_TRACE_LEN`, `LOG_BLOWUP`, `FRI_NUM_ROUNDS`, `FRI_NUM_QUERIES`, `FRI_POW_BITS`, `EFFECTIVE_DIGEST_BYTES`, `DOMAIN_SHIFT`, `EXT_DEGREE`) into `KeccakTranscript` immediately after `DOMAIN_SEPARATOR = "STARK_ETH_POOL_KOALABEAR_EXT6_V0_2"` and before public inputs (`R2-04`).
   - Enforced the strict **`>= 100`-bit proven Johnson query+PoW constructor floor** `(friNumQueries * logBlowup + 2 * friPowBits) >= 200` (`OPUS-07`) and removed dead `WhirVerifier.sol` research code.
5. **Relayer Local `< 2 ms` Node WASM Proof Pre-Check (`R3-04` / `G4-01`):**
   - Embedded local `< 2 ms` Node WASM `verify_proof_bytes` pre-verification inside `relayer/` *before* upstream `eth_call` (`simulateWithdraw`) and before charging the global relay rate-limit bucket, neutralizing unauthenticated invalid-proof compute/quota exhaustion.
6. **Automated Layer-3 Joint ZK Full-Rank Proof (`OPUS-11`):**
   - Added automated exact $\mathbb{F}_{p^6}$ Gaussian-elimination verification (`test_zk_3layer_surjectivity_and_opus11_joint_layer3_rank` in `prover-zk/src/lib.rs`) proving joint full valid-subspace rank (`197/197`) across `M(z)`, `M(±x_i)`, all FRI rounds `r=1..6`, and `finalPoly`, plus strict witness-kernel inclusion `Im(A_K) <= Im(A_M)` (`0` bits leaked).

### Next Step for Phase 3
- Redeploy the v0.2 `Ext6` `5/7/33/20` verifier and immutable pool suite (`0.01 / 0.1 / 1 / 10 / 100 ETH`) on Ethereum Sepolia, verify `exact_match` on Sourcify, and run the live v0.2 relayer and browser WASM E2E verification pass.

---

## Phase 4 — Pre-Mainnet Tooling, External Human Audits & Bug Bounty (`v1.0-rc`)

**Objective:** Close the remaining operational/build pre-mainnet gates and obtain independent external human verification of the v0.2 cryptography, EVM implementation, and relayer before lifting the Mainnet Safety Lock.

### Mandatory Pre-Mainnet Deliverables
1. **Revert-Protected Private Builder Submission on Mainnet (`OPUS2-03`):**
   - Enforce revert-protected private block-builder submission (e.g., Flashbots Protect / MEV-Share) in the Mainnet relayer configuration so early reverts (`NullifierAlreadySpent`, `UnknownMerkleRoot`) cannot burn EIP-7623 calldata-floor gas (`~4.97M` gas for `124,124 B` proofs).
2. **Hermetic Reproducible Builds & Release OpSec (`B-11`):**
   - Pin `rust-toolchain.toml`, `--remap-path-prefix`, and Nix/Docker deterministic build recipes for `contracts/` bytecode, `prover-zk` binaries, `prover-wasm/pkg`, and `web/dist/` IPFS bundles, paired with out-of-band PGP fingerprint anchoring, DNSSEC/CAA/HSTS preload, and an air-gapped offline CLI workflow.
3. **Audit 1 — Independent External ZK / STARK Cryptography Audit:**
   - Formal review of the v0.2 $\mathbb{F}_{p^6}$ `Poseidon2Air` constraint system, Rust-to-Solidity equivalence, 3-layer zero-knowledge blinding & Layer-3 joint rank proof, Poseidon2 round margin ($R_F=8, R_P=20$ vs `22–26`), and `5/7/33/20` (`101.87b` proven BCIKS20) soundness budget.
4. **Audit 2 — Independent External Solidity & EVM Assembly Audit:**
   - Line-by-line review of all `assembly ("memory-safe")` Yul blocks (including `KoalaBearExt6.sol`), `--via-ir` compiled IR, calldata bounds, `StarkPool` pull-payment & `ROOT_HISTORY_SIZE = 100` invariants, and EIP-170/EIP-7623/EIP-7825 hardfork dry-runs.
5. **Public Bug Bounty Program:**
   - Launch a funded public bug bounty covering Critical (pool drain / soundness forgery), High (ZK unlinkability break / fund lock), and Medium (client privacy / relayer DoS) severities for a mandatory pre-mainnet soak window, and publish all external audit reports unredacted.

---

## Phase 5 — Immutable Ethereum L1 Mainnet `v1.0` Launch

**Objective:** Deploy ZeroCurve `v1.0` permanently to Ethereum Mainnet (`chainId = 1`) with zero admin keys, zero curves, and zero trusted setup.

### Launch Gate (`docs/THREAT_MODEL.md` §5 — 100% Mandatory)
- All Phase 3 & Phase 4 deliverables closed with zero open Critical/High/Medium audit findings.
- Deterministic bytecode verified on Mainnet Etherscan and Sourcify.
- Decentralized multi-operator relayer network live (HTTPS + `.onion` + revert-protected private builder submission).
- Static IPFS `v1.0` frontend built reproducibly, pinned across independent pinning providers on origin-isolated subdomains, with `alphaLocked: false` enabled only after final sign-off.

### Mainnet Suite
- One shared immutable `StarkVerifier` (`v0.2+` `Ext6` hardened profile).
- Fixed-denomination immutable `StarkPool` instances (`0.1 ETH`, `1 ETH`, `10 ETH`; optional `100 ETH` pool subject to external audit & liquidity sign-off).

---

## Phase 6 — `v2.0` Gas Compression, Privacy Pools Association Sets, PQ Wallets & L2s

**Objective:** Lower L1 gas costs and expand voluntary compliance tooling, end-to-end post-quantum security, and rollup access—strictly as **separate, opt-in immutable deployments** that never alter or govern `v1.0` L1 pools.

### Deliverables
1. **LeanIMT Deposit Gas Optimization & WHIR/STIR Proof Compression:**
   - Prototype **Lean Incremental Merkle Tree (LeanIMT)** storage updates (hashing only active populated subtree height $d = \lceil \log_2(\text{nextIndex} + 1) \rceil$ on `deposit()` while keeping fixed-depth-20 zero-padded withdrawal proofs) to cut early-pool L1 deposit gas.
   - Evaluate **WHIR / STIR** polynomial commitment schemes in a clean-room audited v2 verifier to target `< 60–80 KiB` proofs and lower L1 EIP-7623 withdrawal gas while staying `< 24,576 B` EIP-170.
2. **Curve-Free Privacy Pools Association Sets (Buterin et al.):**
   - Separate immutable `v2` verifier & pool contracts proving simultaneous membership in the global deposit Merkle tree and a user-selected **Association Set** Merkle tree inside the Poseidon2-KoalaBear16 AIR without admin blacklists or BN254 curves.
3. **Post-Quantum Smart Accounts (ERC-4337 & Native PQ AA):**
   - Integrate ZeroCurve withdrawals with post-quantum smart-contract wallets as Ethereum L1 adopts PQ account abstraction, closing the remaining secp256k1 EOA quantum exposure.
4. **Ethereum L2 / Rollup Deployments:**
   - Deploy identical curve-free immutable `StarkVerifier` + `StarkPool` suites on major Ethereum rollups (Arbitrum, Optimism, Base, Scroll, Taiko), where `chainId`-domain-separated nullifiers enforce strict cross-chain isolation.
