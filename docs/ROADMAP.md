# ZeroCurve Development & Launch Roadmap

ZeroCurve (`stark-eth-pool`) follows a security-first, phased release path from audit-hardened Alpha to immutable Ethereum L1 Mainnet `v1.0` and beyond. Every phase enforces hard cryptographic, smart-contract, and operational privacy gates before advancing.

---

## Overview

| Phase | Milestone | Status | Primary Exit Gate |
|---|---|---|---|
| **Phase 1** | Alpha Security & Privacy Hardening (`v0.1.0-alpha`) | **Wave 2A Complete / Wave 2B Active** | All `C-01..C-11`, `S-01..S-09`, `CLI-01`, `PRIV-WEB-01..07` verified closed |
| **Phase 2** | Public Sepolia Alpha + "Break the Verifier" Challenge | **Next** | Verified Sepolia deployment, IPFS/ENS launch, zero breaks during public challenge |
| **Phase 3** | Pre-Mainnet Cryptographic, Gas & Operational Hardening (`v1.0-rc`) | **Planned** | $>128$-bit proven soundness ($\mathbb{F}_{p^5}$/$\mathbb{F}_{p^6}$), LeanIMT deposit optimization, reproducible builds, offline CLI & `.onion` portal |
| **Phase 4** | External Human Audits & Immunefi Bug Bounty | **Planned** | Two independent external audits (ZK Crypto + Solidity) with zero open High/Critical findings + live Immunefi bounty |
| **Phase 5** | Immutable Ethereum L1 Mainnet `v1.0` Launch | **Planned** | All `THREAT_MODEL.md` §5 gates green; immutable mainnet pools + decentralized relayers live |
| **Phase 6** | `v2.0` Privacy Pools Association Sets, PQ Wallets & L2s | **Future** | Opt-in curve-free association sets, ERC-4337/PQ AA integration, L2 deployments |

---

## Phase 1 — Alpha Hardening (`v0.1.0-alpha`)

**Objective:** Close all critical/high cryptographic, Solidity, CLI, and client-privacy findings discovered during internal adversarial red-teaming so the Alpha codebase is safe for public Sepolia testing.

### Completed (Wave 2A — Verified in `docs/audits/REMEDIATION_SUMMARY.md`)
- **Hash & Commitment Cryptography (`C-01`, `C-04`):** Replaced raw truncated Poseidon2 permutation with Davies-Meyer feed-forward compression (`P(L || R) + L + R`) for Merkle nodes and nullifiers, 2-permutation sponge (`IV_COMMIT`) for note commitments, and nothing-up-my-sleeve `ZERO_VALUE`.
- **3-Layer Perfect Zero-Knowledge Blinding (`C-03`):** Implemented 288 trace blinding rows + 716 randomized unused `path_bit` rows, 5 overlapping quotient chunks (stride `896`, overlap `128`, 4 uniform masks `B_0..B_3`), and full-degree FRI/DEEP mask `M(X)`, proven by exact $\mathbb{F}_p$ Gaussian elimination (`168/168`, `324/324`, full FRI Vandermonde rank).
- **Hardened Alpha Soundness & Verifier Guards (`C-02`, `C-05..C-11`, `S-01..S-09`):** Upgraded default profile to `4/8/40/20` (`100.0b` proven Johnson Q+PoW / `111.6b` conjectured / `73.0b` strict BCIKS20), enforced full OOD domain exclusion, degree-tightened DEEP (`X * D(X)`), eliminated `--via-ir` `extract_returndata()` bombs (`0` IR occurrences), enforced depth-20 verifier matching in `StarkPool`, and verified **75/75** Foundry tests (**14,000** fuzz runs), **9/9** Rust tests, and **100%** live Anvil Prague soak.
- **Multi-Leaf Prover CLI (`CLI-01`):** Added `--commitments <CSV_OR_FILE>`, `--leaf-index`, and `root` subcommands to `stark-eth-pool-prover`.
- **Formal Documentation:** Published `docs/audits/PRIVACY_PARITY_AUDIT.md`, `docs/paper/ZEROCURVE_PAPER.md`, `docs/TESTNET_DEPLOY_PLAN.md`, and updated `SPEC-ZK.md` & `docs/THREAT_MODEL.md`.

### Active Completion Gates (Wave 2B)
- [ ] **Sync `prover-wasm/` and `web/src/crypto/poseidon2.ts`** to Wave 2A Davies-Meyer / 2-perm sponge / `ZERO_VALUE` / `4/8/40/20` proof wire format and rebuild `prover-wasm/pkg` (`PRIV-WEB-07`).
- [ ] **Eliminate Pre-Withdrawal Single-Nullifier RPC Leak (`PRIV-WEB-01`):** Replace `nullifierHashes(nullifierHash)` RPC calls in `WithdrawTab.tsx` with bulk local `Withdrawal` event log sync in `usePoolState.ts`.
- [ ] **Add Proof/Calldata Export & Relayer Submission Flow (`PRIV-WEB-02`):** Enable wallet-less withdrawal payload export and optional HTTPS/`.onion` relayer submission with standardized fee tiers.
- [ ] **Client Privacy Polish (`PRIV-WEB-03..06`):** Disable passive wallet auto-connect on Withdraw, uniform multi-pool log sync, optional AES-256-GCM encrypted note backup without commitment-prefixed filenames, clipboard auto-clear, and clear third-party RPC/explorer warnings.

---

## Phase 2 — Public Sepolia Alpha & "Break the Verifier" Bounty

**Objective:** Battle-test the immutable contracts, browser WASM prover, and CLI in the wild on Ethereum Sepolia while inviting public cryptographers and whitehats to attack the verifier.

### Deliverables
- **Sepolia Deployment (`docs/TESTNET_DEPLOY_PLAN.md`):**
  - Deploy shared immutable `StarkVerifier` (`4/8/40/20`, `18,670 B`) and faucet-friendly pools (`0.01`, `0.1`, `1` Sepolia ETH, `11,866 B` each).
  - Verify full source + constructor args on both **Sepolia Etherscan** and **Sourcify**.
  - Pin static `web/dist/` to IPFS (CIDv1 + SHA-256 release manifest) and bind DNSLink (`zerocurve.cash`, `zerocurve.org`) and ENS (`zerocurve.eth`).
- **Public "Break the Verifier" Challenge:**
  - Deploy a public challenge pool seeded with testnet + mainnet bounty-backed rewards for anyone who can:
    1. **Soundness Break:** Forge a valid withdrawal proof against `StarkVerifier` without knowing a valid `(secret, nullifier, merklePath)` preimage in the commitment tree.
    2. **Zero-Knowledge Break:** Construct a distinguishing attack on 3-layer blinded proofs recovering any non-negligible information about `secret`, `nullifier`, or `leafIndex`.
    3. **EVM / Pool Break:** Trigger a `StarkPool` accounting violation, reentrancy, DoS, or calldata-parsing divergence between Rust and Solidity.
- **Community Testnet Relayer Dry Run:** Stand up reference open-source Sepolia relayer nodes (with mandatory `eth_call` pre-simulation for EIP-7623 protection) to validate end-to-end zero-ETH fresh-recipient withdrawals.

---

## Phase 3 — Pre-Mainnet Hardening (`v1.0-rc`)

**Objective:** Elevate ZeroCurve from Alpha-grade conjectured/Johnson security to institutional mainnet-grade **$>128$-bit proven post-quantum soundness**, lower L1 deposit/withdrawal gas, and harden operational tooling for adversarial network environments.

### Deliverables
1. **Extension-Field Upgrade for $>128$-Bit Strict Proven Soundness:**
   - Over $\mathbb{F}_{p^4}$ ($|\mathbb{F}_{p^4}| \approx 2^{123.95}$), the conservative BCIKS20 parameterized-curve commit phase caps strict proven soundness at `73.0–76.5` bits regardless of query count.
   - Implement **quintic trinomial $\mathbb{F}_{p^5} = \mathbb{F}_p[X]/(X^5 + X^2 - 1)$** ($|\mathbb{F}_{p^5}| \approx 2^{154.94}$, 160-bit single-word EVM packing, lifting conjectured security to `142.6` bits and strict proven BCIKS20 above `100–110` bits when paired with affine-space DEEP batching) and evaluate **sextic/octic $\mathbb{F}_{p^6}$ / $\mathbb{F}_{p^8} = \mathbb{F}_p[X]/(X^8 - 3)$** (`247.9`-bit extension packing into one EVM `uint256`) for **$>128$-bit strict proven post-quantum BCIKS20 soundness** under conservative bounds.
   - Benchmark WHIR / STIR polynomial commitment schemes as drop-in replacements for radix-2 FRI to reduce L1 proof size (`140 KB` -> target `< 50–80 KB`) and verification gas (`~6.8M` -> target `< 3M–4.5M`) while remaining strictly `< 24,576 B` EIP-170.
2. **LeanIMT Deposit Gas Optimization:**
   - Prototype **Lean Incremental Merkle Tree (LeanIMT)** storage updates (hashing only active populated subtree height $d = \lceil \log_2(\text{nextIndex} + 1) \rceil$ on `deposit()` instead of always hashing 20 levels of static zero subtrees) combined with Yul-optimized Poseidon2 to reduce L1 `deposit()` gas from `~2.15M` toward `< 500k–900k` gas.
   - **Privacy Invariant:** Preserve fixed-depth-20 zero-padded circuit membership inside the withdrawal AIR so early vs. late withdrawals remain 100% indistinguishable in proof size and verification gas.
3. **Hermetic Reproducible Builds:**
   - Ship Nix / Docker deterministic build recipes for `contracts/` bytecode, `prover-zk` binaries, `prover-wasm/pkg`, and `web/dist/` IPFS bundles so any independent verifier reproduces identical bytecode hashes and IPFS CIDs bit-for-bit.
4. **Standalone Air-Gapped Offline CLI & Pure Zero-JS `.onion` Portal:**
   - Air-gapped CLI workflow: sync public `Deposit`/`Withdrawal` logs on an online machine, transfer the commitment list to an offline air-gapped machine, generate the STARK proof locally, and broadcast raw JSON-RPC calldata via Tor/relayer.
   - Pure HTML / Zero-JS Tor hidden service (`.onion`) status, release-checksum, and relayer-directory portal for users who disable browser JavaScript completely.

---

## Phase 4 — External Human Audits & Immunefi Bug Bounty

**Objective:** Obtain independent, adversarial human verification of both the cryptography and EVM implementation before lifting the Mainnet Safety Lock.

### Deliverables
- **Audit 1 — Independent ZK / STARK Cryptography Audit:** Formal review of the AIR constraint system (completeness & absence of under-constrained witness bypasses), Rust-to-Solidity constraint equivalence, 3-layer zero-knowledge proof & CSPRNG hygiene, Poseidon2 sponge/Davies-Meyer security, and final mainnet soundness parameters.
- **Audit 2 — Independent Solidity & EVM Assembly Audit:** Line-by-line review of all inline Yul assembly, `--via-ir` compiled IR, memory safety, calldata parsing, `StarkPool` economic invariants, and EIP-170/EIP-7623 edge cases.
- **Formal Verification:** Symbolic/formal verification (Halmos / Certora / Lean4) of `KoalaBear` field arithmetic, `StarkPool` solvency/nullifier invariants, and key AIR selector identities.
- **Immunefi Bug Bounty Program:** Launch a public, funded Immunefi bounty covering Critical (pool drain / soundness forgery), High (ZK unlinkability break / fund lock), and Medium (client privacy / relayer griefing) severities for a mandatory pre-mainnet soak window.
- **Public Remediation Report:** Publish full unredacted audit reports and remediation diffs prior to Phase 5.

---

## Phase 5 — Immutable Ethereum L1 Mainnet `v1.0` Launch

**Objective:** Deploy ZeroCurve `v1.0` permanently to Ethereum Mainnet (`chainId = 1`) with zero admin keys, zero curves, and zero trusted setup.

### Launch Gate (`docs/THREAT_MODEL.md` §5 — 100% Mandatory)
- All Phase 3 & Phase 4 deliverables closed with zero open Critical/High/Medium audit findings.
- Deterministic bytecode verified on Mainnet Etherscan and Sourcify.
- Decentralized relayer network live (multi-operator HTTPS + `.onion` + Flashbots Protect support).
- Static IPFS `v1.0` frontend built reproducibly, pinned across independent pinning providers, bound to `zerocurve.cash` / `zerocurve.org` / `zerocurve.eth`, with `alphaLocked: false` enabled only after final verification.

### Mainnet Suite
- One shared immutable `StarkVerifier` (`v1.0` hardened profile).
- Fixed-denomination immutable `StarkPool` instances (`0.1 ETH`, `1 ETH`, `10 ETH`; optional `100 ETH` pool subject to external audit & liquidity sign-off).

---

## Phase 6 — `v2.0` Privacy Pools Association Sets, PQ Wallets & L2s

**Objective:** Expand usability, voluntary compliance tooling, end-to-end post-quantum security, and low-cost access—strictly as **separate, opt-in immutable deployments** that never alter or govern `v1.0` L1 pools.

### Deliverables
1. **Curve-Free Privacy Pools Association Sets (Buterin et al.):**
   - Separate immutable `v2` verifier & pool contracts proving simultaneous membership in (a) the global deposit Merkle tree and (b) a user-selected **Association Set** Merkle tree inside the Poseidon2-KoalaBear16 AIR.
   - Enables honest users to voluntarily prove non-association with illicit deposits without introducing admin blacklists, centralized gatekeepers, or BN254 curves.
2. **Post-Quantum Smart Accounts (ERC-4337 & Native PQ AA):**
   - Integrate ZeroCurve withdrawals directly with post-quantum smart-contract wallets (Falcon / Dilithium / SPHINCS+ / hash-based signature schemes) as Ethereum L1 adopts PQ account abstraction, closing the last remaining secp256k1 EOA quantum exposure.
3. **Ethereum L2 / Rollup Deployments:**
   - Deploy identical curve-free immutable `StarkVerifier` + `StarkPool` suites on major Ethereum rollups (Arbitrum, Optimism, Base, Scroll, Taiko), where low L2 execution gas reduces native STARK withdrawal costs to pennies while `chainId`-domain-separated nullifiers enforce strict cross-chain isolation.
   - Support standardized cross-L2 relayer protocols and unified local event-sync clients.
