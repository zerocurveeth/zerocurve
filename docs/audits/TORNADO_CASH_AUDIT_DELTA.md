# Tornado Cash Audit Coverage & ZeroCurve v0.2 Red-Team Delta Paper

- **Target Codebase:** ZeroCurve (`zerocurve-eth` **v0.2**, active profile **`Ext6` `5/7/33/20`**, `124,124 B` proof, `101.87-bit` classical proven BCIKS20 soundness)
- **Intended Audience:** External human cryptography auditors, EVM/Yul security researchers, and community red-teamers
- **Purpose:** Separate **inherited Tornado Cash Classic design invariants** from **modified** and **100% novel ZeroCurve v0.2 surfaces** so external audit budgets concentrate **70–80% of hours on novel STARK, $\mathbb{F}_{p^6}$, Poseidon2, AIR, and Yul code** rather than re-proving settled fixed-denomination pool economics.
- **Honest Scope Disclaimer:** Historical Tornado Cash audits **do not** audit or certify ZeroCurve's source code. Zero external human audits of ZeroCurve have been completed yet (`alphaLocked: true` on Ethereum Mainnet). What follows is a strict architectural delta map to optimize independent human review.

---

## 1. Executive Summary & Audit-Hour Allocation

### 1.1 One-Screen Traffic-Light Delta Summary

| Zone | Audit Budget | What Lives Here | Why This Allocation |
| :--- | :---: | :--- | :--- |
| **GREEN** *(Inherited Design)* | **5–10%** | Fixed-denomination ETH custody (`0.01–100 ETH`), 1-deposit / 1-nullifier unlinkability, `fee <= DENOMINATION`, depth-20 incremental Merkle tree pattern, zero admin/owner/upgrade/token/DAO keys. | Core economic & custody invariants match Tornado Cash Classic (audited by ABDK in 2019 and battle-tested on L1 for years), with ERC20/governance attack surfaces stripped out. Spot-check implementation fidelity; do not spend days re-modeling pool economics. |
| **AMBER** *(Modified Surfaces)* | **15–20%** | `StarkPool.sol` v0.2 gas-bounded (`100k` gas) pull-payment fallback (`OPUS-01` / `OPUSV2-01`), `chainId`+`poolAddress` binding, `IncrementalMerkleTree.sol` `ROOT_HISTORY_SIZE = 100` & Poseidon2 compression, zero-log `relayer/` (local Node WASM pre-check + 8-immutable startup parity), privacy-hardened `web/` client. | Targeted behavioral deltas from Tornado Classic. Every modification is small, isolated, and has explicit edge-case trade-offs (e.g., non-claiming contract recipient lock `OPUSV2-01`, EIP-7623 early-revert floor `OPUS2-03`). |
| **RED** *(100% Novel Code)* | **70–80%** | **R1** Sextic field $\mathbb{F}_{p^6}$ SIMD Yul (`KoalaBear.sol`, `KoalaBearExt6.sol`, `field.rs`); **R2** Poseidon2-KoalaBear16 & 1024-row 27-col AIR (`Poseidon2KoalaBear16.sol`, `Poseidon2Air.sol`, `poseidon2.rs`, `air.rs`); **R3** FRI-STARK verifier, Keccak transcript, BCIKS20/QROM soundness & 3-layer ZK (`StarkVerifier.sol`, `FriWhirCore.sol`, `KeccakTranscript.sol`, `prover.rs`); **R4** Rust/WASM/Yul parity & 37 `memory-safe` Yul blocks. | **Zero overlap with Tornado Cash Classic.** Replaces BN254 Groth16, BabyJubjub Pedersen, MiMC-Sponge, and the 1,114-participant trusted setup with a custom curve-free STARK stack. This is where critical bugs would hide. |

### 1.2 Exact Line-of-Code Scope (Day-1 Sizing via `wc -l`)

#### Solidity Smart Contracts (`contracts/src/` — 11 files, `3,446` total LoC; `3,119` live on-chain LoC)

| File | Exact LoC | Zone | On-Chain Status & Role |
| :--- | :---: | :---: | :--- |
| `contracts/src/interfaces/IStarkVerifier.sol` | `35` | **GREEN** | Public verifier interface (`PublicInputs`, `verifyProof`, `MERKLE_TREE_LEVELS`). |
| `contracts/src/pool/StarkPool.sol` | `227` | **AMBER** | Immutable fixed-denomination ETH pool, CEI + shared `nonReentrant`, `100k`-gas zero-returndata pull-payment fallback (`pendingWithdrawals` + `claimPendingWithdrawal`), `chainId`/`address(this)` binding (2 Yul blocks). |
| `contracts/src/pool/IncrementalMerkleTree.sol` | `171` | **AMBER** | Depth-20 incremental Merkle tree (`2^20` leaves), **`ROOT_HISTORY_SIZE = 100`** circular buffer, Poseidon2 Davies-Meyer `zeros(0..31)`, zero-root rejection. |
| `contracts/src/pool/Poseidon2KoalaBear16.sol` | `504` | **RED (R2)** | Plonky3-exact width-16 Poseidon2 over KoalaBear, Davies-Meyer `compressBytes32`, canonical `< p` checks (8 Yul blocks). |
| `contracts/src/verifier/KoalaBear.sol` | `121` | **RED (R1)** | Base field $\mathbb{F}_p$ ($p = 2^{31}-2^{24}+1$), modular `pow` (1 Yul block), Fermat `inv`, 25 two-adic generators. |
| `contracts/src/verifier/KoalaBearExt6.sol` | `348` | **RED (R1)** | 192-bit single-word SIMD $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$, zero-mul reduction & Frobenius $\phi$/$\phi^3$, 3-mul norm `inv` (5 Yul blocks). |
| `contracts/src/verifier/Poseidon2Air.sol` | `674` | **RED (R2)** | 27-column, 1024-row AIR OOD evaluator over $\mathbb{F}_{p^6}$ (`186` $\alpha$-folded constraints), 41-denom Montgomery batch inverse, `IV_COMMIT` & `domainTag` derivation. |
| `contracts/src/verifier/KeccakTranscript.sol` | `355` | **RED (R3)** | Keccak-256 Fiat-Shamir duplex sponge matching Plonky3 `SerializingChallenger32` over `Ext6` (12 Yul blocks, Cancun `mcopy`). |
| `contracts/src/verifier/FriWhirCore.sol` | `53` | **RED (R3)** | Minimal radix-2 FRI `friFoldPair` and Horner `evalPolyAtBase`/`evalPolyAtExt6`. |
| `contracts/src/verifier/StarkVerifier.sol` | `631` | **RED (R3/R4)** | Zero-copy calldata `5/7/33/20` STARK verifier (`124,124 B`), 8-constant config binding, `(1 + lambdaDeg * X) * D(X)` DEEP-ALI, Johnson `>= 100b` floor, FRI & RFC-6962 Merkle checks (6 Yul blocks). |
| `contracts/src/verifier/KeccakMerkleVerifier.sol` | `327` | **AUXILIARY** | Standalone Merkle helper (3 Yul blocks); **unused by live `StarkVerifier.sol`** (which inlines its own calldata verifier). |
| **Total `contracts/src/`** | **`3,446`** | — | **`3,119` LoC live on-chain** (`2,686` LoC in **RED**, `398` LoC in **AMBER**, `35` LoC in **GREEN**). |

#### Core Rust Prover (`prover-zk/src/` — 8 files, `3,614` total LoC) & Supporting Layers

| File / Package | Exact LoC | Zone | Role |
| :--- | :---: | :---: | :--- |
| `prover-zk/src/field.rs` | `555` | **RED (R1)** | KoalaBear $\mathbb{F}_p$, sextic $\mathbb{F}_{p^6}$, batch inversion, radix-2 NTT/INTT, coset LDE. |
| `prover-zk/src/poseidon2.rs` | `354` | **RED (R2)** | Plonky3-exact Poseidon2-KoalaBear16, Davies-Meyer `compress`, 2-perm `commit_note` sponge, `hash_nullifier`. |
| `prover-zk/src/air.rs` | `555` | **RED (R2)** | 27-col blinded trace builder (`288` CSPRNG rows + `716` random `path_bit` bits) and $\mathbb{F}_{p^6}$ AIR evaluator. |
| `prover-zk/src/prover.rs` | `925` | **RED (R3)** | 3-layer ZK STARK prover & Rust verifier (`5/7/33/20`, `(1 + lambdaDeg * X) * D(X)`, 5 overlapping quotient chunks + FRI mask $M(X)$, parallel PoW, `124,124 B` wire codec). |
| `prover-zk/src/transcript.rs` | `174` | **RED (R3)** | Keccak-256 Fiat-Shamir challenger mirroring `KeccakTranscript.sol` byte-for-byte. |
| `prover-zk/src/merkle.rs` | `91` | **RED (R3)** | RFC-6962 (`0x00`/`0x01`) 32-byte Keccak-256 binary Merkle commitments & proofs. |
| `prover-zk/src/lib.rs` | `606` | **RED (R3/R4)** | Exports + unit tests (Plonky3 KATs, transcript parity, tamper tests, `OPUS-11` automated Layer-3 joint ZK rank proof, `< 128 KiB` RLP guard). |
| `prover-zk/src/main.rs` | `354` | **AMBER** | Local CLI (`note`, `root`, `prove`, `verify`) with multi-leaf `--commitments` and `--leaf-index`. |
| **Total `prover-zk/src/`** | **`3,614`** | — | Core cryptographic prover/verifier reference implementation. |
| `prover-wasm/src/lib.rs` | `1,266` | **RED (R4)** | Browser & Node `wasm-bindgen` wrapper (`prove_withdraw_profile`, `verify_proof_bytes` for relayer pre-check, browser `getrandom`). |
| `relayer/src/` (`11` `.ts` files) | `3,991` | **AMBER** | Zero-log HTTP relayer (`server.ts` 1,370, `chain.ts` 595, `queue.ts` 545, `config.ts` 386, `validation.ts` 266, `abi.ts` 247, `rateLimit.ts` 215, `localVerifier.ts` 123, `fees.ts` 102, `logger.ts` 88, `index.ts` 54). |
| `web/src/` (`23` `.ts/.tsx` files) | `7,940` | **AMBER** | Static browser client (`WithdrawTab.tsx` 1,802, `DepositTab.tsx` 811, `usePoolState.ts` 686, `withdrawalPayload.ts` 563, `poseidon2.ts` 452, `deployments.ts` 446, `note.ts` 340, `PendingWithdrawalBanner.tsx` 138, etc.). |

---

## 2. Complete Catalog of Historical Tornado Cash Audits & Reviews

Only verified, publicly documented historical Tornado Cash reviews are listed below, mapped directly to what still applies in ZeroCurve v0.2 and what ZeroCurve replaces or intentionally excludes.

### 2.1 Tornado Cash Classic Core Audits (ABDK Consulting, Nov–Dec 2019)

Conducted by **Dmitry Khovratovich** and **Mikhail Vladimirov** (ABDK Consulting) across three separate reports:

1. **Cryptographic Review (`TornadoCash_cryptographic_review_ABDK.pdf`, Nov 29, 2019, v1.1)**
   - *Audited in Tornado:* BabyJubjub Pedersen commitment hash, MiMC-Sponge Merkle tree hash, and BN254 Groth16 proving system.
   - *Historical Note:* Even in November 2019, ABDK already flagged long-term security concerns regarding BN254 curve discrete-log assumptions (predating later BN254 deprecation advisories and post-quantum Shor risks).
   - *ZeroCurve Delta:* **100% replaced (RED).** ZeroCurve eliminates BN254, BabyJubjub, Pedersen, MiMC-Sponge, and all elliptic-curve precompiles (`0x06`/`0x07`/`0x08`), replacing them with KoalaBear $\mathbb{F}_{p^6}$ FRI-STARKs, Plonky3 Poseidon2-KoalaBear16 (Davies-Meyer + 2-perm sponge), and pure Keccak-256 Fiat-Shamir/Merkle commitments.
2. **zk-SNARK Circuits Audit (`TornadoCash_circuit_audit_ABDK.pdf`, Dec 2019)**
   - *Audited in Tornado:* Circom/`snarkjs` withdrawal circuit proving membership of `commitment = Pedersen(nullifier || secret)` in the depth-20 Merkle root, computing `nullifierHash = Pedersen(nullifier)`, and binding public inputs `(recipient, relayer, fee, refund)` into the proof.
   - *ZeroCurve Delta:* **High-level statement inherited (GREEN); arithmetization 100% replaced (RED).** ZeroCurve proves the same fixed-denomination withdrawal relation (dropping ERC20 `refund` and adding `chainId` + `poolAddress` domain binding), but replaces the Circom R1CS circuit with a custom 1,024-row, 27-column, 186-constraint Poseidon2 AIR over KoalaBear.
3. **Smart Contract Audit (`TornadoCash_contract_audit_ABDK.pdf`, Dec 2019)**
   - *Audited in Tornado:* `Tornado.sol`, `ETHTornado.sol`, `MerkleTreeWithHistory.sol`, and `Verifier.sol`.
   - *ZeroCurve Delta:* **Pool custody invariants inherited (GREEN); `StarkPool.sol` & `IncrementalMerkleTree.sol` modified (AMBER); `StarkVerifier.sol` 100% replaced (RED).**

### 2.2 Tornado Cash Trusted Setup Ceremony (May 2020)

- **Historical Fact:** Tornado Cash ran a two-phase trusted setup ceremony (Perpetual Powers of Tau + Groth16 Phase 2) with **1,114 participants** to generate BN254 proving/verifying keys and burn toxic waste.
- **ZeroCurve Delta:** **100% eliminated.** ZeroCurve's FRI-STARK is completely transparent (pure hash-based randomness via Keccak-256 and nothing-up-my-sleeve domain tags). There is no SRS, no ceremony, and no toxic waste to audit.

### 2.3 Later Tornado Ecosystem Extensions — Intentionally EXCLUDED from ZeroCurve

Auditors familiar with the broader Tornado Cash codebase should note that **none** of the following post-2019 extensions exist in ZeroCurve:

| Excluded Tornado Extension | Historical Auditors | Why ZeroCurve Excludes It (Attack Surface Eliminated) |
| :--- | :--- | :--- |
| **Anonymity Mining & Governance DAO** (`tornado-anonymity-mining`, `tornado-governance`) | ABDK Consulting & Pessimistic (Dec 2020–2021) | ZeroCurve has **no token, no governance, no mining rewards, and no upgradeability**. Pools and verifier are immutable from genesis—structurally immune to the **May 2023 `tornado-governance` `CREATE2`/`SELFDESTRUCT` metamorphic proposal takeover**. |
| **Tornado Cash Nova** (`tornado-nova`) | Zeropool / Igor Gulamov (2021) | Arbitrary-amount shielded UTXO L2 pool with bridge/omni-bridge dependencies. ZeroCurve intentionally retains **Tornado Cash Classic's fixed-denomination L1 ETH pools (`0.01`, `0.1`, `1`, `10`, `100` ETH)** for minimal contract complexity, zero bridge risk, and clear per-denomination anonymity sets. |
| **ERC20 Tornado Pools** (`ERC20Tornado.sol`) | ABDK Consulting (Dec 2019) | ZeroCurve is **native ETH only** (`refund` parameter removed). Eliminates fee-on-transfer accounting breaks, ERC777 reentrancy hooks, rebasing tokens, and token blacklist freezes. |

---

## 3. Zone-by-Zone Audit Coverage Matrix

### 3.1 GREEN Zone — Inherited Tornado Cash Classic Invariants (~5–10% Audit Budget)

*Goal for auditors: fast line-by-line verification that ZeroCurve faithfully preserves these invariants; no need to re-derive the economic model.*

| Component / Invariant | Tornado Cash Classic Baseline | ZeroCurve v0.2 Implementation | Quick Verification Anchor |
| :--- | :--- | :--- | :--- |
| **Fixed-Denomination ETH Solvency** | `msg.value == denomination`, 1 deposit $\to$ at most 1 withdrawal, balance never trusted via `address(this).balance`. | `StarkPool.deposit` enforces `msg.value == DENOMINATION`, rejects `receive()` (`DirectEthNotAccepted`), ignores forced ETH (`selfdestruct`), rejects duplicate `commitments[commitment]`. | `contracts/src/pool/StarkPool.sol:97-121` · `DeepPoolInvariantTest` (`12,500` calls, `0` violations) |
| **Immutable Non-Custodial Genesis** | `ETHTornado` had no admin withdraw; later ecosystem added DAO governance. | Zero `owner`, zero `admin`, zero `pause`, zero `delegatecall`, zero proxy/upgrade slots across all 11 files in `contracts/src/`. | `grep -rnE "delegatecall\|selfdestruct\|onlyOwner" contracts/src/` (`0` matches) |
| **Nullifier & Public-Input Binding** | Single-use `nullifierHashes[h]`, `fee <= denomination`, `(recipient, relayer, fee, refund)` bound in ZK proof. | Single-use `nullifierHashes[nullifierHash]` set before external calls (CEI), `fee <= DENOMINATION`, `ZeroRecipient` / `ZeroRelayerWithNonZeroFee` guards, `(root, nullifierHash, recipient, relayer, fee, chainId, poolAddress)` bound in transcript & AIR. ERC20 `refund` dropped. | `contracts/src/pool/StarkPool.sol:133-167` · `StarkVerifier.sol:264-278` |
| **Append-Only Depth-20 Incremental Tree** | `MerkleTreeWithHistory`: depth 20 (`1,048,576` leaves), `filledSubtrees[20]`, circular `roots` ring buffer, `isKnownRoot(0) == false`. | `IncrementalMerkleTree`: depth 20 (`DEFAULT_LEVELS = 20`, `MAX_LEVELS = 31`), `filledSubtrees[31]`, circular `roots[100]`, explicit `if (_root == bytes32(0)) return false`. | `contracts/src/pool/IncrementalMerkleTree.sol:67-85,134-170` |
| **Zero-Token / Zero-ERC20 / Zero-DAO Surface** | `ERC20Tornado` + later `TORN` governance/mining. | Completely absent from repository. | Repository-wide (`contracts/src/`) |

---

### 3.2 AMBER Zone — Modified From Tornado Cash Classic (~15–20% Audit Budget)

*Goal for auditors: inspect every behavioral delta, fund-safety edge case, and operational/L1-gas assumption introduced relative to Tornado Classic.*

| Surface & File | Exact Delta vs. Tornado Cash Classic | Security Property Gained | Edge Cases & Residual Trade-Offs to Audit |
| :--- | :--- | :--- | :--- |
| **`StarkPool.sol`** (`227` LoC) — Pull-Payment Fallback (`OPUS-01`) | Tornado reverted the whole `withdraw()` if recipient ETH transfer failed (allowing CREATE2 / EIP-7702 conditional-revert relayer gas drain). v0.2 pays `relayer` first via `_safeTransferEth` (reverts on failure), then attempts `_tryTransferEthBounded(recipient, recipientAmount, 100_000)` (zero-returndata Yul `call`). On failure, withdrawal **still settles**, nullifier burns, and `pendingWithdrawals[recipient] += recipientAmount` (`WithdrawalCredited`), claimable via `claimPendingWithdrawal()`. | Closes contract-recipient relayer gas drain (`OPUS-01`) and `solc --via-ir` `extract_returndata` memory bombs (`S-04`, verified `0` occurrences in IR). | **Audit `OPUSV2-01` / `OPUSV2-02` trade-offs:** (1) Withdrawing to an ETH-rejecting contract that cannot call `claimPendingWithdrawal()` burns the note and permanently locks ETH (mitigated operationally by relayer `ALLOW_CONTRACT_RECIPIENTS=false` default + web self-relay warnings); (2) credited recipients need gas to claim; (3) verify 63/64 gas-stipend forwarding cannot let an attacker force a cheap contract into crediting (`OPUS_V02_AUDIT.md` PoC P2: `0/120` forced credits). |
| **`StarkPool.sol`** — Reentrancy & Domain Binding | Shared `_reentrancyLock` (`1`/`2`) across `deposit()`, `withdraw()`, and `claimPendingWithdrawal()`; injects `block.chainid` and `address(this)` into `PublicInputs`; constructor enforces `VERIFIER.code.length > 0` and `VERIFIER.MERKLE_TREE_LEVELS() == _merkleTreeLevels` (`S-03`). | Blocks cross-function reentrancy, cross-chain/cross-pool nullifier replay, and mismatched-depth verifier bricking. | Confirm `pendingWithdrawals[msg.sender] = 0` before `_safeTransferEth` in `claimPendingWithdrawal()` (`:186-192`) and verify `domainTag(chainId, poolAddress)` parity with `Poseidon2Air.sol` & `prover-zk`. |
| **`IncrementalMerkleTree.sol`** (`171` LoC) — Ring Size & Hash | `ROOT_HISTORY_SIZE` expanded from **`30` $\to$ `100`** (`R3-06` / `B-06`); hash switched from MiMC-Sponge (BN254) to **Davies-Meyer Poseidon2-KoalaBear16** (8 canonical 31-bit limbs packed big-endian into `bytes32`); `ZERO_VALUE` derived from `keccak256("STARK-ETH-POOL-ZERO-LEAF-V0.1") & 0x3fffffff` (`C-01`). | Triples root-eviction window against deposit-flood griefing (`100` consecutive deposits required to evict a fresh root); removes BN254 MiMC. | Verify all 32 hardcoded `zeros(0..31)` match `compress_ff(zeros(i-1), zeros(i-1))`, confirm `currentRootIndex` wraparound modulo `100` has no off-by-one, and verify `StarkPool.deposit` rejects `bytes32(0)`, `ZERO_VALUE`, and any non-canonical limb `>= 0x7f000001`. |
| **Zero-Log Relayer** (`relayer/src/`, `3,991` LoC) | Adds synchronous local Node WASM `verify_proof_bytes` pre-check (`localVerifier.ts`, `< 1 ms` typical junk / `~5–6 ms` worst-case PoW-passing proof, `R3-04` / `G4-01`) **before** upstream `eth_call` and strict rate limits; startup checks all **8 on-chain verifier immutables** against the vendored WASM `5/7/33/20` profile (`chain.ts:270-347`, `G4V2-03`); `GET /job/:txHash` polling endpoint (`OPUS-03`); `EphemeralNullifierGuard` + `NonceQueue` staleness reconciliation; 12-key zero-PII logger (`logger.ts`). | Stops unauthenticated junk-proof RPC exhaustion (`R3-04`), eliminates client post-relay receipt RPCs (`OPUS-03`), prevents silent verifier/WASM profile drift (`G4V2-03`). | **Mainnet Hard Gate (`OPUS2-03`, OPEN):** On Prague/Pectra EVM, any early revert carrying a `124,124 B` proof (`NullifierAlreadySpent`, `UnknownMerkleRoot`) burns **~4.97M gas** at the EIP-7623 calldata floor—which pull-payment does not prevent. Mainnet relayers **must** code-enforce revert-protected private block-builder submission. Also check shared pre-parse rate-limit bucket (`OPUS-02` / `OPUS2-01`) and `TRUST_PROXY` proxy headers. |
| **Browser Client** (`web/src/`, `7,940` LoC) | Wallet-less default Relayer HTTP + Raw Export modes; uniform unfiltered bulk `Deposit`+`Withdrawal`+`WithdrawalCredited`+`PendingWithdrawalClaimed` log sync (`usePoolState.ts`); local `PendingWithdrawalBanner` balance derivation with **0** targeted `eth_call` on note paste (`G4V2-01`); `/job/:txHash` polling with `0` receipt RPCs (`OPUS-03`); quantized fee quotes (`R3-02` / `OPUS-08`); locked public-network contract overrides (`OPUS-04` / `OPUS2-02`). | Preserves or exceeds Tornado Classic client privacy against centralized RPC IP/nullifier/denomination correlation. | Audit `usePoolState.ts` chunked pagination under chain reorgs / pruned RPC responses, `WithdrawTab.tsx` contract-recipient self-relay warning (`OPUSV2-01`), and `prover.worker.ts` pre-prove Merkle root abort (`B-03`). |

---

### 3.3 RED Zone — 100% Novel in ZeroCurve (PRIMARY Red-Team Budget: 70–80%)

*Goal for auditors: treat every line in R1–R4 as greenfield cryptographic and EVM-assembly code requiring adversarial formal review.*

#### R1 — Sextic Extension Field $\mathbb{F}_{p^6}$ & Packed SIMD Yul Arithmetic
- **Files:** `contracts/src/verifier/KoalaBear.sol` (`121` LoC), `contracts/src/verifier/KoalaBearExt6.sol` (`348` LoC), `prover-zk/src/field.rs` (`555` LoC).
- **Exact Design:**
  - Base field $\mathbb{F}_p$ with $p = 2^{31} - 2^{24} + 1 = \texttt{0x7f000001} = 2{,}130{,}706{,}433$ (2-adicity `24`, multiplicative generator `3`).
  - Sextic cyclotomic extension $\mathbb{F}_{p^6} = \mathbb{F}_p[X] / (X^6 - X^3 + 1)$ ($|\mathbb{F}_{p^6}| \approx 2^{185.93}$). Irreducible because $p \equiv 11 \pmod{18}$ has multiplicative order `6` modulo `18`, making $\Phi_{18}(X) = X^6 - X^3 + 1$ irreducible over $\mathbb{F}_p$.
  - **192-bit single-word `uint256` packing:** 6 canonical 32-bit limbs (`< p`) packed into bits `[0..191]`; top 64 bits `[192..255]` MUST be zero (`HIGH_64_MASK`).
  - **Carry-free SIMD `add`/`sub`** in Yul (since $2p - 2 < 2^{32}$, lane sums never cross 32-bit boundaries before modular mask-subtraction); **zero-mul reduction** ($X^6 = X^3 - 1$, $X^9 = -1$, using bias constants `M2_3`, `M2_5`, `M2_7`); **zero-mul Frobenius** $\phi(a) = a^p$ (`frob`) and $\phi^3(a) = a^{p^3}$ (`frob3`); **3-mul norm inversion** (`inv`: `f3a = frob3(a)`, `b = a * f3a`, `fb = frob(b)`, `t = fb * frob(fb)`, `norm = _normDot(b, t)`, `mulBase(mul(f3a, t), KoalaBear.inv(norm))`), reverting `ZeroExt6Inverse()` on zero input or zero norm.
- **Primary Red-Team Questions:**
  1. Can *any* reachable call path from `StarkVerifier.verifyProof` or `Poseidon2Air.evaluateConstraintsAtOod` pass a non-canonical lane (`>= 0x7f000001`) or dirty upper-64 bits into unchecked SIMD `add`, `sub`, `mul`, `mulBase`, `frob`, `frob3`, or `_normDot`?
  2. Verify every sign, offset (`M2_3`, `M2_5`, `M2_7`, `twoM`), and underflow bound in `mul`, `frob`, `frob3`, and `_normDot` at the all-`(p-1)` worst case.
  3. Confirm `inv(a)` cannot accept a non-zero non-canonical word whose norm reduces to `0 mod p` without reverting `ZeroExt6Inverse()`.

#### R2 — Poseidon2-KoalaBear16 Permutation & 1,024-Row Depth-20 AIR
- **Files:** `contracts/src/pool/Poseidon2KoalaBear16.sol` (`504` LoC), `contracts/src/verifier/Poseidon2Air.sol` (`674` LoC), `prover-zk/src/poseidon2.rs` (`354` LoC), `prover-zk/src/air.rs` (`555` LoC).
- **Exact Design:**
  - **Permutation:** Plonky3 `default_koalabear_poseidon2_16()` ($t = 16$, S-box $x \mapsto x^3$, $R_F = 8$ external rounds with initial MDS light layer, $R_P = 20$ internal rounds with $I + \mathbf{1}\mathbf{1}^T + \operatorname{Diag}(V)$, exact Grain-LFSR round constants).
  - **Hash modes (fixing `C-01` / `C-04`):** Davies-Meyer feed-forward 2-to-1 compression `(P(L || R) + L + R)[0..8]` for Merkle nodes and domain-tagged nullifiers (`domainTag(chainId, poolAddress)`); 2-permutation sponge with 240-bit `IV_COMMIT` capacity for note commitments (`~2^124` classical / `~2^83` quantum BHT collision & preimage bounds, `OPUS-10`).
  - **AIR geometry:** $N = 1024$ rows (`LOG_TRACE_LEN = 10`), $W = 27$ columns (`state[0..15]`, `aux[0..7]`, `path_bit`, `active`, `is_merkle`), `736` active rows (`23` blocks of `32` rows: 2-perm commitment sponge + nullifier hash + 20 Merkle levels) + `288` CSPRNG ZK blinding rows (`736..1023`), **`186` $\alpha$-folded constraint terms** (max numerator degree `5084`), evaluated at OOD point $z$ with a single 41-denominator Montgomery batch inversion.
- **Primary Red-Team Questions:**
  1. **Under-constrained AIR hunt:** Independently solve for the zero-locus of `active` (`col 25`), `is_merkle` (`col 26`), and `path_bit` (`col 24`) across all row transitions—especially block boundaries (`29/30/31/32`, `61/62/63/64`, `95/96`, `734/735/736`) and cyclic wrap-around (`1023 -> 0`). Confirm no spurious selector assignment can skip a Merkle level, decouple the 2-perm commitment sponge capacity carry (`rows 61..64`), or bypass post-feed-forward root enforcement at `L_734`.
  2. **Poseidon2 algebraic cryptanalysis margin:** Against 2026 Poseidon Cryptanalysis Initiative results (`ePrint 2026/150` breaking $R_F = 6, R_P = 4 = 10/28$ rounds on a 32-bit bounty; `ePrint 2025/950`; `ePrint 2025/954`), ZeroCurve's `8 + 20 = 28` rounds currently hold an 18-round margin plus Davies-Meyer feed-forward and Keccak-256 Fiat-Shamir. External cryptographers should advise whether an immutable Mainnet deployment should keep Plonky3's `R_P = 20` or bump to `R_P = 22–26` (`R_P = 22` fits in the existing 32-row block with zero trace-length increase).
  3. **KAT & Yul overflow verification:** Independently cross-check all 148 round constants and diagonal `V` against upstream Plonky3 `p3_koala_bear`, and verify intermediate unreduced sums in `Poseidon2KoalaBear16.sol` (`< (36p)^3 < 2^{111}`).

#### R3 — FRI-STARK Verifier, Keccak Transcript, Soundness & 3-Layer Zero-Knowledge
- **Files:** `contracts/src/verifier/StarkVerifier.sol` (`631` LoC), `contracts/src/verifier/FriWhirCore.sol` (`53` LoC), `contracts/src/verifier/KeccakTranscript.sol` (`355` LoC), `prover-zk/src/prover.rs` (`925` LoC), `prover-zk/src/transcript.rs` (`174` LoC), `prover-zk/src/merkle.rs` (`91` LoC), `prover-zk/src/lib.rs` (`606` LoC).
- **Exact Design:**
  - **Profile `5/7/33/20`:** `LOG_TRACE_LEN = 10`, `LOG_BLOWUP = 5` ($\rho = 1/32$, $|D_0| = 32{,}768$), `DOMAIN_SHIFT = 3`, `FRI_NUM_ROUNDS = 7` (`FINAL_POLY_LEN = 8`), `FRI_NUM_QUERIES = 33`, `FRI_POW_BITS = 20`, `EXT_DEGREE = 6`, `EFFECTIVE_DIGEST_BYTES = 32`. Proof = **`124,124 B`**; `withdraw()` calldata = `124,356 B`; signed EIP-1559 RLP tx = `~124,524 B` (`+6,548 B` below Ethereum's `131,072 B` DevP2P cap).
  - **Pole-free DEEP-ALI (`R2-03`):** `(1 + lambdaDeg * X) * D(X)` with non-zero `lambdaDeg` sampled after `gamma`, eliminating the `1/X` Laurent pole that existed under `X * D(X)`.
  - **Transcript & config binding (`R2-04`):** `DOMAIN_SEPARATOR = "STARK_ETH_POOL_KOALABEAR_EXT6_V0_2"` followed immediately by `_absorbConfig` absorbing **all 8 verifier config immutables** (`LOG_TRACE_LEN`, `LOG_BLOWUP`, `FRI_NUM_ROUNDS`, `FRI_NUM_QUERIES`, `FRI_POW_BITS`, `EFFECTIVE_DIGEST_BYTES`, `DOMAIN_SHIFT`, `EXT_DEGREE`) before all 7 public inputs.
  - **Constructor soundness floor (`OPUS-07` / `OPUSV2-06`):** Enforces `(friNumQueries * logBlowup + 2 * friPowBits) >= 200` (**Johnson query+PoW `>= 100 bits`**, excluding slack and commit phase; `5/7/33/20` gives `205`), `pow(domainShift, 1 << logLde) != 1`, and `effectiveDigestBytes == 32`.
  - **Published soundness bounds (`OPUS-06` / `OPUSV2-03`):**
    - **`101.87 bits` proven classical BCIKS20 total soundness** over $\mathbb{F}_{p^6}$ ($m = 43$: commit phase $\approx 2^{-106.0}$, query+PoW $\approx 2^{-101.95}$).
    - **`173.55 bits` conjectured capacity soundness.**
    - **`~51 bits` proven post-quantum soundness in QROM** under conservative non-interactive Fiat-Shamir / BCS STARK analysis (Chiesa–Manohar–Spooner, TCC 2019). *(Note: `92.23 bits` reflects PoW-halving only without QROM Grover transcript/query-search loss.)*
  - **3-Layer Zero-Knowledge (`C-03` / `OPUS-11`):** (1) `288` CSPRNG trace rows (`144/144` rank for $4q+12 = 144$ trace/shifted observables) + `716` random active `path_bit` bits; (2) `5` overlapping quotient chunks (stride `896`, overlap `128`) blinded by `4` uniform degree-`<128` polynomials `B_0..B_3` (`67/67` $\mathbb{F}_{p^6}$ rank per boundary); (3) dedicated degree-`<1024` FRI/DEEP mask $M(X)$ (`QUOTIENT_COLS = 6`), with automated exact $\mathbb{F}_{p^6}$ Gaussian-elimination rank test (`test_zk_3layer_surjectivity_and_opus11_joint_layer3_rank`: joint `273 × 1024` matrix $A_M$ has rank **`197/197`** and `rank([A_M | A_K]) == 197`).
- **Primary Red-Team Questions:**
  1. Independently re-derive the BCIKS20 union bound (including DEEP-ALI line `(1 + lambdaDeg * X) * D(X)`, batching of `L = 60` functions, OOD exclusion `z == 0 || z in H || z in D_0 || g*z in D_0`, and QROM bounds).
  2. Formalize an analytical **ROM HVZK simulator proof** generalizing `OPUS-11`'s single-pattern automated rank test across arbitrary coset query patterns and Fiat-Shamir challenges.
  3. Audit Fiat-Shamir transcript order, `PoW` bit-masking (`FRI_POW_BITS`), RFC-6962 `0x00`/`0x01` domain separation, and FRI folding parity (`FriWhirCore.friFoldPair`).

#### R4 — Prover/Verifier Differential Parity & Yul Memory Safety
- **Files:** `prover-zk/src/*`, `prover-wasm/src/lib.rs` (`1,266` LoC), `web/src/crypto/poseidon2.ts` (`452` LoC), and all **37** `assembly ("memory-safe")` blocks in `contracts/src/` (`KeccakTranscript.sol`: 12, `Poseidon2KoalaBear16.sol`: 8, `StarkVerifier.sol`: 6, `KoalaBearExt6.sol`: 5, `KeccakMerkleVerifier.sol`: 3 [unused], `StarkPool.sol`: 2, `KoalaBear.sol`: 1).
- **Primary Red-Team Questions:**
  1. **Scratch-space & `--via-ir` safety:** Audit every Yul block writing past `mload(0x40)` without advancing the free-memory pointer under `solc 0.8.28` (`via_ir = true`, `optimizer_runs = 200`, `evm_version = cancun`), plus Cancun `mcopy` overlap semantics in `KeccakTranscript._ensureCapacity`.
  2. **Calldata bounds & encoding parity:** Verify every `calldataload` offset calculation in `StarkVerifier.sol` (`_computeDeepFromCalldata`, `_hashCalldataLimbsLeaf`, `_verifyMerklePathCalldata`) against `EXPECTED_PROOF_LEN` for *all* valid constructor configs (`q * logBlowup + 2 * pow >= 200`), and verify extreme `fee` (`0`, `DENOMINATION`, `u128::MAX` vs `uint256`) and `chainId` (`u64::MAX` vs JS `Number.MAX_SAFE_INTEGER`) boundaries across Rust, WASM, TypeScript, and Solidity.
  3. **Browser WASM CSPRNG & panic hygiene:** Audit `prover-wasm/src/lib.rs` `getrandom` failure paths and note `OPUS-14` (`console_error_panic_hook` / non-zeroized WASM linear memory).

---

## 4. Recommended External Auditor Reading Order & Pre-Built Verification Assets

### 4.1 Focused 2-Auditor Team Schedule (1 Cryptographer + 1 EVM/Yul Engineer)

By treating **GREEN** as a half-day checklist and leveraging pre-built fuzz/KAT suites, a 2-person team can put **~75% of a 10-day sprint directly onto RED (R1–R4)**:

| Days | Cryptographer (RED R1/R2/R3) | EVM / Yul Engineer (GREEN $\to$ AMBER $\to$ RED R1/R4) |
| :---: | :--- | :--- |
| **Day 1** | Read `SPEC-ZK.md`, `AUDITOR_HANDOFF_REDTEAM_DOSSIER.md` §1–2, and run `prover-zk` release + `OPUS-11` tests. Verify BCIKS20 (`101.87b`) & QROM (`~51b`) math independently in Python/Sage. | Run `forge test` (`93/93`), `forge build --sizes`, and `extract_returndata` IR check. Spot-check **GREEN** + **AMBER** (`StarkPool.sol`, `IncrementalMerkleTree.sol`, `IStarkVerifier.sol` — `433` LoC total). |
| **Days 2–3** | **R1 & R2 (Hash/Field):** Audit `prover-zk/src/{field,poseidon2}.rs`; verify Plonky3 KAT parity, Davies-Meyer `compress`, 2-perm `IV_COMMIT` sponge, and Poseidon2 `R_P = 20` algebraic margin (`ePrint 2026/150`). | **R1 & R2 (Yul):** Deep-audit `KoalaBear.sol` (`121`), `KoalaBearExt6.sol` (`348`), and `Poseidon2KoalaBear16.sol` (`504`) — SIMD lane bounds, `M2_*` offsets, Frobenius signs, norm `inv`, and all 14 Yul blocks. |
| **Days 4–6** | **R2 (AIR Under-Constraint Hunt):** Line-by-line review of `prover-zk/src/air.rs` (`555`) vs `Poseidon2Air.sol` (`674`) — all `186` constraints, selector zero-loci (`active`, `is_merkle`, `path_bit`), boundary rows, and 41-denom batch inverse. | **R3 & R4 (Verifier Yul & Transcript):** Deep-audit `StarkVerifier.sol` (`631`), `FriWhirCore.sol` (`53`), and `KeccakTranscript.sol` (`355`) — `calldataload` slices, scratch memory under `--via-ir`, `mcopy`, OOD exclusion, and `lambdaDeg` DEEP-ALI. |
| **Days 7–8** | **R3 (FRI & 3-Layer ZK Proof):** Audit `prover-zk/src/{prover,transcript,merkle}.rs` (`1,190`); verify `(1 + lambdaDeg * X) * D(X)` soundness, 8-constant config binding, and write formal ROM HVZK simulator review around `OPUS-11`. | **AMBER (Relayer & Client):** Audit `relayer/src/{server,chain,queue,localVerifier}.ts`, `prover-wasm/src/lib.rs`, and `web/src/{hooks/usePoolState,components/WithdrawTab,components/PendingWithdrawalBanner}.tsx`; verify `OPUS2-03` & `OPUSV2-01` gates. |
| **Days 9–10** | Joint differential fuzzing (Rust $\leftrightarrow$ WASM $\leftrightarrow$ Solidity edge inputs, custom PoC attempts against AIR & FRI), triage, and final report synthesis. | Joint PoC verification (malicious recipients, 63/64 gas sweeps, non-canonical Yul inputs, hostile RPCs), triage, and Mainnet gate sign-off. |

### 4.2 Pre-Built Verification Suites (Reproducible Baseline)

Auditors can verify every claim locally before writing custom PoCs:

| Layer | Command | Verified v0.2 Baseline | Key Security Properties Covered |
| :--- | :--- | :--- | :--- |
| **Solidity Contracts** | `cd contracts && forge test -vv` | **`93/93`** (12 suites) | Pool custody, `OPUS-01` pull-payment, `100`-root wraparound (`105` deposits), `100 ETH` boundaries, forced ETH, ABI malleability, `S-01..S-09`, full `5/7/33/20` E2E proof verification. |
| **Stateful & Stateless Fuzzing** | `cd contracts && forge test --match-path test/audit/DeepInvariant.t.sol --fuzz-runs 5000` | **`12,500`** invariant calls (`500 × 25`) + **`30,000`** stateless runs (`0` violations) | Continuous solvency, nullifier permanence, ring-buffer integrity, forced ETH isolation, random proof & public-input mutation rejection (`+14,000` runs in `SecurityStress.t.sol`). |
| **Native Rust Prover** | `cd prover-zk && cargo test --release --lib` *(full: `cargo test --release`)* | **`5/5`** lib (`15/15` incl. `5` adversarial + `5` deep_fuzz) | Plonky3 KATs, transcript parity, **`OPUS-11`** exact $\mathbb{F}_{p^6}$ Layer-3 joint ZK rank (`197/197`), `< 128 KiB` RLP cap, `4,603` wire mutations (`0` false accepts). |
| **WASM Prover** | `cd prover-wasm && cargo test` | **`5/5`** | Browser/Node parity for `prove_withdraw_profile`, `verify_proof_bytes`, note gen, and Merkle roots. |
| **Zero-Log Relayer** | `cd relayer && npm test` | **`39/39`** unit + **`5/5`** live Anvil E2E | `R3-04` local WASM `< 1 ms` junk / `~5–6 ms` worst-case pre-check, `G4V2-03` 8-immutable startup parity check, `OPUS-01` pull-payment relay, `8×` duplicate-nullifier flood, `R3-08` priority-fee floor. |
| **Browser Client E2E** | `cd web && node tests/e2e-ui-audit.mjs` | **`26/26`** Playwright Chromium | `0` forbidden single-nullifier RPCs, `0` receipt RPCs in relayer mode (`OPUS-03`), `G4V2-01` zero-RPC local `WithdrawalCredited` decoding, quantized fee quotes (`OPUS-08`), strict CSP (`B-09`). |

### 4.3 Prior AI Red-Team Reports to Read (Accelerators, Not Substitutes)

Three existing reports in `docs/audits/` document all prior internal/dual-model findings, PoCs, and remaining Mainnet gates so external auditors do not duplicate already-closed work:

1. **`docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md`** — Master consolidated registry of all prior rounds (`C-01..11`, `S-01..09`, `R2-01..10`, `B-01..17`, `OPUS-01..14`, `G4-01..07`), live Sepolia v0.2 addresses (6/6 Sourcify `exact_match`), and the 5-gate Mainnet checklist.
2. **`docs/audits/GEMINI4_V02_AUDIT.md`** — Independent v0.2 full-stack audit (0 Critical / 0 High / 1 Medium `G4V2-01` + 2 Low `G4V2-02/03`, all subsequently patched in `web/` and `relayer/`).
3. **`docs/audits/OPUS_V02_AUDIT.md`** — Independent v0.2 second-model deep audit (0 Critical / 0 High / 0 Medium / 3 Low / 5 Info), including standalone Python $\mathbb{F}_{p^6}$/BCIKS20 recomputation and 4 scratch PoCs (P1 non-claiming contract lock `OPUSV2-01`, P2 63/64 gas sweep, P3 hostile-recipient `+73.5k` gas bound, P4 Node WASM timing `0.42–5.90 ms`).

---

## 5. Summary of Open Pre-Mainnet Gates (Post-v0.2)

For fast scoping at audit kickoff, the only known open blockers separating ZeroCurve v0.2 (live on Sepolia) from Ethereum Mainnet are:

1. **Independent External Human Audits & Bug Bounty** (minimum two independent human reviews covering RED R1–R4 + funded public bounty).
2. **Code-Enforced Revert-Protected Private Builder Submission (`OPUS2-03`)** on Mainnet relayers to neutralize the `~4.97M` gas EIP-7623 early-revert calldata floor.
3. **Target-Hardfork Deploy-Gas Dry-Run (`B-06`) & Reproducible Release Pipeline (`B-11`)** (pinned `rust-toolchain.toml`, deterministic bytecode/WASM manifests, out-of-band PGP canary anchoring, and multi-operator relayer decentralization).
