# Pre-Honeypot Red-Team Audit: Outside-the-Box Chaos & Mainnet-Prague Adversarial Verification (ZeroCurve v0.2)

- **Commit Audited:** `759b91c` (**ZeroCurve v0.2** — `KoalaBearExt6` $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$, `5/7/33/20`, `124,124 B` proof, pole-free `(1 + lambdaDeg * X) * D(X)`, `R2-04` 8-constant config binding, pull-payment `StarkPool` with `100,000` gas cap + `claimPendingWithdrawal()`, `ROOT_HISTORY_SIZE = 100`, and relayer `PRIVATE_RPC_URL` Mainnet `OPUS2-03` enforcement).
- **Scope:** Outside-the-box cross-layer adversarial audit covering cyclic AIR wraparound & `KoalaBearExt6` algebra, Fiat-Shamir transcript framing & replay defenses, live Ethereum Mainnet Prague (`chainId = 1`) hostile EVM simulation, and launch-day / honeypot operational configurations (`Deploy.s.sol`, `web/src/config/deployments.ts`, `relayer/src/config.ts`).
- **Live Test Environment:** `anvil --chain-id 1 --hardfork prague` (Foundry `1.10.1`, Solc `0.8.28`, `--via-ir`, `optimizer_runs = 200`, `evm_version = cancun`), real v0.2 Rust proofs built from `prover-zk`.

---

## 1. Executive Verdict

| Deployment Target | Verdict | Rationale |
| :--- | :--- | :--- |
| **Mainnet 1-ETH Soundness Honeypot** | **GO** | **0 Critical / 0 High / 0 Medium vulnerabilities found.** Every cyclic wraparound boundary (`1023 -> 0`, `735 -> 736`, every 32-row block), `KoalaBearExt6` cyclotomic arithmetic/Frobenius invariant, `R2-04` 8-constant config binding, replay/MEV/dirty-ABI defense, pull-payment failover (reverting, OOG-loop, and reentrancy-attempting recipients + `claimPendingWithdrawal`), and forced-ETH (`CREATE` + `SELFDESTRUCT`) solvency invariant passed 100% live on Prague (`chainId = 1`). Keep `alphaLocked: true` in `web/src/config/deployments.ts` during the honeypot phase. |
| **Full Mainnet Public Launch (with Relayers)** | **GO (with standard launch checklist)** | `OPUS-01` pull-payment + `OPUS2-03` Mainnet `PRIVATE_RPC_URL` fail-closed guard eliminate recipient/mempool relayer griefing. Operators must still observe the `OTB-01` operational checklist: double-check `RPC_URL` chain before running `Deploy.s.sol`, live-test `~124.5 KB` tx acceptance on their chosen `PRIVATE_RPC_URL` builder, and set `mainnet.deployBlock` in `web/src/config/deployments.ts` before ever flipping `alphaLocked: false`. |

### Findings Summary (v0.2 `759b91c`)

| ID | Severity | Component | Title |
| :--- | :--- | :--- | :--- |
| **OTB-01** | **Low** | `Deploy.s.sol`, `deployments.ts`, `relayer` | Launch-day operational guardrails: no `EXPECTED_CHAIN_ID` assertion in `Deploy.s.sol`, `mainnet.deployBlock: 0n` full-history scan hazard if unlocked prematurely, and private-builder `124,472 B` tx-size / `4,975,560`-gas EIP-7623 verification checklist |
| **OTB-02** | **Informational** | `prover-zk/src/prover.rs` | OOD Schwartz-Zippel estimator uses `deg(C) = 5084` instead of `max(deg(C), deg(Z_H * Q)) = 5631` (`-0.147` conjectured bits `173.55 -> 173.40`; `0.00`-bit impact on strict proven BCIKS20 `101.87b`) |
| **OTB-03** | **Informational** | `StarkPool.sol` | Post-interaction `Withdrawal` / `WithdrawalCredited` events are safely guarded by `nonReentrant`; tight self-relay `gasLimit` under EIP-150 cleanly degrades to `claimPendingWithdrawal()` with zero fund loss |

---

## 2. Exact Mainnet (`chainId = 1`, Prague) Measured Gas & Byte Table (v0.2 `759b91c`)

All values below were measured empirically on live `anvil --chain-id 1 --hardfork prague` deploying via `contracts/script/Deploy.s.sol:Deploy` and proving real Depth-20 `Ext6` `5/7/33/20` STARK withdrawals with `prover-zk`:

| Operation / Metric | Measured Value (Prague, `chainId = 1`) | Protocol Limit / Budget | Headroom / Status |
| :--- | ---: | ---: | :--- |
| **`StarkVerifier(10,5,7,33,20,32,3)` deploy gas** | **`4,770,065` gas** | `16,777,216` EIP-7825 / `36M` block | **PASS** (`initcode 23,317 B`, `runtime 21,802 B` vs EIP-170 `24,576 B` — `2,774 B` headroom) |
| **`StarkPool(1 ETH, depth 20, 100 roots)` deploy gas** | **`3,231,605` gas** | `16,777,216` EIP-7825 / `36M` block | **PASS** (`initcode 14,421 B`, `runtime 12,275 B` vs EIP-170 `24,576 B` — `12,301 B` headroom) |
| **Cold 1st `deposit()` gas (`leaf 0`)** | **`2,158,274` gas** | `16,777,216` EIP-7825 | **PASS** (signed RLP `155 B`; 20x Poseidon2 compressions + cold SSTOREs) |
| **Warm 2nd `deposit()` gas (`leaf 1`, `0/0` witness)** | **`2,138,224` gas** | `16,777,216` EIP-7825 | **PASS** (`-20,050` gas vs cold leaf 0) |
| **Direct `StarkVerifier.verifyProof(...)` estimate** | **`11,014,825` gas** | `16,777,216` EIP-7825 | **PASS** (`5/7/33/20` `Ext6`, `124,124 B` proof; `101.87b` BCIKS20 / `102.50b` Johnson / `173b` conj.) |
| **Real `chainId = 1` `withdraw()` (relayed, `fee = 0.01 ETH`)** | **`11,119,310` gas** | **`< 16,777,216` EIP-7825** | **PASS (`5,657,906` gas headroom)** |
| **Real `chainId = 1` `withdraw()` (self-relay, `fee = 0`)** | **`11,111,305` gas** | **`< 16,777,216` EIP-7825** | **PASS (`5,665,911` gas headroom)** |
| **Serialized STARK proof length (`5/7/33/20` `Ext6`)** | **`124,124` B** | — | Exact match to `EXPECTED_PROOF_LEN()` |
| **Full `withdraw(...)` ABI calldata length** | **`124,356` B** | — | `656` zero bytes + `123,700` non-zero bytes = `495,456` EIP-7623 tokens |
| **Signed EIP-1559 RLP `withdraw()` tx length** | **`124,472` B** | **`<= 131,072` B** (`128 KiB` DevP2P) | **PASS (`6,600 B` / `6.45 KiB` headroom)** |
| **EIP-7623 Early-Revert gas (`NullifierAlreadySpent`)** | **`4,975,560` gas** | Floor = `21,000 + 10 * 495,456` | **EXACT MATCH (`0` gas delta; `2.48x` pre-Prague `2,002,824` intrinsic)** |
| **Pull-payment `withdraw()` to reverting recipient** | **`11,140,865` gas** | `< 16,777,216` EIP-7825 | **PASS** (tx SUCCEEDS; relayer paid `0.01 ETH`; `pendingWithdrawals = 0.99 ETH`) |
| **Pull-payment `withdraw()` to OOG infinite-loop recipient** | **`11,240,529` gas** | `< 16,777,216` EIP-7825 | **PASS** (tx SUCCEEDS; burn capped by `100,000` gas limit, `+121,219` total overhead; relayer paid) |
| **Pull-payment `withdraw()` to reentrancy recipient** | **`11,152,648` gas** | `< 16,777,216` EIP-7825 | **PASS** (`nonReentrant` blocked reentrant call; relayer paid; credited `0.99 ETH`) |
| **`claimPendingWithdrawal()` gas (all 3 recipients)** | **`39,899` gas** | — | **PASS** (`0.99 ETH` transferred; 2nd claim reverts `NothingToClaim`, `0x969bf728`) |

---

## 3. Detailed Findings

### [OTB-01] Low — Launch-Day Operational Guardrails (`Deploy.s.sol`, `deployments.ts`, `relayer`)

- **Locations:** `contracts/script/Deploy.s.sol:75-216`, `web/src/config/deployments.ts:85-106`, `relayer/src/config.ts:171-224`, `relayer/.env.example:7-13`
- **Verified Improvements in v0.2 (`759b91c`):**
  - `Deploy.s.sol` Natspec defaults (`lines 36-42`) now accurately match the `5/7/33/20` (`124,124 B`) Solidity constants (`lines 51-57`).
  - `web/src/config/deployments.ts` keeps `mainnet.alphaLocked: true` (enforced across `DepositTab.tsx`, `WithdrawTab.tsx`, `App.tsx`, `AlphaBanner.tsx`) and `OPUS2-02` / `G4-02` (`stripPublicNetworkContracts`) prevents untrusted `localStorage` contract overrides on Sepolia and Mainnet.
  - `relayer/src/config.ts:176-186,222-224` **and** `relayer/src/chain.ts:207-212` (`OPUS2-03`) fail closed on Ethereum Mainnet (`chainId = 1`) — even when `CHAIN_ID` is omitted from `.env` — unless `PRIVATE_RPC_URL` is set or the operator explicitly overrides `ALLOW_PUBLIC_MEMPOOL_MAINNET=true`.
- **Remaining Operational Footguns to Watch on Launch Day:**
  1. **No `EXPECTED_CHAIN_ID` guard in `Deploy.s.sol`:** `run()`, `deployStandardSuite()`, and `deploySepoliaSuite()` do not assert an optional `EXPECTED_CHAIN_ID` env var. Also note `deploySepoliaSuite()` deploys 5 pools including `0.01 ETH`, which on Mainnet becomes unrelayable whenever `maxFeePerGas > ~0.75 gwei` (`13.225M` margined gas baseline x `1.10x` buffer = `~14.55M` effective gas units). For the 1-ETH Soundness Honeypot, invoke `Deploy.s.sol:Deploy` (`run()`, default `1 ether`, zero `VERIFIER_*` overrides) and verify on-chain that `EXT_DEGREE=6`, `LOG_BLOWUP=5`, `FRI_NUM_ROUNDS=7`, `FRI_NUM_QUERIES=33`, `FRI_POW_BITS=20`, `EXPECTED_PROOF_LEN=124124`, `ROOT_HISTORY_SIZE=100`, `RECIPIENT_TRANSFER_GAS_LIMIT=100000`.
  2. **`mainnet.deployBlock: 0n` hazard (`web/src/config/deployments.ts:103`):** Completely safe while `alphaLocked: true` and `pools` are empty `""`, but operators MUST populate the exact Mainnet deployment block number before ever flipping `alphaLocked: false` (otherwise `fetchPoolLogsChunked` scans 21M+ Mainnet blocks from block `0` in `40,000`-block chunks).
  3. **Private builder `124,472 B` tx-size cap & EIP-7623 early-revert floor:** Signed `5/7/33/20` withdrawals are **`124,472 B`** RLP (`6,600 B` under the `131,072 B` DevP2P cap). Before running a Mainnet relayer, verify your `PRIVATE_RPC_URL` builder accepts `~124.5 KB` EIP-1559 payloads; never enable `ALLOW_PUBLIC_MEMPOOL_MAINNET=true` without accepting that any front-run `NullifierAlreadySpent` revert burns **`4,975,560` gas** on Prague (exact EIP-7623 floor verified live).

---

### [OTB-02] Informational — Prover OOD Schwartz-Zippel Degree Constant (`5084` vs `5631`)

- **Locations:** `contracts/src/verifier/Poseidon2Air.sol:156-163`, `prover-zk/src/prover.rs:116,152`
- **Details:** Max AIR constraint numerator degree is `deg(C) = 1023 + 992 + 3 * 1023 = 5084` (honest `deg(Q) <= 4060`), while the 5 overlapping quotient chunks `Q_0..Q_4` (stride `896`, each bounded to `deg <= 1023` by `(1 + lambdaDeg * X) * D(X)`) allow worst-case RHS degree `deg(Z_H * sum_k X^{896k} Q_k) = 1024 + (4 * 896 + 1023) = 5631`.
- **Soundness Impact:** Polynomial identity $C(X) \equiv Z_H(X) \cdot \tilde{Q}(X)$ still strictly guarantees $Z_H(X) \mid C(X)$ (and forces $\deg(\tilde{Q}) \le 4060$). Over $\mathbb{F}_{p^6}$ ($|\mathbb{F}_{p^6}| \approx 2^{185.6}$), using `5631.0` instead of `5084.0` shifts conjectured security by `-0.147` bits (`173.55 -> 173.40` bits) and has **`0.00`-bit** impact on strict proven BCIKS20 security (`101.87` bits, dominated by FRI query + PoW error).

---

### [OTB-03] Informational — Pull-Payment Event Ordering & Tight-Gas EIP-150 Behavior

- **Locations:** `contracts/src/pool/StarkPool.sol:170-192`
- **Details:**
  - `WithdrawalCredited` and `Withdrawal` are emitted after `_safeTransferEth(relayer, fee)` and `_tryTransferEthBounded(recipient, recipientAmount, 100_000)` (triggering `forge-lint` `reentrancy-events` warnings). Because `nonReentrant` (`_reentrancyLock == 2`) wraps `deposit()`, `withdraw()`, and `claimPendingWithdrawal()`, reentrant calls from a hostile recipient cannot reorder or fabricate pool events — verified live on Prague (`reenterSucceeded == false`).
  - If a self-relayer submits `withdraw()` with a tight `gasLimit` leaving `< 101,600` gas after `VERIFIER.verifyProof`, EIP-150 (63/64 rule) caps forwarded gas to `< 100,000`; if a smart-contract recipient fails under that reduced gas, `_tryTransferEthBounded` safely credits `pendingWithdrawals[recipient]`, allowing full recovery via `claimPendingWithdrawal()` (`39,899` gas).

---

## 4. Adversarial Verification Matrix (v0.2 `759b91c`)

### Vector 1: Cyclic Wraparound (`1023 -> 0`), `KoalaBearExt6` Algebra, & Edge-Case Witnesses

| Check | Result | Verification Summary |
| :--- | :--- | :--- |
| **`KoalaBearExt6` ($\Phi_{18}(X) = X^6 - X^3 + 1$) field algebra** | **PASS** | Independently verified via Python: $p = \text{0x7f000001} \equiv 11 \pmod{18}$, $\operatorname{ord}_{18}(p) = 6 = \varphi(18)$ $\implies \Phi_{18}(X)$ is irreducible over $\mathbb{F}_p$. Verified `mul` (`M2_7`/`M2_5`/`M2_3` zero-underflow on worst-case `[0, p-1, ..., p-1]`), `frob` ($\phi(a) = a^p$), `frob3` ($\phi^3(a) = a^{p^3}$), `_normDot`, `inv`, and SIMD `add`/`sub` zero cross-lane carry/borrow (`2(p-1) < 2^32`). |
| **All `Poseidon2Air` powers, inverses & round constants** | **PASS** | Verified all 25 `twoAdicGenerator(0..24)`, all 13 `G_*` powers (`G_29..G_1023`), `INV_32`, `INV_1024`, `INV_TWO`, `INTERNAL_DIAG` parity across `Poseidon2Air.sol` & `Poseidon2KoalaBear16.sol`, and `domainShift = 3` strictly outside $H_{\text{LDE}}$. |
| **Control schedules (`active`, `is_merkle`) & wraparound `1023 -> 0`** | **PASS** | `active` uniquely pinned to `1` on `0..735` and `0` on `736..1023` (vanishes at `g^735` and `g^1023`). `is_merkle` uniquely pinned to `0` on `0..95` & `736..1023`, `1` on `96..735` (double-locks `is_merkle[0] == is_merkle[1023] == 0` across wraparound). |
| **Padding rows `736..1023` & inter-block transitions (`31->32`, `63->64`, `95->96`, `127..703`, `735->736`)** | **PASS** | Zero leakage from padding rows `736..1023` into row `0` or active rows. Every 32-row block boundary enforces exact nullifier carry (`aux[0..63]`), sponge absorption (`l63`), Merkle Davies-Meyer feed-forward (`merkle29`), and 20-level Merkle routing (`chainSel`). |
| **Pole-free DEEP-ALI `(1 + lambdaDeg * X) * D(X)` (`R2-03`)** | **PASS** | Sampling non-zero `lambdaDeg` in $\mathbb{F}_{p^6}^*$ after OOD evaluations closes the `1/X` pole at `X = 0` while enforcing strict `deg(T_j), deg(Q_k), deg(M) <= 1023`. Base-field trace leaf commitments prevent extension-field trace cheating. |
| **Edge-case witnesses (`ZERO_VALUE`, `secret=0`, `nullifier=0`, `secret==nullifier`, depth-0 shortcut)** | **PASS (Live)** | `deposit(ZERO_VALUE)` reverts (`0xcecf2554`); proving membership of `ZERO_VALUE` requires ~$2^{248}$ sponge preimage; depth-0 shortcut (`commitment == root`) impossible because `is_merkle == 1` is forced across all 20 blocks. Real `secret=0, nullifier=0` note deposited (`2,138,224` gas) and withdrawn (`11,111,305` gas) live on Prague with zero algebraic singularities. |

### Vector 2: Transcript Framing, `R2-04` Config Binding, Replay, MEV, & Duplicate FRI Indices

| Check | Result | Verification Summary |
| :--- | :--- | :--- |
| **Transcript framing & `R2-04` 8-constant config binding** | **PASS (Live)** | Fixed-width transcript (`DOMAIN_SEPARATOR` + 8 uint256 config constants + 7 public inputs + fixed-width roots/Ext6/4-byte PoW). Empirically confirmed live on Prague: our valid `5/7/33/20` proof was **rejected** (`AirConstraintMismatch`, `0xbcee93f7`) by a separately deployed `5/7/33/18` `StarkVerifier` (which passes the `OPUS-07` `>= 200` Johnson floor `33*5 + 2*18 = 201`). |
| **Sepolia (`11155111`) -> Mainnet (`1`) replay** | **PASS (Live)** | Real Sepolia proof with identical `(secret, nullifier, commitment, root)` as Mainnet leaf 0 reverted immediately with `AirConstraintMismatch` (`0xbcee93f7`). |
| **Pool A -> Pool B (`chainId = 1`, identical root) replay** | **PASS (Live)** | Identical commitment deposited into Pool B (identical Merkle root); Pool A proof replayed on Pool B reverted with `AirConstraintMismatch` (`0xbcee93f7`). |
| **MEV tamper (`recipient`, `relayer`, `fee + 1`, `fee - 1`)** | **PASS (Live)** | All 4 parameter mutations reverted immediately at AIR OOD (`0xbcee93f7`). |
| **Duplicate & boundary FRI query indices (`0`, `16383`)** | **PASS** | `StarkVerifier.sol:244-248` verifies each of the 33 i.i.d. queries (`cosetIdx = tr.sampleBits(14)` in `[0, 16383]`, pairing `(idx0, idx0 + 16384)` up to `32767`) independently without deduplication. Collisions (`~3.17%` probability across 33 queries) verify cleanly and are already accounted for in standard i.i.d.-with-replacement FRI soundness bounds (BCIKS20 `101.87b` / Johnson `102.50b`). |

### Vector 3: Live Mainnet Prague (`chainId = 1`) Hostile EVM & Pull-Payment Suite

| Hostile Test Case | Expected Behavior | Live Prague v0.2 Result |
| :--- | :--- | :--- |
| `deposit(bytes32(0))` / `deposit(ZERO_VALUE)` | Revert `InvalidZeroCommitment` | **PASS** (`0xcecf2554`) |
| `deposit(non-canonical limb 0 = 0x7f000001)` / `limb 7 = 0xffffffff` | Revert `NonCanonicalCommitment` | **PASS** (`0xc3044dca`) |
| `deposit(duplicate commitment)` | Revert `CommitmentAlreadySubmitted` | **PASS** (`0x2cdc62bd`) |
| `deposit(wrong msg.value)` / plain ETH `receive()` | Revert `InvalidDepositValue` / `DirectEthNotAccepted` | **PASS** (`0x506c68ee` / `0x867783b7`) |
| Dirty ABI upper-96-bit padding (`0xdeadbeef`) on `recipient`, `relayer`, and direct `PublicInputs.poolAddress` | Strict ABI decoder revert | **PASS** (empty revert `0x` before function body) |
| Forced `0.5 ETH` via same-tx EIP-6780 `CREATE` + `SELFDESTRUCT` | Accounting & `claimPendingWithdrawal()` 100% solvent | **PASS** (PoolA balance `3.00 -> 3.50 ETH`; after all 5 withdrawals including 3 pull-payment claims, exact `0.50 ETH` remained; `0` wei leaked) |
| Reverting recipient contract (`revert("HOSTILE_REVERT")`) | Settle, pay relayer, credit `0.99 ETH`, claimable once | **PASS** (`11,140,865` gas; claimed `0.99 ETH` in `39,899` gas; 2nd claim reverted `0x969bf728`) |
| OOG infinite-loop recipient contract (`while(true){}`) | Gas burn capped at `100,000`; settle, pay relayer, credit `0.99 ETH`, claimable | **PASS** (`11,240,529` gas, `+121,219` overhead; claimed `0.99 ETH` in `39,899` gas; 2nd claim reverted `0x969bf728`) |
| Reentrancy-attempting recipient (`claimPendingWithdrawal()` inside `receive()`) | Blocked by `nonReentrant`; settle, credit `0.99 ETH`, claimable | **PASS** (`reenterSucceeded == false`; `11,152,648` gas; claimed `0.99 ETH` in `39,899` gas) |
| Early revert on spent nullifier (`124,124 B` proof) | Revert `NullifierAlreadySpent` at exact EIP-7623 floor | **PASS** (`4,975,560` gas == `21,000 + 10 * 495,456`, `0` delta) |
