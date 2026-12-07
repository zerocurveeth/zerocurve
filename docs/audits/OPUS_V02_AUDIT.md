# ZeroCurve v0.2 (`Ext6` `5/7/33/20`): Independent Deep Mainnet-Readiness Audit (Auditor B)

- **Reviewer:** Auditor B, independent second-model red team (Claude Opus 5.5, high reasoning). Same reviewer as `OPUS_INDEPENDENT_AUDIT.md` (`OPUS-01`..`OPUS-14`) and `OPUS_ROUND2_REAUDIT.md` (`OPUS2-01`..`OPUS2-09`).
- **Date:** 2026-12-07
- **Baseline:** repository `HEAD` = `7584862` ("ZeroCurve v0.2 (Mainnet-Grade): F_p6 101.87b proven soundness, pull-payment pool, 100-root history, local relayer STARK pre-check, live Sepolia v0.2"). All `file:line` references are to this commit.
- **Method:**
  - Read the full v0.2 diff (`edad13f..7584862`, 87 files) and re-read every changed contract, prover, relayer and web module end to end.
  - Diffed `Poseidon2Air.sol`, `StarkVerifier.sol`, `KeccakTranscript.sol`, `KeccakMerkleVerifier.sol` and `FriWhirCore.sol` against v0.1 after normalizing `Ext4`→`Ext6` and whitespace. Apart from the `Ext6` type migration, the only logic changes are the ones this report reviews (packing layout, `lambdaDeg`, config absorption, constructor floor, proof-length formula).
  - Re-derived the `F_{p^6}` algebra and soundness numbers independently in Python.
  - Wrote three new Foundry proofs of concept and two Node harnesses. All of them ran in a scratch directory outside the repository.
  - Made read-only `eth_call`s to the live Sepolia v0.2 deployment.
  - Did not edit any source file. This report is the only file written.

### Executed checks

| Suite | Result |
| :--- | :--- |
| `contracts`: `forge test` | **93/93 pass** (12 suites). Deep invariant handler: `withdrawValid` 1,394 calls with 0 reverts. |
| `prover-zk`: `cargo test --release --lib` | **5/5 pass**, including the new `OPUS-11` joint Layer-3 rank test and the `101.8 b` / 124,124 B regression. |
| `relayer`: `npm run typecheck` | **PASS** |
| `relayer`: `npm test` | Unit tests: **37/37 pass**. Live Anvil e2e: **4/5 pass, run twice**. In both runs the only failure was the HTTP-latency assertion of the `R3-04` e2e test: median 21.50 ms, then 21.73 ms, against a `< 20 ms` threshold (see `OPUSV2-05`). Its functional assertions (400 response, local-rejection message, local verify `< 20 ms`) passed. |
| `web`: `npm run typecheck` | **PASS** |
| `web`: `node web/tests/e2e-ui-audit.mjs` | **25/26 as shipped.** `T1.1b` fails on a stale v0.1 Sepolia address (see `OPUSV2-04`). A scratch copy with only that literal corrected gives **26/26**. |
| Python `F_{p^6}` and soundness check | `ord_18(p) = 6`, so `X^6 - X^3 + 1 = Φ_18` is irreducible. `mul`, `frob`, `frob3` and `inv` match the reference on 3,000 random inputs plus the all-`(p-1)` worst case. BCIKS20 under the project formula gives **101.865 b**. |
| Live Sepolia (read-only `cast call`) | Verifier `0x4fb8…7623` returns `EXPECTED_PROOF_LEN = 124124`, `5/7/33/20`, `DOMAIN_SHIFT = 3`, `EXT_DEGREE = 6` and `DOMAIN_SEPARATOR = "STARK_ETH_POOL_KOALABEAR_EXT6_V0_2"`. All 5 pools report the right denomination, that verifier, `ROOT_HISTORY_SIZE = 100` and `RECIPIENT_TRANSFER_GAS_LIMIT = 100000`. |

### New proofs of concept (scratch only)

| PoC | Result |
| :--- | :--- |
| **P1: non-claiming contract recipient** (`OPUSV2-01`) | Withdrawing to a contract with no `receive`/`fallback` succeeds and burns the note. It credits `0.99 ETH` to an address that can never call `claimPendingWithdrawal()`. Nobody else can claim it. **Reproduced.** |
| **P2: 63/64 gas sweep against a Safe-like recipient** | 120 gas limits from 60k to 179k. Result: 51 calls revert, 69 pay the recipient, **0 are credited**. A malicious transaction sender cannot push a cheap recipient into the pull-payment path. |
| **P3: hostile-recipient gas bound** | A withdrawal to a gas-burning reverting recipient costs **+73,526 gas** over an EOA recipient. That is far below the relayer's 15 % (~1.68M) gas margin, so code that appears at execution time cannot make the withdrawal run out of gas. |
| **P4: WASM `verify_proof_bytes` timing** (Node, vendored bundle) | Valid proof: **5.90 ms** median. Proof with the last byte flipped (passes PoW, fails at the last query): **5.50 ms**. Wrong recipient, fee or chain, flipped PoW witness, or all-zero proof: **0.42–0.51 ms**. |

---

## 1. Executive Verdict

**New findings in this round:** **0 Critical, 0 High, 0 Medium, 3 Low, 5 Info.** No new issue lets anyone forge a withdrawal, double-spend, or steal pool funds, and none breaks zero-knowledge.

| Target | Verdict |
| :--- | :--- |
| **Sepolia Alpha (testnet ETH only)** | **SHIP / continue operating.**<br>• The `F_{p^6}` verifier, the AIR (unchanged apart from the type migration), the pull-payment pool and the 100-root ring buffer are sound and complete as far as I can determine.<br>• The live deployment matches the source configuration.<br>• Before widening promotion, fix the two broken regression tests (`OPUSV2-04`, `OPUSV2-05`) and add a contract-recipient warning in self-relay mode (`OPUSV2-01`). |
| **Ethereum Mainnet: code and cryptography** | **The cryptographic blocker is CLOSED.** Proven soundness over `F_{p^6}` is **101.87 b classical**, which I reproduced. The extension field, Frobenius inversion, `(1 + λX)·D(X)` degree tightening, config absorption and Yul packing are correct.<br>**The contract-layer `OPUS-01` drain is CLOSED.**<br>**Remaining technical blockers before an operated Mainnet relayer:**<br>1. `OPUS2-03` (**open**): any early revert still costs ≈ 4.97M gas at the EIP-7623 floor, and revert-protected submission is not enforced in code.<br>2. `OPUS2-01` (**partial**): the global pre-parse bucket can be exhausted, and `.env.example` still defaults to `TRUST_PROXY=false`.<br>3. Reproducible builds (`B-11`): no pinned toolchain, and the Plonky3 KAT commit is not cited.<br>4. Cheap fixes for `OPUSV2-01` and `OPUSV2-02` (pull-payment UX). |
| **Ethereum Mainnet: process** | **NO-SHIP until external human audits are done** (two independent audits plus a bug bounty, per dossier Gate 1). This review does not replace them. |
| **Tornado Cash Classic privacy parity** | **At parity on the on-chain and cryptographic layers, and on most client rows. Not "EXCEEDS" overall.**<br>• **At parity or better:** constant-size proofs, canonical nullifiers, no admin keys, a 100-root history (Tornado uses 30), relayer `/job` settlement status (`OPUS-03`), quantized fees (`OPUS-08`), and contract-override isolation on public networks (`OPUS2-02`, now fixed).<br>• **Classical soundness:** 101.87 b proven, on par with Groth16 at roughly 100–128 b classical.<br>• **Below Tornado:**<br>  (1) Relayer censorship resistance: one default relayer, and shared global buckets (`OPUS2-01`).<br>  (2) Fail-safety for contract recipients: Tornado reverted, while v0.2 burns the note and can lock funds permanently (`OPUSV2-01`).<br>• **Overstated:** the "post-quantum 92.23 b" figure. Under the standard QROM analysis of Fiat-Shamir STARKs, generic quantum soundness is about 51 b (`OPUSV2-03`). |

**Scorecard of prior findings:**

| Status | Findings |
| :--- | :--- |
| **CLOSED (19)** | `OPUS-01`, `03`, `04`, `06`, `07`, `08`, `09`, `10`, `11`; `OPUS2-02`; `R2-03`; `R2-04`; `R3-04`; `R3-06`; `G4-01`, `G4-02`, `G4-03`, `G4-04`, `G4-05` |
| **PARTIAL (5)** | `OPUS-02`, `OPUS-05`, `OPUS-12`; `OPUS2-01`; `G4-06` |
| **OPEN (3)** | `OPUS-13`, `OPUS-14` (accepted operator/hygiene items); `OPUS2-03` (Mainnet blocker) |

---

## 2. Closure Verification Table

| ID (prior sev.) | v0.2 status | Evidence (`file:line`) and reasoning |
| :--- | :--- | :--- |
| **OPUS-01** (MED) contract-recipient relayer gas drain | **CLOSED (contract layer)** | `StarkPool.sol:174-180`: the recipient push is `_tryTransferEthBounded(recipient, amount, 100_000)` (`:202-209`, `call(gasLimit, …, 0,0,0,0)`, no returndata copy). On failure it credits `pendingWithdrawals[recipient]` (`:177`) and the withdrawal still settles: nullifier spent at `:162`, relayer paid first at `:170-172`, `Withdrawal` emitted at `:182`.<br>`claimPendingWithdrawal()` (`:186-192`) follows checks-effects-interactions and is `nonReentrant`. All three entry points share one lock (`:72-77`).<br>What I attacked:<br>• Reverting, reentrant and gas-burning recipients: settled, credited, no relayer loss (P3: at most +73.5k gas, against a ~1.68M margin at `relayer/src/fees.ts:88-102`).<br>• 63/64 gas manipulation: cannot force crediting of a cheap recipient (P2, 0/120). After a callee runs out of gas, the leftover 1/64 cannot pay the 22.1k `SSTORE`, so the whole transaction reverts instead.<br>• EIP-7702 delegated EOAs: same behaviour as a contract. The EOA can claim after it changes its delegation.<br>• `fee == DENOMINATION` skips the push (`:175`); covered by `StarkPool.t.sol:394-411`.<br>The relayer-gas root cause is closed. New side effect: `OPUSV2-01`. The residual early-revert cost is `OPUS2-03`. |
| **OPUS-02** (MED) rate-limit exhaustion | **PARTIAL** | Fixed: junk proofs no longer consume the strict bucket. Local WASM verification (`relayer/src/server.ts:711-741`) runs **before** the strict limiter (`:743-756`), the nullifier guard (`:758`) and any RPC (`:820+`).<br>Still open: the global pre-parse bucket (`:253-260`, `max(10×global, 600)`/min, charged at `:626`) is shared by every client and can be exhausted by a distributed client, as in Round 2 PoC P2. |
| **OPUS-03** (MED, privacy) post-relay RPC timing | **CLOSED** (unchanged) | `web/src/components/WithdrawTab.tsx:651-731` polls only `/job/:txHash`. E2E `T3.5` passed: 0 receipt RPCs and 0 post-relay RPC burst. |
| **OPUS-04** (MED, cond.) storage overrides | **CLOSED** (residual `OPUS2-09`, Info) | `web/src/config/deployments.ts:329-336` strips `pools`, `verifierAddress` and `deployBlock` on public networks on both load (`:338-357`) and save (`:359-373`). The `allowCustomContracts` flag is no longer read from storage. A custom RPC or relayer raises a banner (`web/src/App.tsx:83-93`, `:160-185`).<br>The corrected `T1.1b` passes. The path-gateway banner (`App.tsx:151-159`) is still advisory only (`OPUS2-09`). |
| **OPUS-05** (LOW) self-consistent stale RPC | **PARTIAL** (unchanged; adequate for a Low) | The relayer `latestRoot` cross-check is still tied to Fetch Quote (`WithdrawTab.tsx:489-497`) and warns without blocking. |
| **OPUS-06** (LOW / Mainnet blocker) proven soundness | **CLOSED** | `prover-zk/src/prover.rs:133-164`. My independent Python recomputation gives **101.865 b** (best `m = 43`; commit `2^-106.0`, query+PoW `2^-101.95`). Adding the extra `λ`-line term for `(1+λX)·D` gives 101.864 b; counting `L = 60` functions gives 101.863 b. Both are negligible.<br>Rate-1/8 profile: 100.53 b. For comparison, v0.1 `F_{p^4}` was 69.47 b.<br>Conjectured bound: 173.55 b. The PQ caveat is in `OPUSV2-03`. |
| **OPUS-07** (LOW) conjectured constructor floor | **CLOSED** (semantics caveat `OPUSV2-06`, Info) | `StarkVerifier.sol:95-105` now requires `q·logBlowup + 2·pow ≥ 200`, i.e. Johnson query+PoW ≥ 100 b instead of the conjectured `≥ 80`. The live configuration gives 205. |
| **OPUS-08** (LOW, privacy) unquantized fee fallback | **CLOSED** (unchanged) | `WithdrawTab.tsx:506-535`; E2E `T3.5b` passed. |
| **OPUS-09** (LOW) nonce reconciliation | **CLOSED in code** (operational residual: sticky RPC) | `relayer/src/queue.ts:143-279`; timeout reconciliation is now serialized (`server.ts:492-506`). |
| **OPUS-10** (INFO) digest bounds | **CLOSED** | `docs/THREAT_MODEL.md:37` and paper `:225` state the `~2^124` classical and `~2^83` BHT bounds. |
| **OPUS-11** (INFO) Layer-3 joint ZK rank | **CLOSED** (executable evidence) | `prover-zk/src/lib.rs:256-551` builds the joint 273×1024 `F_{p^6}` matrix of `M(z)`, `M(±x_i)`, all FRI siblings and the final polynomial under `(1+λX)·D`. It asserts rank 197 and `rank([A_M | A_K]) = rank(A_M)`, i.e. the image of the witness polynomials lies inside the image of the mask. The test passed.<br>Residual (Info): only one worst-case coset pattern and one random challenge set are tested. A written simulator proof is still advisable for the external audit. |
| **OPUS-12** (INFO) documentation drift | **PARTIAL** | The `StarkVerifier` NatSpec is now correct (`:11-28`). Remaining drift is listed in `OPUSV2-08`. |
| **OPUS-13** (INFO) frame / connect hardening | **OPEN** (operator item) | The repository still contains no hosting-header configuration for the web app. |
| **OPUS-14** (INFO) secret hygiene | **OPEN** (accepted) | `console_error_panic_hook` is still installed (`prover-wasm/src/lib.rs:100`, `:650`, `:670`, `:683`); no zeroization. |
| **OPUS2-01** (MED) documented proxy collapses buckets | **PARTIAL** | The README recipe is fixed: `header_up X-Forwarded-For {remote_host}` with `TRUST_PROXY=true` (`relayer/README.md:197-210`). It overwrites rather than appends, which is correct with `TRUST_PROXY_HOPS=1` (`server.ts:97-122`).<br>Still open:<br>(1) `relayer/.env.example:55` still ships `TRUST_PROXY=false` next to the "use 127.0.0.1 behind Caddy" comment (`:17`), and there is no startup guard for loopback with `TRUST_PROXY=false`.<br>(2) Global buckets remain shared (`OPUS-02`). |
| **OPUS2-02** (MED, cond.) opt-in in attacker-writable storage | **CLOSED** (minor residual) | The `allowCustomContracts` flag is session-only. Public-network contract overrides are never persisted or loaded (`deployments.ts:324-373`). A custom relayer raises a banner (`deployments.ts:433-439`, `App.tsx:92-93`, `:169`, `:180`).<br>Corrected `T1.1b`: tampered `0x1111…` ignored, banner shown, `33333333` and `allowCustomContracts` never persisted.<br>Residual (Info): `enableExplorerLinks` still loads from storage with no banner (`deployments.ts:277-279`, `:401-402`), and the storage key is not tied to the build hash. |
| **OPUS2-03** (MED for Mainnet) early-revert EIP-7623 floor | **OPEN** | Pull-payment does not address it. Broadcast still goes through `walletClient.writeContract` to `RPC_URL` (`relayer/src/chain.ts:449`). Revert-protected submission is only a README recommendation (`relayer/README.md:22`). The dossier correctly keeps this open (Gate 3). |
| **R2-03** `X·D(X)` pole / degree tightening | **CLOSED** | Verifier `StarkVerifier.sol:222-229`: `lambdaDeg` is sampled after `γ` and resampled while zero. `:505-509` multiplies `rawDeep` by `1 + λ·x`. FRI tests degree `< 2^{10}` (`FINAL_POLY_LEN = 2^{10-7} = 8`, `:120`).<br>Prover parity: `prover.rs:230-236`, `:483-534`; verifier mirror `:767-842`.<br>Soundness argument: `D` is fixed on `D_0` before `λ` is drawn, since it depends only on committed oracles, `z`, the OOD values and `γ`. `(1+λX)·D = D + λ·(X·D)` is a line, so if more than ≈ list-size/`|F|` values of `λ` pass, `D` and `X·D` agree with degree-`<1024` polynomials on a common set. That forces `D` to agree with a degree-`≤1022` polynomial. The pole at `-1/λ` is chosen after commitment.<br>`λ = 0` is rejected on both sides. `-1/λ ∈ D_0` has probability ≈ `2^{-171}`. |
| **R2-04** config not in transcript | **CLOSED** | `StarkVerifier.sol:157-159`, `:253-262` absorb `LOG_TRACE_LEN, LOG_BLOWUP, FRI_NUM_ROUNDS, FRI_NUM_QUERIES, FRI_POW_BITS, EFFECTIVE_DIGEST_BYTES, DOMAIN_SHIFT, EXT_DEGREE` immediately after `DOMAIN_SEPARATOR`, before the public inputs.<br>The Rust order is identical (`prover.rs:186-195`). The new domain separator `…_EXT6_V0_2` (`:32`) separates v0.2 transcripts from v0.1 transcripts.<br>Dead code: `WhirVerifier.sol`, `WhirVerifier.t.sol` and `KoalaBearExt4.sol` are deleted (`git show --stat HEAD`), and `FriWhirCore.sol` is reduced to fold and Horner evaluation (`:17-52`). |
| **R3-04** local relayer STARK pre-check | **CLOSED** (performance claim caveat `OPUSV2-05`) | `relayer/src/localVerifier.ts:99-121` wraps WASM `verify_proof_bytes` (`prover-wasm/src/lib.rs:549-571`, which calls `prover-zk` `verify_proof_bytes`, `prover.rs:679-925`, with `v0_2_default`).<br>It runs before the strict bucket, the nullifier guard and any RPC (`server.ts:711-756`), and fails closed on exceptions (`:726-728`).<br>Parity with `StarkVerifier.sol`: same domain separator, same 8 config constants, same 7 public inputs (canonical root and nullifier checked, `prover.rs:684-686`), same OOD exclusion, AIR check, `γ`/`λ`/`β` order, PoW (`< p`, observe, `sampleBits == 0`), query indices, Merkle leaves (limbs `< p`), FRI folding and final polynomial, and exact length (`:921-923`). P4 confirms it accepts the real proof and rejects every mutation. |
| **R3-06** `ROOT_HISTORY_SIZE = 100` | **CLOSED** | `IncrementalMerkleTree.sol:19`, `:29` (`bytes32[100]`). `isKnownRoot` (`:67-85`) visits all 100 slots exactly once (it starts at `current`, wraps `0 → 99` and stops on return) and rejects `0`. `_insert` writes `(current+1) % 100` (`:162-168`).<br>`StarkPool.t.sol:429-468` evicts root #1 on exactly the 100th later insert. Relayer freshness slots `(current+k) % 100` are correct (`chain.ts:340-346`). Worst case is ≈ 210k gas of cold `SLOAD`s for an old root, which is negligible. |
| **G4-01** global `/relay` DoS via valid-schema junk | **CLOSED** (strict bucket); pre-parse residual tracked under `OPUS-02` | Same evidence as `R3-04`. Unit test "rejects mutated/fake … 0 global /relay quota consumed" passed. |
| **G4-02** = `OPUS2-02` | **CLOSED** | See `OPUS2-02`. |
| **G4-03** `/job` shares the `/status` limiter | **CLOSED** | Dedicated `jobRateLimiter` (`server.ts:271-283`). The hash is validated before quota is charged (`:562-573`). Keying is per client, not per `txHash`, which is acceptable. |
| **G4-04** recipient quarantine poisoning | **CLOSED** (residual oracle under `OPUS2-05`) | Quarantine now applies only if the recipient has code after the revert (`server.ts:476-484`). Residual: the quarantine check (`:698-709`) still runs **before** local proof verification (`:711`), so a junk-proof request still reads the quarantine state. With pull-payment and the EOA-only default, quarantine is now rare. |
| **G4-05** relayer `confirmed` locks the note | **CLOSED** | `WithdrawTab.tsx:686-695` no longer adds to `locallySpentNullifiers`, and always uses `submittedHash`. The label reads "Relayer Reported Confirmed (Unverified)" (`:1618-1622`). Only a manual on-chain log check marks the note spent (`:740-766`). |
| **G4-06** `NonceQueue` race and missing `txHash` | **PARTIAL** | Fixed: timeout reconciliation is serialized in `runExclusive` (`server.ts:494-503`), and `commitNonce` skips tracked pending nonces (`queue.ts:77-83`, `:129-130`). Not implemented: local pre-signing for a deterministic `txHash` on ambiguous broadcast; broadcast still uses `writeContract` (`chain.ts:449`). |

---

## 3. Independent Deep-Dive Results (no finding)

### 3.1 `F_{p^6} = F_p[X]/(X^6 - X^3 + 1)`, `p = 2^31 - 2^24 + 1`
- **Irreducibility:** `p ≡ 11 (mod 18)` and `ord_18(p) = 6 = φ(18)`, so `Φ_18 = X^6 - X^3 + 1` is irreducible over `F_p`. Cross-checks: `X^{p^6} ≡ X`, and `X^{p^k} ≢ X` for `k = 1, 2, 3`.
- **Multiplication** (`KoalaBearExt6.sol:175-238`):
  - The reduction rules `X^6 = X^3 - 1`, `X^7 = X^4 - X`, `X^8 = X^5 - X^2`, `X^9 = -1` and `X^10 = -X` give `o0 = c0 - c6 - c9`, `o1 = c1 - c7 - c10`, `o2 = c2 - c8`, `o3 = c3 + c6`, `o4 = c4 + c7` and `o5 = c5 + c8`. The code matches.
  - The unchecked borrow offsets `7p²`, `5p²` and `3p²` exactly cover the subtracted terms (5+2, 4+1 and 3 products, each `< p²`). The maximum intermediate value is `< 2^66`.
  - Correctness requires canonical limbs. With `2^32-1` limbs the subtraction would underflow, but every reachable input is canonical. Calldata is validated by `_readExt6` / `validate` (`:80-95`) or by the leaf-hash limb check (`StarkVerifier.sol:514-539`). Transcript samples are `< p`. Constants are `< p`. Every op returns canonical lanes.
- **Frobenius:** `φ` (`:250-271`) and `φ³` (`:275-297`) match `a^p` and `a^{p³}` on every sample.
- **Inversion:** `inv` (`:300-313`) computes `b = a·φ³(a) ∈ F_{p³}`, `t = φ(b)·φ²(b)` and `N = (b·t)_0`. The non-constant coefficients of `b·t` vanish on every sample, and `a·inv(a) = 1`.
  - Zero input reverts, both for `unwrap == 0` and for `N == 0`, which also catches non-canonical zero.
  - The base-field `inv` reverts on `0 mod p` (`KoalaBear.sol:76-81`).
- **SIMD `add`/`sub`** (`:104-145`): canonical lanes give a sum `< 2p < 2^32` with no carry. In `sub`, `a + p - b ∈ [1, 2p)`. The packed-modulus constant at `:130` is exactly 6 lanes of `p` in the low 192 bits.

### 3.2 Yul / assembly (every block on the live path)
- **`StarkVerifier.sol`:**
  - `_hashCalldataLimbsLeaf` (`:514-539`) copies `4·n` bytes to the free pointer without advancing it (scratch use is allowed under `memory-safe`), checks every limb `< p`, and reverts through `0x00..0x24`.
  - `_verifyMerklePathCalldata` (`:542-573`) uses 65 bytes of scratch.
  - `_computeDeepFromCalldata` (`:454-483`) accumulates at most `27·(2^31)²` per lane, so `< 2^67`. It reads `gammaEven` as a fixed-size memory array with no length word (correct), and only reads limbs that the leaf hash has already validated.
  - `_readExt6Unchecked` (`:593-609`) reverses the big-endian wire layout into the low-192-bit packing, with `c0` in the low lane. This matches `sampleExt6` and `observeExt6`.
  - Calldata: the length is fixed and checked first (`:152`), and every offset comes from the fixed layout. The `EXPECTED_PROOF_LEN` formula (`:126-142`) matches the parser byte for byte (124,124 B, also on-chain).
- **`KeccakTranscript.sol`:** each `mstore` overhang is covered: `observeExt6` reserves `newLen + 8` (`:142`), `observeAddress` `+12`, `observeBase` `+28`. `sampleExt6` (`:188-200`) draws 6 sequential, unbiased rejection samples. `checkWitness` (`:216-226`) observes a witness that must be `< p`, then samples bits from a fresh squeeze.
- **`KeccakMerkleVerifier.sol`:** not imported by any live contract (grep). Its `hashLeafExt6` 8-byte overhang writes stay in scratch.
- **`StarkPool.sol`:** two zero-returndata `call`s (`:195-209`).
- **`KoalaBear.sol`:** `pow` reduces its input first.
- **`Poseidon2KoalaBear16.sol`:** unchanged since v0.1 (Round 1 bounds still hold).

### 3.3 Verifier flow, AIR and ZK
- **Transcript order:** domain separator → 8 config values → 7 public inputs → `traceRoot` → `α` → `quotientRoot` → `z`, rejected on `{0} ∪ H ∪ D_0 ∪ g^{-1}D_0` (`:175-180`) → 60 OOD values → AIR check → `γ` → `λ ≠ 0` → `β_0` → FRI roots and `β_r` → final polynomial → PoW → 33 indices. Every challenge is drawn after the messages it depends on.
- **`Poseidon2Air.sol`:** the only changes since v0.1 are the `Ext6` type and the packing (`tag`/`lanes` now use `Ext6.wrap(x)` instead of `x << 224`). The constraint set, selectors and boundary rows are unchanged, so the Round 1 completeness analysis carries over.
- **ZK:** Layer 1 (rank 144 ≤ 288) and Layer 2 (rank 67 < 128 per block) are re-tested over `F_{p^6}`. Layer 3 is covered by `OPUS-11`. The honest `f = (1+λX)·D` always vanishes at `-1/λ`, independently of the witness, so this leaks nothing.

---

## 4. New Findings (`OPUSV2-xx`)

Ordered by severity. **No Critical, High or Medium issues were found.**

### OPUSV2-01: Pull-payment burns the note and permanently locks funds for contract recipients that reject ETH and cannot call `claimPendingWithdrawal()` [LOW, fund-safety regression vs v0.1 and Tornado]
- **Files:** `contracts/src/pool/StarkPool.sol:174-180` (credit on failed push), `:186-192` (claim pays only `msg.sender`; there is no `claimTo` and no sweep), `web/src/components/WithdrawTab.tsx:783-847` (self-relay; no recipient `getCode` check anywhere in `web/src`, verified by grep).
- **Issue:**
  - In v0.1, a recipient that rejected ETH made `withdraw` revert. The note stayed unspent, and the user could re-prove to another address.
  - In v0.2 the withdrawal settles, the nullifier is spent, and `DENOMINATION - fee` is credited to `pendingWithdrawals[recipient]`. If the recipient is a contract that always reverts on receipt (no payable `receive`/`fallback`, a token contract, the pool or verifier address itself, or a mistyped contract) and has no generic call ability, then:
    - it can never call `claimPendingWithdrawal()`;
    - even if it could, the claim would revert on the same push (`:190`).
  - The ETH stays in the pool forever.
  - The default relayer blocks contract recipients (`relayer/src/server.ts:858-885`). Self-relay, raw calldata export and third-party relayers with `ALLOW_CONTRACT_RECIPIENTS=true` do not.
- **PoC P1 (reproduced):** withdrawing to `contract NoReceive {}` succeeds. `pendingWithdrawals(sink) = 0.99 ETH`, the pool balance stays `0.99 ETH`, and other callers get `NothingToClaim`.
- **Fix (cheap):**
  1. In the web client, run `getCode(recipient)` in self-relay and export modes and block or warn on code. This adds no new privacy leak, since self-relay already exposes the recipient to the RPC.
  2. Document the trade-off in `THREAT_MODEL.md`.
  3. Optionally add `claimPendingWithdrawalTo(address payable to)`, callable by the credited address, so contract wallets with call ability can redirect.
  4. Keep the relayer's EOA-only default. It now protects users from this lock, not the relayer.

### OPUSV2-02: The client reports "Withdrawal Confirmed On-Chain" for credited (unpaid) withdrawals, and credited recipients must fund their own claim [LOW, UX/privacy]
- **Files:** `web/src/components/WithdrawTab.tsx:740-766` (checks `Withdrawal` logs only; never `WithdrawalCredited`), `:1618-1620`; `web/src/components/PendingWithdrawalBanner.tsx:45-81` (shown only for the **connected** wallet's address).
- **Issue:**
  - `withdraw` emits `Withdrawal(recipient, …)` even when the payout was only credited (`StarkPool.sol:177-182`). The manual on-chain check therefore marks success, and the user is never told that ETH is waiting to be claimed unless they later connect the recipient wallet.
  - A credited recipient has to send its own `claimPendingWithdrawal()` transaction and pay for gas. That gives up the relayer's gas-free property and creates a funding link for the recipient.
- **Fix:**
  - Parse `WithdrawalCredited` in the same bulk log sync (`usePoolState.ts`). Show "Credited — claim required from the recipient address" instead of "Confirmed".
  - Document that a credited recipient needs gas.

### OPUSV2-03: The published "92.23 b post-quantum" soundness figure only halves the PoW and ignores the generic QROM loss of Fiat-Shamir [LOW, security claim accuracy]
- **Files:** `README.md:115`, `SPEC-ZK.md:101`, `docs/paper/ZEROCURVE_PAPER.md:224`, `docs/LAUNCH_PLAN.md:52`.
- **Issue:**
  - The PQ figure is computed as the classical bound with only the 20-bit PoW Grover-halved (`20 → 10`).
  - A quantum prover attacking the non-interactive argument can also run Grover over its free choices (for example the final polynomial or the last commitment) to find a transcript whose 33 query indices all land in its agreement set. That search succeeds with probability about `2^{-82}` per attempt classically, so Grover needs about `2^{41}` iterations, each nested with a `2^{10}` Grover PoW.
  - The standard QROM analysis of BCS/Fiat-Shamir arguments (Chiesa–Manohar–Spooner, TCC 2019) has the same quadratic loss. Generic post-quantum soundness of the `5/7/33/20` profile is therefore about **51 bits**, not 92.23.
- **Impact:** classical soundness (101.87 b) is unaffected, and an attack needs about `2^{51}` sequential quantum Keccak evaluations. However, the project's main positioning is "curve-free / post-quantum", and the published PQ number overstates it by about 41 bits.
- **Fix:**
  - Restate the PQ bound as roughly half the classical proven bits (≈ 51 b), citing the QROM result.
  - If ≥ 100 b PQ is a goal, it needs roughly twice the query+PoW budget, e.g. a larger blowup or more queries, which conflicts with the 128 KiB P2P limit, or recursion.

### OPUSV2-04: The shipped browser E2E suite fails `T1.1b` because it asserts the superseded v0.1 Sepolia pool address [INFO, test drift]
- **Files:** `web/tests/e2e-ui-audit.mjs:811-813` (`/0x8275…b14E/i`) vs `web/src/config/deployments.ts:77` (v0.2 1 ETH pool `0x1C11…7663`).
- **Issue:** `node web/tests/e2e-ui-audit.mjs` gives **25/26** on `HEAD`. Because the test aborts at that line, its later `OPUS2-02` assertions (session-only overrides, nothing persisted) never run in the shipped suite.
- **Verification:** a scratch copy with only that literal changed gives **26/26**, so the underlying property holds.
- **Fix:** derive the expected address from `DEFAULT_DEPLOYMENTS.sepolia.pools['1']` instead of hard-coding it.

### OPUSV2-05: The relayer's "< 2 ms" claim holds only for early-rejected proofs, and the e2e latency assertion fails reproducibly [INFO]
- **Files:** `relayer/README.md:12`, `relayer/src/localVerifier.ts:74-75`, `relayer/test/e2e.anvil.test.ts:710-715`.
- **Measurements (P4):**
  - WASM rejects AIR- or PoW-invalid proofs in about 0.5 ms.
  - A PoW-passing invalid proof (for example a valid proof with its last byte flipped) or a replayed valid proof takes about **5.5–6 ms** of event-loop CPU before any quota is charged.
  - Full HTTP round trips (including parsing the 248 KB hex JSON) median 21.5–21.7 ms on the review host. The `< 20 ms` HTTP assertion failed in both runs.
- **Impact:** availability is bounded by the pre-parse limiter: at most 600 requests per minute × 6 ms ≈ 3.6 s of CPU per minute. The real problems are a flaky CI gate and an overstated documentation claim.
- **Fix:**
  - Describe the claim as "< 1 ms for typical junk, ≈ 6 ms worst case".
  - Assert local verify time, which already passes, rather than HTTP wall-clock, or use a host-calibrated threshold.

### OPUSV2-06: The constructor floor is a Johnson query+PoW floor, not a total-proven-soundness floor [INFO]
- **Files:** `contracts/src/verifier/StarkVerifier.sol:95-105`; dossier `:405` ("strict `>= 100b` Johnson constructor floor"); README `:45`.
- **Issue:** `q·logBlowup + 2·pow ≥ 200` encodes `q·log2(1/√ρ) + pow ≥ 100`. That leaves out the `(1+1/2m)` slack and the commit-phase term. Some configurations the floor accepts have **< 100 b** complete BCIKS20 soundness by the project's own formula: for example `1/7/144/28` gives 99.45 b, and `4/7/36/28` gives 99.59 b.
- **Impact:** none on the immutable live verifier (101.87 b). It only matters for future deployments.
- **Fix:** label it "Johnson query+PoW ≥ 100 b (excludes slack and commit phase)", or tighten the floor, e.g. to `≥ 205`.

### OPUSV2-07: The relayer's local verifier is pinned to the compiled `5/7/33/20` profile, and startup only cross-checks `EXPECTED_PROOF_LEN` [INFO]
- **Files:** `prover-wasm/src/lib.rs:559`, `relayer/src/chain.ts:230-260` (startup reads `EXPECTED_PROOF_LEN` and `ROOT_HISTORY_SIZE`), `relayer/src/abi.ts:30`.
- **Issue:** `EXPECTED_PROOF_LEN` does not depend on `FRI_POW_BITS` or `DOMAIN_SHIFT`, but both values are absorbed into the transcript. An operator who allowlists a pool whose verifier uses, say, `pow = 22` would have every valid proof rejected locally.
- **Impact:** fails closed (availability only). `eth_call` still protects against the opposite case.
- **Fix:** at startup, read all 8 verifier immutables and refuse pools that differ from the WASM profile.

### OPUSV2-08: Residual documentation and reproducibility drift [INFO]
- **Stale profile comments:** `prover-wasm/src/lib.rs:698`, `:734` still describe `5/7/34/20` / 120,756 B.
- **`Deploy.s.sol` comments:** `contracts/script/Deploy.s.sol:36`, `:41` advertise `VERIFIER_LOG_TRACE_LEN >= 2` and `VERIFIER_DIGEST_BYTES 1..32`, but the constructor requires exactly `10` and `32` (`StarkVerifier.sol:97`, `:101`).
- **Test counts:** dossier `:414` claims 166 tests (`15 + 5 + 93 + 30 + 23`). I observed 93 Foundry, 5 `prover-zk` lib, 37 + 5 relayer and 26 Playwright tests.
- **Reproducibility (`B-11`):** the Poseidon2 KAT still cites no upstream Plonky3 commit (`prover-zk/src/lib.rs:20-40`), and there is no `rust-toolchain.toml`. The vendored relayer WASM (`relayer/vendor/prover-wasm-node/prover_wasm_bg.wasm`, sha256 `fabb1019…d4fc`) matches the local `prover-wasm/pkg-node` build artifact, but there is no reproducible-build manifest.
- **Hard-coded length:** `IncrementalMerkleTree.sol:29` hard-codes `bytes32[100]` instead of `bytes32[ROOT_HISTORY_SIZE]`. It is consistent today but fragile.
- **Proxy defaults:** `relayer/.env.example:55` (`TRUST_PROXY=false`) contradicts the README proxy recipe (`OPUS2-01`).

---

## 5. Updated Pre-Mainnet Priority List

1. **External human audits and bug bounty** (process gate; mandatory).
2. **`OPUS2-03`:** code-enforced revert-protected private submission on `chainId 1`, refusing to start without it. Verify that the chosen endpoint accepts ~124.5 KB transactions, and price the residual risk into `minFeeWei`.
3. **`OPUSV2-01` / `OPUSV2-02`:** client-side contract-recipient guard for self-relay and export, display of the credited state, optional `claimPendingWithdrawalTo`.
4. **`OPUS2-01` / `OPUS-02`:**
   - `.env.example` `TRUST_PROXY=true` for the documented proxy, plus a startup guard.
   - Coarser IPv6 aggregation and a client puzzle or `/status`-issued token for the pre-parse bucket.
   - Multi-operator relayers.
5. **`OPUSV2-03`:** correct the PQ soundness statement everywhere it is published.
6. **Reproducibility (`B-11`, `OPUSV2-08`):** pinned toolchains, reproducible WASM and bytecode manifests, KAT commit citation. Fix the two broken regression tests (`OPUSV2-04`, `OPUSV2-05`).
7. **Hardening:** `OPUSV2-06` (floor label or threshold), `OPUSV2-07` (startup config cross-check), `G4-06` deterministic pre-signed `txHash`, `OPUS-11` written simulator proof.

---

## 6. Scope Notes and Unverified Items

- **Compared with source:**
  - the full v0.2 diff, with normalized v0.1→v0.2 contract diffs;
  - every live contract, including all Yul;
  - `prover-zk` `prover.rs` (prover and reference verifier) and the `lib.rs` tests;
  - `prover-wasm` verify entry points;
  - relayer `server.ts`, `localVerifier.ts`, `fees.ts`, `queue.ts`, `chain.ts`, README and `.env.example`;
  - web `deployments.ts`, `App.tsx`, `WithdrawTab.tsx` and `PendingWithdrawalBanner.tsx`;
  - the live Sepolia verifier and pool configuration (read-only).
- **Not verified:**
  - Sourcify `exact_match` and bytecode equality of the live contracts with this source. I only checked configuration getters.
  - The live relayer's proxy, `TRUST_PROXY` and access-log configuration.
  - Whether a revert-protected builder accepts ~124.5 KB transactions.
  - The Plonky3 Poseidon2 KAT against upstream, and Poseidon2 `R_P = 20` adequacy (deferred to the external cryptographer, dossier Gate 1).
  - The BCIKS20 bound beyond reproducing the project's union-bound formula. I agree with its structure (DEEP curve with `L = 59` plus the per-round line bounds), but a formal round-by-round proof belongs to the external audit.
  - Web behaviour on real path-style gateways other than the emulated `/ipfs/` route.
- **How the PoCs were run:**
  - P1–P3 used Foundry against a scratch copy of `contracts/` with the repository's stub verifier, so they exercise pool logic and gas, not STARK verification.
  - P4 loaded the repository's vendored Node WASM bundle with the real `e2e_withdraw.json` vector.
  - The corrected `T1.1b` run used a scratch copy of the E2E script with one literal changed, pointed at the repository's built `web/dist` and relayer.

---

## 7. Post-Remediation Verification Addendum

- **Scope:** I reviewed, read-only, the uncommitted remediation diff on top of `7584862` across `web/`, `relayer/`, `README.md`, `SPEC-ZK.md`, `docs/THREAT_MODEL.md` and `docs/paper/ZEROCURVE_PAPER.md` (18 files, +806/−180). I confirmed with `git diff --quiet` that `contracts/`, `prover-zk/` and `prover-wasm/` are **byte-identical** to `7584862`, so the on-chain bytecode and the cryptographic conclusions of §§1–3 are unaffected. No source file was edited.

### 7.1 Test results (re-run on the patched tree)

| Suite | Result |
| :--- | :--- |
| `relayer`: `npm run typecheck` | **PASS** (exit 0) |
| `relayer`: `npm test`, unit | **39/39 pass**: 37 earlier tests plus 2 new ones, `G4V2-02` (quarantine oracle and EOA broadcast error) and `G4V2-03` / `OPUSV2-07` (verifier parity) |
| `relayer`: `npm test`, live Anvil e2e | **5/5 pass**. The `R3-04` HTTP-latency gate is relaxed from 20 to 100 ms; per-proof local WASM verify `< 20 ms` is still asserted. |
| `web`: `npm run typecheck` | **PASS** (exit 0) |
| `web`: `node web/tests/e2e-ui-audit.mjs` | **26/26 pass**. `T1.1b` uses the v0.2 address `0x1C11…7663`. `T4.3b` covers `G4V2-01`, `OPUSV2-01` and `OPUSV2-02` end to end. `T4.6` reports 743 browser RPCs, 0 forbidden (now including the `pendingWithdrawals(address)` selector), and 0 console or page errors. |

### 7.2 Item-by-item verification

| Item | Status | Evidence |
| :--- | :--- | :--- |
| **`G4V2-01` + `OPUSV2-02`**: local pull-payment accounting and Credited state | **CLOSED** | `usePoolState.ts` decodes `WithdrawalCredited` and `PendingWithdrawalClaimed` from the existing unfiltered bulk `getLogs` (no extra RPC). It derives `pendingByRecipient` as credited minus claimed, clamped at 0, and records `creditedTxHashes`. `PendingWithdrawalBanner.tsx` no longer calls `readContract(pendingWithdrawals)`; it reads `pendingAmount` passed from `App.tsx`. The manual on-chain check and the self-relay receipt path both check `creditedTxHashes` and show "Credited On-Chain — Claim Required from Recipient Address (Recipient Needs Gas)" with a warning style. `T4.3b` and `T4.6` assert 0 `pendingWithdrawals(address)` calls. |
| **`OPUSV2-01`**: self-relay contract-recipient guard | **CLOSED for self-relay** (Info residual) | `WithdrawTab.tsx:822-848`: `getCode(recipient)` runs **only** in self-relay mode. It fails closed on RPC error, blocks the primary action until an explicit checkbox is ticked (`contractRecipientBlocked`), and resets when the recipient, mode or chain changes. `T4.3b` asserts 0 `eth_getCode` calls in relayer HTTP mode. Residual (Info): the raw calldata export mode has no recipient check, and the on-chain fail-locked behaviour is unchanged by design. |
| **`OPUSV2-03`**: PQ soundness framing | **CLOSED** | `README.md:116`, `SPEC-ZK.md:98-103`, `docs/paper/ZEROCURVE_PAPER.md:27,215,226` and `docs/THREAT_MODEL.md` now state **101.87 b classical proven** next to **~51 b proven PQ in the QROM** (Chiesa–Manohar–Spooner, TCC 2019). Where `92.23 b` still appears, it is labelled as PoW-halving only. |
| **`OPUSV2-04`**: stale E2E address | **CLOSED** | `web/tests/e2e-ui-audit.mjs` `T1.1b` now uses `0x1C11…7663`; the suite gives 26/26. |
| **`OPUSV2-05`**: latency claim and flaky gate | **CLOSED** | README, `.env.example` and `localVerifier.ts` now say "< 1 ms typical/junk, ~5–6 ms worst-case PoW-passing invalid", consistent with my P4 measurements. The e2e HTTP gate is 100 ms, and the per-verify `< 20 ms` assertion is kept. |
| **`OPUSV2-06`**: constructor floor semantics | **CLOSED** (documentation) | README and `SPEC-ZK.md` now say "Johnson query+PoW ≥ 100 bits … excluding slack and commit phase". The contract is unchanged, as intended. |
| **`G4V2-02`**: quarantine oracle and EOA quarantine | **CLOSED** (also closes the `OPUS2-05` / `G4-04` oracle residual) | `server.ts`: local WASM verification (step 1c) now runs **before** the recipient-quarantine lookup (1d). A broadcast-error recipient quarantine now requires both `postPending <= nonce` and recipient code other than `0x`, and an inconclusive `getCode` never quarantines. The new unit test asserts that a junk proof against a quarantined recipient gets the local-proof error with 0 simulations, that an EOA is not quarantined after a 502, and that a retry succeeds. |
| **`G4V2-03` / `OPUSV2-07`**: verifier parity at startup | **CLOSED** | `chain.ts`: with `LOCAL_PROOF_VERIFY=true`, `init()` reads all 8 immutables (`LOG_TRACE_LEN, LOG_BLOWUP, FRI_NUM_ROUNDS, FRI_NUM_QUERIES, FRI_POW_BITS, EFFECTIVE_DIGEST_BYTES, DOMAIN_SHIFT, EXT_DEGREE`) plus `EXPECTED_PROOF_LEN` and compares them with `VENDORED_WASM_VERIFIER_PROFILE` (`abi.ts`). Any mismatch or read error throws. The unit test covers accept, mismatch-reject, and the `LOCAL_PROOF_VERIFY=false` bypass. `DOMAIN_SEPARATOR` is not compared; it is a compile-time constant of the verifier source, so this is acceptable. |
| **`OPUS2-01`**: documented proxy defaults | **PARTIAL → improved** | `relayer/.env.example` now ships `TRUST_PROXY=true`, matching the Caddy recipe, with an explicit note to keep `false` when exposed directly. The code default is still `false` (`config.ts:283`). New Info caveat: an operator who copies `.env.example` but exposes the relayer **without** a proxy gets per-client keys that clients can spoof through `X-Forwarded-For`; the global buckets still bound the damage. The shared global pre-parse bucket (`OPUS-02`) is unchanged. |

### 7.3 Regression review

- **No new Critical, High or Medium regressions.** The diff touches only client, relayer and documentation code.
- The new browser RPCs are `eth_getCode(recipient)`, issued **only** in self-relay mode, which already reveals the recipient through the user's own `withdraw` transaction. No `pendingWithdrawals(address)` RPC remains.
- The new relayer RPCs are startup-only verifier reads and one `getCode` on the broadcast-error path.
- Credited detection is keyed by `txHash`. That is exact for direct `withdraw` calls. A batched wrapper contract issuing several withdrawals in one transaction could mislabel them, which is a cosmetic edge case.

### 7.4 Updated open-finding counts

| Ledger | Critical | High | Medium | Low | Info |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **New v0.2 findings (`OPUSV2-01`..`08`), after remediation** | 0 | 0 | 0 | 0 | 2 |
| **Prior findings still open or partial** | 0 | 0 | 2 | 2 | 3 |

- **New findings, 2 Info:** `OPUSV2-01` residual (export mode, on-chain behaviour by design) and `OPUSV2-08` (frozen-directory comment drift, KAT commit, toolchain pin).
- **Prior Medium (2):** `OPUS2-03` (revert-protected submission not enforced in code; Mainnet blocker) and `OPUS2-01` / `OPUS-02` (shared global pre-parse bucket).
- **Prior Low (2):** `OPUS-05` and `G4-06` (deterministic pre-signed `txHash`).
- **Prior Info (3):** `OPUS-12`, `OPUS-13`, `OPUS-14`.

**Verdicts after remediation:**
- **Sepolia Alpha:** SHIP.
- **Mainnet, code and cryptography:** unchanged from §1. The cryptography and contracts have no blockers. The relayer blockers `OPUS2-03` and `OPUS2-01`, plus reproducible builds (`B-11`), remain.
- **Mainnet, process:** external human audits are still required.
