# ZeroCurve v0.1 (`5/7/34/20`): Independent Second-Model Security, Cryptography & Privacy Audit

- **Reviewer:** Independent second-model red-team review (Claude Opus 5.5, high reasoning)
- **Date:** 2026-12-07
- **Baseline:** repository `HEAD` = commit `90de5f6` ("Round 3 audit & fixes, 100 ETH Sepolia pool, ..."). During this review the Round 3 relayer and web changes (`R3-01`, `R3-03`, `R3-08`, 100 ETH wiring) went from uncommitted working-tree edits to committed code. All line numbers below refer to that commit.
- **Method:** I read the source line by line (Solidity/Yul, Rust, TypeScript). I re-derived the constants independently in Python and with `cast keccak`, ran the existing suites, and wrote one new Foundry proof-of-concept in a scratch copy outside the repository. I did not edit any source file.
- **Executed checks:** `forge test` gave **93/93 pass**. `cargo test --release --lib` (prover-zk) gave **5/5 pass**. One new PoC (OPUS-01) **reproduced the issue**. Relayer `npm test` and web Playwright suites were **not run**: no Node toolchain was available on the review host.

---

## 1. Executive Verdict

| Target | Verdict |
| :--- | :--- |
| **Sepolia Alpha (testnet ETH only)** | **SHIP / continue operating.** I found no defect that lets anyone forge a withdrawal, double-spend, or steal pool funds. The on-chain verifier, AIR and pool are, as far as I can determine from the source, sound and complete for the stated statement. The relayer and client issues below affect testnet ETH and testnet privacy only. Fix OPUS-01 to OPUS-04 before promoting the Alpha widely. |
| **Ethereum Mainnet** | **NO-SHIP.** The blockers are: (a) **proven** soundness is ~69.5 bits, and the 105-bit and 111.6-bit headline figures are partial or conjectural (OPUS-06); (b) a relayer gas-drain path survives the `R2-01` fix and needs a contract-level change (OPUS-01); (c) client-side privacy regressions versus the Tornado Classic relayer flow (OPUS-03, OPUS-04); (d) the gates the dossier already lists (external human audits, `ROOT_HISTORY_SIZE`, `R3-04`, reproducible builds). |

**Do the prior claims hold up?**
- The cryptographic core holds. I re-checked `C-01`, `R2-03` and `R2-04` from first principles and agree they are fixed or non-exploitable.
- The 186-constraint AIR has no under-constraint that I could find (Section 3.2).
- Every Yul block on the live path is bounds-safe and reduction-safe (Section 3.3).
- The dossier is **too optimistic** in two places:
  1. It claims `R2-01` is "FIXED, 0 gas spent". The contract-recipient gate is time-of-check only, and I reproduced a ~7.8M-gas loss to the relayer with a real proof (OPUS-01).
  2. It claims `R2-02` and the client privacy matrix "EXCEED" Tornado Cash. Removing receipt RPCs replaced one leak with a timing side channel to the same RPC provider (OPUS-03). Shared-origin IPFS deployments also allow silent pool-address substitution (OPUS-04).
- The dossier says `R3-05` is "OPEN", but `site/build.py` already ships the CSP meta tag (line 755). That is documentation drift (OPUS-12).

---

## 2. Verified Prior Verdicts

| ID | Prior status | My verdict | Evidence / reasoning |
| :--- | :--- | :--- | :--- |
| **C-01** | FIXED | **CONFIRMED** | Davies-Meyer feed-forward appears in all three places: the AIR (`Poseidon2Air.sol:237-240`, nullifier at row 29; `:411-422`, Merkle step 29), the pool (`Poseidon2KoalaBear16.sol:221-242`) and Rust. The 2-permutation sponge with `IV_COMMIT` is in `Poseidon2Air.sol:266-282`. I re-derived `IV_COMMIT` and `ZERO_VALUE` with `cast keccak` plus the `& 0x3fffffff` lane mask, and both match the hard-coded constants exactly. `deposit` rejects `0` and `ZERO_VALUE` (`StarkPool.sol:91`). The round constants are byte-identical between the pool and the AIR (diffed). The internal-diagonal `V` matches `[-2,1,2,1/2,3,4,-1/2,-3,-4,2^-8,1/8,2^-24,-2^-8,-1/8,-1/16,-2^-24]` in both Solidity copies. **Caveat:** I did not re-derive the Plonky3 KAT (`prover-zk/src/lib.rs:23-32`) from upstream. Generic security of the 248-bit digests is ~2^124 classical (see OPUS-10), not the "240-bit" figure quoted for the tags. |
| **R2-03** (`X*D(X)` pole) | NON-EXPLOITABLE LIVE | **CONFIRMED** (independent argument below) | FRI on `f = X*D` only restricts each `T_j` to `span{X^-1, 1, ..., X^1023}`. That is a generalized RS code: multiplying by `X` is a coordinate-wise scaling on `D_0`, so the proximity and list-decoding results transfer unchanged with rate 1025/32768. Trace leaves are validated `< p` in calldata, so the decoded rational functions are `F_p`-rational. The OOD identity `C(R(X), R(gX), X) = Z_H(X) * sum X^{896k} Q_k(X)` is a rational identity whose only pole is at `X = 0`. After multiplying by `X^4` (trace degree of the constraints) and `X` (pole of `Q_0`), Schwartz-Zippel applies with degree ≈ 5.1k over `F_{p^4}`. Since `0 ∉ H`, every `R_j` is regular on `H`, so the constraints hold row by row and the extracted witness is valid. AIR soundness never relies on the trace being a degree-<1024 polynomial. The soundness change from the extra dimension is negligible. |
| **R2-04** (config not in transcript) | NON-EXPLOITABLE LIVE | **CONFIRMED** | `StarkPool.VERIFIER` is immutable (`StarkPool.sol:20,76`). `chainId` and `address(this)` are injected by the pool (`:134-135`) and absorbed into the transcript (`StarkVerifier.sol:237-251`) and the AIR `domainTag`. A weaker verifier can only harm a pool that its own deployer points at it. Note that the constructor floor `q*logBlowup + pow >= 80` (`StarkVerifier.sol:92`) is the **conjectured** formula, not Johnson. It is harmless for the immutable live verifier, but v0.2 must use a Johnson floor. `WhirVerifier.sol` is unreachable from the live path (grep shows no imports). |
| **R2-01** (relayer contract-recipient drain) | FIXED & VERIFIED, "0 gas" | **PARTIALLY HOLDS** | Pre-existing contracts and pre-existing EIP-7702 delegations are rejected before simulation (`server.ts:594-621`). Fees are priced on the margined `gasLimit` (`:723-743`). The oldest-5-slot root margin and the 1h quarantine are present. **However**, the code check is not repeated inside `runExclusive`, and repeating it would not help anyway: code can appear at the recipient after the check. See **OPUS-01** (PoC reproduced). |
| **R2-02** (receipt RPC leak) | FIXED & VERIFIED | **LITERALLY TRUE, PRIVACY GOAL NOT MET** | There is no `waitForTransactionReceipt` in relayer mode (`WithdrawTab.tsx:574-605`). It was replaced by ~70-request full-history `refreshAll()` bursts every 5 to 9 s, which start right after the relay response and stop right after the user's `Withdrawal` lands. That is a timing side channel to the same RPC. See **OPUS-03**. |
| **R3-01** (ambiguous broadcast timeout) | FIXED & VERIFIED | **CONFIRMED, with caveat** | `server.ts:874-916`: if `postPending > nonce`, the nonce is committed and the nullifier stays `in_flight`. If the RPC is unreachable, the nullifier is quarantined. The `else` branch resets the local nonce to `floor == nonce`, so a retry reuses the same nonce rather than `nonce + 1`, which removes the duplicate-at-`nonce+1` failure mode. The caveat is that a load-balanced RPC can return a stale pending nonce. The only consequence is replacement or rejection at the same nonce: no double-spend, but UX and griefing remain (OPUS-09). |
| **R3-02** (fee fingerprint) | FIXED & VERIFIED | **CONFIRMED, small residual** | Quantization to a 0.0005 / 0.001 / 0.005 ETH grid is present (`WithdrawTab.tsx:463-470`). When the quantized value exceeds the denomination, the code falls back to the **unquantized** exact-wei `buffered` value (`:471-476`). See OPUS-08. |
| **R3-03** (recipient / txHash from logs) | FIXED & VERIFIED | **CONFIRMED** | `withdrawalByNullifier` is kept (`usePoolState.ts:185-192`). The recipient mismatch is surfaced (`WithdrawTab.tsx:595-600`), and the canonical event `txHash` is preferred over the relayer-supplied one. |
| **R3-05** (site CSP) | OPEN | **ALREADY FIXED** (doc drift) | The CSP meta tag is present at `site/build.py:755` in `HEAD`. |
| **R3-08** (priority-fee floor) | FIXED & VERIFIED | **CONFIRMED** | `applyPriorityFeeFloor` (`chain.ts`) is applied on both the EIP-1559 and the legacy paths. The default is 0.1 gwei and `maxFee >= 2*priority`. |
| **Tornado Cash Classic parity** | "EXCEEDS" on most rows | **PARITY on-chain and in cryptography; BELOW on two client rows until fixed** | The on-chain footprint, constant proof size and gas, nullifier canonicality, and absence of admin keys are at parity or better. Client side: the settlement-polling timing channel (OPUS-03) is weaker than Tornado's relayer `/v1/jobs/:id` status flow. Storage-override and IPFS-origin poisoning (OPUS-04) is a new attack surface. `B-03` does not protect against an actively malicious RPC serving a self-consistent stale state (OPUS-05, which is also true of Tornado). |

---

## 3. Independent Deep-Dive Results (No Finding)

### 3.1 STARK verifier and Fiat-Shamir (`StarkVerifier.sol`, `KeccakTranscript.sol`, `FriWhirCore.sol`)
- **Transcript order:** domain separator → 7 public inputs (fixed width) → `traceRoot` → α → `quotientRoot` → z (rejected if in `{0} ∪ H ∪ D_0 ∪ g⁻¹D_0`) → 60 OOD values → γ → β₀ → FRI roots/βᵣ → final poly → PoW → 34 query indices. Every challenge is sampled after all prover messages it depends on. γ and β₀ are sampled back-to-back, which is sound because the round-0 oracle is fully determined by the earlier commitments. `observe*` resets `outputIndex`, so no stale squeeze is reused. Rejection sampling (`& 0x7fffffff`, `< p`) is unbiased.
- **Proof length:** the computed length matches the parser byte for byte (header `64 + 60*16 + (R-1)*32 + 8*16 + 4`; per query `216 + 192 + 2*depth0*32 + Σ(32 + (depth0-r)*32)`). The fixed `EXPECTED_PROOF_LEN` therefore removes trailing-byte and truncation malleability.
- **FRI indexing:** pairs `(i, i + n/2)` with `idx0 ∈ [0, 2^14)`, `cosetIdx = idx mod 2^{depth0-r}`, `y0`/`y1` selection, `x_R = shift^{2^R} * ω_R^idx` and the final degree `< 2^{10-R} = 8` are all consistent with the honest folding in `prover.rs:492-541`.
- **Constants:** all 25 two-adic generators, `G_29 … G_1023`, `INV_32`, `INV_1024` and `DTH_ROOT` were re-derived in Python and match. `X^4 − 3` is irreducible (3 is a non-residue and `p ≡ 1 mod 4`). The domain shift 3 is not in the 2^15 subgroup.

### 3.2 AIR completeness (`Poseidon2Air.sol`)
I traced the zero-locus of every selector over `H`:
- **`active`:** `L0` forces `active = 1`; transitions are gated by `(x−g^735)(x−g^1023)`; `L736` forces 0. This uniquely gives 1 on rows 0..735 and 0 on rows 736..1023.
- **`is_merkle`:** `L0 = 0`, `L96 = 1`, `L736 = 0`, with transitions gated by `(x−g^95)(x−g^735)`. Wraparound 1023→0 is constrained and consistent. This uniquely gives 1 on rows 96..735 and 0 elsewhere.
- **Nullifier:** `aux` equals the nullifier at row 0 and is carried 0→63 (gaps only at 63→64 and 95→96). Block-0 DM output is checked at row 29. The commitment absorbs `s1[0..8] + aux` at 63→64 and the capacity is carried through rows 61→62→63→64. This binds the commitment nullifier to the nullifier-hash nullifier.
- **Merkle chain:** 20 chainings at rows 95, 127, …, 703 (`chainSel` excludes rows 31, 63, 735). `path_bit` is boolean on active rows. The root check is on row 734, which holds the **post**-feed-forward value.
- **Degrees:** the maximum degree is `1023 + 992 + 3*1023 = 5084`, so `deg Q ≤ 4060`. The 5×896-stride chunks cover it.

No alternative selector assignment or decoupling satisfies the constraints.

### 3.3 Yul and assembly audit (36 blocks; `Poseidon2Air.sol` has none)
- **`StarkVerifier.sol` (7 blocks):**
  - Scratch writes beyond `mload(0x40)` (217 B and 65 B) are never read back after a call, which is permitted by the `memory-safe` rules.
  - The error revert uses only scratch space `0x00..0x24`.
  - All calldata offsets are `< EXPECTED_PROOF_LEN`, and the ABI decoder bounds `proof`.
  - `_computeDeepFromCalldata` accumulates `27 * 2^62 < 2^67`, reduces each lane, and reads only limbs that `_hashCalldataLimbsLeaf` has already validated.
  - `_readExt4Unchecked` is only reached after the leaf hash has validated all limbs.
- **`KoalaBearExt4.sol` (4 blocks):** SIMD `add`/`sub` are carry-free only for canonical lanes. **Every** reachable input is canonical: transcript samples, validated OOD and final-poly values, validated leaves, and outputs of `mul`/`mulBase`/`square`. `inv` rejects zero and zero-norm inputs.
- **`KoalaBear.sol` (1 block):** `pow` reduces its input first.
- **`Poseidon2KoalaBear16.sol` (8 blocks):** the unreduced MDS output is `< 35p` and the S-box input `< 36p`, so the cube is `< 2^109`. The internal layer stays `< 2^63`. The feed-forward is `< 3p`. The live entry point `compressBytes32` rejects non-canonical lanes. `permute`/`compress(uint32[8])` silently reduce mod p but are unused on the live path (grep).
- **`KeccakTranscript.sol` (12 blocks):** `_ensureCapacity` advances the free-memory pointer. Each `mstore` overhang is covered by an explicit `+12`/`+16`/`+28` capacity padding. `mcopy` with non-overlapping regions is fine.
- **`StarkPool.sol` (1 block):** `call(gas(), to, amount, 0, 0, 0, 0)` copies no returndata.

### 3.4 Pool and tree (`StarkPool.sol`, `IncrementalMerkleTree.sol`)
- CEI is followed and the lock is shared by `deposit` and `withdraw`.
- Canonical-only `nullifierHash` and `root` (verifier `unpackCanonicalDigestToExt4`) rule out the classic ≥-modulus nullifier aliasing.
- The fixed depth 20 rules out internal-node-as-leaf attacks.
- Forced ETH is never read.
- `fee == DENOMINATION` skips the recipient call.
- The ring buffer and zero-root rejection are correct.
- Deposit front-running with a copied commitment only gifts funds to the victim's note.

### 3.5 Zero-knowledge (`prover-zk/src/{air,prover}.rs`, `prover-wasm/src/lib.rs`)
- **Layer 1:** 288 uniform rows per column against ≤ 144 observed functionals.
- **Layer 2:** the chunk observations are block-triangular in `B_0..B_3`, each diagonal block being `x^896 *` a 69×128 Vandermonde. That is full row rank even when query indices repeat.
- **Layer 3:** `D' = W-part + γ^59 * X * M'(X)` is uniform over degree-≤1023 polynomials with zero constant term, independent of the witness.
- **Randomness:** the WASM prover uses `StdRng` (ChaCha) seeded from 32 bytes of `getrandom` (`crypto.getRandomValues`). Note generation in TS, WASM and the CLI is unbiased rejection sampling.
- **Leakage:** I found no leakage of secret, nullifier or `leafIndex` bits. Proof size and structure are independent of the witness.

---

## 4. New Findings

Ordered by severity. I found no Critical or High issues.

### OPUS-01: Relayer contract-recipient gate is time-of-check only, so the relayer can lose ~7.8M gas per relay [MEDIUM]
- **Files:** `relayer/src/server.ts:594-621` (one-time `getAddressCode` before simulation), `:746-917` (no re-check at broadcast); `contracts/src/pool/StarkPool.sol:152-154` (a failed recipient transfer reverts the whole withdrawal).
- **Root cause:** an address with no code at check time can carry code by execution time. Two ordinary mechanisms do this: a CREATE2 deployment to a pre-computed address, or an EIP-7702 delegation set by the recipient key holder (Pectra is live on Sepolia and Mainnet). Either can be ordered ahead of the relayer's transaction in the same block. If that code rejects ETH, `withdraw` reverts with `RecipientTransferFailed` **after** full STARK verification.
- **Impact:** the relayer pays essentially the full cost of a withdrawal and is not paid its fee. The note stays unspent and can be withdrawn later, so the requester bears little cost. The 1h nullifier quarantine limits repetition per note but not across notes. Pool funds are not at risk; the impact is relayer insolvency and a denial of the relay service. This contradicts the `R2-01` "0 gas spent" claim.
- **Reproduction:** a Foundry regression test written in a scratch copy outside the repo, using the real `e2e_withdraw.json` proof. The recipient has no code; an `eth_call`-style simulation succeeds; code that rejects ETH is placed at the recipient (`vm.etch`, standing in for CREATE2 or 7702); the relayed call is then made.
  ```solidity
  assertEq(recipient.code.length, 0);                                 // relayer getCode gate passes
  uint256 s = vm.snapshotState(); vm.prank(relayer);
  (bool simOk,) = address(pool).call{gas: 10_500_000}(cd); assertTrue(simOk); vm.revertToState(s);
  vm.etch(recipient, hex"5f5ffd");                                   // code appears after the check
  vm.prank(relayer); uint256 g0 = gasleft();
  (bool ok,) = address(pool).call{gas: 9_200_000}(cd);
  assertFalse(ok); assertFalse(pool.isSpent(nh));                    // relayer paid, note unspent
  // result: "Execution gas burned by relayer on reverted withdraw: 7801139"
  ```
- **Minimal fix:**
  1. **v0.2 contract (root fix):** never revert on recipient payout failure. Credit `pendingWithdrawals[recipient]` as a pull payment, still pay the relayer fee and mark the nullifier spent.
  2. **Relayer (interim):** submit only through a revert-protected private builder endpoint so reverting transactions are not included. Add quarantine keyed by recipient as well as by nullifier, and a per-recipient cool-down.
  3. Correct `R2-01` in the dossier to "partially mitigated".

### OPUS-02: Relayer rate limiting is trivially exhausted; a single client can deny service to every user [MEDIUM]
- **Files:** `relayer/src/server.ts:435-452` (a token is consumed before content-type, body and schema validation), `:71-86` (client key), `relayer/src/rateLimit.ts:78-121`, `relayer/.env.example` (`HOST=127.0.0.1` behind a proxy, `TRUST_PROXY=false`).
- **Root cause:**
  - In the recommended reverse-proxy deployment with `TRUST_PROXY=false`, every request has `remoteAddress = 127.0.0.1`. All users therefore share one `RATE_LIMIT_PER_CLIENT_MAX = 10` per minute bucket for `/relay` (30 per minute for `/status`).
  - Without a proxy, IPv6 clients get one bucket per /128, and the global 60 per minute bucket is shared.
  - With `TRUST_PROXY=true`, the **leftmost** `X-Forwarded-For` entry is used, which a client can spoof behind any proxy that appends to the header.
  - Malformed requests cost exactly as much as real ones.
- **Impact:** a few malformed requests per minute keep `/relay` and `/status` returning HTTP 429 for everyone. That censors the default relayer and pushes users toward self-relay, which harms their privacy. This compounds `R3-04`.
- **Minimal fix:**
  - Run zero-RPC validation first and charge the expensive-path bucket only after schema, relayer binding, proof length and fee checks pass (and, per `R3-04`, after local `verify_proof_bytes`).
  - Behind a proxy, derive the key from the rightmost untrusted hop.
  - Bucket IPv6 addresses by /64.
  - Consider a small client puzzle for `/relay`.

### OPUS-03: Relayer-mode settlement polling is a timing side channel to the default RPC provider [MEDIUM, privacy]
- **Files:** `web/src/components/WithdrawTab.tsx:574-605`; `web/src/hooks/usePoolState.ts:260-454` (each `refreshAll` does, per pool, `getCode` + 5 `readContract` + full-history `getLogs` from `deployBlock` + 7 verifier reads, ≈ 70 requests for 5 pools); default RPC `publicnode.com` (`config/deployments.ts:65`). The same RPC also sees `getBalance(depositor)` and the deposit `waitForTransactionReceipt` (`useWallet.ts:160-185`, `DepositTab.tsx:298`).
- **What the RPC provider can observe:** a distinctive full sync, then (seconds after the relay `200`) ≈ 70-request bursts every 5 to 9 s that **stop one poll after** the block containing a specific `Withdrawal`. Withdrawals are rare, so the provider can link the client IP to the `Withdrawal` (recipient, pool). For users who deposited from the same IP, it can also link the deposit.
- **Comparison:** Tornado Classic's relayer flow polled the relayer's job-status endpoint, so no additional party learned the timing. The "0 receipt RPCs" control (`R2-02`) is met literally, but its privacy purpose is not.
- **Minimal fix:**
  - Obtain settlement status from the relayer, which already knows the request, and verify against logs later in a user-initiated sync.
  - Alternatively, use cover traffic: the same background polling cadence in every session regardless of activity, a random start delay, a random number of polls continuing after settlement, and only a recent block window.
  - Show a "use Tor or your own node" warning when the RPC tier is not local.

### OPUS-04: Unvalidated `localStorage` deployment overrides, combined with shared-origin IPFS path gateways, allow pool-address or RPC substitution [MEDIUM, conditional]
- **Files:** `web/src/config/deployments.ts:223-270` (`loadDeploymentOverrides` / `resolveDeployment` trust stored `pools`, `rpcUrl`, `verifierAddress` and `relayerUrl` without re-validation; validation happens only on Save in `SettingsDrawer.tsx:85-89`); `docs/LAUNCH_PLAN.md:83,344` (IPFS CID loading is an advertised channel).
- **Scenario:** on a path-style gateway (`<gateway>/ipfs/<cid>`), every IPFS site shares one origin. Another site on the same gateway can write `zerocurve.deployments.v3` and redirect the 1 ETH pool to a lookalike contract, or the RPC to a logging endpoint. The UI's on-chain sanity check (`DENOMINATION()`) is answered by the substituted contract itself, and nothing in the UI indicates that overrides are active.
- **Impact:** loss of deposits and full deanonymization for users of shared-origin gateways.
- **Minimal fix:**
  - Distribute only through origin-isolated channels (subdomain gateways, ENS / `eth.limo`, a dedicated domain) and state this in docs and the app.
  - Re-validate overrides on load.
  - Reject pool and verifier overrides on public networks unless the user explicitly unlocks them, and then show a persistent red "custom contracts" banner.
  - Hash-bind the storage key to the build.

### OPUS-05: A malicious RPC can tag users by serving a self-consistent stale state [LOW]
- **Files:** `web/src/hooks/usePoolState.ts:332-354`, `web/src/workers/prover.worker.ts:78-90`.
- **Issue:** the `B-03` checks compare logs against `nextIndex` and `getLastRoot`, but all of these come from the same RPC. An RPC can serve a real **historical** prefix together with its real (still-known) root. The user then proves against that root, and the on-chain `root` reveals which session (IP) produced the withdrawal. Tornado Classic has the same exposure, so this is parity rather than "EXCEEDS".
- **Fix:** cross-check the head (latest root and block) against an independent source, for example by adding the latest root to the relayer's `/status` or using a second RPC. Warn when the root used is not the newest.

### OPUS-06: Soundness headline figures overstate proven security for a mainnet decision [LOW for Alpha / BLOCKER for Mainnet]
- **Files:** `prover-zk/src/prover.rs:87-137`, `SPEC-ZK.md` §4, dossier §1.1.
- **Issue:**
  - "105.00 bits proven Johnson" counts only the query phase plus PoW. It also uses `√ρ` per query without the `(1 + 1/2m)` slack that `bciks20_proven_security_bits_f64` itself applies.
  - The complete proven bound is the reported **69.47 bits**, capped by commit-phase error over `F_{p^4}`.
  - The 111.57-bit figure assumes the up-to-capacity proximity-gap conjecture, whose strongest form has been weakened by recent literature. Treat it as optimistic.
- **Fix before mainnet:**
  - Move the challenge field to `F_{p^5}`/`F_{p^6}` or otherwise reach ≥ 100 proven bits.
  - Recompute conjectured security under current conjectures.
  - Publish a single "system soundness = min(...)" number.

### OPUS-07: Constructor parameter floor uses the conjectured formula [LOW]
- **File:** `StarkVerifier.sol:92`.
- **Issue:** `q*logBlowup + pow >= 80` would accept configurations with about 50 Johnson bits. This does not affect the live verifier. Fold it into the v0.2 Johnson / proven floor, as the dossier already plans for `R2-04`.

### OPUS-08: `R3-02` residual: unquantized fee fallback [LOW, privacy]
- **File:** `WithdrawTab.tsx:471-476`.
- **Issue:** when the quantized fee exceeds the denomination, the suggested fee falls back to the exact-wei `buffered` value, which brings back the timing fingerprint in exactly the near-unrelayable (rare) regime.
- **Fix:** fall back to floor-quantization or refuse to suggest a fee.

### OPUS-09: Nonce reconciliation depends on a single consistent RPC view [LOW]
- **Files:** `relayer/src/queue.ts:65-90,117-130`, `server.ts:874-916`.
- **Issue:** with a load-balanced upstream, `pending` counts can lag. Same-nonce reuse can replace or collide with another user's pending ~121 KB transaction, and the `nonceStaleMs` (60 s) reset can reuse a slow-propagating nonce. There is no fund loss, but this causes user-visible failures.
- **Fix:** use a sticky or self-hosted node, track pending transactions by hash, and query `eth_getTransactionByHash` before reusing a nonce.

### OPUS-10: Generic bounds of the 248-bit in-circuit digests should be stated precisely [INFO]
- **Bounds:** commitment collision (one deposit giving two nullifiers) and commitment preimage by meet-in-the-middle through the invertible second permutation both cost ~2^124 classically, and ~2^83 under BHT (ignoring qRAM cost).
- **Assessment:** this is adequate, but the "240-bit" and "post-quantum" wording should state these bounds.

### OPUS-11: Layer-3 ZK joint rank is not formally established [INFO]
- **Agreement with the dossier:** I count fewer than ~500 `M`-dependent linear functionals (round-0 openings plus FRI paths plus the final polynomial) against 1024 `F_{p^4}` degrees of freedom, so full rank is very likely.
- **Recommendation:** add a single joint rank test or a written simulator proof before mainnet.

### OPUS-12: Documentation and reproducibility drift [INFO]
- `R3-05` is marked OPEN but is already fixed (`site/build.py:755`).
- The `StarkVerifier.sol:21-24` NatSpec still describes `4/8/40/20`.
- The `Deploy.s.sol:37-40` header still documents defaults `3/8/33/16`.
- `deploySepoliaSuite` (`Deploy.s.sol:196-199`) does not deploy the 100 ETH pool, so that pool's deployment cannot be reproduced from the script.
- The Poseidon2 KAT should cite the exact upstream Plonky3 commit.
- The site's claims "BN254 classically broken" and "~7× anonymity leak" (`site/build.py:909`) were not independently verifiable in this review. Cite primary sources or soften the wording.

### OPUS-13: Frame and connect hardening depend on hosting [INFO]
- A meta CSP cannot set `frame-ancestors`, and IPFS gateways will not send `X-Frame-Options`, so clickjacking protection depends on the host.
- `connect-src https:` is very broad, which is acceptable because RPC and relayer URLs are configurable.
- **Fix:** serve the app with HTTP headers where possible.

### OPUS-14: Client secret hygiene [INFO]
- The 60 s clipboard auto-clear cannot clear OS clipboard-history managers.
- Note material in WASM and JS heaps is not zeroized.
- `console_error_panic_hook` may print panic context. Parse paths return `Err` today; keep it that way.

---

## 5. Pre-Mainnet Must-Fix Priority List

1. **Soundness (OPUS-06, `C-02`):** reach ≥ 100-bit **proven** soundness (`F_{p^5}`/`F_{p^6}` or a parameter change), recompute conjectured bounds under current conjectures, and include the v0.2 verifier refinements (`(1+λX)·D(X)`, config absorbed into the transcript, Johnson constructor floor).
2. **OPUS-01:** non-reverting recipient payout (pull payment) in the v0.2 pool, plus revert-protected private submission for every operated relayer.
3. **OPUS-03:** remove the settlement-polling timing channel (relayer-reported status or cover-traffic polling).
4. **OPUS-04:** origin-isolated distribution only; validated, warned, opt-in contract overrides.
5. **OPUS-02 and `R3-04`:** charge rate-limit tokens only after cheap validation and local STARK verification; correct client keying behind proxies and for IPv6.
6. **`B-06` / `R3-06`:** `ROOT_HISTORY_SIZE` 30 → ≥ 100 in the v0.2 redeploy, plus a deploy-gas dry run on the target hardfork.
7. **Reproducibility (OPUS-12, `B-11`):** a scripted deploy for every pool (including 100 ETH), a pinned toolchain, Poseidon2 KAT pinned to upstream, and corrected NatSpec and dossier status.
8. **OPUS-05 and OPUS-11:** cross-source head freshness check in the client; a formal Layer-3 ZK proof or joint-rank test.
9. **External human audits** (cryptography plus Yul plus client/relayer), as the dossier already requires, with all Medium and higher items closed.

---

## 6. Scope Notes and Unverified Items

- I did not verify live Sepolia state, Sourcify matches, the live relayer configuration (proxy and `TRUST_PROXY` values) or reverse-proxy logging. Review was by source only.
- Relayer and web test suites were not executed (no Node toolchain on the review host).
- The Plonky3 KAT vector was not re-derived from upstream.
- `WhirVerifier.sol` and the unused `FriWhirCore.verifyFri` were treated as out of scope (unreachable from the live path).
