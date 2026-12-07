# ZeroCurve v0.1 (`5/7/34/20`): Round 2 Independent Verification & Deep Re-Audit (Auditor B)

- **Reviewer:** Auditor B, independent second-model red team (Claude Opus 5.5, high reasoning). Same reviewer as Round 1 (`OPUS_INDEPENDENT_AUDIT.md`, `OPUS-01`..`OPUS-14`).
- **Date:** 2026-12-07
- **Baseline:** repository `HEAD` = `5df59e3` ("Harden relayer, web, and docs for OPUS-01..12 audit findings"), compared with the Round 1 baseline `90de5f6`. All `file:line` references are to `5df59e3`.
- **Method:** I read the full diff `90de5f6..5df59e3` (26 files, +2687/-219) and then re-read the changed modules end to end. I attacked each fix with executable proofs of concept run in a scratch directory outside the repository, against the compiled relayer modules, an esbuild bundle of `web/src/config/deployments.ts`, and a local Prague-hardfork Anvil node. I did not edit any source file. This report is the only file written.

### Executed checks

| Suite | Result |
| :--- | :--- |
| `relayer`: `npm run typecheck` | **PASS** (exit 0) |
| `relayer`: `npm test` (unit + live Anvil e2e with a real `5/7/34/20` proof) | **36/36 pass** (7 suites, 0 skipped) |
| `web`: `npm run typecheck` | **PASS** (exit 0) |
| `web`: `node web/tests/e2e-ui-audit.mjs` (Playwright Chromium, desktop + 360/390 mobile, local Anvil + real relayer) | **25/25 pass** |
| `contracts`: `forge test` | **93/93 pass** (13 suites, including deep invariant fuzzing) |
| `prover-zk`: `cargo test --release --lib` | **5/5 pass** |
| `git diff 90de5f6 HEAD -- contracts/src` | **empty.** `contracts/src/` is byte-identical to `90de5f6`, so on-chain bytecode and the recorded Sourcify `exact_match` are unaffected. Only `contracts/script/Deploy.s.sol` changed. |

### New proofs of concept (all reproduced)

| PoC | Result |
| :--- | :--- |
| **P1: OPUS-02, documented Caddy deployment** (`TRUST_PROXY=false`, `X-Forwarded-For` stripped, `.env.example` limits) | 40 non-JSON `POST /relay` requests from one client cause an honest, schema-valid relay request to get **429**. 30 `GET /status` requests cause the honest user's `GET /job/<hash>` and `GET /status` to get **429**. |
| **P2: OPUS-02, `TRUST_PROXY=true` with a correct rightmost-hop proxy** | 600 junk requests spread across 15 IPv6 `/64`s exhaust the global pre-parse bucket, and an honest **distinct IPv4** client gets **429**. On a fresh server, 60 schema-valid junk-proof requests from 6 `/64`s trigger **60 `eth_call` STARK simulations**, after which the honest distinct client gets **429**. |
| **P3: OPUS-04 opt-in bypass** | A same-origin writer sets `{"sepolia":{"allowCustomContracts":true,"pools":{"1":"0x1111…"},"verifierAddress":"0x1111…","rpcUrl":"https://…","relayerUrl":"https://…"}}`. `resolveDeployment('sepolia', loadDeploymentOverrides())` returns **all four attacker values**. A relayer-only poison (`relayerUrl` + `enableExplorerLinks:true`) is applied with **no banner at all** (`hasActiveCustomContracts = false`, `hasActiveCustomRpc = false`). |
| **P4: early-revert relayer gas cost (Prague, EIP-7623)** | A transaction carrying the real 120,756-byte `e2e_withdraw.json` proof as calldata to a contract that reverts immediately used **4,834,140 gas** (`status 0x0`), exactly the EIP-7623 calldata floor. This is the minimum a relayer burns on *any* revert, including `NullifierAlreadySpent` at `StarkPool.sol:124`. |

---

## 1. Executive Verdict

| Target | Verdict |
| :--- | :--- |
| **Sepolia Alpha (testnet ETH only)** | **SHIP / continue operating.** The fix commit touches no contract source. The on-chain verifier, AIR and pool remain sound and complete as established in Round 1. All suites pass. The Round 1 privacy regression with the highest client impact, the post-relay RPC timing channel (`OPUS-03`), is genuinely closed. The remaining open items are relayer availability (`OPUS2-01`), a configuration-poisoning gap (`OPUS2-02`) and relayer gas griefing (`OPUS-01`, `OPUS2-03`). They cost testnet ETH, testnet privacy or relayer uptime, never pool funds. Before widening promotion, fix the documented proxy deployment (`OPUS2-01`) and correct the `OPUS-04` status in the dossier. |
| **Ethereum Mainnet** | **NO-SHIP (unchanged).** The blockers are: (a) **proven** soundness is still ~69.5 bits over `F_{p^4}` (`OPUS-06`). The documentation now says this honestly, but the fix requires `F_{p^5}`/`F_{p^6}`. (b) Relayer gas-griefing remains economically open: `OPUS-01` needs a contract change, and `OPUS2-03` shows that every early revert costs at least 4.83M gas, which the planned v0.2 pull-payment does **not** address. (c) Relayer DoS remains practical (`OPUS-02` / `OPUS2-01`). (d) The pre-existing gates still apply: external human audits, `ROOT_HISTORY_SIZE`, `R3-04`, reproducible builds. |
| **Tornado Cash Classic privacy parity** | **NOT full parity, and does NOT exceed Tornado Cash on the client side.** **On-chain and cryptographic layers:** at parity, and stronger in post-quantum *assumptions*, but **weaker** in proven soundness (69.5 bits proven vs the Groth16 classical baseline). **Settlement-status row (`OPUS-03`):** now at **parity**, since the client polls the relayer's `/job/:txHash` exactly as Tornado polled `/v1/jobs/:id`. **Below Tornado:** (1) Relayer censorship resistance: one default relayer whose limiter a single client can saturate (`OPUS2-01`), against Tornado's multi-relayer registry. (2) Silent relayer-URL substitution through same-origin storage (`OPUS2-02`). **Not demonstrated** for any client row: a strict improvement over Tornado. The dossier's "EXCEEDS" labels for `OPUS-04` and `OPUS-05` (`AUDITOR_HANDOFF_REDTEAM_DOSSIER.md:331-332`) are not supported. |

**Overall Round 2 scorecard (OPUS-01..14):** **6 Closed** (`03`, `06`, `08`, `09`, `10`, `12`*), **4 Partially Mitigated** (`01`, `02`, `04`, `05`), **4 Open / accepted for v0.2** (`07`, `11`, `13`, `14`). `*OPUS-12` has minor residual drift (`OPUS2-08`). **New:** 0 Critical, 0 High, **3 Medium**, **3 Low**, **3 Info**.

---

## 2. Line-by-Line Verification Matrix (`OPUS-01`..`OPUS-14`)

| ID (R1 sev.) | Round 2 status | Evidence (`file:line`) and reasoning |
| :--- | :--- | :--- |
| **OPUS-01** (MED) relayer contract-recipient TOCTOU | **PARTIALLY MITIGATED. Root cause still OPEN.** | **What was implemented:** a pre-broadcast `getAddressCode(recipient)` inside `nonceQueue.runExclusive` (`relayer/src/server.ts:956-1001`). On-chain revert and broadcast failure now quarantine the recipient as well as the nullifier (`server.ts:447-449`, `:1127`). The quarantine check runs before any RPC call (`server.ts:660-671`). `EphemeralRecipientGuard` holds `HMAC-SHA256(per-boot key, lower(recipient))` and is FIFO-bounded to 4,096 entries (`relayer/src/queue.ts:470-535`). The implementation is clean: no raw recipients in memory, no logging. **Why it does not close the race:** (1) `getAddressCode` queries `latest` state, since viem's `getCode` defaults the block tag (`relayer/src/chain.ts:296-299`). Code deployed by CREATE2, or a 7702 delegation that lands **in the same block ahead of** the relayer's transaction, is invisible to it. (2) The relayer hands the attacker a precise trigger: the `200` response with `txHash` is returned immediately after broadcast (`server.ts:1171-1176`). The attacker then submits a type-4 delegation (or CREATE2) with a higher tip, and the builder orders it first. (3) The recipient quarantine does not slow an attacker who controls the recipient choice: fresh EOAs and fresh CREATE2 salts cost nothing. The binding limit is still one attempt per note per `FAILED_NULLIFIER_TTL_MS` (1 h), and the note is never spent, so the attacker's capital is recycled. (4) Revert-protected private submission is **not implemented in code**. Broadcast goes through `walletClient.writeContract` to whatever `RPC_URL` is configured (`chain.ts:449`). It exists only as a recommendation (`relayer/README.md:20`, `relayer/.env.example:4`). **Documentation:** `docs/LAUNCH_PLAN.md:157` and the dossier (`AUDITOR_HANDOFF_REDTEAM_DOSSIER.md:161`, `:224`, `:391`) correctly state that the v0.2 pull-payment is required. But the dossier row `:224` reads as if the "Mainnet private revert-protected builder" were part of the shipped interim defense, which it is not. `relayer/README.md:16` still says EIP-7702 delegated EOAs are blocked "with 0 gas spent". Pull-payment alone is also insufficient (see `OPUS2-03`). |
| **OPUS-02** (MED) rate-limit exhaustion | **PARTIALLY MITIGATED. Still exploitable (`OPUS2-01`).** | **What was implemented:** a rightmost-hop `X-Forwarded-For` parser, `parts[max(0, len - hops)]` (`server.ts:90-115`). This is correct for an appending proxy. IPv4-mapped addresses are folded to IPv4 and pure IPv6 is bucketed by `/64` (`relayer/src/rateLimit.ts:13-88`), also correct, and idempotent under the second normalization at `:161-164`. There is a separate pre-parse bucket at 4× per-client and max(10× global, 600) (`server.ts:246-253`, `:588-600`). The strict `/relay` bucket is charged only after zero-RPC schema, binding, length, static-fee and recipient-quarantine checks (`server.ts:629-686`). Tests cover the parser (`relayer/test/unit.test.ts`, "OPUS-02" subtest). **What still fails:** (1) The **documented** production proxy (`relayer/README.md:199-208`) strips `X-Forwarded-For` (`header_up -X-Forwarded-For`), and `.env.example:52` keeps `TRUST_PROXY=false`. Every user is therefore keyed as `127.0.0.1`, and the per-client buckets act as one shared global bucket of **40/min pre-parse**, **10/min strict** and **30/min `/status`+`/job`** (PoC P1). (2) Even with correct keying, the global buckets are shared and checked first (`rateLimit.ts:170-177`). 15 `/64`s exhaust pre-parse, 6 `/64`s exhaust strict `/relay`, and 4 `/64`s exhaust `/status`+`/job` (PoC P2). A home `/56` contains 256 `/64`s. (3) The strict bucket still pays for full RPC work and an `eth_call` STARK simulation on *junk* proofs of the correct length, because `R3-04` local verification is not implemented (`server.ts:878-888`). |
| **OPUS-03** (MED, privacy) post-relay RPC timing channel | **CLOSED.** | `WithdrawTab.tsx:596-741`: after `POST /relay`, the client polls **only** `GET <relayer>/job/<txHash>` (`:657-728`, at most 25 polls, first at 1.5 s then every 3 s, about 75 s). It stops after 3 consecutive errors, including 429, falling back to `submitted` with **no RPC fallback** (`:673-683`). `404/405/501` map to `unsupported` (`withdrawalPayload.ts:237-244`). `refreshAll()` runs only from the manual `Verify on-chain` button (`WithdrawTab.tsx:744-781`, `:1625`) or the Sync button. The hook auto-refreshes only on configuration change (`usePoolState.ts:581-604`), and there is no `setInterval` polling anywhere in `web/src`. E2E `T3.5` asserts ≥1 `/job` poll and **0** post-relay RPC calls, and it passed in my run. **New-surface review of `/job/:txHash`** (`server.ts:519-570`, `:1210-1218`): the hash is strictly validated (`:58`, `:542`). Entries are inserted **only** for this relayer's own broadcasts (`:415-422`), so remote input cannot grow the map, and it is bounded to 2,048 entries with a 30-min TTL (`:59-60`, `:285-303`). No RPC is made per request. The only information exposed is broadcast/mempool/receipt status of a transaction that is already public. **Residual (not a reopen):** `/job` shares the `/status` limiter (`:528`), so it inherits `OPUS2-01` and `OPUS2-04`. The txHash now appears in the request **URL** (`OPUS2-07`). The UI labels relayer-attested status as "Confirmed On-Chain" (`OPUS2-06`). A user who presses `Verify on-chain` immediately produces one correlated sync, which is user-initiated and acceptable, but the UI could suggest waiting. |
| **OPUS-04** (MED, cond.) storage overrides on shared-origin gateways | **PARTIALLY MITIGATED. Status overstated (`OPUS2-02`).** | **What was implemented:** key bumped to `zerocurve.deployments.v4` (`web/src/config/deployments.ts:223`). Every field is strictly re-validated on load and resolve (`:242-346`, `:368`). Contract overrides on chain IDs 1 and 11155111 require `allowCustomContracts === true` (`:373-374`). There are red and amber banners for custom contracts and custom RPC, plus a path-gateway banner (`web/src/App.tsx:145-174`). Path detection is `/^\/ip[fn]s\//` (`deployments.ts:237-240`). **Bypass:** the opt-in flag is read from the **same attacker-writable storage object** (`deployments.ts:281-283`), so a co-hosted page simply writes `allowCustomContracts: true` (PoC P3). The opt-in therefore adds no protection against the `OPUS-04` threat actor. Protection reduces to the red banner, which does fire for pools and verifier (`:404-418`). `relayerUrl` (`:398`) and `enableExplorerLinks` (`:399-400`) are applied with **no banner and no opt-in** (PoC P3). The path-gateway banner is advisory only, and the app remains fully usable for note entry and proving there. The storage key is not hash-bound to the build (Round 1 recommendation 4). E2E `T1.1b` (`web/tests/e2e-ui-audit.mjs:751-767`) only tests a payload **without** `allowCustomContracts:true` and with a cleartext RPC that the sanitizer rejects anyway, so it cannot catch this bypass. |
| **OPUS-05** (LOW) self-consistent stale RPC state | **PARTIALLY MITIGATED (adequate for a Low).** | `/status` now carries per-pool `latestRoot` from a single cached batch (`server.ts:312-342`), with no extra RPC per request. The client parses it with strict 32-byte validation (`withdrawalPayload.ts:378-387`), compares it with the RPC `lastRoot` (`WithdrawTab.tsx:280-292`, `:489-497`) and shows an amber warning (`:965-973`). E2E `T3.5b` passed. **Limits:** (1) It runs only if the user presses **Fetch Quote**, so self-relay and manual-relayer-address users get no check. (2) It is a warning that does not block proving (`handleGenerateProof`, `:548-589`). (3) A 10 s cache causes benign false positives after fresh deposits; better to accept "RPC root ∈ relayer's last N roots". (4) The cross-check source is the relayer, which `OPUS2-02` lets a same-origin attacker substitute. |
| **OPUS-06** (LOW / Mainnet BLOCKER) soundness headline | **CLOSED (documentation). Mainnet blocker remains by design.** | The README (`README.md:110`, `:214`), `SPEC-ZK.md`, the dossier (`:26`, `:390`), the site (`site/build.py:951`, `:1171`), `docs/LAUNCH_PLAN.md:155` and the UI (`SecurityPanel.tsx:50`, `:111-113`; `WithdrawTab.tsx` proof footer) now lead with **~69.5 b complete proven BCIKS20**. They label 105.0 b as the query+PoW Johnson *component* and 111.6 b as conjectured, and make `F_{p^5}`/`F_{p^6}` ≥ 100 b a Mainnet gate. Minor residual wording is listed in `OPUS2-08`. |
| **OPUS-07** (LOW) conjectured constructor floor | **OPEN. Accepted for v0.2.** | `StarkVerifier.sol:92` is unchanged (`q*logBlowup + pow >= 80`), which is correct since contracts are frozen for Sourcify. It is tracked in dossier gate 2 (`:390`) and `LAUNCH_PLAN.md:158`. It is benign for the immutable live verifier. |
| **OPUS-08** (LOW, privacy) unquantized fee fallback | **CLOSED.** | `WithdrawTab.tsx:509-535`: quantize up. If that is ≥ the denomination, floor to the grid strictly below the denomination, provided it is ≥ `minFeeWei`. Otherwise **refuse** with a generic error. There is no exact-wei path. The `>=` at `:499` also rejects `minFee == denomination`. The generic error message no longer echoes the exact relayer `minFeeWei` in the error. The success note still shows it (`:539`), which is display only. E2E `T3.5b` passed. |
| **OPUS-09** (LOW) nonce reconciliation | **CLOSED in code. Operational residual.** | `resolveNextNonceSafe`, `reconcileAfterBroadcastErrorSafe` and `markTimedOutSafe` (`queue.ts:134-269`) call `eth_getTransactionByHash` on tracked hashes before any rollback, and **fail closed** on RPC error (`:155-157`, `:261-265`). They are wired at `server.ts:463-465`, `:1067-1071` and `:1110-1114`, with unit tests. **Residual:** a load-balanced RPC that answers "not found" for a transaction pending on another backend still allows same-nonce replacement. Fail-closed on persistent lookup errors can leave a nonce gap until lookups recover. Both outcomes only affect UX. A sticky or self-hosted RPC is still required for Mainnet (dossier gate 4, `:392`). |
| **OPUS-10** (INFO) digest bounds | **CLOSED.** | `~2^124` classical and `~2^83` BHT bounds are now stated in `README.md:110`, the dossier (`:21-22`, `:34`), `site/build.py:951` and `SPEC-ZK.md`. |
| **OPUS-11** (INFO) Layer-3 joint rank | **OPEN. Accepted for v0.2.** | Tracked in dossier gate 5 (`:393`). The `prover-zk` rank test is per-round only. 5/5 pass. |
| **OPUS-12** (INFO) doc / reproducibility drift | **CLOSED, with minor residual (`OPUS2-08`).** | `R3-05` is marked FIXED. `Deploy.s.sol` header defaults now say `5/7/34/20` (`contracts/script/Deploy.s.sol:37-40`), matching the constants at `:52-55`. `deploySepoliaSuite` now deploys **5 pools including 100 ETH** (`:157-215`, `:201`). The `site/build.py:911` BN254/"7×" wording is softened and attributed. **Residual:** the `StarkVerifier.sol:21-24` NatSpec still says `4/8/40/20` / 100-bit, which is frozen for Sourcify and acknowledged in dossier `:235`. The Plonky3 KAT still cites no upstream commit (`prover-zk/src/lib.rs:23-40`). The new `site/build.py:911` claim of a "December 6, 2026 Ethereum Foundation BN254 security advisory" was **not independently verified** in this review. |
| **OPUS-13** (INFO) frame / connect hardening | **OPEN. Documented and accepted.** | No hosting-header configuration for the web app exists in the repository. `frame-ancestors` and `X-Frame-Options` appear only in the relayer (`server.ts:126-127`). This is acceptable as an operator item, but see `OPUS2-09`: on path gateways, same-origin scripting makes framing moot. |
| **OPUS-14** (INFO) secret hygiene | **OPEN. Documented and accepted.** | `console_error_panic_hook` is still installed (`prover-wasm/src/lib.rs:97`, `:596`, `:616`, `:629`), and there is no zeroization. No regression. |

---

## 3. New Findings and Regressions (`OPUS2-xx`)

Ordered by severity. No Critical or High issues were found. No new issue affects pool funds, proof soundness or zero-knowledge.

### OPUS2-01: The documented reverse-proxy deployment collapses all users into one rate-limit bucket, and the global buckets fall to a handful of `/64`s [MEDIUM, availability → privacy]
- **Files:** `relayer/README.md:199-208` (Caddy `header_up -X-Forwarded-For`), `relayer/.env.example:18,52-53` (`HOST=127.0.0.1`, `TRUST_PROXY=false`), `relayer/src/server.ts:90-115,246-262,528,588,674`, `relayer/src/rateLimit.ts:170-177`.
- **Issue:**
  - In the deployment the project documents, `remoteAddress` is always `127.0.0.1`, and the relayer never sees a client IP. Every per-client bucket is therefore effectively global. A single client denies `/relay` to everyone with **40 malformed requests per minute** (no valid JSON needed). It denies `/status` and `/job` to everyone with **30 GETs per minute** (PoC P1).
  - When `TRUST_PROXY=true` is used with an appending proxy, the global buckets still sit in front of every per-client bucket. Sustained exhaustion needs only 15, 6 and 4 `/64`s respectively (PoC P2). Each strict-bucket token buys the attacker one free `eth_call` STARK simulation.
- **Impact:** censorship of the default relayer at near-zero cost. That pushes users to self-relay, the exact privacy failure `OPUS-02` warned about. This is `OPUS-02`, not fixed in practice.
- **Fix:**
  1. Change the README proxy recipe to **overwrite** `X-Forwarded-For` with the peer address. In Caddy, `header_up X-Forwarded-For {remote_host}` (keep `log { output discard }`). Ship `TRUST_PROXY=true` in the example for that recipe, and fail startup if `TRUST_PROXY=false` while `HOST` is loopback and the operator has not set an explicit `RATE_LIMIT_ASSUME_SINGLE_CLIENT` flag.
  2. Bucket IPv6 by `/56` or `/48` in addition to `/64`.
  3. Serve cached `/status` without charging the limiter, or with a far higher ceiling. Give `/job` its own bucket keyed by `txHash`.
  4. Implement `R3-04`: local `verify_proof_bytes` before any RPC, so the strict bucket stops subsidizing junk simulations.
  5. Add a client puzzle for `/relay`, or have each relay reserve a short-lived token from `/status`.

### OPUS2-02: The `OPUS-04` opt-in gate lives in attacker-writable storage, and relayer-URL and explorer-link overrides apply silently [MEDIUM, conditional on shared origin]
- **Files:** `web/src/config/deployments.ts:281-283` (reads `allowCustomContracts` from storage), `:373-374` (trusts it), `:398-400` (`relayerUrl`, `enableExplorerLinks` always applied), `:404-426` (banners cover only contracts and RPC), `web/src/App.tsx:145-174`, `web/tests/e2e-ui-audit.mjs:751-767`.
- **Issue:** the threat actor in `OPUS-04` is anyone who can write this origin's `localStorage`. That actor can write the opt-in flag as easily as the addresses (PoC P3).
  - **Pool and verifier substitution** is no longer *silent*, since the red banner appears, but it is no longer *blocked* either, contrary to the dossier's "blocks … unless user checks explicit opt-in" (`AUDITOR_HANDOFF_REDTEAM_DOSSIER.md:227`).
  - **Relayer substitution is fully silent.** The attacker's relayer receives every withdrawal request with client IP and exact timing. It also becomes the `OPUS-05` cross-check source and the `/job` status oracle. It cannot steal, because the proof binds recipient and fee, but it fully deanonymizes and can censor.
  - **`enableExplorerLinks: true`** is also applied silently, leaking `txHash` to a block explorer on click.
- **Fix:**
  1. Do not persist the opt-in. Require it per session through an interactive confirmation, or bind it to a value the attacker cannot forge (an HMAC under a key held in a non-extractable WebCrypto key in IndexedDB is still same-origin; true isolation needs origin separation).
  2. Show a banner for any non-default `relayerUrl` and for `enableExplorerLinks`.
  3. Hash-bind the storage key to the build (Round 1 recommendation).
  4. Extend `T1.1b` with an `allowCustomContracts:true` and relayer-only poisoning case.
  5. Correct the dossier rows `:227` and `:332` and the site hub text ("OPUS-04 fixed", `site/build.py:1090`).

### OPUS2-03: Any early revert costs the relayer ≥ 4.83M gas under the EIP-7623 calldata floor, and v0.2 pull-payment does not address it [MEDIUM for Mainnet / multi-relayer; LOW on Sepolia]
- **Files:** `contracts/src/pool/StarkPool.sol:121-125` (cheap pre-checks: nullifier, root), `relayer/src/server.ts:940-1135` (public-mempool broadcast via `chain.ts:449`), `docs/LAUNCH_PLAN.md:157`, `AUDITOR_HANDOFF_REDTEAM_DOSSIER.md:391`.
- **Issue:**
  - The 120,756-byte proof is about 99.5% nonzero bytes. Under EIP-7623 (live since Pectra), a transaction with little execution pays the floor `21000 + 40·nz + 10·z`. I measured **4,834,140 gas** for a proof-carrying transaction that reverts immediately (PoC P4).
  - So the relayer burns at least 62% of a successful withdrawal's cost whenever its transaction loses a race. Two ways to lose:
    - **Double submission:** the same note is sent to two relayers, or self-relayed with a higher tip. Once a multi-operator relayer set exists (dossier gate 4), the attacker pays only the winning relayer's fee, which they owed anyway. The losing relayer pays about 4.8M gas.
    - **Root eviction** between check and inclusion.
  - Pull-payment (the stated "root fix" for `OPUS-01`) changes only the payout leg. It does nothing for these reverts.
- **Fix:**
  1. Make revert-protected private submission (a builder RPC that drops reverting transactions) a **code-level default on Mainnet**: a configuration check that refuses to start on `chainId 1` without `PRIVATE_TX_RPC_URL`. Verify that the chosen endpoint accepts ~121 KB transactions.
  2. Price the residual risk into `minFeeWei`.
  3. Update the `OPUS-01` root-fix text to "pull-payment **plus** revert-protected submission".

### OPUS2-04: `/job` polling is charged to the `/status` limiter, so routine withdrawals throttle fee quotes for everyone [LOW, availability]
- **Files:** `relayer/src/server.ts:524-528` (shares `statusRateLimiter`), `relayer/src/config.ts:253-266` (120 global / 30 per client), `web/src/components/WithdrawTab.tsx:654-666` (about 20 polls/min per withdrawal).
- **Issue:** each in-progress relayed withdrawal consumes about 20 `/status`-bucket tokens per minute.
  - Under `OPUS2-01` keying, **2** concurrent withdrawals saturate the shared 30/min bucket.
  - With correct keying, **6** concurrent withdrawals exhaust the 120/min global bucket.
  - Either way, other users' **Fetch Quote** returns 429.
  - The client degrades gracefully to `submitted`, but quoting and the `OPUS-05` cross-check fail for others.
- **Fix:** give `/job` a separate, txHash-keyed limiter. Polling a hash the relayer itself broadcast is O(1) memory and needs no RPC.

### OPUS2-05: The recipient quarantine can be poisoned for targeted censorship and leaks off-chain failure state [LOW]
- **Files:** `relayer/src/server.ts:449,660-671,1127`, `relayer/src/queue.ts:503-529`.
- **Issue:**
  - **Poisoning:** an attacker relays one of their own notes to a victim's known recipient address `V` (an exchange deposit address, a public donation address). They then make that transaction revert by self-front-running the same nullifier. `V` is then refused by this relayer for 1 h. The cost to the attacker is one withdrawal they keep.
  - **Oracle:** the quarantine check runs before the strict bucket and before any proof check. It answers "recipient `V` had a failed or broadcast-failed relay here within the hour" to anyone who submits a schema-valid request with a junk proof. Broadcast failures never reach the chain, so this is off-chain information.
- **Fix:**
  - Key the quarantine by `(recipient, nullifier)`, or quarantine recipients only on `RecipientTransferFailed`-class reverts, decoded from the receipt or a post-revert `eth_call`.
  - Move the check after local proof verification once `R3-04` lands.

### OPUS2-06: Relayer-attested `/job` status is displayed as "Withdrawal Confirmed On-Chain", and a relayer-supplied txHash replaces the broadcast hash [LOW, integrity/UX]
- **Files:** `web/src/components/WithdrawTab.tsx:687-698`, `:1614-1620`; `web/src/crypto/withdrawalPayload.ts:287-292`.
- **Issue:** on `status: "confirmed"` from the relayer, the UI:
  - sets `txStage = 'confirmed'`;
  - renders "Withdrawal Confirmed On-Chain";
  - adds the nullifier to `locallySpentNullifiers`;
  - adopts any well-formed `txHash` the relayer returns (`job.txHash ?? submittedHash`).

  A malicious or buggy relayer can claim settlement while withholding the transaction. Withholding lets it choose the inclusion time, a known deanonymization lever. The user is told not to retry. (The on-chain `Verify` button is offered, which limits harm.)
- **Fix:**
  - Label the state "Relayer reports confirmed (unverified)" until the user verifies on-chain.
  - Ignore a `/job` `txHash` that differs from the `/relay` hash.
  - Do not mark the nullifier locally spent on relayer attestation alone.

### OPUS2-07: The txHash now appears in request URLs, so proxy and CDN access logs gain an IP↔withdrawal link [INFO, privacy-ops]
- **Files:** `web/src/crypto/withdrawalPayload.ts:175-206` (`/job/<txHash>` in the path), `relayer/README.md:124-136` ("zero IP or txHash logging").
- **Issue:** Node logs nothing, and the README's Caddy recipe discards access logs. But nginx `combined`, CDN/WAF and hosting-panel logs record the request line by default. They will now store `client IP + /job/<txHash>`, a direct link to the on-chain withdrawal. `POST /relay` bodies were rarely logged. The "zero txHash logging" claim covers only the Node process.
- **Fix:** document that access logs must be disabled at **every** hop for `/job/*` (for example nginx `location /job/ { access_log off; }`; never front the relayer with a logging CDN). Alternatively, use `POST /job` with the hash in the body.

### OPUS2-08: Residual documentation and test drift [INFO]
- **Overstated statuses:**
  - Dossier `:227` (`OPUS-04`), `:228` (`OPUS-05`) and `:331-332` claim "FIXED & VERIFIED" and "EXCEEDS". The evidence supports "Partially Mitigated" and "Parity at best" (see `OPUS2-02` and §2).
  - Dossier `:224` implies private-builder submission is part of the shipped interim `OPUS-01` defense; it is a recommendation only.
  - `relayer/README.md:16` still says EIP-7702 recipients are blocked "with 0 gas spent".
  - Site hub `site/build.py:1090` lists `OPUS-04` as fixed.
- **Soundness wording residue:**
  - `docs/LAUNCH_PLAN.md:286` says "105 b proven Johnson".
  - `web/src/config/denominations.ts:101` profile description gives "105b Johnson / 111.6b conj." without the 69.5 b proven figure.
  - `SecurityPanel.tsx:111-113` hard-codes 69.5/76.5 by `logBlowup` instead of deriving them.
- **Tests:**
  - `T1.1b` does not cover the opt-in bypass.
  - The browser E2E deploys 4 pools, not the 5-pool suite. The 100 ETH pool is covered only by relayer unit tests.
  - There is no test asserting that the documented proxy recipe yields distinct client keys.

### OPUS2-09: The path-gateway defense is advisory only, and same-origin attackers are not limited to storage [INFO]
- **Files:** `web/src/App.tsx:145-154`, `web/src/config/deployments.ts:237-240`.
- **Issue:**
  - On a path-style gateway, a co-hosted page can do more than edit storage. It can `window.open` or iframe the ZeroCurve app (same origin) and read or modify its DOM, including a pasted note. No storage hardening can stop that.
  - The banner does not prevent note entry or proving.
  - Detection only recognizes `/ipfs/` and `/ipns/`. Other shared-origin hosts, such as `*.github.io/<project>` sub-paths, are not detected.
- **Fix:**
  - When `isPathStyleIpfsGateway()` is true, hard-disable note input, proving and deposits, and offer only redirect links to origin-isolated URLs.
  - Document `OPUS-13` hosting headers for `app.zerocurve.org`.

---

## 4. What I Specifically Tried That Held

- **`X-Forwarded-For` spoofing:**
  - A client-prepended chain cannot move the rightmost hop.
  - Duplicate headers are joined, and Node merges `x-forwarded-for` duplicates.
  - Values over 64 characters fall back to the socket peer.
  - `TRUST_PROXY_HOPS` is clamped to 1..16 (`config.ts:271`).
  - Bracketed, zone-suffixed and `::ffff:`-mapped forms normalize correctly.
  - Malformed IPv6 never throws.
- **`/job` probing:**
  - Hashes must match `^0x[0-9a-fA-F]{64}$`.
  - Unknown, expired and evicted hashes return the same `unknown` response.
  - Absolute-form request targets fall through to 404.
  - There is no per-request RPC call, so no amplification.
  - Map growth is impossible from the network.
- **Nullifier guard:** in-flight entries are never evicted for capacity (`queue.ts:379-395`). Random-nullifier floods are released in `finally` (`server.ts:1177-1181`) and are bounded by the strict bucket.
- **Deployment-override sanitizer:**
  - Prototype keys are ignored (`hasOwnProperty` over a fixed allowlist).
  - Non-https public URLs, non-checksummable addresses and non-integer blocks are all dropped on load.
  - Unknown networks and denominations are discarded.
- **Fee quantization:** I found no input that yields a non-grid suggested fee.
- **Contracts:** unchanged since `90de5f6`. The Round 1 deep-dive conclusions (transcript order, AIR completeness, Yul bounds, CEI, ZK layers) carry over unchanged. 93/93 Foundry tests and the deep invariant handler (`withdrawValid` 1,388 calls, 0 reverts) pass.

---

## 5. Updated Pre-Mainnet Priority List (delta from Round 1)

1. **Soundness (`OPUS-06`):** unchanged. Move to `F_{p^5}`/`F_{p^6}` for ≥ 100 b complete proven soundness.
2. **Relayer economics (`OPUS-01` + `OPUS2-03`):** v0.2 pull-payment **and** a code-enforced revert-protected private submission path on Mainnet. Price the residual race risk.
3. **Relayer availability (`OPUS-02` / `OPUS2-01` / `OPUS2-04`):**
   - Fix the documented proxy recipe and defaults.
   - Give `/job` its own limiter and serve cached `/status` unthrottled.
   - Implement `R3-04` local verification.
   - Use coarser IPv6 aggregation.
4. **Client configuration integrity (`OPUS2-02` / `OPUS2-09`):**
   - Use a non-persistent opt-in.
   - Show a banner for relayer and explorer overrides.
   - Hard-block operation on path gateways.
   - Build-bound storage key.
5. **UI honesty (`OPUS2-06`) and documentation (`OPUS2-08`):** relayer-attested vs on-chain-verified states. Correct the dossier statuses for `OPUS-01`, `OPUS-04` and `OPUS-05` and the parity labels.
6. Round 1 items still standing: `ROOT_HISTORY_SIZE` ≥ 100, `OPUS-07`/`OPUS-11` v0.2 work, reproducible builds with a pinned Plonky3 KAT commit, and two external human audits with all Medium and higher items closed.

---

## 6. Scope Notes and Unverified Items

- **Compared with source:** the full diff `90de5f6..5df59e3`; every changed relayer, web, script and docs file; the unchanged `contracts/src` tree (empty diff); and executable PoCs P1–P4.
- **Not verified:**
  - Live Sepolia state.
  - The live relayer's actual `TRUST_PROXY` / proxy configuration and access-log settings.
  - Live Sourcify status (only the *source* is shown unchanged).
  - Whether a revert-protected builder endpoint accepts ~121 KB transactions.
  - The "December 6, 2026 Ethereum Foundation BN254 advisory" cited on the site.
  - The Plonky3 KAT against upstream.
- **How the PoCs were run:** P1 and P2 drive the compiled relayer server with a stub chain client and a frozen clock, using the `.env.example` limits. They show the bucket logic, not live-network throughput. P4 measures intrinsic plus floor gas on a local Prague node with the real proof bytes. A real `withdraw` adds about 240 bytes of ABI framing, so its floor is marginally higher.
