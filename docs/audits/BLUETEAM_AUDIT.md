# ZeroCurve `v0.1.1-alpha` — Independent Blue-Team Security & Defense-in-Depth Audit

- **Audit Role:** Independent Blue-Team Security & Defense-in-Depth Auditor
- **Date (UTC):** `2026-12-07`
- **Scope:** Full ZeroCurve stack — Ethereum L1 smart contracts & gas resilience (`contracts/`), browser WASM client (`web/`), stateless reference relayer (`relayer/`), zero-JS static site builders (`site/build.py`, `docs-site/build.py`), and operational deployment/security runbooks (`docs/TESTNET_DEPLOY_PLAN.md`, `docs/THREAT_MODEL.md`, `site/canary.txt`).
- **Active Protocol Profile Reviewed:** `5/7/34/20` Alpha L1-P2P Default (`120,756 B` proof / `120,996 B` ABI calldata / `~121,114 B` signed EIP-1559 RLP tx).

---

## Executive Summary

ZeroCurve's core protocol architecture demonstrates strong defensive fundamentals: immutable contracts with zero admin/upgrade keys, zero elliptic-curve opcodes or precompiles, strict allowlisted zero-PII relayer logging (`relayer/src/logger.ts`), bulk local log synchronization in `web/`, and zero `localStorage`/`sessionStorage`/URL/console leakage of secret deposit notes.

However, a deep operational and adversarial-environment review uncovered **17 prioritized defense-in-depth findings** (**0 Critical, 5 High, 6 Medium, 4 Low, 2 Info**). The highest-priority risks concentrate in four operational boundaries:

1. **Relayer Liveness & Failure Recovery (`B-01`, `B-02`, `B-07`, `B-08`):** Unhandled RPC promise rejections can crash the Node `>=22` process; dropped/evicted mempool transactions can permanently wedge `NonceQueue`; abrupt `SIGTERM` shutdown calls `closeAllConnections()` before draining active broadcasts; and map `.clear()` eviction under flood can reset rate-limit and in-flight nullifier guards.
2. **Browser Defense Against Hostile RPCs & Relayers (`B-03`, `B-04`, `B-05`, `B-12`, `B-15`):** `usePoolState.ts` does not enforce contiguous/canonical `Deposit` log indices; `prover.worker.ts` does not abort when the locally built Merkle root mismatches on-chain `getLastRoot()`; `submitToRelayerHttp()` lacks an `AbortController` timeout and response size cap; and `WithdrawTab.tsx` marks a relayer-supplied `txHash` confirmed without verifying receipt status, target pool address, or emitted `Withdrawal` nullifier event.
3. **Ethereum Hardfork Gas Resilience & Runbook Parity (`B-05`, `B-06`):** Under Pectra **EIP-7623** (`40 gas/nonzero byte`), a `120,756 B` withdrawal has `+3.03M gas` (`+62.7%`) execution headroom above the `4.84M` calldata floor and sits at ~48% of **EIP-7825**'s `16.77M` per-tx cap. However, live Sepolia telemetry (`7,758,744 gas` on reverted withdrawals, `29.09M` / `21.02M` deploy gas) reveals that post-Pectra calldata-floor increases compress execution headroom to just `~136K–329K gas` (`1.7%–4.2%`), make `ROOT_HISTORY_SIZE = 30` eviction griefing `20x–30x` costlier than Tornado Cash, and risk exceeding a `16.77M` deploy cap under state-creation repricing. Meanwhile, `docs/TESTNET_DEPLOY_PLAN.md` and `WithdrawTab.tsx:169` still reference the superseded `4/8/40/20` (`140,516 B`) profile that Ethereum P2P mempools hard-reject (`> 131,072 B`).
4. **Browser CSP, Clipboard/Autocomplete Hygiene, Static Renderers & Release OpSec (`B-09`, `B-10`, `B-11`, `B-13`, `B-14`):** Missing `<meta http-equiv="Content-Security-Policy">` tags for IPFS-hosted static apps/sites, silent clipboard auto-clear failure on backgrounded tabs, form autocomplete on passphrases/recipients, minor placeholder/external-image/scheme-handling gaps in `site/build.py` and `docs-site/build.py`, and missing DNSSEC/CAA/GPG revocation/reproducible WASM toolchain pinning in deployment docs.

### Findings Index

| ID | Severity | Component | Summary |
|---|---|---|---|
| **B-01** | **HIGH** | `relayer/src/server.ts`, `index.ts` | Unhandled RPC promise rejections in `handleRelay` crash relayer process; raw fatal error logging lacks redaction |
| **B-02** | **HIGH** | `relayer/src/queue.ts`, `server.ts` | `NonceQueue` deadlocks permanently when a broadcast tx is dropped/evicted from mempool |
| **B-03** | **HIGH** | `web/src/hooks/usePoolState.ts`, `WithdrawTab.tsx`, `prover.worker.ts` | Hostile/truncated RPC `Deposit` logs lack index/canonicality validation and pre-prove Merkle root integrity gate |
| **B-04** | **HIGH** | `web/src/crypto/withdrawalPayload.ts`, `WithdrawTab.tsx` | Hostile relayer defense gaps: missing `fetch` timeout, unbounded response read, and unverified `txHash` receipt |
| **B-05** | **HIGH** | `docs/TESTNET_DEPLOY_PLAN.md`, `docs/THREAT_MODEL.md`, `WithdrawTab.tsx` | Stale `4/8/40/20` (`140,516 B`) runbook & UI auto-align values violate 128 KiB L1 DevP2P cap |
| **B-06** | **MEDIUM** | `contracts/`, `SEPOLIA_LIVE_VERIFICATION.md` | EIP-7623 / post-Pectra calldata-floor margin compression, `ROOT_HISTORY_SIZE = 30` revert griefing, and EIP-7825 deploy gas |
| **B-07** | **MEDIUM** | `relayer/src/server.ts`, `queue.ts`, `rateLimit.ts` | Abrupt shutdown kills in-flight broadcasts; `.clear()` eviction resets active nullifier guard & rate-limit buckets |
| **B-08** | **MEDIUM** | `relayer/src/server.ts`, `fees.ts`, `chain.ts`, `config.ts` | Relayer +15% recipient gas-griefing fee asymmetry and RPC timeout exceeding HTTP lifecycle |
| **B-09** | **MEDIUM** | `web/index.html`, `site/build.py`, `docs-site/build.py` | Missing `<meta http-equiv="Content-Security-Policy">` across IPFS/static web app and zero-JS sites |
| **B-10** | **MEDIUM** | `web/src/components/DepositTab.tsx`, `WithdrawTab.tsx` | Clipboard auto-clear fails silently when unfocused/unmounted; password-manager & recipient autocomplete gaps |
| **B-11** | **MEDIUM** | `docs/TESTNET_DEPLOY_PLAN.md`, `site/canary.txt`, `prover-wasm/` | Canary same-origin trust loop, missing GPG revocation, DNS/TLS CAA/DNSSEC, deterministic IPFS CAR & WASM toolchain pinning |
| **B-12** | **LOW** | `web/src/hooks/usePoolState.ts` | Overlapping network switches race and can overwrite active pool snapshots |
| **B-13** | **LOW** | `web/src/crypto/note.ts` | Unbounded PBKDF2 `iterations` & missing salt/IV length validation in `.enc.json` backup decryption |
| **B-14** | **LOW** | `site/build.py`, `docs-site/build.py` | Static renderer gaps: math placeholder injection in `<code>`, external `<img>` hotlinking, scheme allowlist & `rel` consistency |
| **B-15** | **LOW** | `web/src/main.tsx`, `withdrawalPayload.ts`, `SettingsDrawer.tsx` | Missing React `ErrorBoundary` and silent acceptance of cleartext `http://` public relayer URLs |
| **B-16** | **INFO** | `contracts/` | EVM opcode & hardfork compatibility verified (`Cancun+` `PUSH0`/`MCOPY`, zero deprecated ops, overflow-free tree indices) |
| **B-17** | **INFO** | `relayer/src/logger.ts`, `web/`, lockfiles | Positive controls verified: zero-PII relayer logging, zero client secret-note storage leaks, lockfile hygiene |

---

## Detailed Findings & Minimal Hardening Patches

---

### B-01 — Unhandled RPC Promise Rejections in Relayer Crash Node Process & Unredacted Fatal Stderr

- **Severity:** `HIGH`
- **Locations:**
  - `relayer/src/server.ts:451` (`await chain.getRelayerBalance()`)
  - `relayer/src/server.ts:462-472` (`await chain.isNullifierSpent(...)`, `await chain.getPendingNonce()`)
  - `relayer/src/server.ts:543, 552` (`void handleStatus(req, res)`, `void handleRelay(req, res)`)
  - `relayer/src/index.ts:17-30` (missing process rejection guards; raw `err.message` on line 28)
- **Defensive Risk:**
  `handleRelay()` wraps earlier RPC calls (`getGasPrices`, `isNullifierSpent`, `estimateWithdrawGas`) in `try/catch`, but lines `451`, `463`, and `471` have no `catch` handler, and the HTTP server dispatches `void handleRelay(req, res)` without `.catch(...)`. Under Node `>=22` (required by `relayer/package.json:8`), any transient upstream RPC disconnect, 502, or timeout at those three awaits triggers an unhandled promise rejection that immediately terminates the relayer process—dropping active requests, leaving the client socket hanging, and wiping both `NonceQueue` and `EphemeralNullifierGuard`. Additionally, `relayer/src/index.ts:28` writes raw `err.message` directly to `stderr` bypassing `createPrivacyLogger()`, which can leak embedded API keys or credentials inside `RPC_URL` from viem `HttpRequestError` messages.
- **Minimal Hardening Patch:**
  1. Wrap `handleRelay` dispatch in `server.ts:552` (and inner RPC steps at lines 451–492) with a catch-all returning HTTP `503` and safe structured logging:
     ```ts
     // relayer/src/server.ts (inside http.createServer callback)
     void handleRelay(req, res).catch(() => {
       logger.error('relay_unhandled_error', { statusCode: 503, reason: 'internal_rpc_error' });
       sendJson(req, res, config.corsOrigins, 503, {
         error: 'Temporary relayer upstream error; please retry',
       });
     });
     ```
  2. In `relayer/src/index.ts`, register bounded process-level `unhandledRejection` / `uncaughtException` handlers using `logger.error('process_fatal', { reason: 'unhandled_rejection' })` (never printing raw `err.message` or `RPC_URL` strings), and redact URLs/credentials in the `main().catch()` fallback.

---

### B-02 — Relayer `NonceQueue` Permanent Deadlock on Mempool Eviction / Dropped Transactions

- **Severity:** `HIGH`
- **Locations:**
  - `relayer/src/queue.ts:24-37` (`resolveNextNonce`, `commitNonce`, `resetNonce`)
  - `relayer/src/server.ts:471-492`
- **Defensive Risk:**
  `NonceQueue.resolveNextNonce(rpcPendingNonce)` returns `this.localNextNonce` whenever `rpcPendingNonce <= this.localNextNonce`. If a previously broadcast transaction at nonce `N` is later evicted or dropped by the upstream RPC mempool (e.g., due to a sudden L1 `baseFee` spike, RPC load-balancer failover, or txpool restart), `rpcPendingNonce` reverts to `N` while `localNextNonce` remains `N + 1`. Every subsequent withdrawal is broadcast at `N + 1`, `N + 2`, ... — entering the mempool's *queued* (non-executable) bucket behind the missing nonce `N`. Because `broadcastWithdraw` succeeds on queued nonces, `resetNonce()` is never invoked, permanently wedging the relayer until an operator manually restarts it.
- **Minimal Hardening Patch:**
  Track the timestamp of the last nonce commit and enforce a maximum pending nonce gap (`MAX_PENDING_NONCE_GAP`, e.g. `4`) plus a staleness reconciliation window (`NONCE_STALE_MS = 60_000`) in `relayer/src/queue.ts`:
  ```ts
  // relayer/src/queue.ts
  private localNextNonce: number | null = null;
  private lastCommitAt = 0;

  resolveNextNonce(rpcPendingNonce: number, now = Date.now()): number {
    if (this.localNextNonce === null || rpcPendingNonce >= this.localNextNonce) {
      return rpcPendingNonce;
    }
    // If upstream RPC pending count lags localNextNonce past 60s, a tx was likely dropped/evicted:
    // resync to rpcPendingNonce so new withdrawals are not permanently queued behind a gap.
    if (now - this.lastCommitAt >= 60_000) {
      this.localNextNonce = rpcPendingNonce;
      return rpcPendingNonce;
    }
    return this.localNextNonce;
  }

  commitNonce(usedNonce: number, now = Date.now()): void {
    this.localNextNonce = usedNonce + 1;
    this.lastCommitAt = now;
  }
  ```
  For v1.0 production relayers, pair this with a lightweight receipt-watcher loop that automatically rebroadcasts or replaces stuck nonces using EIP-1559 fee bumping (+15%).

---

### B-03 — Hostile / Truncated RPC Defense Gaps: Unvalidated `Deposit` Log Indices & Missing Pre-Prove Root Integrity Gate

- **Severity:** `HIGH`
- **Locations:**
  - `web/src/hooks/usePoolState.ts:158-167, 197, 370-384`
  - `web/src/components/WithdrawTab.tsx:186-190, 359-376`
  - `web/src/workers/prover.worker.ts:76-88`
- **Defensive Risk:**
  1. **Unvalidated RPC `Deposit` logs (`usePoolState.ts:158-167, 197`):** `fetchPoolLogsChunked()` accepts any decoded `Deposit` event from the configured RPC without validating:
     - `leafIndex` bounds (`0 <= leafIndex < (1 << treeLevels)` and `Number.isSafeInteger`),
     - strict contiguity and uniqueness (`deposits.length === Number(nextIndex)` and `deposits[i].leafIndex === i` for every `i`),
     - canonical KoalaBear limbs (`isCanonicalDigestHex(commitment)`).
     A malicious, MITM'd, or pruned RPC returning a bogus `leafIndex` (e.g., `2_000_000_000`), duplicate `leafIndex`, or omitted log causes `WithdrawTab.tsx:359` (`poolState.deposits.map(d => d.commitment)`) to silently diverge from `deposits[depositIdx].leafIndex` (line `189`), producing an out-of-bounds crash or proving the wrong leaf/path.
  2. **No Merkle root integrity gate before proving (`prover.worker.ts:78-88`):** When `merkle.root !== p.expectedRoot` (on-chain `getLastRoot()`), the worker emits a single transient `PROGRESS` string that is overwritten milliseconds later by line `90` (`wasm-init`) and **continues generating a full STARK proof against the mismatched root**. If an adversarial or lagging RPC omits/forges logs, the user wastes 5–20 seconds proving against an unknown root and may leak withdrawal metadata (nullifier hash, recipient, timing) to a relayer or burn `4.84M–7.76M` revert gas on self-relay.
- **Minimal Hardening Patch:**
  1. In `web/src/hooks/usePoolState.ts` (inside `fetchSinglePoolSnapshot`), validate every synced `Deposit` list before marking `status: 'ready'`:
     ```ts
     const maxLeaves = 1 << Number(treeLevels);
     const expectedCount = Number(idx);
     if (!Number.isSafeInteger(expectedCount) || expectedCount < 0 || expectedCount > maxLeaves) {
       throw new Error('RPC returned out-of-range pool nextIndex');
     }
     if (logs.deposits.length !== expectedCount) {
       throw new Error(
         `Incomplete Deposit log sync (${logs.deposits.length} logs vs on-chain nextIndex ${expectedCount}). Check deployBlock or switch RPC.`,
       );
     }
     for (let i = 0; i < logs.deposits.length; i++) {
       if (logs.deposits[i].leafIndex !== i) {
         throw new Error(`Non-contiguous Deposit leafIndex at position ${i} (got ${logs.deposits[i].leafIndex}).`);
       }
       if (!isCanonicalDigestHex(logs.deposits[i].commitment)) {
         throw new Error(`RPC returned non-canonical commitment at leaf #${i}.`);
       }
     }
     ```
  2. In `web/src/workers/prover.worker.ts:78-88`, fail fast if `p.expectedRoot && merkle.root.toLowerCase() !== p.expectedRoot.toLowerCase()` (throwing an explicit error instructing the user to click **Sync** or switch RPC—or verifying `isKnownRoot(merkle.root)` on the public root before allowing proving, which leaks zero note-specific information).

---

### B-04 — Hostile Relayer Defense Gaps: Missing Fetch Timeout, Unbounded Body Read & Unverified `txHash` Settlement

- **Severity:** `HIGH`
- **Locations:**
  - `web/src/crypto/withdrawalPayload.ts:121-171` (`submitToRelayerHttp`)
  - `web/src/components/WithdrawTab.tsx:419-440` (`handleRelayerSubmit`)
- **Defensive Risk:**
  1. **Infinite hang (`withdrawalPayload.ts:121`):** `fetch(cleanUrl, ...)` has no `AbortController` timeout. A malicious or unresponsive relayer can hold the HTTP connection open indefinitely, leaving `txStage === 'relaying'` permanently locked and disabling the primary Withdraw button.
  2. **Unbounded response body OOM (`withdrawalPayload.ts:133`):** `await response.text()` buffers arbitrarily large responses into memory; a hostile relayer streaming hundreds of megabytes can crash the browser tab. Similarly, `jobId` (line `160`) has no length cap before being rendered into the UI.
  3. **Relayer `txHash` spoofing (`WithdrawTab.tsx:422-435`):** When a relayer returns any syntactically valid 32-byte `res.txHash`, the client calls `waitForTransactionReceipt({ hash: res.txHash })` and immediately sets `txStage = 'confirmed'` and marks `activeProof.nullifierHash` as locally spent—**without checking `receipt.status === 'success'`, `receipt.to === poolState.poolAddress`, or decoding a matching `Withdrawal` log containing `activeProof.nullifierHash` and `validRecipient`**. A malicious relayer can return an unrelated confirmed tx hash (or a reverted tx hash) to trick the UI into displaying `"Withdrawal Confirmed On-Chain"` while keeping the user's proof unbroadcast or failed.
  *(Note: React escapes text children by default with zero `dangerouslySetInnerHTML` usage, so XSS via relayer error strings is already mitigated at the DOM layer.)*
- **Minimal Hardening Patch:**
  1. Add a 45-second `AbortController` timeout and a 64 KiB response byte cap + `jobId` truncation in `web/src/crypto/withdrawalPayload.ts`:
     ```ts
     const controller = new AbortController();
     const timer = setTimeout(() => controller.abort(), 45_000);
     try {
       const response = await fetch(cleanUrl, {
         method: 'POST',
         headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
         credentials: 'omit',
         referrerPolicy: 'no-referrer',
         mode: 'cors',
         signal: controller.signal,
         body: JSON.stringify(payload),
       });
       const text = (await readResponseTextBounded(response, 65_536)).trim();
       ...
     } finally {
       clearTimeout(timer);
     }
     ```
     Clamp `jobId` to `String(parsed.jobId ?? parsed.id).replace(/[^\x20-\x7e]/g, '').slice(0, 64)`.
  2. In `web/src/components/WithdrawTab.tsx:422-433`, verify the receipt before marking confirmed/spent:
     ```ts
     const receipt = await wallet.publicClient.waitForTransactionReceipt({
       hash: res.txHash,
       timeout: 180_000,
     });
     if (receipt.status !== 'success') {
       throw new Error('Relayed transaction reverted on-chain.');
     }
     const matchedWithdrawal = receipt.logs.some((log) => {
       if (log.address.toLowerCase() !== poolState.poolAddress!.toLowerCase()) return false;
       try {
         const dec = decodeEventLog({ abi: STARK_POOL_ABI, data: log.data, topics: log.topics });
         return (
           dec.eventName === 'Withdrawal' &&
           dec.args.nullifierHash.toLowerCase() === activeProof.nullifierHash.toLowerCase() &&
           dec.args.to.toLowerCase() === validRecipient.toLowerCase()
         );
       } catch {
         return false;
       }
     });
     if (!matchedWithdrawal) {
       throw new Error('Relayer returned a transaction hash that does not match this withdrawal.');
     }
     ```

---

### B-05 — Stale `4/8/40/20` (`140,516 B`) Parameters in Deployment Runbook, Threat Model & UI Auto-Align

- **Severity:** `HIGH`
- **Locations:**
  - `docs/TESTNET_DEPLOY_PLAN.md:5, 68, 76-79, 96, 108-130, 196-200, 216, 326-330`
  - `docs/THREAT_MODEL.md:38`
  - `web/src/components/WithdrawTab.tsx:166-174, 555-566`
- **Defensive Risk:**
  1. `docs/TESTNET_DEPLOY_PLAN.md` still instructs operators to deploy `VERIFIER_LOG_BLOWUP=4`, `VERIFIER_FRI_ROUNDS=8`, `VERIFIER_FRI_QUERIES=40` (`EXPECTED_PROOF_LEN = 140,516 B`), producing a `140,890 B` EIP-1559 RLP transaction. As confirmed during live Sepolia testing (`docs/audits/SEPOLIA_LIVE_VERIFICATION.md:17-23`), Ethereum DevP2P mempools hard-reject transactions exceeding `131,072 B` (128 KiB). Any operator following `TESTNET_DEPLOY_PLAN.md` verbatim will deploy an immutable pool whose withdrawals cannot propagate on Ethereum L1/Sepolia!
  2. `docs/THREAT_MODEL.md:38` still cites the old `4/8/40/20` bounds (`100.00` Johnson / `72.97` BCIKS20) instead of the deployed `5/7/34/20` bounds (`105.00` Johnson / `69.47` BCIKS20 / `111.6` conjectured).
  3. `web/src/components/WithdrawTab.tsx:169` auto-aligns `alpha_default` only when `v.logBlowup === 4 && v.friNumQueries === 40 && v.friPowBits === 20` instead of `5/7/34/20`, so switching profiles and returning to live Sepolia fails to re-select `alpha_default`. Additionally, `verifierMismatchWarning` (`WithdrawTab.tsx:558-561`) omits `v.friNumRounds !== selectedProfile.friRounds` and `v.expectedProofLen !== selectedProfile.exactProofBytes`.
- **Minimal Hardening Patch:**
  1. Update `WithdrawTab.tsx:166-174` and `558-562`:
     ```ts
     if (
       v.logBlowup === 5 &&
       v.friNumRounds === 7 &&
       v.friNumQueries === 34 &&
       v.friPowBits === 20
     ) {
       setProfileId('alpha_default');
     } else if (
       v.logBlowup === 3 &&
       v.friNumRounds === 8 &&
       v.friNumQueries === 50 &&
       v.friPowBits === 20
     ) {
       setProfileId('alpha_rate8');
     }
     ```
     And include `v.friNumRounds !== selectedProfile.friRounds || v.expectedProofLen !== selectedProfile.exactProofBytes` in `verifierMismatchWarning`.
  2. Update all commands, `cast call` assertions, Sourcify constructor args (`10 5 7 34 20 32 3`), and smoke-test expectations (`120,756 B` proof, `~7.89M–8.09M` gas) in `docs/TESTNET_DEPLOY_PLAN.md`, and update `docs/THREAT_MODEL.md:38` to document the `5/7/34/20` profile.

---

### B-06 — Ethereum L1 Gas & Hardfork Resilience (EIP-7623, Post-Pectra Calldata Floor, EIP-7825 & 30-Root Eviction Griefing)

- **Severity:** `MEDIUM`
- **Locations:**
  - `contracts/src/pool/StarkPool.sol:114-159`
  - `contracts/src/pool/IncrementalMerkleTree.sol:19` (`ROOT_HISTORY_SIZE = 30`)
  - `contracts/broadcast/Deploy.s.sol/11155111/deploySepoliaSuite-latest.json`
  - `docs/audits/SEPOLIA_LIVE_VERIFICATION.md:53-57, 88-95, 101-109`
- **Quantitative Gas & Calldata Floor Analysis (`5/7/34/20` Real Proof Vector `test-vectors/e2e_withdraw.json`):**

  | Metric | Measured Value (`5/7/34/20`) | Notes |
  |---|---:|---|
  | Compact STARK proof bytes | `120,756 B` | `570` zero bytes (`0.47%`), `120,186` nonzero bytes (`99.53%`) |
  | Full `withdraw()` ABI calldata | `120,996 B` | `694` zero bytes, `120,302` nonzero bytes (incl. 4 B selector, head, length, padding) |
  | EIP-7623 `tokens_in_calldata` (`zeros + 4*nonzeros`) | `481,902` tokens | Standard calldata cost (`4 gas/token`) = `1,927,608 gas` (+ `21,000` tx base) |
  | **Pectra EIP-7623 Floor** (`21,000 + 10 * tokens`) | **`4,840,020 gas`** | `40 gas/nonzero B`, `10 gas/zero B` |
  | Foundry Cancun `StarkPool.withdraw()` execution gas | **`7,872,741 gas`** | `StarkVerifier.verifyProof()` = `5,767,377 gas` + calldata + pool/payout |
  | **Execution margin over Pectra EIP-7623 floor** | **`+3,032,721 gas` (`+62.7%`)** | Execution strictly dominates on Pectra/Fusaka |
  | Live Sepolia warm-recipient `withdraw()` gas | **`7,894,717 – 7,898,241 gas`** | `47.1%` of EIP-7825 `16,777,216` cap; `21.9%–26.3%` of `30M–36M` L1 block |
  | Live Sepolia cold-recipient `withdraw()` gas | **`8,072,225 – 8,088,077 gas`** | `48.2%` of EIP-7825 `16,777,216` cap (`~176K` cold account creation) |
  | **Live Sepolia reverted `withdraw()` floor gas** | **`7,758,744 gas`** | Matches `16 gas/token` (`64 gas/nonzero B`) post-Pectra/Glamsterdam floor! |
  | **Execution margin over Sepolia `7.76M` floor** | **`+136K – +329K gas` (`1.7% – 4.2%`)** | Any further calldata floor increase flips withdrawals to floor-dominated |
  | Live Sepolia contract deployment gas | **`29,085,835` (`StarkVerifier`) / `21,016,490` (`StarkPool`)** | Exceeds EIP-7825's `16,777,216` per-tx cap under state-creation repricing |

- **Defensive Risks Identified:**
  1. **30-Root Ring-Buffer Eviction Griefing Amplified 20x–30x by Calldata Floors:** On Tornado Cash Classic, a withdrawal reverting on `UnknownMerkleRoot` costs `~30K gas`. On ZeroCurve, a withdrawal reverting at `StarkPool.sol:126` (`UnknownMerkleRoot`) or `125` (`NullifierAlreadySpent`) still pays the **entire calldata floor (`4.84M gas` on Pectra; `7.76M gas` on live Sepolia)**. Because browser WASM proving takes 5–15 seconds (and relayer broadcast + inclusion adds 1–3 blocks), a burst of 30 deposits (or an adversary making 30 refundable deposits in a low-denomination pool) evicts the root and forces users/relayers to pay `4.84M–7.76M` wasted gas.
  2. **Post-Pectra Calldata Repricing Margin:** On live Sepolia, the floor is already `7.76M` vs `7.89M` execution. Future L1 calldata repricing above `~66 gas/nonzero byte` will directly raise withdrawal gas linearly with proof size (`120.7 KB`), reinforcing the v2.0 priority of proof compression / WHIR folding.
  3. **EIP-7825 Per-Tx Cap (`16,777,216 gas`) vs. Contract Deployment Repricing:** While `withdraw()` (`~8.09M gas`) fits comfortably under EIP-7825's `16.77M` cap (and `StarkVerifier` deploys at `~4.10M gas` under Cancun/Pectra), live Sepolia state-creation repricing pushed `StarkVerifier` (`18,670 B` runtime) to `29.09M gas` and `StarkPool` (`11,866 B` runtime) to `21.02M gas`. Deploying immutable `v1.0` mainnet contracts under combined state-creation repricing + a `16.77M` per-tx cap could fail unless verified on the target hardfork first.
- **Minimal Hardening Patch:**
  1. For `v1.0` (before mainnet freeze), increase `IncrementalMerkleTree.ROOT_HISTORY_SIZE` from `30` to `100` (or `256`). Steady-state deposit gas is unchanged (warm non-zero `SSTORE` overwrite = `5,000 gas`), and `isKnownRoot()` only scans backwards from `currentRootIndex`, so fresh roots still hit in 1 `SLOAD`.
  2. In `relayer/src/server.ts`, immediately before `broadcastWithdraw` (inside `nonceQueue.runExclusive`), also verify `isKnownRoot(relayReq.root)` alongside `isNullifierSpent()` to minimize on-chain `4.84M–7.76M` revert exposure.
  3. Before `v1.0` mainnet deployment, dry-run `Deploy.s.sol` against a fork of the exact target mainnet hardfork enforcing EIP-7825 (`16,777,216` tx gas cap) and evaluate `optimizer_runs = 1` or splitting `Poseidon2Air` into an external library if deployment gas approaches `16.77M`.

---

### B-07 — Abrupt Relayer Shutdown Kills In-Flight Broadcasts & Map `.clear()` Eviction Bypasses Guards

- **Severity:** `MEDIUM`
- **Locations:**
  - `relayer/src/server.ts:587-593` (`close()`)
  - `relayer/src/index.ts:17-23` (`SIGINT`/`SIGTERM` handler)
  - `relayer/src/queue.ts:61-63` (`EphemeralNullifierGuard.prune`)
  - `relayer/src/rateLimit.ts:89-92` (`PrivacyRateLimiter.consume`)
- **Defensive Risk:**
  1. **Abrupt shutdown (`server.ts:591`):** `close()` calls `server.closeAllConnections?.()` synchronously right after `server.close(...)`, tearing down active client HTTP connections mid-broadcast and letting `process.exit(0)` terminate while `nonceQueue.runExclusive` is awaiting `broadcastWithdraw`. Clients lose the `txHash` response even though the relayer already signed and sent the L1 transaction.
  2. **Guard wipe via `.clear()` under flood (`queue.ts:61-63`, `rateLimit.ts:89-92`):** Both maps correctly cap memory at `4096` entries, preventing OOM. However, clearing the *entire* `Map` when `size >= 4096` lets a distributed flood wipe all active in-flight nullifiers in `EphemeralNullifierGuard` (enabling concurrent duplicate broadcast that burns `4.84M–7.76M` revert gas) and resets all throttled clients in `PrivacyRateLimiter` back to full token capacity.
- **Minimal Hardening Patch:**
  1. In `relayer/src/server.ts`, drain `nonceQueue` and active HTTP requests gracefully with a bounded timeout (e.g., `15_000 ms`) before calling `closeAllConnections()`:
     ```ts
     close(graceMs = 15_000) {
       return new Promise<void>((resolve, reject) => {
         const forceTimer = setTimeout(() => {
           server.closeAllConnections?.();
         }, graceMs);
         forceTimer.unref();
         server.closeIdleConnections?.();
         server.close((err) => {
           clearTimeout(forceTimer);
           if (err) return reject(err);
           void nonceQueue.runExclusive(async () => {}).finally(resolve);
         });
       });
     }
     ```
  2. Replace `.clear()` with FIFO oldest-key eviction in `PrivacyRateLimiter` (`const oldest = this.clientBuckets.keys().next().value; if (oldest !== undefined) this.clientBuckets.delete(oldest);`), and in `EphemeralNullifierGuard.tryAcquire()`, after pruning expired entries, if `this.entries.size >= MAX_GUARD_ENTRIES`, **return `false`** (fail closed rather than wiping active in-flight nullifiers).

---

### B-08 — Relayer Recipient Gas-Griefing Margin Asymmetry & Unbounded End-to-End RPC Handler Latency

- **Severity:** `MEDIUM`
- **Locations:**
  - `relayer/src/server.ts:417-448, 562`
  - `relayer/src/fees.ts:37-53, 70-83`
  - `relayer/src/chain.ts:109-112`
  - `relayer/src/config.ts:169-173`
- **Defensive Risk:**
  1. **Recipient gas-griefing asymmetry:** `StarkPool._safeTransferEth()` (`StarkPool.sol:164`) forwards `gas()` to `recipient`. The relayer sets `gasLimit = estimatedGas * 1.15` (`fees.ts:80`, up to `MAX_WITHDRAW_GAS = 15_000_000n` in `config.ts:172`), yet computes `exactQuote` on **`estimatedGas`** with default `gasPriceMultiplierBps = 11_000` (`+10%`). A stateful malicious contract recipient can return cheaply during `eth_estimateGas` (e.g., via `block.number` / `tx.gasprice` / `gasleft()` branching) and burn the entire `+15%` gas margin on-chain—making the relayer lose ~5% of gas cost when `relayerFeeBps` is small or zero, or lose significantly more if `MAX_WITHDRAW_GAS` remains `15M` while normal `5/7/34/20` withdrawals need only `~8.1M`.
  2. **RPC timeout stacking:** `server.requestTimeout = 30_000` only bounds time until the incoming HTTP request finishes arriving, not response execution. `chain.ts:109-112` sets `timeout: 30_000, retryCount: 1` (up to `60s` per RPC call) across 6 sequential RPC calls inside `/relay`, allowing degraded RPC nodes to stall worker requests for up to 6 minutes and block `nonceQueue`.
- **Minimal Hardening Patch:**
  1. Tighten default `MAX_WITHDRAW_GAS` in `relayer/src/config.ts:172` from `15_000_000n` to `10_500_000n` (for `5/7/34/20`), and pass `estimatedGas: gasBudget.gasLimit` (or enforce `gasPriceMultiplierBps >= 11_500`) into `exactQuote` in `relayer/src/server.ts:428-435`, or check `eth_getCode(recipient) == '0x'` when offering zero-markup fee tiers.
  2. Lower viem RPC transport timeout in `relayer/src/chain.ts:110` to `12_000 ms` (`retryCount: 1`) and enforce a per-request deadline (`AbortSignal.timeout(45_000)`) across `/relay` processing.

---

### B-09 — Missing Content-Security-Policy (`<meta http-equiv="Content-Security-Policy">`) Across Web App & Static Sites

- **Severity:** `MEDIUM`
- **Locations:**
  - `web/index.html:1-22`
  - `site/build.py:698-708`
  - `docs-site/build.py:2392-2404, 1164`
- **Defensive Risk:**
  `web/dist/` is designed to be served from immutable IPFS CIDs, ENS gateways (`*.eth.limo`), and local previews where ZeroCurve operators do **not** control HTTP response headers. Similarly, `site/dist/` and `docs-site/dist/` advertise strict Zero-JS, Zero-Third-Party-Request security. Without an embedded `<meta http-equiv="Content-Security-Policy">` tag in HTML `<head>`, any future renderer bug, compromised gateway injection, or accidental external asset reference is unblocked by the browser. Note that `docs-site/build.py:1164` currently emits inline `style="text-align:{a}"` attributes on table cells, which prevents enforcing strict `style-src 'self'` without `'unsafe-inline'`.
- **Minimal Hardening Patch:**
  1. Add a `<meta http-equiv="Content-Security-Policy">` tag to `web/index.html`:
     ```html
     <meta
       http-equiv="Content-Security-Policy"
       content="default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; worker-src 'self' blob:; connect-src 'self' https: http://127.0.0.1:* http://localhost:*; object-src 'none'; base-uri 'none'; form-action 'none';"
     />
     ```
     *(If inline `style={{ width: ... }}` in `WithdrawTab.tsx:1088` is replaced with a native `<progress>` element or discrete Tailwind width classes, `'unsafe-inline'` can be removed from `style-src` too.)*
  2. In `docs-site/build.py:1162-1165`, replace `style="text-align:{a}"` with CSS classes (`class="ta-center"` / `class="ta-right"`), and embed a zero-JS CSP `<meta>` tag in both `site/build.py:703` and `docs-site/build.py:2397`:
     ```html
     <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none';">
     ```
     *(Note: `frame-ancestors` must still be set via HTTP response headers at the edge proxy since browsers ignore `frame-ancestors` inside `<meta>` CSP.)*

---

### B-10 — Secret Note Clipboard Auto-Clear Silent Failure & Browser Autocomplete Hygiene Gaps

- **Severity:** `MEDIUM`
- **Locations:**
  - `web/src/components/DepositTab.tsx:92-107, 191-202, 557-564`
  - `web/src/components/WithdrawTab.tsx:679-685, 769-777, 844-872, 931-956`
- **Defensive Risk:**
  1. **Silent clipboard clear failure (`DepositTab.tsx:92-107`):** Browsers reject `navigator.clipboard.writeText('')` with `NotAllowedError` when the page lacks focus (and Safari/Firefox often require transient user activation). When a user copies their note and switches to a password manager or notes app for >60s, the 60s countdown expires while unfocused, `catch` silently swallows the failure, and the secret note remains in the OS clipboard indefinitely with no retry on `window.focus` / `visibilitychange` and no warning. Additionally, switching to the Withdraw tab unmounts `DepositTab`, running `stopClipboardTimer()` (line `105`) without clearing the clipboard or warning the user.
  2. **Autocomplete / password-manager exposure:**
     - `DepositTab.tsx:562` sets `autoComplete="new-password"` on the AES-256-GCM backup passphrase input, actively prompting browser/cloud password managers to capture and sync the backup passphrase.
     - `WithdrawTab.tsx:680` omits `autoComplete="off"` on the backup unlock passphrase input.
     - `WithdrawTab.tsx:769-777` (`zc-recipient-input`), `844-852` (`zc-relayer-url`), and `863-871` (`zc-relayer-input`) omit `autoComplete="off"`, allowing browsers to persist past withdrawal recipient addresses and relayer URLs in local form-history databases.
- **Minimal Hardening Patch:**
  1. In `DepositTab.tsx`, track a `pendingClipboardClearRef` flag: if `clearClipboardNow()` throws (unfocused tab), show a visible amber banner (`"Auto-clear blocked while tab was inactive — click Clear Clipboard now"`) and attach a one-shot `window.addEventListener('focus', ...)` retry handler. Move the clipboard-clear controller up to `App.tsx` (or warn before tab switch) so switching from Deposit to Withdraw doesn't silently cancel an active 60s countdown.
  2. Set `autoComplete="off"` (and `data-1p-ignore` / `data-lpignore="true"` where appropriate) on all sensitive inputs: `DepositTab.tsx:557`, `WithdrawTab.tsx:679`, `WithdrawTab.tsx:769`, `WithdrawTab.tsx:844`, `WithdrawTab.tsx:863`, and `WithdrawTab.tsx:931`.

---

### B-11 — Operational & Release Hardening Blind Spots (Canary Trust Loop, GPG Revocation, DNS/TLS, IPFS Redundancy & Reproducible WASM)

- **Severity:** `MEDIUM`
- **Locations:**
  - `docs/TESTNET_DEPLOY_PLAN.md:17-25, 55, 251-308`
  - `docs/THREAT_MODEL.md:78-79, 120`
  - `site/canary.txt:70-74` & `site/build.py:1340-1347`
  - `prover-wasm/.cargo/config.toml` & repository root (missing `rust-toolchain.toml`)
- **Defensive Risk:**
  1. **Same-origin canary trust loop (`site/canary.txt:70-74`, `site/build.py:1340-1347`):** Verification commands fetch **both** `pgp.txt` and `canary.txt` from `https://zerocurve.org` (`curl https://zerocurve.org/pgp.txt | gpg --import && curl https://zerocurve.org/canary.txt | gpg --verify`). If `zerocurve.org` or its DNS/TLS is compromised, an attacker swaps both files with their own key and `gpg --verify` succeeds!
  2. **Missing GPG key lifecycle controls:** Neither `TESTNET_DEPLOY_PLAN.md` nor `THREAT_MODEL.md` specifies generating and air-gapped offline storage of a **GPG revocation certificate (`gpg --gen-revoke`)**, hardware-token signing subkeys with 1-year expiration, or multi-channel out-of-band fingerprint anchoring (GitHub signed tag + `keys.openpgp.org` + ENS `text` record).
  3. **Missing DNS/TLS hijack defenses (`TESTNET_DEPLOY_PLAN.md:289-302`):** No requirement for **DNSSEC** (with verified DS records), **DNS CAA** (`0 issue "letsencrypt.org"; 0 issuewild ";"`), **HSTS preload** (`max-age=63072000; includeSubDomains; preload`), registrar lock + hardware MFA, or multi-sig control over `zerocurve.eth` ENS `contenthash`.
  4. **Non-deterministic IPFS CID & single-node pinning (`TESTNET_DEPLOY_PLAN.md:276-287`):** `ipfs add -r -Q --cid-version=1 ./web/dist` varies across Kubo versions/chunkers unless `--chunker=size-262144 --raw-leaves=true --hash=sha2-256` is fixed; multi-provider pinning (≥3 independent pinning services + downloadable verifiable `.car` archive) is not enforced.
  5. **Reproducible WASM build gaps & unsafe keystore example:** The repo lacks a pinned `rust-toolchain.toml`, `TESTNET_DEPLOY_PLAN.md:253` omits `--locked` and `RUSTFLAGS="--remap-path-prefix=..."` (which prevents host path leakage into `prover_wasm_bg.wasm`), and `TESTNET_DEPLOY_PLAN.md:55` presents `cast wallet new ... --unsafe-password ""` (blank password!) before the interactive command. Additionally, neither doc warns relayer operators running behind Tor or a reverse proxy to set `RATE_LIMIT_PER_CLIENT_MAX=0` (otherwise `127.0.0.1` buckets all users together at 10 req/min).
- **Minimal Hardening Patch:**
  1. Remove `--unsafe-password ""` from `docs/TESTNET_DEPLOY_PLAN.md:55`; add a dedicated **Operational Hardening** section covering DNSSEC, CAA records, HSTS preload, ≥3 independent IPFS pinners + deterministic `ipfs add --cid-version=1 --raw-leaves=true --chunker=size-262144 --hash=sha2-256` + `.car` export, offline GPG revocation certificate + out-of-band fingerprint pinning, and Tor/reverse-proxy relayer config (`HOST=127.0.0.1`, `RATE_LIMIT_PER_CLIENT_MAX=0`, `access_log off`).
  2. Update `site/canary.txt` / `site/build.py:1340` to instruct users to verify the full 40-hex fingerprint (`gpg --fingerprint`) against at least two out-of-band sources (signed Git tag + ENS/keyserver) before trusting `canary.txt`.
  3. Commit a pinned `rust-toolchain.toml` (exact `rustc` version + `wasm32-unknown-unknown` target), pass `--locked` during `cargo`/`wasm-pack` builds, and add `--remap-path-prefix` in `prover-wasm/.cargo/config.toml` + `SOURCE_DATE_EPOCH` in the release verification script.

---

### B-12 — Network Switch Race Condition in `useAllPoolsState` Can Overwrite Active Network Snapshots

- **Severity:** `LOW`
- **Locations:** `web/src/hooks/usePoolState.ts:445-496`
- **Defensive Risk:**
  `refreshAll()` fires `Promise.all` across all 4 pools and writes `setSnapshots(...)` unconditionally on completion with no request generation counter (`requestIdRef`). If a user rapidly switches networks (e.g., `Sepolia -> Anvil`), a slower in-flight Sepolia RPC response can resolve *after* Anvil finishes and overwrite the UI state with Sepolia contract addresses and deposit counts while the header displays `Anvil`.
- **Minimal Hardening Patch:**
  Add a `const syncSeqRef = useRef(0);` in `useAllPoolsState`: increment `const seq = ++syncSeqRef.current;` at the start of `refreshAll` (and on network/manual-pause reset), and bail out before `setSnapshots(...)` if `syncSeqRef.current !== seq`.

---

### B-13 — Unbounded PBKDF2 Iteration Count & Missing Salt/IV Length Checks in Encrypted Backup Import

- **Severity:** `LOW`
- **Locations:** `web/src/crypto/note.ts:243-259` (`decryptNoteBackup`)
- **Defensive Risk:**
  `decryptNoteBackup()` validates `parsed.iterations >= 100_000` (preventing weak KDF downgrade) but imposes no upper bound and no `Number.isSafeInteger` check, nor does it verify `salt.length === 16` and `iv.length === 12` before invoking `crypto.subtle.deriveKey` / `decrypt`. A maliciously crafted `.enc.json` file with `iterations: 1_000_000_000` can freeze the user's browser tab for minutes.
- **Minimal Hardening Patch:**
  In `web/src/crypto/note.ts:250-258`, enforce:
  ```ts
  !Number.isSafeInteger(parsed.iterations) ||
  parsed.iterations < 100_000 ||
  parsed.iterations > 2_000_000
  ```
  and after base64 decoding:
  ```ts
  if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 16) {
    throw new Error('Invalid salt, IV, or ciphertext length in encrypted backup.');
  }
  ```

---

### B-14 — Static Site Renderer Hardening Gaps (`site/build.py` & `docs-site/build.py`)

- **Severity:** `LOW`
- **Locations:**
  - `site/build.py:590-617` (`_rewrite_relative_hrefs`), `630-647` (math placeholder restoration), `782` (breadcrumb `href`)
  - `docs-site/build.py:779-808` (`resolve_href`), `812-854` (`render_inline`)
- **Defensive Audit & Findings:**
  Both builders properly disable raw HTML passthrough (`site/build.py:630` sets `MarkdownIt("commonmark", {"html": False})`; `docs-site/build.py:858` runs `html.escape(text, quote=False)`), and both properly escape LaTeX math characters (`<script>` renders as `&lt;script&gt;`). However, testing edge-case inputs exposed four defense-in-depth gaps:
  1. **Math placeholder collision in `site/build.py:537, 559, 639-647`:** Because `ZCMATHINLINE(\d+)END` / `ZCMATHBLOCK(\d+)END` are restored globally via regex *after* `md.render()`, any Markdown prose or `` `code span` `` containing `ZCMATHINLINE0END` injects unescaped `<span class="math-inline">...</span>` directly inside `<code>` (and an out-of-range index like `ZCMATHINLINE99END` crashes the build with `IndexError`).
  2. **External image hotlinking in `site/build.py:630`:** `MarkdownIt` renders `![alt](https://third-party.example/pixel.png)` as an active `<img src="https://...">`, which would violate ZeroCurve's Zero-Third-Party-Requests / Tor privacy guarantee if any Markdown ever embeds an external image.
  3. **Missing explicit URL scheme allowlist & `rel` consistency:**
     - `site/build.py:592-593` leaves external `http://`/`https://` links from Markdown without `target="_blank" rel="noopener noreferrer"`, and `site/build.py:782` interpolates breadcrumb `href` without `html.escape(href, quote=True)`.
     - `docs-site/build.py:779-808` lacks an explicit dangerous-scheme rejection check (`javascript:`, `vbscript:`, `data:`), relying accidentally on prepending `GITHUB_URL/blob/main/...` (which turns `[x](javascript:alert(1))` into a broken GitHub link rather than rejecting it) and allows `../` segments to escape into malformed GitHub URLs.
  4. **Predictable null-byte placeholders (`docs-site/build.py:813`):** Literal `\x00PH0\x00` in Markdown duplicates stashed HTML tokens during restoration.
- **Minimal Hardening Patch:**
  1. In `site/build.py`, use a per-render random nonce prefix (e.g., `secrets.token_hex(8)`) for math placeholders (and check bounds before indexing), override `md.renderer.rules["image"]` to reject non-relative/external `http(s)://` image URLs at build time, add `rel="noopener noreferrer"` to external links in `_rewrite_relative_hrefs`, and wrap `site/build.py:782` in `html.escape(href, quote=True)`.
  2. In `docs-site/build.py:779`, explicitly reject any `href` matching `re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", href)` whose lowercased scheme is not in `("http", "https", "mailto")` (returning `#` or raising a build error), reject `repo_rel.startswith("..")`, and use a random per-render token for `stash()`.

---

### B-15 — Missing React `ErrorBoundary` & Silent Acceptance of Cleartext `http://` Public Relayer URLs

- **Severity:** `LOW`
- **Locations:**
  - `web/src/main.tsx:11-15`
  - `web/src/crypto/withdrawalPayload.ts:117-119`
  - `web/src/components/SettingsDrawer.tsx:76-82`
- **Defensive Risk:**
  1. Without a top-level React `ErrorBoundary`, an unexpected runtime exception unmounts the entire app into a blank screen and lets browser extensions / DevTools capture raw React component error traces.
  2. Both `SettingsDrawer.tsx:78` and `withdrawalPayload.ts:117` accept `http://` for public non-local, non-`.onion` relayer hostnames without warning or blocking. Submitting a withdrawal payload over cleartext HTTP lets passive network observers correlate the user's IP with `(poolAddress, nullifierHash, recipient, relayer)`.
- **Minimal Hardening Patch:**
  1. Wrap `<App />` in `web/src/main.tsx` with a minimal `<ErrorBoundary>` component that renders a sanitized recovery banner (never printing component props or note state).
  2. In `withdrawalPayload.ts:117` and `SettingsDrawer.tsx:76`, reject `http://` unless the parsed `URL.hostname` is `localhost`, `127.0.0.1`, `::1`, or ends with `.onion`.

---

### B-16 — EVM Hardfork & Opcode Compatibility Verification (`contracts/`)

- **Severity:** `INFO`
- **Locations:**
  - `contracts/foundry.toml:6-10` (`solc = "0.8.28"`, `via_ir = true`, `evm_version = "cancun"`)
  - `contracts/src/verifier/KeccakTranscript.sol:279, 323` (`mcopy`)
  - `contracts/src/pool/StarkPool.sol`, `contracts/src/pool/IncrementalMerkleTree.sol`
- **Verification Summary:**
  - **Opcode Compatibility:** Zero deprecated/removed opcodes (`SELFDESTRUCT`, `DIFFICULTY`, `CALLCODE`) and zero elliptic-curve precompiles (`0x06–0x08`). Bytecode uses `PUSH0` (Shanghai, EIP-3855) and `MCOPY` (Cancun, EIP-5656 via `KeccakTranscript.sol:279, 323`), which are fully supported on Ethereum Mainnet and Sepolia across Cancun, Prague/Pectra, and subsequent hardforks. *(Note: Deploying to any non-Cancun EVM chain would fail unless `evm_version` and `mcopy` are adjusted.)*
  - **Storage & Arithmetic Safety:** `IncrementalMerkleTree.MAX_LEVELS = 31` bounds `nextIndex <= 2^31 < 2^32`, eliminating `uint32` overflow in `unchecked { nextIndex = _nextIndex + 1; }` (`IncrementalMerkleTree.sol:165`). `StarkPool` enforces CEI, an explicit `_reentrancyLock`, `receive()` revert, returndata-free ETH transfers (`_safeTransferEth`), duplicate-commitment rejection, and canonical KoalaBear limb validation (`< 0x7f000001`). Runtime sizes (`StarkVerifier`: `18,670 B`; `StarkPool`: `11,866 B`) sit cleanly under EIP-170 (`24,576 B`) and initcode sizes (`19,876 B` / `13,916 B`) under EIP-3860 (`49,152 B`).

---

### B-17 — Verified Positive Controls: Zero-PII Relayer Logging, Secret Note Storage Hygiene & Lockfiles

- **Severity:** `INFO`
- **Locations:**
  - `relayer/src/logger.ts:1-82`, `relayer/src/server.ts`, `relayer/src/rateLimit.ts`
  - `web/src/config/deployments.ts:180-199`, `web/src/crypto/note.ts`, `web/package-lock.json`, `relayer/package-lock.json`, `prover-zk/Cargo.lock`, `prover-wasm/Cargo.lock`
- **Verification Summary:**
  - **Relayer Zero-PII Logging:** Every `logger.{info,warn,error}` call in `relayer/src/` passes through `ALLOWED_FIELD_KEYS` (12 operational scalars only) and `sanitizeScalar()` (redacts hex strings `> 40` hex chars). Zero `console.*` calls exist in `relayer/src/`. Client IP addresses are never logged and are only hashed in-memory under a 32-byte random HMAC key rotated every `windowMs`. *(Only `relayer/src/index.ts:28` bypasses this logger—covered by **B-01**.)*
  - **Browser Secret Note Storage Hygiene:** Grep audit across `web/src/` confirms zero `console.*` calls, zero `sessionStorage` / cookie / URL query or hash writes, and `localStorage` is used strictly for user network/RPC overrides (`zerocurve.deployments.v2`). The primary note input (`zc-note-input`, `WithdrawTab.tsx:667-668`) sets `autoComplete="off"` and `spellCheck={false}`. *(Remaining passphrase/recipient autocomplete and clipboard-focus gaps are tracked in **B-10**.)*
  - **Dependency Lockfiles:** `web/package-lock.json` and `relayer/package-lock.json` (`lockfileVersion: 3`), plus `prover-zk/Cargo.lock` and `prover-wasm/Cargo.lock`, are committed. `web/package.json` and `relayer/package.json` keep minimal dependency trees (4 runtime deps in `web/`, 1 runtime dep `viem` in `relayer/`). Ensure CI and release builds always invoke `npm ci` and `cargo ... --locked`.

---

## Recommended Prioritized Remediation Order

1. **Immediate (Before Public Relayer & Sepolia Community Onboarding):**
   - Close **B-01** (relayer unhandled rejections + stderr redaction), **B-02** (`NonceQueue` mempool-drop recovery), **B-03** (browser `Deposit` log validation + pre-prove root integrity gate), **B-04** (relayer `fetch` timeout, bounded body read, and on-chain receipt `Withdrawal` verification), and **B-05** (sync `TESTNET_DEPLOY_PLAN.md`, `THREAT_MODEL.md`, and `WithdrawTab.tsx:169` to `5/7/34/20`).
2. **Next Sprint (Alpha Hardening Pass):**
   - Close **B-07** (graceful shutdown drain + FIFO/fail-closed map eviction), **B-08** (relayer gas-griefing margin + `10.5M` ceiling + RPC timeout), **B-09** (strict CSP `<meta>` tags), **B-10** (focus-aware clipboard auto-clear + `autoComplete="off"`), **B-12**, **B-13**, **B-14**, and **B-15**.
3. **Pre-Mainnet (`v1.0` Freeze Gate):**
   - Close **B-06** (`ROOT_HISTORY_SIZE` increase to `100`–`256`, target-hardfork EIP-7825 deploy-gas check, and post-Pectra calldata-floor budget) and **B-11** (DNSSEC/CAA/HSTS, GPG revocation certificate + out-of-band canary verification, multi-provider deterministic IPFS pinning, and `rust-toolchain.toml` + `--remap-path-prefix` reproducible WASM builds).
