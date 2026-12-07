# ZeroCurve v0.1 (`5/7/34/20`): Independent Full-Stack Re-Audit (Post-Opus Remediation)

- **Reviewer:** Auditor A — Gemini 4 Neon (High), Independent Dual-Model Deep Re-Audit
- **Date:** 2026-12-07
- **Target Commit:** `HEAD` = `5df59e3337cc21a5a640d966d770d53b0c632658` (`Harden relayer, web, and docs for OPUS-01..12 audit findings`)
- **Methodology:** Strictly read-only adversarial line-by-line review of Solidity/Yul (`contracts/`), Rust/WASM (`prover-zk/`, `prover-wasm/`), TypeScript relayer (`relayer/`), browser client (`web/`), and built static sites (`site/dist/`, `docs-site/dist/`, `web/dist/`), supplemented by independent Python verification of field/domain constants, BCIKS20 soundness, and Layer-3 joint zero-knowledge algebraic rank, plus full execution of all local verification suites. Zero source files were modified.

---

## 1. Executive Verdict

| Target Environment | Verdict | Summary Rationale |
| :--- | :---: | :--- |
| **Ethereum Sepolia Alpha (testnet ETH only)** | **SHIP** *(with targeted follow-up fixes)* | The on-chain cryptographic core (`StarkVerifier.sol`, `Poseidon2Air.sol`, `Poseidon2KoalaBear16.sol`, `KoalaBear*.sol`, `KeccakTranscript.sol`, `StarkPool.sol`, `IncrementalMerkleTree.sol`) and Rust/WASM prover remain sound, complete, and witness-hiding for the stated v0.1 statement. No fund-theft, proof-forgery, double-spend, or Yul memory-safety bug was found. The Opus remediation pass substantially closed the post-relay RPC timing burst (`OPUS-03`), unquantized fee fallback (`OPUS-08`), and soundness/digest honesty gaps (`OPUS-06`, `OPUS-10`). However, our re-audit identified concrete bypasses and state-machine bugs in the newly added relayer and browser hardening (`G4-01` through `G4-08`) that should be patched promptly even on Sepolia (notably `G4-02` shared-origin `localStorage` opt-in bypass + silent `relayerUrl` override, `G4-03` shared `statusRateLimiter` 429 self-DoS on `/job/:txHash` polling, and `G4-05` unverified relayer confirmation locking the note as `"Spent"`). |
| **Ethereum Mainnet (real ETH)** | **NO-SHIP** | Hard blockers remain open: **(1)** Complete proven BCIKS20 soundness on $\mathbb{F}_{p^4}$ is **`69.47 bits`** (`OPUS-06`, independently recomputed); migration to $\mathbb{F}_{p^5}$/$\mathbb{F}_{p^6}$ for $\ge 100$-bit complete proven soundness is required. **(2)** `OPUS-01` remains exploitable on public mempools via same-block CREATE2 / EIP-7702 recipient code injection (`~7.8M` relayer gas burn per fresh note/recipient); v0.2 contract-level pull-payment (`pendingWithdrawals[recipient]`) plus revert-protected builder submission is mandatory. **(3)** Relayer DoS remains practical via valid-schema dummy proofs without local `verify_proof_bytes` (`R3-04` / `G4-01`) and via shared `/status`+`/job` rate-limit exhaustion (`G4-03`). **(4)** `OPUS-04` shared-origin IPFS defenses can still be bypassed because `allowCustomContracts` is read from the same untrusted `localStorage` object and `relayerUrl` overrides render no warning banner (`G4-02`). **(5)** Prior pre-mainnet gates remain open (`ROOT_HISTORY_SIZE` `30 -> 100`, `OPUS-07` constructor floor, reproducible WASM/contract builds, and at least two independent external human audits). |

---

## 2. Verification Suites Executed (Read-Only)

All available automated verification suites and built static-site checks were executed cleanly against `HEAD` (`5df59e3`):

| Component | Command Executed | Result | Exact Counts / Notes |
| :--- | :--- | :---: | :--- |
| **Relayer** | `cd relayer && npm run typecheck && npm test` | **PASS** | `tsc --noEmit`: 0 errors · `node --test`: **36/36 passed** across **7 suites** (including live Anvil E2E with real `5/7/34/20` proof & OPUS hardening suite; 0 failed, 0 skipped) |
| **Contracts** | `cd contracts && forge test` | **PASS** | **93/93 passed** across **13 suites** (0 failed, 0 skipped; includes `DeepPoolInvariantTest`: 500 runs / 12,500 stateful calls, 0 reverts/violations) |
| **Prover-ZK** | `cd prover-zk && cargo test --release --lib` | **PASS** | **5/5 passed** (0 failed, 0 ignored; 0.39s release) |
| **Web App** | `cd web && npm run typecheck` | **PASS** | `tsc --noEmit`: **0 errors** |
| **Web Dist Bundle** | Inspected `web/dist/index.html` & `web/dist/assets/*.js` | **VERIFIED** | Contains rebuilt `zerocurve.deployments.v4`, `Head root mismatch`, `Shared-origin IPFS`, `/job/` polling, and `<meta http-equiv="Content-Security-Policy">` (note minor IPv6 `[::1]` CSP gap in `G4-09`) |
| **Marketing Site (`site/dist/`)** | Audited all HTML files in `site/dist/` | **VERIFIED** | **20/20 HTML files** carry strict `<meta http-equiv="Content-Security-Policy">`, **0 `<script>` tags**, **0 inline `style=` attributes** |
| **Docs Site (`docs-site/dist/`)** | Audited all HTML files in `docs-site/dist/` | **VERIFIED** | **24/24 HTML files** carry strict `<meta http-equiv="Content-Security-Policy">`, **0 `<script>` tags**, **0 inline HTML `style=` attributes** (3 text matches are prose references inside `blueteam-audit.html`) |

---

## 3. Opus Remediation Verification Table (`OPUS-01`..`OPUS-12`)

| ID | Remediation Target | Verdict | Exact Source Evidence & Independent Assessment |
| :--- | :--- | :---: | :--- |
| **`OPUS-01`** | Pre-broadcast `eth_getCode` + HMAC-keyed `EphemeralRecipientGuard` (1h) + v0.2 pull-payment tracking | **PARTIAL** *(new griefing side-effect)* | `relayer/src/server.ts:978-1001` re-checks `eth_getCode(recipient)` inside `nonceQueue.runExclusive`; `relayer/src/queue.ts:470-535` implements HMAC-SHA256 `EphemeralRecipientGuard` (4,096 FIFO-bounded, zero PII) checked at `server.ts:661-671` and set on revert (`:449`) / broadcast error (`:1127`). `docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md:161, 224, 302, 391` honestly marks `R2-01` `PARTIALLY MITIGATED` and preserves v0.2 pull-payment as a Mainnet gate. **However:** same-block CREATE2 / EIP-7702 code injection between broadcast and block inclusion still burns `~7.8M` gas on public mempools, and unconditional quarantine on *any* revert introduces victim-recipient censorship (**`G4-04`**). |
| **`OPUS-02`** | Rightmost `X-Forwarded-For` via `TRUST_PROXY_HOPS`, IPv6 `/64` + `::ffff:` normalization, zero-RPC validation ahead of `/relay` quota + separate pre-parse bucket | **PARTIAL** | `relayer/src/server.ts:90-115` selects `parts[Math.max(0, parts.length - hops)]` using `TRUST_PROXY_HOPS` (`config.ts:271`). `relayer/src/rateLimit.ts:13-88` strips `[...]` and `%zone`, expands `::`, maps `::ffff:a.b.c.d` to canonical IPv4, and buckets IPv6 by `/64`. `server.ts:246-253, 588-686` isolates cheap HTTP abuse into `malformedRateLimiter` (`4x` client / `10x` global) and charges strict `rateLimiter` (`:674`) only after `validateRelayPayload`, static fee floor, and `recipientGuard`. **However:** valid-schema dummy proofs still bypass every zero-RPC gate and saturate the `60/min` global `/relay` bucket + upstream `eth_call` (`R3-04` open), empty junk still saturates `malformedRateLimiter`'s `600/min` global cap (**`G4-01`**), `GET /job/:txHash` shares `statusRateLimiter` (`30/min` client / `120/min` global) causing 2-user/6-user self-DoS (**`G4-03`**), and `.env.example` still defaults `HOST=127.0.0.1` + `TRUST_PROXY=false`. |
| **`OPUS-03`** | Relayer `GET /job/:txHash` ephemeral map + client polling `/job/:txHash` with 404 fallback and ZERO post-relay RPC burst | **CONFIRMED FIXED** *(2 state-machine bugs)* | `relayer/src/server.ts:275-303, 415-455, 519-570` tracks relayer-broadcast hashes in memory (`MAX_RECENT_JOBS = 2048`, `30m` TTL, zero logging, `no-store`, `no-referrer`). `web/src/crypto/withdrawalPayload.ts:175-313` handles `404/405/501 -> 'unsupported'`. `web/src/components/WithdrawTab.tsx:596-741` eliminates both `waitForTransactionReceipt` and automatic post-relay `refreshAll()` bursts, leaving on-chain log verification manual (`:744-781`) and adding a public-RPC Tor/own-node notice (`:958-963`). **New bugs:** relayer-spoofed `confirmed` permanently locks the note as `"Spent"` in-session even after failed manual verification (**`G4-05`**), and relayer receipt timeouts never transition `recentJobs` from `'pending'` to `'timeout'` (**`G4-07`**). |
| **`OPUS-04`** | `zerocurve.deployments.v4` strict `localStorage` re-validation, opt-in public-network contract overrides, persistent banners, path-style `/ipfs/` detection | **PARTIAL** *(shared-origin bypass)* | `web/src/config/deployments.ts:223-426` bumps storage to `v4`, re-validates all fields on load/save/resolve, detects `/ipfs/` & `/ipns/`, and gates public-network contract overrides on `allowCustomContracts === true`; `SettingsDrawer.tsx:232-259` adds the opt-in checkbox; `App.tsx:145-173` renders top banners for path-style IPFS, custom contracts, and custom RPC. **However:** `allowCustomContracts` is read from the *same untrusted `localStorage` entry* on shared-origin `/ipfs/` gateways (not build-hash-bound, not ignored on path-style gateways), `relayerUrl` overrides trigger **zero** warning banner, and `deployBlock` overrides are omitted from `hasActiveCustomContracts` (**`G4-02`**). |
| **`OPUS-05`** | Relayer cached `latestRoot` in `/status` + client head-root mismatch check | **CONFIRMED FIXED** *(minor caveat)* | `relayer/src/server.ts:315, 342` fetches `getLastRoot` per pool inside the 10s-cached `/status` builder; `withdrawalPayload.ts:378-387` validates `latestRoot`; `WithdrawTab.tsx:158-161, 280-292, 490-497, 965-973` warns on RPC-vs-relayer head-root mismatch. **Minor caveat:** only the currently selected pool's root is stored, so pasting a note of another denomination silently disables the check (**`G4-08`**). |
| **`OPUS-06`** | Honest `~69.5b` complete proven BCIKS20 soundness headline | **CONFIRMED FIXED** *(docs/UI; Mainnet blocker remains)* | Updated consistently across `README.md:110, 214`, `SPEC-ZK.md`, `SecurityPanel.tsx:50, 111`, `site/build.py:1171`, and `AUDITOR_HANDOFF_REDTEAM_DOSSIER.md`. Independently recomputed in Python: **`69.47 bits`** (`m = 3`) for `5/7/34/20` on $\mathbb{F}_{p^4}$. |
| **`OPUS-07`** | Constructor floor uses conjectured formula (`StarkVerifier.sol:92`) | **TRACKED FOR v0.2** *(as planned)* | `StarkVerifier.sol:92` remains frozen for deployed Sepolia bytecode (`5/7/34/20` already satisfies `105b` Johnson q+PoW); tracked in dossier Gate 2 (`AUDITOR_HANDOFF_REDTEAM_DOSSIER.md:230, 390`). |
| **`OPUS-08`** | Remove unquantized exact-wei fee fallback | **CONFIRMED FIXED** | `web/src/components/WithdrawTab.tsx:499-540` strictly quantizes onto `0.0005 / 0.001 / 0.005 ETH` (ceiling, or floor-to-step `< denomWei` if `>= minFeeWei`), otherwise refuses auto-fill with an error. Exhaustive `grep` of `setFeeEthInput` across `web/src/` confirms **zero** unquantized exact-wei paths remain. |
| **`OPUS-09`** | `eth_getTransactionByHash` check before nonce reuse in `NonceQueue` | **PARTIAL** *(race + missing-hash gap)* | `relayer/src/chain.ts:422-443` implements `getTransactionByHash` (fail-closed on RPC errors); `relayer/src/queue.ts:134-269` implements `resolveNextNonceSafe`, `reconcileAfterBroadcastErrorSafe`, and `markTimedOutSafe`, wired at `server.ts:463, 1067, 1110`. **New bugs:** `markTimedOutSafe` runs outside `nonceQueue.runExclusive` (concurrency race), gap recovery in `commitNonce` can collide with still-pending `nonce + 1`, and ambiguous broadcast timeouts commit without a `txHash` so `findHighestAlivePendingNonce` skips them (**`G4-06`**). Dossier `:232` also still lists `OPUS-09` as `OPEN`. |
| **`OPUS-10`** | Precise `~2^124` classical / `~2^83` quantum BHT bounds for 248-bit Poseidon2 digests | **CONFIRMED FIXED** | Updated accurately in `SPEC-ZK.md:15-16, 22`, `README.md:110`, `site/build.py:1171`, and `AUDITOR_HANDOFF_REDTEAM_DOSSIER.md:233`, clearly separating 240-bit domain-tag space (`120b` classical collision) from 248-bit Poseidon2 digest bounds (`~2^124` classical / `~2^83` quantum BHT). |
| **`OPUS-11`** | Layer-3 ZK `M(X)` single joint linear-system rank check | **OPEN FOR v0.2** *(verified here!)* | `prover-zk/src/lib.rs:328-366` remains per-round (still tracked for v0.2 in dossier `:234, 393`). In Section 5 below, we independently executed the **exact joint rank check** over all 1,023 columns for `5/7/34/20` and confirmed zero witness leakage (`dim(intersection) = 34 == q` exact). |
| **`OPUS-12`** | Doc & deploy-script drift (`R3-05`, 5-pool `Deploy.s.sol`, `site/build.py` claims) | **MOSTLY FIXED** | `Deploy.s.sol:37-40` updated to `5/7/34/20`; `deploySepoliaSuite()` (`Deploy.s.sol:160-216`) now deploys all 5 pools including `100 ETH`; `R3-05` marked `FIXED & VERIFIED`; `site/build.py:911` softened and cited `ethresear.ch/t/26329` + Dec 6, 2026 EF BN254 advisory. Minor residuals remain (`StarkVerifier.sol:21-24` frozen NatSpec, Anvil default missing 5th pool, KAT upstream commit citation; see **`G4-09`**). |

---

## 4. New Findings (`G4-01`..`G4-09`)

Ordered strictly by severity. Zero Critical or High cryptographic/fund-theft vulnerabilities were found.

### `G4-01` [MEDIUM]: Global Rate-Limit Buckets Still Allow Low-Cost `/relay` Denial of Service (Valid-Schema Dummy Proofs & Pre-Parse Global Cap)
- **Files:** `relayer/src/server.ts:246-253, 588-686`, `relayer/src/rateLimit.ts:146-152, 166-209`
- **Root Cause & Attack Vector:**
  1. **Valid-schema dummy proof passes all zero-RPC checks:** Because local STARK verification (`R3-04`) is not yet embedded in `relayer/`, any syntactically valid JSON payload containing `chainId`, `poolAddress`, `relayer`, and `latestRoot` copied from `GET /status`, a random 32-byte `nullifierHash`, a fresh EOA `recipient`, `fee = denominationWei`, and `120,756` zero bytes for `proof` passes **every** zero-RPC gate (`validateRelayPayload` at `server.ts:630`, `staticMinFeeWei` at `:647`, and `recipientGuard` at `:661`). Each such zero-computation request consumes a token from the strict `rateLimiter` (`globalMax = 60/min`, `perClientMax = 10/min` at `:674`) **and** triggers 6 upstream RPC reads plus a full `eth_call` (`simulateWithdraw` at `:879`) on a 120 KB payload. With IPv6 `/64` bucketing (`rateLimit.ts:87`), an adversary controlling a single residential `/56` (256 `/64`s) or cloud `/48` (65,536 `/64`s) needs only **6 `/64` prefixes** sending 10 dummy payloads/minute each to exhaust `rateLimiter.globalBucket` (`60/min`), returning HTTP 429 to every honest user while amplifying upstream RPC load.
  2. **Pre-parse global cap enables empty-body DoS:** `malformedRateLimiter` (`server.ts:246-253, 588`) enforces a **global** limit (`globalMax = 600/min`, `perClientMax = 40/min`) before reading the body. Just **15 `/64` prefixes** (or 15 proxies) sending 1-byte `POST /relay` requests exhaust `malformedRateLimiter.globalBucket`, causing `server.ts:588` to reject **all** honest `/relay` traffic with HTTP 429 (`rate_limited_preparse`) before `validateRelayPayload` is ever reached.
  3. **Epoch-rotation boundary burst:** `PrivacyRateLimiter.rotateEpochIfNeeded()` (`rateLimit.ts:146-152`) clears `clientBuckets` on a fixed 60s wall-clock boundary, letting a single client burst `2x` `perClientMax` across the epoch seam.
- **Impact:** Trivial censorship of the public relayer at negligible bandwidth/CPU cost, pushing users toward self-relay (degrading privacy).
- **Minimal Fix:**
  1. Embed local Rust/WASM `verify_proof_bytes` (`< 2 ms`, `R3-04`) + cached 30-root check **before** consuming the strict `rateLimiter` or issuing any RPC calls; require a valid proof (which already enforces 20-bit PoW grinding!) to touch RPC/simulation quota.
  2. Remove or decouple the shared **global** bucket from `malformedRateLimiter` (use per-client throttling + reverse-proxy connection/body limits so junk floods from a subset of IPs cannot globally block honest `/relay` traffic).
  3. Use rolling token-bucket decay with per-entry expiry instead of an all-at-once 60s `clientBuckets.clear()` reset (or rotate the HMAC key across a two-generation sliding window).

---

### `G4-02` [MEDIUM]: `OPUS-04` Shared-Origin IPFS Guard Bypassable via Untrusted `allowCustomContracts` Flag & Silent `relayerUrl` Override
- **Files:** `web/src/config/deployments.ts:223, 328-418`, `web/src/App.tsx:81-89, 145-173`, `web/src/components/WithdrawTab.tsx:90-94`
- **Root Cause & Attack Vector:**
  1. **Opt-in lock stored inside the untrusted `localStorage` entry itself:** On a shared-origin path-style IPFS/IPNS gateway (`<gateway>/ipfs/<cid>`), every CID hosted on the gateway shares the same `window.localStorage` origin. In `deployments.ts:373-374`, public-network pool/verifier substitution is gated solely by `ov.allowCustomContracts === true`, which is read directly from `window.localStorage.getItem('zerocurve.deployments.v4')` (`:330`). A malicious sibling site on the same gateway can simply write `allowCustomContracts: true` alongside substituted `pools` and `verifierAddress` into the fixed key `zerocurve.deployments.v4`. Because `loadDeploymentOverrides()` still reads `localStorage` even when `isPathStyleIpfsGateway() === true` (and the key is not build-hash-bound), the public-network contract lock is bypassed (mitigated only by the user noticing the red top banners in `App.tsx:145-164`).
  2. **Silent `relayerUrl` hijack with zero warning banner:** `deployments.ts:398` applies `ov.relayerUrl` unconditionally (not gated by `allowCustomContracts`), and `WithdrawTab.tsx:90-94` prefers `deployment.relayerUrl` over `DEFAULT_SEPOLIA_RELAYER_URL`. Meanwhile, `App.tsx:156-173` checks `hasActiveCustomContracts` and `hasActiveCustomRpc`, **but never checks or warns on a custom `relayerUrl` override**. A same-origin page on a shared gateway can silently overwrite `sepolia.relayerUrl` to an attacker-controlled HTTPS endpoint with zero custom-relayer indicator, capturing the user's IP, recipient, fee, pool, and serving a poisoned `latestRoot` or fake `confirmed` `/job` status (`G4-05`).
  3. **Silent `deployBlock` tampering:** `hasActiveCustomContracts()` (`deployments.ts:404-418`) inspects `verifierAddress` and `pools` but omits `deployBlock`. Setting `allowCustomContracts: true` with an altered `deployBlock` triggers no custom-contract banner while breaking log sync (`usePoolState.ts:340`).
- **Impact:** On path-style IPFS gateways (or after any same-origin storage write), an attacker can silently redirect relayer traffic without any custom-relayer banner, or activate substituted deposit contracts without user opt-in in `SettingsDrawer`.
- **Minimal Fix:**
  1. When `isPathStyleIpfsGateway()` is `true`, **ignore `localStorage` overrides completely** in `loadDeploymentOverrides()` (keep overrides ephemeral in React state only for that tab session) and display a clear note in `SettingsDrawer` that persistence is disabled on shared-origin path gateways.
  2. Never persist `allowCustomContracts: true` in `localStorage` for public networks (require per-session opt-in in memory), and include `deployBlock` in `hasActiveCustomContracts()`.
  3. Add `hasActiveCustomRelayer()` and render a persistent warning banner in `App.tsx` whenever `deployment.relayerUrl` differs from the built-in default.
  4. Scope `DEPLOYMENTS_STORAGE_KEY` with a build-time content hash (e.g., `zerocurve.deployments.v4.<buildHash>`) for defense in depth.

---

### `G4-03` [MEDIUM]: Shared `statusRateLimiter` Between `GET /status` and `GET /job/:txHash` Causes Honest-User Self-DoS & 4-Client Global Saturation
- **Files:** `relayer/src/server.ts:255-262, 489-570`, `relayer/src/config.ts:253-266`, `relayer/.env.example:18, 49, 52`, `web/src/components/WithdrawTab.tsx:652-683`
- **Root Cause & Attack Vector:**
  - `OPUS-03` added `GET /job/:txHash` (`server.ts:519-570`) and wired it to the **same** `statusRateLimiter` used by `GET /status` (`statusRateLimitPerClientMax = 30/min`, `statusRateLimitGlobalMax = 120/min`).
  - Meanwhile, `WithdrawTab.tsx:654-665` polls `GET /job/:txHash` every **3 seconds** (`20 req/min` per withdrawing user, up to 25 attempts = 73.5s).
  - **Honest-user self-DoS:** Behind any shared NAT, VPN, Tor exit node, or a reverse proxy running the `.env.example` defaults (`HOST=127.0.0.1`, `TRUST_PROXY=false`), just **2 concurrent honest users** waiting for their withdrawals to confirm generate `40 req/min > 30/min` on the same bucket and immediately hit HTTP 429! Globally (`120/min`), **6 concurrent honest withdrawals** saturate the relayer's entire `/status` + `/job` quota, breaking `"Fetch Quote"` for all new users and aborting confirmation polling after 3 consecutive 429s (`WithdrawTab.tsx:675`).
  - **Adversarial amplification:** `handleJobStatus` (`server.ts:528`) consumes `statusRateLimiter` **before** checking `TX_HASH_HEX_RE.test(rawTxHash)` (`:542`) or whether `recentJobs.has(normalizedHash)` (`:550`). Just **4 attacker `/64` prefixes** sending `GET /job/bad` 30×/min exhaust `statusRateLimiter.globalBucket` (`120/min`) and deny both `GET /status` and `GET /job/:txHash` to every user worldwide.
- **Impact:** Breaks relayer quote discovery (`GET /status`) and `OPUS-03` settlement tracking (`GET /job/:txHash`) under trivial concurrency (2–6 honest users) or a 4-client invalid-hash flood.
- **Minimal Fix:**
  1. Give `GET /job/:txHash` its own generous in-memory rate limiter (since `/job/:txHash` performs **zero RPC calls** — it is a pure O(1) `Map.get()`!), and validate `TX_HASH_HEX_RE` before charging any global quota.
  2. Increase `WithdrawTab.tsx` remote poll cadence from `3s` to `5s–6s` (matching L1/Sepolia 12s slot times; cuts polling rate in half with negligible latency impact).
  3. Document loudly in `relayer/.env.example` and startup logs when `HOST=127.0.0.1` + `TRUST_PROXY=false` + `STATUS_RATE_LIMIT_PER_CLIENT_MAX > 0` (warn operators that reverse-proxy traffic collapses to one `127.0.0.1` bucket unless `TRUST_PROXY=true` or per-client limiting is `0`).

---

### `G4-04` [LOW-MEDIUM]: Unconditional `recipientGuard` Quarantine on Any Revert Enables Victim-Recipient Censorship (and Confirms `OPUS-01` Public-Mempool Drain Remains Live)
- **Files:** `relayer/src/server.ts:440-455, 661-671, 978-1001, 1127`, `contracts/src/pool/StarkPool.sol:125-158`
- **Root Cause & Attack Vector:**
  1. **Victim-recipient quarantine griefing:** In `server.ts:440-449`, whenever a relayed transaction mines with `outcome.status === 'reverted'`, the relayer unconditionally calls `recipientGuard.quarantine(recipient, 1h)` without distinguishing *why* the withdrawal reverted (`RecipientTransferFailed` vs `NullifierAlreadySpent` vs `UnknownMerkleRoot`). An adversary holding a single 0.01 ETH note can generate Proof A (binding `recipient = VICTIM`, `relayer = TARGET_RELAYER`) and Proof B (self-relay to self), submit Proof A to `/relay`, and immediately self-broadcast Proof B with a higher priority fee. Proof B mines first; Proof A reverts cheaply with `NullifierAlreadySpent` (`StarkPool.sol:125`); the relayer sees `status === 'reverted'` and **quarantines `VICTIM`'s address for 1 hour** (`server.ts:661-671`), blocking legitimate withdrawals to that recipient (e.g., an exchange deposit address or smart-wallet/hardware destination).
  2. **Residual `OPUS-01` TOCTOU:** Repeating `eth_getCode(recipient)` inside `nonceQueue.runExclusive` (`server.ts:978-1001`) only narrows the window to broadcast-to-inclusion (`~12s` on public mempools). An attacker watching for the relayer's `200 { txHash }` response can still submit an EIP-7702 delegation or CREATE2 deployment ahead of the relayer tx in the next block, burning `~7.8M` gas on `RecipientTransferFailed` while leaving the note unspent (repeatable across fresh EOA recipients and notes).
- **Impact:** Targeted 1-hour censorship of arbitrary recipient addresses at the relayer (Low-Medium; mitigated when users follow fresh-recipient hygiene), plus continued public-mempool gas drain until v0.2 pull-payment + private builder submission.
- **Minimal Fix:**
  1. Before calling `recipientGuard.quarantine(recipient)` on a reverted receipt (`server.ts:449`), check `await chain.isNullifierSpent(poolAddress, nullifierHash)` and `await chain.checkRootFreshness(...)` (or `eth_getCode(recipient) !== '0x'`) — only quarantine `recipient` if the nullifier is still unspent and the root is still valid (indicating a genuine `RecipientTransferFailed` / high-gas revert rather than a raced nullifier or evicted root).
  2. Keep v0.2 `StarkPool` pull-payment (`pendingWithdrawals[recipient]`) and revert-protected private builder submission as hard Mainnet release gates.

---

### `G4-05` [LOW-MEDIUM]: Unverified Relayer `confirmed` Response Locks Note as `"Spent"` In-Session Even After Manual On-Chain Verification Fails
- **Files:** `web/src/components/WithdrawTab.tsx:239-243, 382, 687-699, 744-781, 1618-1632`
- **Root Cause & Attack Vector:**
  - When `GET /job/:txHash` returns `{ status: 'confirmed' }`, `WithdrawTab.tsx:687-698` immediately sets `txStage = 'confirmed'` (rendering `"Withdrawal Confirmed On-Chain"` at `:1619` even though `onChainVerified === false`) **and** inserts `targetNullifier` into `locallySpentNullifiers`.
  - Because `inspection.isSpent` checks `locallySpentNullifiers.has(...)` (`:242`) and `canProve` requires `inspection?.isSpent === false` (`:382`), the Withdraw button is now disabled.
  - If a malicious, buggy, or reorged relayer falsely reports `status: 'confirmed'` (or dropped the tx), and the user clicks **"Verify on-chain"** (`handleManualVerifyOnChain`, `:744-781`), the `else` branch (`:771-777`) prints `"Withdrawal log not yet observed..."` **but fails to remove `targetNullifier` from `locallySpentNullifiers` or reset `txStage` from `'confirmed'`**.
- **Impact:** A malicious or reorged relayer can trick a user into believing their withdrawal settled on-chain and lock them out of re-submitting via another relayer or raw export until they reload the page and re-paste their note.
- **Minimal Fix:**
  1. Distinctly label relayer-reported confirmation when `!onChainVerified`: e.g., `"Relayer Reported Confirmed (Unverified On-Chain)"`, reserving `"Withdrawal Confirmed On-Chain"` strictly for `onChainVerified === true` (or self-relay receipts).
  2. Only add `targetNullifier` to `locallySpentNullifiers` once verified on-chain (or remove it and downgrade `txStage` to `'submitted'` inside `handleManualVerifyOnChain`'s `else` branch when synced on-chain logs confirm the nullifier is still unspent).

---

### `G4-06` [LOW]: `NonceQueue` Concurrency Race, Post-Gap Nonce Collision, and Missing `txHash` on Ambiguous Broadcast Timeout (`OPUS-09` Residuals)
- **Files:** `relayer/src/queue.ts:103-161, 244-305`, `relayer/src/server.ts:457-468, 1099-1115`, `relayer/src/chain.ts:445-468`
- **Root Cause & Attack Vector:**
  1. **Detached background mutation race:** `trackBroadcastConfirmation` calls `await nonceQueue.markTimedOutSafe(...)` (`server.ts:463`) from an unserialized background task **outside** `nonceQueue.runExclusive(...)`. Because `markTimedOutSafe` awaits `checkTx(txHash)` and then mutates `this.localNextNonce` and `this.pendingTxs`, it can interleave with an active `runExclusive` broadcast slot and overwrite `this.localNextNonce` backward right after `commitNonce` advances it.
  2. **Post-gap nonce collision:** Suppose `tx1` (nonce `N`) is evicted from the mempool while `tx2` (nonce `N+1`) remains pending. `markTimedOut(N, N, N)` sets `localNextNonce = N` (`queue.ts:303`). The next withdrawal fills nonce `N` and calls `commitNonce(N)`, which unconditionally sets `this.localNextNonce = usedNonce + 1` (`queue.ts:108`, i.e., `N+1`) without checking `this.pendingTxs.has(N+1)`. The subsequent withdrawal then receives nonce `N+1`, colliding with still-pending `tx2`.
  3. **Ambiguous broadcast timeout lacks `txHash`:** `chain.ts:449` uses `walletClient.writeContract(...)` rather than signing locally (`signTransaction` + `keccak256(signedTx)` -> `sendRawTransaction`). When `broadcastWithdraw` throws on an RPC timeout after the node accepted the tx (`server.ts:1099-1102`), `commitNonce(nonce, { maxFeePerGas })` is called with `txHash: undefined`. Consequently, `findHighestAlivePendingNonce` (`queue.ts:140`: `if (rec.nonce >= floor && rec.txHash)`) **skips** that entry on later stale-nonce reconciliation.
- **Impact:** Under mempool congestion, eviction, or load-balanced RPC timeouts, concurrent withdrawals can experience nonce collisions/replacements (`tx` failures, no fund loss).
- **Minimal Fix:**
  1. Wrap `markTimedOutSafe` inside `nonceQueue.runExclusive(...)` (or serialize all `localNextNonce` mutations through the queue).
  2. In `commitNonce`, advance `localNextNonce` past any already-tracked `pendingTxs` entries (`while (this.pendingTxs.has(next)) next++;`).
  3. Pre-sign transactions locally (`walletClient.signTransaction` -> compute deterministic `txHash = keccak256(signedTx)` -> `sendRawTransaction`) so even a timed-out broadcast always records its exact `txHash` in `pendingTxs` and `recentJobs`.

---

### `G4-07` [LOW]: Relayer `GET /job/:txHash` Freezes at `'pending'` After Receipt Timeout (30 min) and Client Polls `'unknown'` 25 Times
- **Files:** `relayer/src/server.ts:457-473, 549-560`, `web/src/components/WithdrawTab.tsx:657-728`
- **Root Cause:**
  1. When `chain.waitForReceipt` returns `null` after `txConfirmTimeoutMs` (120s), `trackBroadcastConfirmation` (`server.ts:457-473`) reconciles the nonce and quarantines the nullifier **but never updates `recentJobs`**. Because `recentJobs` was seeded with `'pending'` at `:422`, `GET /job/:txHash` continues returning `{ status: 'pending' }` for the full 30-minute `RECENT_JOB_TTL_MS` even though the relayer stopped watching the receipt. Notice `WithdrawTab.tsx:720` already expects `job.status === 'timeout'`!
  2. Conversely, when `GET /job/:txHash` returns `{ status: 'unknown' }` (`server.ts:555-558`, e.g., after a relayer restart or LRU eviction), `WithdrawTab.tsx:687-728` has no `if (job.status === 'unknown')` exit branch, wasting all 25 poll requests (~73.5s) and rate-limit quota.
- **Impact:** Misleading infinite `'pending'` state after relayer confirmation timeout, plus unnecessary rate-limit consumption after relayer restarts.
- **Minimal Fix:**
  1. Expand `RecentJobRecord.status` to `'pending' | 'confirmed' | 'reverted' | 'timeout'` and call `recordJobStatus(txHash, 'timeout', null)` in the timeout branch at `server.ts:457`.
  2. In `WithdrawTab.tsx:720`, handle `if (job.status === 'timeout' || job.status === 'unknown')` by transitioning cleanly to `txStage = 'submitted'` with instructions to use manual `"Verify on-chain"`.

---

### `G4-08` [LOW]: `OPUS-05` Head-Root Cross-Check Drops Silently on Auto-Switched Denomination & Depends on Independent Relayer RPC
- **Files:** `web/src/components/WithdrawTab.tsx:158-161, 188-192, 280-292, 475-497`
- **Root Cause:** `handleFetchRelayerQuote()` stores only the single `poolMatch.latestRoot` for whichever denomination happened to be active when the user clicked `"Fetch Quote"` (`:490-497`). If the user clicks `"Fetch Quote"` first (on default `0.1 ETH`) and then pastes a `1 ETH` note, `WithdrawTab.tsx:188-192` auto-switches `denomination` to `1 ETH`. Because `relayerLatestRoot.poolAddress !== poolState.poolAddress` (`:282`), `relayerRootMismatch` silently returns `null`, disabling the `OPUS-05` cross-check for that pool (and the quoted fee from `0.1 ETH` remains in `feeEthInput`). Furthermore, `OPUS-05` only defeats a stale-state tagging RPC if the relayer uses an **independent** RPC provider from the browser's default (`publicnode.com`).
- **Impact:** Silent bypass of the `OPUS-05` stale-root warning when users fetch a quote before pasting a note of a different denomination.
- **Minimal Fix:** Store a `Record<string, Hex>` map of **all** `status.pools` `latestRoot` values returned by `GET /status`, clear/warn on stale `feeEthInput` when `activeDenomination` changes, and document that production relayers must run an independent full node rather than the default public RPC.

---

### `G4-09` [INFO]: Minor Cross-Layer Hardening & Documentation Drift
- **Files & Items:**
  1. **CSP vs. `validateTransportUrl` IPv6 loopback mismatch:** `web/src/config/deployments.ts:189-190` explicitly allows `http://[::1]` as a local RPC/relayer URL, but `web/index.html` (`web/dist/index.html:13`) omits `http://[::1]:*` from `connect-src`, causing the browser CSP to block IPv6 loopback endpoints.
  2. **IPv4-with-port in `normalizeClientIpForBucket`:** `relayer/src/rateLimit.ts:13-38` strips brackets/ports from IPv6 (`[2001:db8::1]:443`) but does not strip `:port` from IPv4 (`192.0.2.1:54321`, emitted by some reverse proxies such as Azure App Gateway), causing each ephemeral source port to receive a fresh rate-limit bucket if behind such a proxy.
  3. **Anvil default pool drift (`Deploy.s.sol` vs `deployments.ts`):** `Deploy.s.sol:160-216` (`deploySepoliaSuite`) now deploys 5 pools (including `100 ETH` at Anvil nonce 5), while `web/src/config/deployments.ts:28-55` still documents `nonces 0..4` and leaves `anvil.pools['100']` empty.
  4. **Dossier & frozen NatSpec drift:** `docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md:232` still lists `OPUS-09` as `OPEN FOR v0.2/MAINNET` despite `queue.ts`/`chain.ts` implementing `getTransactionByHash` in `5df59e3`; `contracts/src/verifier/StarkVerifier.sol:21-24` NatSpec still cites legacy `4/8/40/20` (frozen deployed source); `prover-zk/src/lib.rs:23-32` Plonky3 KAT still omits an upstream commit hash.

---

## 5. Independent Cryptography, Solidity/Yul & Rust/WASM Deep-Dive

We independently re-audited all cryptographic, EVM, and prover layers without relying on prior sign-offs:

1. **Solidity/Yul & Pool State Machine (`StarkPool.sol`, `IncrementalMerkleTree.sol`, `StarkVerifier.sol`, `Poseidon2Air.sol`, `Poseidon2KoalaBear16.sol`, `KoalaBear*.sol`, `KeccakTranscript.sol`):**
   - **No vulnerabilities found.** Confirmed CEI + shared `_reentrancyLock` across `deposit`/`withdraw`, zero-returndata-copy `_safeTransferEth`, canonical-limb enforcement on `commitment`, `root`, and `nullifierHash`, `ZERO_VALUE` rejection, forced-ETH isolation, and 30-root ring-buffer wraparound.
   - **AIR & Constants Independently Verified in Python:** All 12 trace-domain powers (`G_TRACE`, `OMEGA_32`, `G_29..G_1023`), `INV_32`, `INV_1024`, all 16 `INTERNAL_DIAG` entries (`[-2, 1, 2, 1/2, ..., -2^-24] mod p`), and `3` as a quartic non-residue mod `0x7f000001` matched bit-for-bit.
   - **186-Constraint AIR Completeness:** Independently traced every selector (`active` unique on `0..735`; `is_merkle` unique on `96..735`), Block 0 Davies-Meyer nullifier binding, Blocks 1–2 `IV_COMMIT` sponge capacity handoff across rows `61 -> 62 -> 63 -> 64`, 20-level `chainSel` routing (`95, 127, ..., 703`), and post-feed-forward root check at row `734`. No under-constraint found.
   - **`R2-03` (`X * D(X)` Laurent Pole) & Soundness Re-Verified:** Confirmed rational-function space $c/X + \mathbb{F}_p[X]_{\le 1023}$ clears denominator $X^4$ to polynomial degrees $\le 5088$ (LHS) / $\le 5635$ (RHS), regular on $H$ ($0 \notin H$). Independently recomputed complete proven BCIKS20 soundness for `5/7/34/20` over $\mathbb{F}_{p^4}$: **`69.47 bits`** (optimal Johnson parameter $m = 3$), confirming `OPUS-06`.
   - **Yul / Assembly Audit:** Re-checked `_computeDeepFromCalldata`, `_hashCalldataLimbsLeaf`, `_verifyMerklePathCalldata`, `KoalaBearExt4` SIMD `add`/`sub`, `Poseidon2KoalaBear16` unreduced MDS bounds (`< 36p`, cube `< 2^111`), and `KeccakTranscript` buffer growth/overhangs. All bounds and canonicality invariants hold on every reachable path.
2. **Layer-3 Zero-Knowledge Joint Algebraic Independence (`OPUS-11` Verified Computationally):**
   - Prior tests (`prover-zk/src/lib.rs:328-366`) only verified Layer-3 `M(X)` Vandermonde rank per FRI round rather than jointly across `M_q(±x_i)` and all folded FRI rounds + `finalPoly`.
   - We built an independent full-column (1,023-variable) exact Gaussian-elimination check for both profiles:
     - **`alpha_default` (`5/7/34/20`):** `68` direct `M_q(±x_i)` openings (`rk = 68/68`) + `210` unopened FRI sibling evaluations & `8` `finalPoly` coefficients (`rk = 166/210`) -> exact joint rank **`200`**, so `dim(span(direct) ∩ span(FRI + finalPoly)) = 68 + 166 - 200 = 34 == q` **exact**.
     - **`alpha_rate8` (`3/8/50/20`):** `100` direct `M_q(±x_i)` openings (`rk = 100/100`) + `335` unopened FRI sibling evaluations & `4` `finalPoly` coefficients (`rk = 214/335`) -> exact joint rank **`264`**, so `dim(span(direct) ∩ span(FRI + finalPoly)) = 100 + 214 - 264 = 50 == q` **exact**.
   - In both profiles, that $q$-dimensional intersection consists solely of the $q$ tautological Round-0 fold consistency identities $f_1(x_i^2) = \text{fold}(f_0(x_i), f_0(-x_i))$ (which hold identically on $W_0$ and $\gamma^{59} X M_q$ and rely only on `(W_0(x_i), W_0(-x_i))`, already perfectly blinded by Layers 1 & 2). **Zero additional linear relations on the witness exist.** We still recommend committing a Rust regression test for this exact joint rank property before Mainnet (`OPUS-11`).
3. **Rust/WASM Prover & Client Crypto (`prover-zk/`, `prover-wasm/`, `web/src/crypto/`):**
   - Confirmed CSPRNG seeding (`getrandom` -> `StdRng`), unbiased rejection sampling `[0, p)` across Rust, WASM, and TS, `u128` fee ceiling (`~3.4e20 ETH`) safely padded to 32-byte big-endian `uint256`, exact trailing-byte rejection in `verify_proof_bytes` (`prover.rs:861-863`), and bounded PBKDF2-SHA256 (`100k–2M`, default `600k`) + AES-256-GCM note backup encryption.

---

## 6. Tornado Cash Classic Privacy Parity Verdict (Post-`OPUS-03/04/05/08`)

| Privacy Dimension | Tornado Cash Classic | ZeroCurve v0.1 (`5/7/34/20`, Post-Opus) | Independent Verdict |
| :--- | :--- | :--- | :---: |
| **Cryptographic Unlinkability & Curve-Free Posture** | Groth16/BN254 (perfect ZK; broken PQ soundness + trusted setup) & BabyJubjub Pedersen (`t/26329`) | Curve-free KoalaBear/Ext4 STARK with 3-layer perfect ZK (joint Layer-3 verified), zero trusted setup, zero curves, unbiased 495.8b note entropy, cross-chain domain-separated nullifier | **EXCEEDS** *(Alpha soundness `~69.5b` proven BCIKS20 must reach `>=100b` for Mainnet)* |
| **On-Chain Footprint, Gas & Proof Uniformity** | Fixed 256 B Groth16 proof, `Deposit`/`Withdrawal`, 30-root history, DAO governance | Fixed `120,756 B` proof / `120,996 B` calldata, `0 gas` pool-overhead leaf spread, zero admin/DAO keys from genesis | **PARITY / EXCEEDS** |
| **Relayer-Mode Settlement & RPC Isolation (`OPUS-03`)** | Polled relayer `/v1/jobs/:id` | Polls ONLY relayer `GET /job/:txHash` (`0` receipt RPCs, `0` automatic post-relay `refreshAll()` burst, `0` per-note `isSpent` RPCs, `0` Withdraw-tab `getBalance`); manual `Verify on-chain`; public-RPC Tor notice | **PARITY / EXCEEDS** *(fix `G4-03` 429 saturation, `G4-05` unverified lock, and `G4-07` timeout state)* |
| **Fee-Timestamp Unlinkability (`OPUS-08`)** | Dynamic wei quotes leaked quote block timing | Strictly quantized onto `0.0005 / 0.001 / 0.005 ETH` grid with zero exact-wei fallback + discrete bps tiers | **EXCEEDS** |
| **Hostile / Stale RPC Tagging Defense (`OPUS-05`)** | Trusted single RPC view | Bulk-log contiguity/canonicality + pre-prove root check + optional relayer `/status` `latestRoot` cross-check | **EXCEEDS** *(fix `G4-08` denomination-switch drop; requires independent relayer RPC)* |
| **Client Deployment Integrity (`OPUS-04`)** | Static IPFS frontend (path gateways shared origin) | `v4` strict re-validation + persistent path-style IPFS / custom-contract / custom-RPC banners | **PARITY** *(NOT "EXCEEDS" until `G4-02` ignores `localStorage` on `/ipfs/` gateways and banners custom `relayerUrl`)* |
| **Zero-JS Static Sites, CSP & Zero-Log Relayer** | Varied operator logging / JS docs | `site/dist/` (20/20) & `docs-site/dist/` (24/24) have `0` `<script>`, `0` inline styles, 100% CSP; allowlisted zero-PII relayer logger + Tor `.onion` support | **EXCEEDS** |

**Overall Privacy Parity Conclusion:** After `OPUS-03`, `OPUS-05`, and `OPUS-08`, ZeroCurve's browser + relayer flow **achieves full privacy parity with—and exceeds on fee quantization, bulk-log local nullifier checks, zero-JS static sites, and curve-free cryptography—Tornado Cash Classic** on origin-isolated hosts (`app.zerocurve.org`, subdomain IPFS, `.eth.limo`, or localhost). The sole remaining client-side parity gap is **`G4-02`** on shared-origin path-style IPFS gateways (and operational reliability of `OPUS-03` polling under **`G4-03`** / **`G4-05`**), all of which are straightforward TypeScript fixes.

---

## 7. Prioritized Action Plan

1. **Immediate Sepolia Alpha Follow-Up (No Contract Redeploy Needed):**
   - Fix **`G4-03`** (dedicated rate limiter for zero-RPC `GET /job/:txHash` + validate hash before global quota + 5–6s client poll interval).
   - Fix **`G4-02`** (disable `localStorage` override reads on `isPathStyleIpfsGateway()`, keep `allowCustomContracts` in-memory only on public nets, add custom-`relayerUrl` warning banner, include `deployBlock` in `hasActiveCustomContracts`, hash-bind storage key).
   - Fix **`G4-05`** & **`G4-07`** (distinguish relayer-reported vs on-chain-verified confirmation, clear `locallySpentNullifiers` on negative manual verify, record `'timeout'` in `recentJobs`, exit poll loop on `'unknown'`).
   - Fix **`G4-04`** (verify nullifier unspent & root valid before quarantining `recipientGuard` on revert), **`G4-06`** (serialize `markTimedOutSafe` inside `nonceQueue.runExclusive`, skip tracked pending nonces in `commitNonce`, pre-sign locally for deterministic `txHash`), and **`G4-08`** (store all pool roots from `/status`).
2. **Mandatory Pre-Mainnet Gates (Unchanged + Confirmed):**
   - Lift complete proven BCIKS20 soundness to $\ge 100$ bits ($\mathbb{F}_{p^5}$ or $\mathbb{F}_{p^6}$, `OPUS-06`) + v0.2 verifier hardening (`(1 + \lambda X)D(X)`, config in transcript, Johnson/proven constructor floor `OPUS-07`).
   - v0.2 `StarkPool` non-reverting pull-payment (`pendingWithdrawals[recipient]`, `OPUS-01`) + `ROOT_HISTORY_SIZE` `30 -> 100` (`B-06`/`R3-06`) + revert-protected private builder submission.
   - Embed local Rust/WASM `verify_proof_bytes` (`< 2 ms`, `R3-04` / `G4-01`) in `relayer/` before strict rate-limit and RPC calls.
   - Commit Rust joint Layer-3 ZK rank test (`OPUS-11`), reproducible build pinning (`B-11`), and complete at least two independent external human audits.
