# ZeroCurve v0.2 Independent Deep Mainnet-Readiness Audit (`Ext6` `5/7/33/20`)

- **Auditor:** Auditor A — Independent Red-Team Review (Gemini 4 High)
- **Target:** ZeroCurve v0.2 (`stark-eth-pool`, commit `7584862`)
- **Scope:** Full-stack read-only cryptographic, EVM/Yul, smart-contract, Rust/WASM prover & verifier, Node.js relayer, browser frontend, and static-site security audit
- **Protocol Profile:** Sextic cyclotomic extension $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$ over KoalaBear ($p = 2^{31} - 2^{24} + 1 = \texttt{0x7f000001}$), `5/7/33/20` (`logBlowup = 5`, `R = 7`, `q = 33`, `pow = 20`), `124,124 B` proof

---

## 1. Executive Verdict

### Finding Summary

| Severity | Count | Finding IDs |
|---|---:|---|
| **Critical** | **0** | — |
| **High** | **0** | — |
| **Medium** | **1** | `G4V2-01` |
| **Low** | **2** | `G4V2-02`, `G4V2-03` |
| **Informational** | **1** | `G4V2-04` |

### Technical & Operational Readiness Verdict

- **Core Cryptography & On-Chain Contracts (`contracts/`, `prover-zk/`, `prover-wasm/`):** **READY FOR EXTERNAL HUMAN AUDIT (0 Critical / 0 High / 0 Medium).** Every prior v0.1 Mainnet blocker — $\mathbb{F}_{p^6}$ proven soundness (`101.87b` complete proven BCIKS20 / `173.55b` conjectured), `OPUS-01` gas-bounded pull-payment `StarkPool`, `R2-03` pole-free `(1 + lambdaDeg * X) * D(X)` DEEP-ALI, `R2-04` 8-constant config transcript binding, `OPUS-07` strict Johnson constructor floor, `R3-06` 100-root ring buffer, and `OPUS-11` automated joint Layer-3 ZK full-rank proof — was independently verified mathematically and via full test execution. No arithmetic, Yul memory-safety, calldata-bounds, soundness, or reentrancy flaws were found.
- **Sepolia Readiness:** **READY.** Live Sepolia v0.2 pools (`124,124 B` proof, `~11.18M` gas `< 16,777,216` EIP-7825 cap, `~124,524 B` RLP tx `< 131,072 B` DevP2P cap) and the hardened relayer (`< 2 ms` local WASM `verify_proof_bytes` pre-check) are technically sound for public testnet operation.
- **Ethereum Mainnet Readiness:**
  - **Code / Engineering Gate (Small Localized Patch Required):** Remediate **1 Medium** (`G4V2-01`: connected-wallet `PendingWithdrawalBanner` denomination-leak RPC regression on note paste) and **2 Low** (`G4V2-02`: unconditional EOA quarantine on RPC broadcast error + pre-WASM quarantine-status oracle; `G4V2-03`: startup config parity assertion for relayer local WASM verifier). All three are localized to `web/` and `relayer/` and require **zero contract or circuit changes**.
  - **External / Operational Gates (Non-Code, Mandatory Before Mainnet Unlock):**
    1. Independent external human cryptography and smart-contract audits (and bug bounty).
    2. Mainnet relayer submission via revert-protected private builders (e.g., Flashbots Protect) to eliminate residual EIP-7623 early-revert calldata floor griefing (`OPUS2-03`).
    3. Reproducible build & deterministic bytecode verification of deployed Mainnet contracts and IPFS/ENS static frontend releases.

---

## 2. Independent Verification Matrix of All v0.2 Upgrades

| Upgrade / Prior ID | Component(s) | Independent Verification Result | Status |
|---|---|---|---|
| **`Ext6` Field & Packing** | `KoalaBearExt6.sol`, `prover-zk/src/field.rs` | Independently verified $p = 2^{31} - 2^{24} + 1$ prime, $p \equiv 11 \pmod{18}$ with $\operatorname{ord}_{18}(p) = 6 \implies \Phi_{18}(X) = X^6 - X^3 + 1$ irreducible; $X^6 = X^3 - 1, X^9 = -1$ reduction; zero-mul $\phi(a)=a^p$ and $\phi^3(a)=a^{p^3}$; 3-mul Frobenius norm inversion (`a == 0` and `norm == 0` both revert `ZeroExt6Inverse()`); carry-free/borrow-free 192-bit packed SIMD `add`/`sub` ($2(p-1) < 2^{32}$, $0 + p - (p-1) = 1 > 0$); `mul` non-underflow ($7(p-1)^2 < 7p^2$) and non-overflow ($8p^2 < 2^{66} \ll 2^{256}$); all `_readExt6Unchecked` callers preceded by strict `< 0x7f000001` limb validation. | **VERIFIED** |
| **Soundness & L1 Caps (`OPUS-06`/`C-02`)** | `StarkVerifier.sol`, `prover-zk/src/prover.rs`, `Deploy.s.sol` | Independently recomputed BCIKS20 union bound over $\mathbb{F}_{p^6}$ ($|\mathbb{F}_{p^6}| = p^6 \approx 2^{185.932}$) for `5/7/33/20`: **`101.8651 bits`** classical ($m=43$, **`101.8640 bits`** under strict `C=186, L=60`), **`92.2261 bits`** PQ (Grover PoW halving), **`102.50 bits`** Johnson query+PoW, **`173.55 bits`** conjectured. Exact proof length `1,892 + 33 * 3,704 = 124,124 B`, ABI calldata `124,356 B`, signed EIP-1559 RLP tx `~124,524 B <= 131,072 B` (128 KiB DevP2P cap). `StarkVerifier` runtime `21,802 B < 24,576 B` (EIP-170); `StarkPool.withdraw()` `~11.18M gas < 16,777,216` (EIP-7825). | **VERIFIED** |
| **`R2-03` (Pole-Free DEEP-ALI)** | `StarkVerifier.sol:224-229,507-509`, `prover-zk/src/prover.rs:484,532-533` | Non-zero $\lambda_{\text{deg}} \in \mathbb{F}_{p^6}^\times$ sampled via rejection loop immediately after $\gamma$ (strictly after `traceRoot`, `quotientRoot`, `z`, and all OOD evaluations are absorbed). Evaluates $D'(X) = (1 + \lambda_{\text{deg}} \cdot X) \cdot D(X)$ with zero `1/X` pole. Tightly enforces $\deg(D) \le N-2 \implies \deg(T_j), \deg(Q_k), \deg(M) \le 1023$. Pole cancellation at $z$ or $gz$ requires $\lambda_{\text{deg}} \in \{-1/z, -1/(gz)\}$ ($\Pr = 2/(p^6-1) \approx 2^{-185}$). Preserves Layer-3 ZK bijectively on the 1023-dim subspace $(1 + \lambda_{\text{deg}} X)\mathbb{F}_{p^6}[X]_{<1023}$. | **VERIFIED** |
| **`R2-04` & `OPUS-07`** | `StarkVerifier.sol:96-105,253-262`, `prover-zk/src/prover.rs:186-195` | All 8 verifier config constants (`LOG_TRACE_LEN`, `LOG_BLOWUP`, `FRI_NUM_ROUNDS`, `FRI_NUM_QUERIES`, `FRI_POW_BITS`, `EFFECTIVE_DIGEST_BYTES`, `DOMAIN_SHIFT`, `EXT_DEGREE`) are absorbed identically in Rust and Solidity immediately after `DOMAIN_SEPARATOR = "STARK_ETH_POOL_KOALABEAR_EXT6_V0_2"` and before public inputs. Constructor enforces `(friNumQueries * logBlowup + 2 * friPowBits) >= 200` (`>= 100b` proven Johnson) and `domainShift^(2^logLde) != 1`. Dead `WhirVerifier.sol` completely deleted from `contracts/src/verifier/`. | **VERIFIED** |
| **`OPUS-11` (Layer-3 Joint ZK)** | `prover-zk/src/lib.rs:277-551` | Inspected exact Gaussian-elimination proofs: Layer 1 trace blinding achieves exact $\mathbb{F}_p$ rank `144/144` (`4q + 12 < 288`); Layer 2 quotient overlap blinding achieves exact $\mathbb{F}_{p^6}$ rank `67/67` (`2q + 1 < 128`); Layer 3 builds the full joint `273 × 1024` matrix $A_M$ across $M(z)$, $M(\pm x_i)$, all FRI siblings $r=1..6$, and `final_poly[0..7]` under $(1 + \lambda_{\text{deg}} X) D(X)$, proving $\operatorname{rank}(A_M) = 197$ and $\operatorname{rank}([A_M \mid A_K]) = 197$ across the full 958-dim witness-kernel basis $K = V_Q(X)\mathbb{F}_{p^6}[X]_{<958}$. | **VERIFIED** |
| **`OPUS-01` (Pull-Payment `StarkPool`)** | `StarkPool.sol:20,35,133-209` | Marks `nullifierHashes[nullifierHash] = true` before all external calls (CEI); pays `relayer` first via zero-returndata `call(gas(), relayer, fee, 0, 0, 0, 0)`; pays `recipient` via gas-bounded zero-returndata `call(100_000, recipient, recipientAmount, 0, 0, 0, 0)`; on failure credits `pendingWithdrawals[recipient] += recipientAmount` and emits `WithdrawalCredited` without reverting. `claimPendingWithdrawal()` zeros `pendingWithdrawals[msg.sender]` before transfer and is guarded by `nonReentrant` (shared with `deposit()` and `withdraw()`). Relayer's 15% gas margin (`+1.68M` gas on `~11.2M`) easily covers worst-case 100k recipient gas burn + cold `SSTORE` credit. Solvency invariant strictly holds. | **VERIFIED** |
| **`R3-06` (`ROOT_HISTORY_SIZE = 100`)** | `IncrementalMerkleTree.sol:19,29,67-85,162-169` | `bytes32[100] public roots` matches `ROOT_HISTORY_SIZE = 100`. Circular wraparound `(currentRootIndex + 1) % 100` and `do { ... } while (i != _currentRootIndex)` in `isKnownRoot()` visit all 100 slots cleanly at `currentRootIndex = 0`, `99`, and intermediate indices with zero off-by-one and explicit `bytes32(0)` rejection. | **VERIFIED** |
| **`R3-04` / `G4-01` (Local Relayer WASM Pre-Check)** | `relayer/src/server.ts:713-756`, `relayer/src/localVerifier.ts`, `prover-wasm/src/lib.rs:549-571` | Synchronous WASM `verify_proof_bytes` executes **before** `rateLimiter.consume(...)` (strict global/per-client `/relay` quota), **before** `nullifierGuard.tryAcquire(...)`, and **before** any RPC / `eth_call`. Protected by `malformedRateLimiter` (`600/min` global) and strict `124,124 B` length validation. Eager startup warmup eliminates cold-JIT latency. *(See `G4V2-03` for non-default verifier config parity check.)* | **VERIFIED** *(minor caveat: `G4V2-03`)* |
| **`G4-03` (`/job/:txHash` Limiter)** | `relayer/src/server.ts:273-283,569-585` | Dedicated `jobRateLimiter` (`>= 600/min` global, `>= 120/min` per-client) isolates O(1) in-memory `/job/:txHash` polling from `/status` fee-quote quota. | **VERIFIED** |
| **`G4-04` (Post-Revert Code-Only Quarantine)** | `relayer/src/server.ts:476-484,1197` | On-chain revert path (`478-484`) correctly checks `(await chain.getAddressCode(recipient)) !== '0x'` before quarantining. **However**, the `broadcastWithdraw` catch block (`1197`) still unconditionally quarantines EOA recipients and `recipientGuard.isQuarantined` runs before `localProofVerifier`. *(See `G4V2-02`.)* | **PARTIAL** *(see `G4V2-02`)* |
| **`G4-06` (`NonceQueue`) & `OPUS-02` / `MIN_PRIORITY_FEE_WEI` / Zero-IP Logging** | `relayer/src/queue.ts:130`, `relayer/src/rateLimit.ts`, `relayer/src/chain.ts:28-41`, `relayer/src/logger.ts` | `commitNonce` uses `nextFreeNonce(Math.max(localNextNonce ?? 0, usedNonce + 1))` to skip still-pending higher nonces after gap refill. Rightmost `X-Forwarded-For` hop (`parts[max(0, len - trustProxyHops)]`) gated by `TRUST_PROXY`; IPv4-mapped IPv6 stripped; pure IPv6 bucketed to `/64`; `MIN_PRIORITY_FEE_WEI` default `0.1 gwei` enforced with `maxFee >= 2 * priorityFee`; strict allowlisted logger emits zero IPs, recipients, nullifiers, roots, or proofs. | **VERIFIED** |
| **`OPUS2-02` / `G4-02`, `G4-05`, `OPUS-03`, `OPUS-05`, `OPUS-08` & Pull-Payment UI** | `web/src/config/deployments.ts`, `App.tsx`, `WithdrawTab.tsx`, `PendingWithdrawalBanner.tsx` | `stripPublicNetworkContracts` blocks `localStorage` persistence/loading of contract overrides on Sepolia/Mainnet; `App.tsx:173-185` displays banner on custom relayer URL; `WithdrawTab.tsx:686-695` does NOT mark note spent on relayer `/job` `"confirmed"`; 0 post-relay RPC bursts; `relayerRootMismatch` banner compares RPC vs relayer `latestRoot`; `handleFetchRelayerQuote` has zero unquantized fee fallback. **However**, `PendingWithdrawalBanner` introduces a connected-wallet RPC leak on denomination switch / note paste. *(See `G4V2-01`.)* | **PARTIAL** *(see `G4V2-01`)* |
| **Static Sites (`site/dist`, `docs-site/dist`)** | `site/dist/**/*.html`, `docs-site/dist/**/*.html` | Strict HTML AST scan of all **48/48** built HTML files confirmed **0** `<script>`/`<iframe>`/`<object>`/`<embed>` tags, **0** inline `on*` event attributes, **0** `javascript:`/`vbscript:`/`data:text/html` links, and **48/48** strict `Content-Security-Policy` headers starting with `default-src 'none'`. | **VERIFIED** |

---

## 3. New Findings

### `G4V2-01` [MEDIUM] — `PendingWithdrawalBanner` Fires Targeted Single-Pool `pendingWithdrawals(wallet)` RPC Call on Note Paste / Denomination Switch (Breaks `PRIV-WEB-04` & `PRIV-WEB-03`)

- **Affected Files:**
  - `web/src/components/PendingWithdrawalBanner.tsx:45-81`
  - `web/src/App.tsx:266-270`
  - `web/src/components/WithdrawTab.tsx:188-192`
- **Description:**
  ZeroCurve's frontend privacy architecture (`PRIV-WEB-04` and `PRIV-WEB-03`) explicitly enforces two invariants:
  1. All 5 denomination pools are synced uniformly in `useAllPoolsState`, so pasting a withdrawal note into the Withdraw tab must trigger **zero RPC calls** and never reveal which denomination the note belongs to.
  2. Wallet-linked balance RPC lookups are suppressed while on the Withdraw tab (`useWallet(deployment, { allowBalanceFetch: activeTab === 'deposit' })` in `App.tsx:99-101`).

  In v0.2, `PendingWithdrawalBanner` was mounted directly inside `App.tsx` (active on both Deposit and Withdraw tabs) with a `useEffect` whose dependencies include `poolAddress`:
  ```ts
  // web/src/components/PendingWithdrawalBanner.tsx:45-58
  useEffect(() => {
    if (!walletAddress || !poolAddress || !poolReady || localRpcPaused) {
      return;
    }
    let cancelled = false;
    wallet.publicClient.readContract({
      address: poolAddress,
      abi: STARK_POOL_ABI,
      functionName: 'pendingWithdrawals',
      args: [walletAddress],
    })
  ```
  When a user has a wallet connected (e.g., after depositing, inspecting balances, or preparing to claim/self-relay) and pastes a note on the **Withdraw** tab whose denomination differs from the currently selected pill (e.g., pasting a `10 ETH` note while `0.1 ETH` is selected), `WithdrawTab.tsx:188-192` automatically calls `onSelectDenomination(parsedResult.note.denomination)`. This updates `poolAddress` in `App.tsx` and **immediately fires a single targeted `eth_call` (`pendingWithdrawals(walletAddress)`) to ONLY the pasted note's pool contract** on the configured RPC.
- **Impact:**
  A centralized/public RPC provider observes `(client IP, connected walletAddress, exact pool denomination, exact timestamp of note paste)` the instant the note is pasted — leaking both the denomination of the note being withdrawn and correlating it to the connected wallet session. (Users following the recommended wallet-less Relayer HTTP flow without connecting a wallet are unaffected because `walletAddress` is `null`.)
- **Recommendation:**
  Either:
  1. **(Preferred — Zero Per-Address RPCs, matching `PRIV-WEB-01`):** Decode `WithdrawalCredited` and `PendingWithdrawalClaimed` events locally inside `fetchPoolLogsChunked()` in `usePoolState.ts` (they are already emitted by `StarkPool.sol` and returned in the unfiltered `eth_getLogs` scan) and compute `pendingWithdrawals` per address 100% locally in memory with **zero** `pendingWithdrawals(walletAddress)` RPC calls; **or**
  2. Query `pendingWithdrawals(walletAddress)` uniformly across **all 5 configured pools** only on explicit wallet connect or manual Sync, never triggered by `poolAddress` / denomination changes, and suppress it while on the Withdraw tab.

---

### `G4V2-02` [LOW] — Unconditional EOA Recipient Quarantine on Broadcast RPC Failure & Pre-WASM Quarantine-Status Oracle

- **Affected Files:**
  - `relayer/src/server.ts:699-709`
  - `relayer/src/server.ts:1160-1198`
- **Description:**
  Two interacting issues remain in `EphemeralRecipientGuard` handling:
  1. **Incomplete `G4-04` rollout (`server.ts:1197`):** While `trackBroadcastConfirmation()` (`server.ts:478-484`) correctly checks `(await chain.getAddressCode(recipient)) !== '0x'` before quarantining a recipient after an on-chain revert, the `broadcastWithdraw()` `catch` block (`server.ts:1160-1198`) still **unconditionally** executes:
     ```ts
     recipientGuard.quarantine(relayReq.recipient, config.failedNullifierTtlMs);
     ```
     Any transient upstream RPC error during `eth_sendRawTransaction` (HTTP 502/503, provider rate limit, timeout, `replacement transaction underpriced`, or even an ambiguous timeout where `postPending > nonce` confirms the tx *did* enter the mempool!) quarantines an innocent EOA recipient for `failedNullifierTtlMs` (default **1 hour**), even though no on-chain revert occurred and no gas was lost.
  2. **Unauthenticated quarantine-status oracle (`server.ts:699` before `server.ts:713`):** `recipientGuard.isQuarantined(relayReq.recipient)` is evaluated **before** `localProofVerifier(...)` (`R3-04`). Any unauthenticated attacker can send a forged 124,124 B payload targeting any address `R` with valid schema and static fee:
     - If `R` is quarantined, the relayer returns `400 "Recipient temporarily quarantined after a prior failed or reverted relay"`.
     - Otherwise, execution reaches line 713 and returns `400 "Invalid STARK proof (failed local pre-verification)"`.
     This lets an external observer cheaply poll whether a specific recipient address `R` recently experienced a failed/reverted relay on that relayer within the past hour without possessing any valid STARK proof.
- **Impact:**
  - Innocent EOA recipients suffer a 1-hour denial of service on transient upstream RPC errors (including ambiguous timeouts where the tx actually landed in the mempool).
  - Unauthenticated third parties can query the relayer as a metadata oracle to detect whether a target address recently had a failed relay attempt.
- **Recommendation:**
  1. In `server.ts:1197`, do not quarantine `relayReq.recipient` on generic `broadcastWithdraw` RPC failures (or only quarantine when `postPending <= nonce` and `(await chain.getAddressCode(relayReq.recipient)) !== '0x'`).
  2. Move `recipientGuard.isQuarantined(relayReq.recipient)` **after** `localProofVerifier(...)` so only callers holding a cryptographically valid STARK proof bound to `recipient` can reach the quarantine check.

---

### `G4V2-03` [LOW] — Relayer Local WASM Pre-Verifier Hardcodes `5/7/33/20` Without Startup Parity Validation Against On-Chain `StarkVerifier` Immutables

- **Affected Files:**
  - `prover-wasm/src/lib.rs:549-571`
  - `relayer/src/localVerifier.ts:99-121`
  - `relayer/src/chain.ts:227-240`
- **Description:**
  `prover-wasm`'s `verify_proof_bytes_inner()` hardcodes `ProverConfig::v0_2_default()` (`log_blowup = 5`, `fri_num_rounds = 7`, `fri_num_queries = 33`, `fri_pow_bits = 20`, `domain_shift = 3`, `124,124 B`). Meanwhile, `relayer/src/chain.ts:227-240` dynamically queries `EXPECTED_PROOF_LEN` from each allowlisted pool's `StarkVerifier` (and `relayer/src/abi.ts` already defines `LOG_BLOWUP`, `FRI_NUM_ROUNDS`, `FRI_NUM_QUERIES`, `FRI_POW_BITS`), yet `chain.init()` never asserts that the on-chain verifier matches `5/7/33/20` (`domainShift = 3`) when `LOCAL_PROOF_VERIFY=true`.
- **Impact:**
  For the standard v0.2 L1 deployment (`5/7/33/20`, `124,124 B`), parity is exact. However, if an operator points the relayer at a valid custom-parameter `StarkVerifier` (e.g., `3/8/54/20` on an L2, or `5/7/34/20`) while keeping the default `LOCAL_PROOF_VERIFY=true`, the relayer boots cleanly and then silently rejects 100% of valid withdrawals with `400 Invalid STARK proof (failed local pre-verification)`.
- **Recommendation:**
  In `chain.init()`, when `config.localProofVerify` is enabled, read the on-chain `StarkVerifier` immutables and fail fast at startup if they do not match `5/7/33/20` (`domainShift = 3`, `expectedProofLen = 124124`) — or extend `verify_proof_bytes` to accept the verifier's `(logBlowup, friNumRounds, friNumQueries, friPowBits, domainShift)` parameters directly.

---

### `G4V2-04` [INFORMATIONAL] — Minor Soundness Accounting Constants, Stateful Pull-Payment Fuzz Coverage & Stale Docstrings

- **Affected Files:**
  - `prover-zk/src/prover.rs:142,151-152` and `web/src/crypto/poseidon2.ts:410,418-419`
  - `contracts/test/audit/DeepInvariant.t.sol`
  - `prover-wasm/src/lib.rs:698-699,734`
  - `web/src/components/WithdrawTab.tsx:653`
- **Details:**
  1. **BCIKS20 helper constants (`0.0011`-bit delta):** `bciks20_proven_security_bits_f64()` uses `175` constraints and `l_deep = 59`, whereas `Poseidon2Air.sol` folds `186` constraint terms and `R2-03` adds a degree-1 batching curve `(1 + lambdaDeg * X)` (`l_deep = 60`). Recomputing strictly with `C = 186, L = 60` gives **`101.8640 bits`** (vs `101.8651 bits`, strictly `> 101.86b >= 100b` — zero security impact).
  2. **Stateful invariant fuzzing for `OPUS-01`:** `DeepPoolInvariantTest` (`500 runs / 12,500 calls`) passes cleanly, but its `DeepPoolHandler` does not yet include actions for reverting/gas-griefing recipients crediting `pendingWithdrawals` and invoking `claimPendingWithdrawal()`. Adding those handler calls would extend stateful solvency fuzzing to the new pull-payment path (currently covered deterministically in `StarkPoolTest`).
  3. **Stale v0.1 comments / dead ternary:** `prover-wasm/src/lib.rs:698-699,734` docstrings still mention v0.1 sizes (`5/7/34/20`, `120,756 B` / `3/8/50/20`, `160,916 B`), though the implementation uses v0.2 `5/7/33/20` (`124,124 B`) and `3/8/54/20` (`185,428 B`). `WithdrawTab.tsx:653` contains `const maxAttempts = localRelayer ? 25 : 25;`.

---

## 4. Independent Verification Suite Execution Log (Read-Only)

All test, typecheck, mathematical, and static-HTML checks were executed read-only against commit `7584862` with **zero source-file modifications**:

| Suite / Check | Command / Method | Result |
|---|---|---|
| **Foundry Contract Suite** | `cd contracts && forge test --summary` | **PASS — 12 suites, 93/93 tests passed, 0 failed, 0 skipped** (includes 500-run / 12,500-call `DeepPoolInvariantTest`, 11 `Round3AdversarialTest`, 19 `SecurityStressTest`, 8 `DeepStatelessFuzzTest`, 20 `StarkPoolTest` incl. `OPUS-01`, 2 real Rust E2E proof tests, `KoalaBearFieldTest` 256-run Ext6 axiom fuzz) |
| **Rust Prover & OPUS-11 ZK Rank Suite** | `cd prover-zk && cargo test --release --lib` | **PASS — 5/5 tests passed** (`test_zk_3layer_surjectivity_and_opus11_joint_layer3_rank`, `test_v0_2_default_withdrawal_rlp_tx_strictly_under_ethereum_p2p_128kib_cap`, Plonky3 KAT, Keccak transcript parity, E2E prove/verify/tamper + R2-04 config binding) |
| **Relayer Typecheck & Tests (Unit + Live Anvil E2E)** | `cd relayer && npm run typecheck && npm test` | **PASS — `tsc --noEmit` clean; 37/37 unit tests passed; 5/5 live Anvil E2E tests passed** (incl. real v0.2 Ext6 `124,124 B` proofs, `< 20 ms` local WASM fake-proof rejection with 0 RPC / 0 quota, and reverting/gas-griefing pull-payment recipient test) |
| **Web Frontend Typecheck** | `cd web && npm run typecheck` | **PASS — `tsc --noEmit` clean (0 errors)** |
| **Independent $\mathbb{F}_{p^6}$ & BCIKS20 Math Script** | Python 3 independent verification (primality, $\operatorname{ord}_{18}(p)=6$, $X^{p^6}=X$, Frobenius/Frobenius$^3$/3-mul inversion across 56 vectors, carry-free SIMD & `mul` bounds, BCIKS20 classical & PQ bounds) | **PASS — All algebraic, packing, and soundness assertions verified exact** |
| **Static Site Zero-JS & CSP Scan** | Python 3 `HTMLParser` AST scan over `site/dist/**/*.html` & `docs-site/dist/**/*.html` | **PASS — 48/48 HTML files scanned: 0 `<script>`/`<iframe>`/`<object>`/`<embed>`, 0 `on*` handlers, 0 dangerous URI schemes, 48/48 strict `default-src 'none'` CSP** |

---

## 5. Post-Remediation Verification Addendum

An independent read-only review of the post-audit remediation diff (`web/`, `relayer/`, and documentation; **zero changes** to `contracts/`, `prover-zk/`, or `prover-wasm/`) and full regression test execution confirmed all actionable findings (`G4V2-01`, `G4V2-02`, `G4V2-03`) are **fully resolved** with **zero new Critical, High, or Medium regressions**:

### Remediation Verification Summary

| Finding | Severity | Verification Result | Status |
|---|---|---|---|
| **`G4V2-01`** | **Medium** | `web/src/hooks/usePoolState.ts` now decodes `WithdrawalCredited` and `PendingWithdrawalClaimed` events locally inside the unfiltered bulk `fetchPoolLogsChunked()` scan (`pendingByRecipient` + `creditedTxHashes`). `PendingWithdrawalBanner.tsx` reads `pendingAmount` strictly from in-memory pool state and issues **0** per-address `pendingWithdrawals(address)` RPC calls on wallet connect, denomination switch, or note paste. Verified live in Playwright `T4.3b` and global assertion `T4.6` (`0` `pendingWithdrawals` RPCs across the entire E2E run). | **CLOSED & VERIFIED** |
| **`G4V2-02`** | **Low** | `relayer/src/server.ts` moved `localProofVerifier(...)` (step `1c`) strictly **before** `recipientGuard.isQuarantined(...)` (step `1d`), closing the unauthenticated quarantine-status oracle. The `broadcastWithdraw` catch block removed unconditional recipient quarantine and now quarantines a recipient **only** when `postPending <= nonce` AND `(await chain.getAddressCode(recipient)) !== '0x'` (never quarantining innocent EOAs on transient RPC errors). Verified in relayer unit test `G4V2-02`. | **CLOSED & VERIFIED** |
| **`G4V2-03`** | **Low** | `relayer/src/abi.ts` defines `VENDORED_WASM_VERIFIER_PROFILE` (`10/5/7/33/20/32/3/6`, `EXPECTED_PROOF_LEN = 124,124`) and `relayer/src/chain.ts:init()` validates `EXPECTED_PROOF_LEN` plus all 8 on-chain `StarkVerifier` immutables at startup whenever `localProofVerify` is enabled, failing fast on mismatch or read failure. Verified in relayer unit test `G4V2-03 / OPUSV2-07`. | **CLOSED & VERIFIED** |
| **`OPUSV2-01..05`** | Companion fixes | Verified `OPUSV2-01` Self-Relay-only `eth_getCode` contract recipient guard + checkbox confirmation (`WithdrawTab.tsx`), `OPUSV2-02` `"Credited On-Chain — Claim Required from Recipient Address (Recipient Needs Gas)"` banner (`WithdrawTab.tsx`), and documentation/spec clarifications (`README.md`, `SPEC-ZK.md`, `docs/THREAT_MODEL.md`) introduce zero privacy or security regressions. | **VERIFIED** |

### Updated Open Finding Counts

| Severity | Initial v0.2 Audit | Post-Remediation Open |
|---|---:|---:|
| **Critical** | 0 | **0** |
| **High** | 0 | **0** |
| **Medium** | 1 (`G4V2-01`) | **0** |
| **Low** | 2 (`G4V2-02`, `G4V2-03`) | **0** |
| **Informational** | 1 (`G4V2-04`) | **1** (`G4V2-04`) |

### Post-Remediation Test Results (Read-Only)

- **Relayer (`cd relayer && npm run typecheck && npm test`):** **PASS** — `tsc --noEmit` clean; **39/39** unit tests passed (including new `G4V2-02` and `G4V2-03 / OPUSV2-07` regression tests); **5/5** live Anvil E2E tests passed.
- **Web Frontend (`cd web && npm run typecheck` + `node web/tests/e2e-ui-audit.mjs`):** **PASS** — `tsc --noEmit` clean; **26/26** Playwright E2E UI & security tests passed (`T4.3b` verified 0 `pendingWithdrawals` RPCs, Self-Relay contract guard, Credited banner, and local-log 0.1 ETH claim; `T4.6` verified 0 forbidden RPCs and 0 console/page errors across 740 total browser RPC calls).
- **Updated Engineering Verdict:** **0 Critical / 0 High / 0 Medium / 0 Low** open code or cryptographic findings across the entire ZeroCurve v0.2 stack. Ready for independent external human cryptographic and smart-contract audits and Mainnet revert-protected builder integration.
