# ZeroCurve v0.1 (`5/7/34/20`) — Independent Round 2 Red-Team Security Audit

**Target:** ZeroCurve v0.1 Hardened Curve-Free ZK-STARK Privacy Pool (`5/7/34/20` Alpha L1-P2P Profile)  
**Scope:** Smart Contracts (`contracts/src/**`), Rust Prover & Verifier (`prover-zk/src/**`), WASM Prover (`prover-wasm/src/**`), HTTP Relayer (`relayer/src/**`), Web Client Cryptography & Broadcast Flow (`web/src/**`)  
**Methodology:** First-principles adversarial review assuming a nation-state deanonymizer and MEV/economic attacker; zero trust in prior audit claims.

---

## Executive Summary

An independent, line-by-line cryptographic, protocol, and systems audit of the hardened `5/7/34/20` ZeroCurve stack confirms that **the core STARK withdrawal circuit (`Poseidon2Air`), 3-layer zero-knowledge blinding, Poseidon2-KoalaBear16 primitives, and `StarkPool` ETH accounting contain no direct proof-forgery or pool-theft vulnerabilities**. An attacker cannot mint ETH out of `StarkPool` without knowing a valid `(secret, nullifier)` opening to a committed leaf in the 30-root history, nor extract witness bits from a `5/7/34/20` STARK proof in the Random Oracle Model.

However, the audit uncovered **two HIGH-severity** and **five MEDIUM-severity** vulnerabilities across the relayer economics, browser privacy boundary, DEEP-ALI degree check, Fiat-Shamir domain separation, relayer nonce/DoS hardening, and frontend profile parity that **allow draining a relayer's ETH wallet at zero attacker cost, deanonymizing relayer-mode users via direct public RPC receipt queries, jamming the relayer FIFO queue, and violating documented polynomial degree invariants**.

### Findings Summary

| ID | Severity | Component | Title |
| :--- | :--- | :--- | :--- |
| **R2-01** | **HIGH** | `relayer/`, `StarkPool.sol` | Relayer ETH Drain via Malicious Contract Recipient Conditional Revert, Gas-Margin Deficit, and 30-Root Eviction |
| **R2-02** | **HIGH** | `web/` | Relayer-Mode Deanonymization: Browser Queries User's Public RPC Directly for `eth_getTransactionReceipt(txHash)` |
| **R2-03** | **MEDIUM** | `StarkVerifier.sol`, `prover-zk/` | Degree-Tightened DEEP-ALI (`X * D(X)`) Permits an Unconstrained `1/X` Simple Pole (Falsifies `deg <= N - 1` Invariant) |
| **R2-04** | **MEDIUM** | `StarkVerifier.sol`, `prover-zk/`, `WhirVerifier.sol` | Incomplete Fiat-Shamir Transcript Binding (Omitted Verifier Config Parameters; Unobserved Statement in `WhirVerifier`) |
| **R2-05** | **MEDIUM** | `relayer/` | Nonce-Queue Desync on `resetNonce()`, Stale `gasPrices` Head-of-Line Jamming, and Duplicate Broadcast After 120s TTL |
| **R2-06** | **MEDIUM** | `relayer/` | Relayer DoS: Unrate-Limited `/status` RPC Flood, Shared Reverse-Proxy Rate-Limit Bucket, and Pre-Simulation `eth_call` Spam |
| **R2-07** | **MEDIUM** | `web/` | Cross-Layer Profile Parity Drift: `WithdrawTab` Auto-Align Still Matches Legacy `4/8/40/20` and Ignores `friNumRounds` |
| **R2-08** | **LOW** | `relayer/`, `StarkPool.sol` | Economic Unrelayability of `0.01 ETH` / `0.1 ETH` Pools on L1 Above ~1.1 / ~11 gwei (`minFeeWei > DENOMINATION`) |
| **R2-09** | **LOW** | `StarkPool.sol`, `web/`, `prover-zk/` | Duplicate-Commitment Front-Running UX Hazard & Un-Domain-Separated Cross-Pool Commitment Reuse |
| **R2-10** | **INFO** | `prover-zk/`, `StarkVerifier.sol`, `web/` | Residual Hygiene: Constraint-Count Constant (`175` vs `185`), Stale `4/8/40/20` Comments, and `uint256`/`u64`/`u128` Bounds |

---

## Detailed Findings

---

### R2-01 — [HIGH] Relayer ETH Drain via Malicious Contract Recipient Conditional Revert, Gas-Margin Deficit, and 30-Root Eviction

**Locations:**
- `contracts/src/pool/StarkPool.sol:152-166`
- `relayer/src/chain.ts:239-279`
- `relayer/src/server.ts:314, 390-492, 506`
- `relayer/src/fees.ts:37-53, 70-83`
- `relayer/src/queue.ts:66-76`

#### Root Cause
1. **Unrestricted gas forwarding to arbitrary contract recipients:** `StarkPool.withdraw` runs full on-chain STARK verification (~5.8M execution gas + ~1.93M calldata gas) and then transfers `DENOMINATION - fee` via `_safeTransferEth(recipient, recipientAmount)` (`StarkPool.sol:153, 164`), which executes `call(gas(), to, amount, 0, 0, 0, 0)` (forwarding 63/64 of all remaining gas) and reverts the entire transaction on failure (`RecipientTransferFailed()`).
2. **No EOA / contract-code check in the relayer:** `relayer/src/validation.ts` and `relayer/src/chain.ts` never check whether `recipient` has bytecode (`eth_getCode(recipient) != '0x'`).
3. **Simulation vs. mining block gap:** `simulateWithdraw` and `estimateWithdrawGas` execute against head block $N$, while the broadcast transaction is mined in block $\ge N + 1$.
4. **Fee-quote vs. gas-limit mismatch:** `computeGasLimitWithMargin` (`fees.ts:80`) grants a **+15% gas limit margin** (`gasBudget.gasLimit = ceil(estimatedGas * 1.15)`), but `server.ts:428-435` computes `exactQuote` using the unmargined `estimatedGas` with only a **+10% gas-price multiplier** (`gasPriceMultiplierBps = 11000`).
5. **Ephemeral 120-second nullifier lock:** When a transaction reverts on-chain, the note's `nullifierHash` remains unspent, and `EphemeralNullifierGuard` expires its lock after `ttlMs = 120_000` ms (`queue.ts:66`).

#### Attack Scenarios
1. **Zero-Cost Infinite Relayer ETH Drain (Contract Recipient Conditional Revert):**
   - An attacker deposits once into the smallest pool (`0.01 ETH`) and deploys a recipient contract `R` whose `receive()` succeeds cleanly in 2,300 gas when `block.number <= targetBlock` (or while a storage toggle is disarmed), and burns all forwarded gas before reverting (`while (true) {}`) when `block.number > targetBlock`.
   - The attacker submits a valid withdrawal proof targeting `recipient = R` to `POST /relay` during block `targetBlock`.
   - Both `simulateWithdraw` and `estimateWithdrawGas` execute on `targetBlock` and pass (~7.87M gas). The relayer signs and broadcasts `withdraw(...)` with `gasLimit ≈ 9.05M`.
   - When mined in block `targetBlock + 1`, `StarkVerifier.verifyProof` succeeds (~7.87M gas), then `_safeTransferEth(R, ...)` forwards the remaining ~1.18M gas into `R.receive()`, which burns the entire remaining gas and reverts.
   - `StarkPool.withdraw` reverts `RecipientTransferFailed()`. The relayer **pays ~9.05M gas (~0.09–0.45 ETH at 10–50 gwei) and receives 0 fee**, while the attacker's note remains **unspent**. After 120 seconds (or using multiple notes in parallel), the attacker repeats the attack with the same `0.01 ETH` note to drain the relayer's entire ETH hot wallet.
2. **Non-Reverting Gas-Margin Deficit Drain:**
   - Even without reverting, `R.receive()` can burn the entire 15% `gasBudget` margin on-chain (`1.15 * estimatedGas`) while `exactQuote` only required `1.10 * estimatedGas * maxFeePerGas + 0.005 * DENOMINATION`. On small denominations (`0.01 ETH`, service fee `0.00005 ETH`), the 5% gas-cost deficit exceeds the service fee, yielding a net ETH loss per tx.
3. **EOA Front-Run / 30-Root Eviction Drain:**
   - Even with an EOA recipient, an attacker holding a note can submit a proof referencing the **oldest root in the 30-root ring buffer** (`IncrementalMerkleTree.roots[(currentRootIndex + 1) % 30]`) to `POST /relay`, while landing a deposit tx (recoverable by the attacker) ahead of the relayer tx to overwrite that root slot. The relayer tx mines and reverts with `UnknownMerkleRoot` after paying **~1.93M calldata gas** (`120,756 B * 16`), leaving the attacker's note unspent.

#### Concrete Fix
1. **Enforce EOA-only recipients in the relayer:** Before `simulateWithdraw`, call `eth_getCode({ address: req.recipient })` and reject any recipient with non-empty code (`code !== '0x'`). Note that this also blocks EIP-7702 delegated EOAs (`0xef0100...`).
2. **Use revert-protected private block building on L1:** Submit relayer transactions through a private builder / Flashbots Protect endpoint with revert protection enabled so reverting transactions are never included on-chain.
3. **Price fees against `gasBudget.gasLimit`:** In `relayer/src/server.ts:428-435`, pass `gasBudget.gasLimit` (not `estimatedGas`) into `computeFeeQuote` (or raise `gasPriceMultiplierBps` to cover `1.15x` gas plus basefee variance).
4. **Reject near-expiry roots & extend failed-nullifier cooldown:** Reject proofs whose `root` is within the oldest 5–10 slots of the 30-root ring buffer, and keep failed/reverted nullifiers quarantined in an in-memory blocklist for a longer TTL (e.g., 24 hours).

---

### R2-02 — [HIGH] Relayer-Mode Deanonymization: Browser Queries User's Public RPC Directly for `eth_getTransactionReceipt(txHash)`

**Location:** `web/src/components/WithdrawTab.tsx:419-435` (specifically line `424`)

#### Root Cause
ZeroCurve's web frontend invests heavily in preventing RPC-level IP correlation:
- `usePoolState.ts:105-211, 413-496` uniformly bulk-syncs unfiltered `Deposit` and `Withdrawal` logs across all 4 denomination pools (`Audit PRIV-WEB-01` & `PRIV-WEB-04`), never issuing `nullifierHashes(h)` RPC queries.
- `DepositTab.tsx:699` and `WithdrawTab.tsx:1188` hide Etherscan links by default to avoid IP/cookie correlation (`Audit PRIV-WEB-06`).
- `withdrawalPayload.ts:112-131` submits to user-configured HTTPS/`.onion` relayers with `credentials: 'omit'` and `referrerPolicy: 'no-referrer'` (`Audit PRIV-WEB-02`).

However, immediately after `submitToRelayerHttp` succeeds and returns `res.txHash`, `WithdrawTab.tsx:422-425` executes:

```ts
if (res.txHash) {
  setTxStage('confirming');
  await wallet.publicClient.waitForTransactionReceipt({ hash: res.txHash });
```

`wallet.publicClient` points to the user's configured RPC endpoint — which defaults to a **centralized third-party public RPC** (`https://ethereum-rpc.publicnode.com` / `https://ethereum-sepolia-rpc.publicnode.com` in `web/src/config/deployments.ts:63, 84`).

#### Attack Scenario
1. Alice deposits `1 ETH` from browser IP `X` (her wallet or frontend queries PublicNode RPC, which logs `(IP X, depositTx -> commitment C)`).
2. Later, Alice withdraws to a fresh EOA using **Relayer HTTP mode** (even over a privacy-preserving or Tor `.onion` relayer) specifically to avoid exposing her withdrawal to the RPC provider.
3. The relayer broadcasts the withdrawal and returns `txHash` to Alice's browser.
4. `WithdrawTab.tsx:424` **immediately sends `eth_getTransactionReceipt(txHash)` directly from IP `X` to PublicNode RPC**.
5. The RPC provider (or a passive network adversary observing RPC traffic) directly links `(IP X) <-> (txHash -> nullifierHash, recipient)`, **defeating relayer IP-unlinkability and deanonymizing the depositor-to-recipient link**.

#### Concrete Fix
- Remove `await wallet.publicClient.waitForTransactionReceipt({ hash: res.txHash })` from `handleRelayerSubmit` in `web/src/components/WithdrawTab.tsx:424`.
- Instead, poll `allPoolsState.refreshAll()` (uniform unfiltered `eth_getLogs` across all 4 pools) on a jittered interval (e.g., 8–15s) until `activeProof.nullifierHash` appears in the locally synced `spentNullifiers` set, or let the relayer expose an optional confirmation status check over the same Tor/relayer transport.

---

### R2-03 — [MEDIUM] Degree-Tightened DEEP-ALI (`X * D(X)`) Permits an Unconstrained `1/X` Simple Pole (Falsifies `deg <= N - 1` Invariant)

**Locations:**
- `contracts/src/verifier/StarkVerifier.sol:471-472`
- `prover-zk/src/prover.rs:427-428, 476, 782`

#### Root Cause & Algebraic Analysis
Audit `C-10` multiplied the DEEP rational combination $D(X)$ by $X$:

$$D'(X) = X \cdot \left( \frac{\sum_{j=0}^{26} \gamma^{2j}(T_j(X) - T_j(z)) + \sum_{k=0}^{5} \gamma^{54+k}(Q_k(X) - Q_k(z))}{X - z} + \frac{\sum_{j=0}^{26} \gamma^{2j+1}(T_j(X) - T_j(gz))}{X - gz} \right)$$

Both `StarkVerifier.sol:471` and `prover.rs:428` claim this closes the off-by-1 degree slack so that `deg(T_j), deg(Q_k), deg(M) <= N - 1` (`1023`) strictly.

**This claim is mathematically false.** Because FRI only verifies $\deg(D') \le N - 1 = 1023$ and **never enforces $D'(0) = 0$**, a malicious prover can commit to any **1025-dimensional Laurent polynomial** with a simple pole at $X = 0$:

$$P(X) = A(X) + \frac{c}{X}, \qquad \deg(A) \le 1023,\; c \neq 0$$

Since $0 \notin D_0$, $P(x)$ is a well-defined canonical field element at every point $x \in D_0$ (for trace columns, $c \in \mathbb{F}_p$; for quotient/mask columns, $c \in \mathbb{F}_{p^4}$), so the prover can commit to $P(X)$ in `traceRoot` / `quotientRoot` **before seeing $\alpha$ or $z$**. For any $z \neq 0$, setting the claimed OOD evaluation to $v = A(z) + c/z$ yields:

$$X \cdot \frac{P(X) - v}{X - z} = X \cdot \frac{A(X) - A(z)}{X - z} + X \cdot \frac{c\left(\frac{1}{X} - \frac{1}{z}\right)}{X - z} = X \cdot \frac{A(X) - A(z)}{X - z} - \frac{c}{z}$$

Because $-c/z$ is a constant (degree $0$), the right-hand side is an **exact polynomial of degree $\le 1023$** that passes FRI with **zero error** (and identically at $gz$, contributing constant $-c/(gz)$).

#### Security Impact
- **No ETH theft / no AIR soundness break:** Because $0 \notin H$ (all elements of $H$ are 1024th roots of unity), every $T_j(X) = A_j(X) + c_j/X$ and $Q_k(X) = B_k(X) + d_k/X$ is regular (pole-free) on $H$. Clearing the denominator $X^4$ from the OOD identity shows that $C(T(X), T(gX), X, \alpha) = (X^{1024} - 1) Q(X)$ holds as a rational identity, so evaluating at every $x \in H$ still forces $C(T(x), T(gx), x, \alpha) = 0$ and guarantees a valid $\mathbb{F}_p$ witness table on $H$.
- **Real impacts:**
  1. Violates the documented degree-bound invariant (`T_j, Q_k, M` lie in the 1025-dim Laurent space $X^{-1}\mathbb{F}[X]_{\le 1024}$, not $\mathbb{F}[X]_{\le 1023}$).
  2. Permits non-canonical/malleable prover representations (e.g., adding $c/X$ to $M(X)$ or trace/quotient columns).
  3. Slightly increases the denominator-cleared OOD Schwartz-Zippel polynomial degree by $+4$ (from $X^4$ poles in `active * (tc + rc)^3`).

#### Concrete Fix
Replace `X * D(X)` with standard Plonky3 / Winterfell **randomized degree adjustment**: sample a fresh extension-field challenge $\lambda_{\text{deg}} \in \mathbb{F}_{p^4}$ (or use the next power of $\gamma$) and define:

$$D'(X) = (1 + \lambda_{\text{deg}} \cdot X) \cdot D(X)$$

- If any $P(X)$ has degree $1024$, then $\deg(D) = 1023 \implies \deg(\lambda_{\text{deg}} X \cdot D(X)) = 1024$ (rejected by FRI).
- If any $P(X)$ has a $c/X$ pole, then the $1 \cdot D(X)$ term preserves the $-c/(zX)$ pole (not a polynomial $\implies$ rejected by FRI).
- Cost in `StarkVerifier._computeDeepFromCalldata`: 1 `mulBase` + 1 `add` + 1 `mul` per query evaluation (~100 gas/query).

---

### R2-04 — [MEDIUM] Incomplete Fiat-Shamir Transcript Binding (Omitted Verifier Config Parameters; Unobserved Statement in `WhirVerifier`)

**Locations:**
- `contracts/src/verifier/StarkVerifier.sol:88-97, 148-150, 237-251`
- `prover-zk/src/prover.rs:157-165, 284-286, 668-670`
- `contracts/src/verifier/FriWhirCore.sol:175-217`
- `contracts/src/verifier/WhirVerifier.sol:120-176`

#### Root Cause
1. **Complete Byte-by-Byte Transcript Trace (`StarkVerifier.sol` vs. `prover-zk/src/prover.rs`):**
   Both implementations absorb the exact same byte sequence:
   1. `DOMAIN_SEPARATOR` = `"STARK-ETH-POOL-V0.1-KOALABEAR-KECCAK"` (36 B)
   2. `root` (32 B), `nullifierHash` (32 B), `recipient` (20 B), `relayer` (20 B), `fee` (32 B BE), `chainId` (32 B BE), `poolAddress` (20 B)
   3. `traceRoot` (32 B) $\to$ squeeze `alpha` (EF4)
   4. `quotientRoot` (32 B) $\to$ squeeze `z` (EF4; checked $\notin \{0\} \cup H \cup D_0 \cup g^{-1}D_0$)
   5. `traceOodCurr[0..26]` (432 B LE), `traceOodNext[0..26]` (432 B LE), `qOod[0..5]` (96 B LE) $\to$ squeeze `gamma` (EF4), `betas[0]` (EF4)
   6. For `r = 1 .. R-1`: `friRoots[r-1]` (32 B) $\to$ squeeze `betas[r]` (EF4)
   7. `finalPoly[0..FINAL_POLY_LEN-1]` ($8 \times 16 = 128$ B LE)
   8. `powWitness` (4 B LE) $\to$ flush, check lowest `FRI_POW_BITS` bits of `digest[28..32] == 0`
   9. Squeeze `FRI_NUM_QUERIES` coset indices (`sampleBits(LOG_LDE_LEN - 1)`).

   **What is missing:** NONE of the verifier configuration immutables (`LOG_TRACE_LEN`, `LOG_BLOWUP`, `FRI_NUM_ROUNDS`, `FRI_NUM_QUERIES`, `FRI_POW_BITS`, `EFFECTIVE_DIGEST_BYTES`, `DOMAIN_SHIFT`, `MERKLE_TREE_LEVELS`) are absorbed into the initial transcript.
   - While each `StarkPool` binds a single immutable `VERIFIER` via `poolAddress`, any direct caller of `StarkVerifier.verifyProof`, multi-verifier deployment, or fork reusing `(chainId, poolAddress)` with a differing `FRI_NUM_QUERIES` (e.g., `q=20` vs `q=34`) produces **byte-for-byte identical transcripts through `powWitness` and the first 20 queries** (allowing cross-profile proof prefix truncation/replay).
   - Likewise, `FriWhirCore.verifyFri` (`FriWhirCore.sol:175-217`) never absorbs `FriConfig` into `transcript`.

2. **Weak Fiat-Shamir in Standalone `WhirVerifier.sol:120-176`:**
   - Although `WhirVerifier.sol` is **not** invoked by `StarkVerifier.sol` or `StarkPool.sol`, `WhirVerifier.verify` validates `statement.points` and `statement.evaluations` (lines 128-136) and then samples `gamma0` (line 155) **without ever observing `statement.points` or `statement.evaluations` into `transcript`**. Any future contract calling `WhirVerifier.verify` without manually pre-absorbing the statement would be vulnerable to adaptive Frozen-Heart statement forging.

3. **Weak Constructor Soundness Floor (`StarkVerifier.sol:92`):**
   - `StarkVerifier` rejects `(friNumQueries * logBlowup + friPowBits) < 80`, which checks the **conjectured** rate-$\rho$ query+PoW bound rather than the **proven Johnson** ($\sqrt{\rho}$) bound. This permits deploying a verifier with e.g. `logBlowup=4, friNumQueries=15, friPowBits=20` (80b conjectured, only **50b proven Johnson**).

*Note on PoW grinding:* PoW grinding (`checkWitness`) **is** properly bound to all prior commitments (`traceRoot`, `quotientRoot`, OOD evals, all `friRoots[0..R-2]`, and all `finalPoly` coefficients) via Keccak hash chaining; an attacker cannot grind any earlier commitment without redoing the $2^{20}$ PoW work.

#### Concrete Fix
1. Absorb all 8 verifier parameters (`LOG_TRACE_LEN`, `LOG_BLOWUP`, `FRI_NUM_ROUNDS`, `FRI_NUM_QUERIES`, `FRI_POW_BITS`, `EFFECTIVE_DIGEST_BYTES`, `DOMAIN_SHIFT`, `MERKLE_TREE_LEVELS`) into the transcript immediately after `DOMAIN_SEPARATOR` in both `StarkVerifier.sol` and `prover-zk/src/prover.rs` (bumping `DOMAIN_SEPARATOR` to `V0.2`).
2. In `WhirVerifier.sol`, observe `statement.points` and `statement.evaluations` into `transcript` before sampling `gamma0`.
3. In `StarkVerifier.sol:92`, require `(friNumQueries * logBlowup + 2 * friPowBits) >= 160` (i.e., $\ge 80$ bits proven Johnson query+PoW security).

---

### R2-05 — [MEDIUM] Nonce-Queue Desync on `resetNonce()`, Stale `gasPrices` Head-of-Line Jamming, and Duplicate Broadcast After 120s TTL

**Locations:**
- `relayer/src/server.ts:314, 462-492, 506`
- `relayer/src/queue.ts:24-37, 61-76`

#### Root Cause & Attack/Failure Scenarios
1. **Stale `gasPrices` Causing Permanent Head-of-Line Nonce Jamming (`server.ts:314, 475-480`):**
   - `gasPrices` is fetched once at line 314 — *before* `isNullifierSpent`, *before* `simulateWithdraw` (7.87M gas `eth_call`), *before* `estimateWithdrawGas` (multi-iteration binary search), and *before* waiting in `nonceQueue.runExclusive`.
   - Under L1 gas volatility, `baseFee` can rise +12.5%/block during that multi-second window, causing `broadcastWithdraw` to submit an underpriced tx (`maxFeePerGas < baseFee`) at nonce $N$. Because the relayer has **no receipt tracker and no Replace-By-Fee (RBF) gas bumper**, a single stuck tx at nonce $N$ permanently stalls nonces $N+1, N+2, \dots$.
2. **Nonce Collision via Blind `resetNonce()` (`server.ts:483-485`, `queue.ts:35-37`):**
   - If Tx $k$ broadcasts (`localNextNonce = k + 1`) and Tx $k+1$ hits a transient RPC timeout/error (even if the tx reached a backend node), `catch` calls `nonceQueue.resetNonce()`, setting `localNextNonce = null`.
   - On the next request, if a load-balanced RPC backend returns a lagging `pending` nonce ($k$ or $k+1$), `resolveNextNonce` reissues an already-used nonce, causing `replacement transaction underpriced` / `nonce too low` failures.
3. **120-Second `EphemeralNullifierGuard` Expiry Causes Duplicate On-Chain Broadcasts (`queue.ts:66`, `server.ts:506`):**
   - Concurrent identical-nullifier requests **are** properly serialized/blocked by `nullifierGuard.tryAcquire` (before `simulateWithdraw`).
   - However, if a broadcast withdrawal stays pending in the mempool for $> 120$ seconds, `nullifierGuard` expires while `isNullifierSpent` still returns `false`. A client retry (or attacker) passes every check and broadcasts a second tx at nonce $k+1$ for the same nullifier, which reverts on-chain with `NullifierAlreadySpent` after burning ~1.93M calldata gas.
4. **Full Guard Wipe on Overflow (`queue.ts:61-63`):**
   - `if (this.entries.size >= MAX_GUARD_ENTRIES) this.entries.clear();` evicts *all* active in-flight nullifier locks simultaneously instead of evicting only the oldest entry.

#### Concrete Fix
1. Re-fetch `gasPrices` **inside** `nonceQueue.runExclusive` immediately before `broadcastWithdraw` and re-check `relayReq.feeWei` against the fresh quote before signing.
2. Maintain an in-memory pending-tx map (`nonce -> { txHash, nullifierKey, maxFeePerGas, submittedAt }`), keep the nullifier locked until receipt confirmation (or cancellation), and run a background RBF bumper (or 0-value self-cancel) if any nonce remains unmined beyond 3–5 blocks.
3. Never call `resetNonce()` blindly on RPC timeout; query `getTransaction` / `getTransactionCount('pending')` and reconcile against the tracked pending map.
4. Replace `this.entries.clear()` in `EphemeralNullifierGuard` with oldest-entry FIFO eviction (`Map` preserves insertion order).

---

### R2-06 — [MEDIUM] Relayer DoS: Unrate-Limited `/status` RPC Flood, Shared Reverse-Proxy Rate-Limit Bucket, and Pre-Simulation `eth_call` Spam

**Locations:**
- `relayer/src/server.ts:185-251, 253-270, 350-399, 538-544`
- `relayer/src/rateLimit.ts:72-112`

#### Root Cause & Attack Scenarios
1. **Unrate-Limited `GET /status` RPC Exhaustion:** `server.ts:538-544` does not invoke `rateLimiter`, and every `GET /status` fires two uncached live RPC calls (`estimateFeesPerGas` + `getBalance`). Flooding `GET /status` trivially exhausts upstream RPC provider quotas and forces `503` failures across `/status` and `/relay`.
2. **Reverse-Proxy / Tor Single-Bucket Starvation:** `server.ts:256` keys per-client buckets on `req.socket.remoteAddress`. Behind nginx, Caddy, Cloudflare, Docker, or a Tor hidden service, every user shares `127.0.0.1` (or proxy IP), allowing one attacker sending 10 tiny malformed requests/minute to exhaust `rateLimitPerClientMax = 10` (`config.ts:206`) and DoS 100% of legitimate users. Disabling per-client limiting (`RATE_LIMIT_PER_CLIENT_MAX=0`) shifts the same trivial DoS to `rateLimitGlobalMax = 60/min`.
3. **Expensive `eth_call` Compute Amplification:** Before `simulateWithdraw` sends a 121 KB calldata payload to the upstream RPC node to run `StarkVerifier.verifyProof`, `server.ts` does **not** check `isKnownRoot(root)` and does **not** run local sub-millisecond STARK proof verification. An attacker can send 120,756-byte random proofs with `fee = denomination` and random `nullifierHash` to force full upstream `eth_call` execution on every allowed request.

#### Concrete Fix
1. Cache `/status` RPC reads (`gasPrices`, `balanceWei`) in memory for 6–12 seconds and apply a dedicated rate limit to `/status`.
2. Check `isKnownRoot(root)` (or maintain a synced local 30-root ring buffer) AND run local Rust/WASM `verify_proof_bytes` (< 2 ms) inside the relayer before sending any `eth_call` to the upstream RPC.
3. Separate cheap pre-validation rate limits from post-proof-verification relay limits, or require a lightweight stateless Hashcash/PoW header on `POST /relay` for Tor deployments where IP bucketing is disabled.

---

### R2-07 — [MEDIUM] Cross-Layer Profile Parity Drift: `WithdrawTab` Auto-Align Still Matches Legacy `4/8/40/20` and Ignores `friNumRounds`

**Locations:**
- `web/src/components/WithdrawTab.tsx:166-174`
- `web/src/components/WithdrawTab.tsx:555-566`

#### Root Cause
While `Deploy.s.sol`, `prover-zk`, `prover-wasm`, `relayer`, and `web/src/config/denominations.ts` all migrated to the hardened `5/7/34/20` (`120,756 B`) profile, `WithdrawTab.tsx:169` still inspects for the legacy `4/8/40/20` profile:

```ts
if (v.logBlowup === 4 && v.friNumQueries === 40 && v.friPowBits === 20) {
  setProfileId('alpha_default');
} else if (v.logBlowup === 3 && v.friNumQueries === 50 && v.friPowBits === 20) {
  setProfileId('alpha_rate8');
}
```

Additionally, `verifierMismatchWarning` (`WithdrawTab.tsx:558-561`) omits `v.friNumRounds !== selectedProfile.friRounds`.

#### Impact
- If a user switches to `alpha_rate8` and later loads a `5/7/34/20` pool, auto-align fails to switch back to `alpha_default`.
- If connected to a legacy `4/8/40/20` verifier, auto-align selects `alpha_default` — causing the WASM prover to generate `5/7/34/20` proofs that deterministically fail on-chain.
- A verifier differing only in `FRI_NUM_ROUNDS` displays no mismatch warning.

#### Concrete Fix
Update `WithdrawTab.tsx:169-173` to match `v.logBlowup === 5 && v.friNumRounds === 7 && v.friNumQueries === 34 && v.friPowBits === 20` for `alpha_default` and `v.logBlowup === 3 && v.friNumRounds === 8 && v.friNumQueries === 50 && v.friPowBits === 20` for `alpha_rate8`, and add `v.friNumRounds !== selectedProfile.friRounds` to `verifierMismatchWarning`.

---

### R2-08 — [LOW] Economic Unrelayability of `0.01 ETH` / `0.1 ETH` Pools on L1 Above ~1.1 / ~11 gwei (`minFeeWei > DENOMINATION`)

**Locations:**
- `relayer/src/fees.ts:37-53`
- `relayer/src/server.ts:192-215`
- `relayer/src/validation.ts:183-185`
- `contracts/src/pool/StarkPool.sol:123`

#### Analysis
A `5/7/34/20` withdrawal consumes ~7.87M gas (`baselineGasForProofBytes = 8_200_000n`). With `gasPriceMultiplierBps = 11000` and `relayerFeeBps = 50`:
- At `maxFeePerGas > 1.103 gwei`, `minFeeWei > 0.01 ETH` (`10^16 wei`).
- At `maxFeePerGas > 11.03 gwei`, `minFeeWei > 0.1 ETH` (`10^17 wei`).

Because `StarkPool.sol:123` and `relayer/src/validation.ts:183` reject `fee > DENOMINATION`, `GET /status` advertises an unpayable `minFeeWei > denominationWei`, and users in those pools cannot use any rational relayer whenever L1 gas exceeds these thresholds (forcing self-relay, which harms anonymity).

#### Concrete Fix
- Add a boolean `relayable: quote.minFeeWei <= pool.denominationWei` field to each pool entry in `GET /status`.
- Warn users in `DepositTab.tsx` when current L1 gas exceeds the economical relay ceiling for a denomination, and restrict mainnet deployments to `>= 1 ETH` denominations until verification gas is reduced.

---

### R2-09 — [LOW] Duplicate-Commitment Front-Running UX Hazard & Un-Domain-Separated Cross-Pool Commitment Reuse

**Locations:**
- `contracts/src/pool/StarkPool.sol:97-102`
- `web/src/components/DepositTab.tsx:254-301, 619-641`
- `prover-zk/src/poseidon2.rs:221-239`

#### Analysis
1. **Duplicate-Commitment Rejection & Mempool Front-Running:** `StarkPool.deposit` correctly enforces `if (commitments[commitment]) revert CommitmentAlreadySubmitted(commitment);` (matching Tornado Cash and preventing accidental duplicate deposits from locking ETH on a single nullifier). If an attacker observes Alice's `deposit(C)` in the mempool and front-runs with `deposit(C)` + `DENOMINATION` ETH, Alice's tx reverts (refunding her ETH minus gas) while **the attacker's ETH is locked under Alice's `(secret, nullifier)`** (a net gift to Alice). However:
   - `DepositTab.tsx:297-301` surfaces a generic error without warning Alice that `C` is now live on-chain (funded by another address — risking taint/sanctions contamination if spent, or silent loss of the note if Alice clicks "New").
   - `DepositTab.tsx:621-626` leaves the Deposit button enabled when `txStage === 'confirmed'`, relying solely on on-chain `CommitmentAlreadySubmitted` to prevent accidental double-submission.
2. **Cross-Pool / Cross-Chain Commitment Reuse:** While `nullifierHash` is domain-separated by `(chainId, poolAddress)`, `commitment = commit_note(secret, nullifier)` is not. Reusing the same `(secret, nullifier)` across two pools or chains publishes identical `commitment` hashes on-chain, linking both deposits.

#### Concrete Fix
- Disable the Deposit button in `DepositTab.tsx` when `txStage === 'confirmed'` until "New" is clicked, and explicitly warn if `CommitmentAlreadySubmitted` is returned.
- In v0.2, consider domain-separating `IV_COMMIT` by `(chainId, poolAddress)` if cross-pool deposit unlinkability under accidental note reuse is desired.

---

### R2-10 — [INFO] Residual Hygiene, Constraint-Count Constant, Stale Comments, and Integer Width Notes

1. **Constraint Count Constant (`175` vs `185`):** `prover-zk/src/prover.rs:90, 125` and `web/src/crypto/poseidon2.ts:384` use `175.0` for the number of $\alpha$-folded constraints, whereas `Poseidon2Air.sol` folds **186** constraints (polynomial degree `185` in $\alpha$). Effect on conjectured security is $< 0.003$ bits (111.57 $\to$ 111.56 bits).
2. **Stale `4/8/40/20` Comments:** `contracts/src/verifier/StarkVerifier.sol:21-24`, `prover-zk/src/lib.rs:223, 242, 266, 292-295`, and `prover-zk/tests/deep_fuzz.rs:4, 668, 709, 1035` retain comments referring to `4/8/40/20` / `140,516 B` / `168` / `324` while testing `5/7/34/20` (`120,756 B`).
3. **`fee` (`uint256` vs `u128`) & `chainId` (`uint256` vs `u64` / JS `number`):** Verified **zero truncation or aliasing**. Solidity absorbs full 32-byte big-endian `uint256` for both `fee` and `chainId` (`StarkVerifier.sol:248-249`, `Poseidon2Air.sol:115`), while Rust zero-extends `u128`/`u64` to 32-byte big-endian (`prover-zk/src/transcript.rs:46-56`, `poseidon2.rs:286-288`). Values exceeding `u64`/`u128` cannot be proven in Rust/WASM and can never alias smaller values on-chain.
4. **CLI `note` Zero-Commitment Check:** `prover-zk/src/main.rs:202-204` does not loop-reject `commitment == 0 || commitment == zero_leaf()`, unlike `prover-wasm/src/lib.rs:601` and `web/src/crypto/note.ts:107` (negligible probability $\approx 2^{-247}$).
5. **BCIKS20 Proven Commit Ceiling on `5/7/34/20`:** Doubling the LDE domain to $|D_0| = 2^{15}$ (`log_blowup = 5`) raises proven Johnson query+PoW security to **105.00 bits** ($34 \times 2.5 + 20$) while reducing the strict BCIKS20 quadratic-in-$|D_0|$ proven commit bound over $\mathbb{F}_{p^4}$ to **69.47 bits** (documented accurately in `prover.rs:41` and `Deploy.s.sol:50`; conjectured capacity bound remains **111.56 bits**).

---

## Verification Matrix (Areas Audited & Confirmed Sound)

| Checklist Area | Audited Files | Verdict | Evidence |
| :--- | :--- | :--- | :--- |
| **1. Transcript Byte-Order & PoW Binding** | `KeccakTranscript.sol`, `StarkVerifier.sol`, `prover-zk/src/{transcript,prover}.rs` | **PARTIAL** (see **R2-04**) | Exact byte-for-byte parity on all 7 public inputs, commitments, OOD evals, FRI roots, `finalPoly`, and PoW (`checkWitness` bound to all prior layers). Zero `fee`/`chainId` aliasing. Missing config parameter binding (**R2-04**). |
| **2. 27-Column AIR Soundness & Wrap-Around** | `Poseidon2Air.sol`, `prover-zk/src/air.rs` | **PASS** (see **R2-03** for DEEP pole) | All 186 constraints, `active` (`0..735`), `is_merkle` (`96..735`), `path_bit` booleanity & left/right swap, 2-perm `IV_COMMIT` sponge capacity carry (`rows 61..64`), Davies-Meyer feed-forward `P(x)+L+R`, root check (`row 734`), row `735 -> 736` and wrap-around `1023 -> 0` transitions, and max quotient degree `4060 < 4096 = 4N` verified tight. All precomputed `G_TRACE` powers & inverses verified mathematically. |
| **3. 3-Layer ZK Blinding (`5/7/34/20`)** | `prover-zk/src/{air,prover,lib}.rs` | **PASS** | `cargo test --lib` confirms `test_zk_3layer_surjectivity_exact_fp_rank` passes (`5/5` tests pass). Layer 1: $4(34)+8 = 144 < 288$ full $\mathbb{F}_p$-rank (144 spare DoF; $gz \neq z^{p^k}$ since $\text{ord}(g) = 1024$). Layer 2: $(2\cdot 34 + 1)\cdot 4 = 276 < 512$ full $\mathbb{F}_p$-rank. Layer 3: $M(X)$ masks all $235$ FRI functionals ($D'(0) = 0$ is witness-independent; 1,023 DoF). **0 bits witness leakage.** |
| **3b. Unbiased Field Sampling (`t/26329` Check)** | `prover-zk/src/{main,air,prover}.rs`, `prover-wasm/src/lib.rs`, `web/src/crypto/{note,poseidon2}.ts` | **PASS** | Pure prime field $\mathbb{F}_p$ (no elliptic curve / subgroup cofactor). Zero modulo bias across all three layers: `prover-zk` uses `rand 0.9` Lemire rejection sampling (`random_range(0..MODULUS)`), `prover-wasm` (`csprng_field8`) and `web` (`randomCanonicalField8`) mask `& 0x7fffffff` and reject `>= 0x7f000001`. |
| **4. Relayer Protocol, Schema & `131,072 B` Cap** | `relayer/src/*`, `web/src/crypto/withdrawalPayload.ts` | **FAIL** (see **R2-01, R2-05, R2-06, R2-08**) | JSON schema and `131,072 B` P2P cap (`120,756 B` proof $\to$ `120,996 B` calldata $\to$ `121,156 B` est. RLP) match across web and relayer. Concurrent same-nullifier race blocked by `tryAcquire`. Vulnerable to contract-recipient ETH drain (**R2-01**), nonce desync / stale gas (**R2-05**), and DoS (**R2-06**). |
| **5. Cross-Layer Poseidon2 & Profile Parity** | `Poseidon2KoalaBear16.sol`, `Poseidon2Air.sol`, `IncrementalMerkleTree.sol`, `prover-zk`, `prover-wasm`, `web/src/crypto/poseidon2.ts` | **PARTIAL** (see **R2-07**) | 100% bit-for-bit parity verified for `RC_INIT`, `RC_FINAL`, `RC_INT`, `INTERNAL_DIAG`, `IV_COMMIT`, `ZERO_LEAF`, `domainTag`, and Davies-Meyer `compress` across Solidity, Rust, WASM, and TypeScript. Frontend auto-align still checks legacy `4/8/40/20` (**R2-07**). |
