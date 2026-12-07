# ZeroCurve v0.1 (`5/7/34/20`) — Round 3 Deep Adversarial Security Audit, Full Test Run & Tornado Cash Privacy-Parity Verification

- **Target System:** ZeroCurve v0.1 Curve-Free Post-Quantum Ethereum L1 Privacy Pool (`5/7/34/20` Alpha L1-P2P Profile, `120,756 B` proof / `120,996 B` calldata)
- **Audit Scope:** Full-stack adversarial review across `contracts/`, `prover-zk/`, `prover-wasm/`, `relayer/`, `web/`, and read-only privacy verification of `site/dist/` and `docs-site/dist/`
- **Date (UTC):** `2026-12-07`
- **Baseline Reference:** Original Tornado Cash Classic (`Tornado.sol`, `ETHInstance.sol`, `MerkleTreeWithHistory.sol`, Groth16/BN254 + BabyJubjub Pedersen commitments)

---

## 1. Executive Verdict

**Protocol & Smart-Contract Security Verdict: PASS (No Exploitable Critical/High Vulnerabilities on Live `5/7/34/20` Sepolia Deployment).**

An independent Round 3 adversarial audit, full multi-layer test execution (**165 total tests passing, 0 failures** across Rust, WASM, Solidity, Relayer, and Playwright Chromium), and 8 new Foundry adversarial regression tests (`contracts/test/Round3Adversarial.t.sol`) confirm:

1. **Zero Proof-Forgery or Pool-Drain Vectors on Live `5/7/34/20`:** Neither `R2-03` (DEEP-ALI `X * D(X)` simple pole at $X = 0$) nor `R2-04` (omitted verifier config parameters in transcript; unreachable `WhirVerifier.sol` library) can be exploited to forge a withdrawal proof, steal ETH, or bypass nullifiers on the deployed Sepolia `StarkVerifier` / `StarkPool` suite. Both are confirmed **non-exploitable on live `5/7/34/20`** and classified as clean **v0.2 defense-in-depth** items (with `WhirVerifier.sol` gated before any future v2 WHIR activation). Live contract bytecode (`StarkVerifier.sol`, `StarkPool.sol`) remains unmodified.
2. **100 ETH Pool, Ring Buffer, Forced ETH, Calldata Malleability, Reentrancy & P2P/Gas Caps Verified:** Real `5/7/34/20` Rust proofs verify end-to-end on a `100 ETH` `StarkPool` (`fee = 0.5 ETH` and `fee = 99.99 ETH`), with signed EIP-1559 RLP size strictly **`121,156 B <= 131,072 B`** (`9,916 B` headroom under Ethereum DevP2P 128 KiB cap) and total Prague L1 gas **`7,921,232` gas** (`8.86M` gas headroom under EIP-7825's `16,777,216` per-tx cap and `+3.08M` gas margin above EIP-7623's `4,842,960` calldata floor).
3. **Round 3 Hardening Patches Applied & Verified (`R3-01`, `R3-02`, `R3-03`, `R3-07`):**
   - Closed an ambiguous broadcast-timeout duplicate-relay edge case in `relayer/src/server.ts` (`R3-01`) and added 3 adversarial relayer tests (`100 ETH` economics up to 1,000 gwei, 8-way concurrent same-nullifier flood, ambiguous broadcast timeout).
   - Eliminated sub-wei block-baseFee timestamp fingerprinting in `web/` relayer `"Fetch Quote"` by quantizing suggested fees upward onto a coarse discrete ETH grid (`R3-02`), verified live in Playwright (`+0.973 ETH` vs. prior `+0.974739847985686 ETH`).
   - Hardened wallet-less relayer confirmation in `web/` to cross-check `Withdrawal.to == validRecipient` and display the on-chain event's verified `transactionHash` from bulk logs with zero extra RPC calls (`R3-03`), plus added a `> 10%` high-fee warning (`R3-07`).
4. **Tornado Cash Classic Privacy-Parity Verdict: MEETS OR EXCEEDS TORNADO CASH CLASSIC ACROSS ALL PROTOCOL & CLIENT DIMENSIONS** (with one minor static-site CSP header gap on `site/dist/index.html` [`R3-05`] and two pre-mainnet operational upgrades [`R3-04` local relayer proof pre-check, `R3-06` `ROOT_HISTORY_SIZE = 100` & `100 ETH` UI selector]).

---

## 2. Full Multi-Layer Test Execution Ledger

Every test suite across all 5 repository layers was executed cleanly before and after Round 3 additions/fixes:

| Layer | Command | Suites | Passed | Failed | Ignored / Skipped | Wall Time | Key Verification Highlights |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`prover-zk`** | `cargo test --release` | 3 | **15** | 0 | 1 (`anvil_multi_leaf_bridge`) | `54.76s` | Unit (`5/5` in `0.38s`, exact 3-layer ZK $\mathbb{F}_p$-rank surjectivity & `<128 KiB` RLP), Adversarial (`5/5` in `15.99s`), Deep Fuzz (`5/5` in `38.05s`) |
| **`prover-wasm`** | `cargo test` (debug) | 1 | **5** | 0 | 0 | `3m 16.70s` | Note roundtrip, non-canonical limb rejection, nullifier parity, Merkle parity, full `5/7/34/20` + `3/8/50/20` parity (`148.97s` debug run + `47.42s` compile) |
| **`contracts` (Baseline)** | `forge test -vv` | 12 | **85** | 0 | 0 | `2m 41.57s` | All field, AIR, FRI/WHIR, pool, E2E real-proof, security stress, and 500-run / 12,500-call stateful invariant fuzzing (`160.97s` Forge wall) |
| **`contracts` (Round 3 New)** | `forge test --match-path test/Round3Adversarial.t.sol -vv` | 1 | **8** | 0 | 0 | `46.20s` (`1.11s` run) | 100 ETH full lifecycle + `99.99 ETH` fee, 105-deposit ring-buffer boundary, forced ETH, leaf `0`/`1`/`15` constant-gas check, calldata/ABI malleability, reentrancy, EIP-7825/DevP2P cap |
| **`contracts` (Combined)** | `forge test` (all 13 suites) | 13 | **93** | 0 | 0 | `4m 44.45s` (`113.49s` run) | **93/93 PASS** (`85` baseline + `8` new Round 3 adversarial tests; 500-run/12,500-call stateful invariant fuzzing) |
| **`relayer`** | `npm run typecheck && npm run build && npm test` | 6 | **29** | 0 | 0 | `1m 03.96s` (`33.98s` tests) | Baseline `26/26` + **3 new Round 3 tests** (`100 ETH` pool economics to 1,000 gwei, 8x concurrent duplicate-nullifier flood, `R3-01` ambiguous broadcast timeout lock) |
| **`web`** | `npm run typecheck && npm run build && node tests/e2e-ui-audit.mjs` | 4 | **23** | 0 | 0 | `1m 35.95s` (`13.36s` Vite build) | `tsc --noEmit` PASS + **23/23 Playwright Chromium E2E** across Desktop `1440x900` and Mobile `360x800` / `390x844`; `0` forbidden RPCs, `0` receipt RPCs in relayer mode, quantized fee (`+0.973 ETH`), `0` console/page errors |
| **TOTAL** | **All 5 Layers** | **27** | **165** | **0** | **1** | — | **100% pass rate across entire stack** |

---

## 3. Round 3 Adversarial Foundry Regression Suite (`contracts/test/Round3Adversarial.t.sol`)

Eight targeted adversarial tests backed by **5 newly generated real `5/7/34/20` Rust ZK-STARK proof vectors** (`test-vectors/round3_*.json`, every proof strictly `120,756 B`, `105.0b` Johnson / `111b` conjectured) were added and verified:

### 3.1 100 ETH Pool Full Lifecycle & Fee Edge Cases
- Deployed real `StarkVerifier(10, 5, 7, 34, 20, 32, 3)` and `StarkPool(verifier, 100 ether, 20)` (`DENOMINATION() == 100 ether`).
- Verified `msg.value != 100 ether` (`0`, `1 ETH`, `10 ETH`, `100 ETH - 1 wei`, `100 ETH + 1 wei`) all revert with `InvalidDepositValue` and zero state mutation.
- Verified real `100 ETH` deposit + real `5/7/34/20` withdrawal (`fee = 0.5 ETH`): exact balances (`recipient += 99.5 ETH`, `relayer += 0.5 ETH`, `pool.balance == 0`), exact nullifier lock, and double-spend replay revert (`NullifierAlreadySpent`).
- Verified `fee > 100 ETH` (`100 ETH + 1 wei` and `type(uint256).max`) reverts with `FeeExceedsDenomination` prior to verifier execution.
- Verified `fee == 99.99 ETH` with a real `5/7/34/20` proof settles cleanly (`recipient += 0.01 ETH`, `relayer += 99.99 ETH`, `pool.balance == 0`).
- Confirmed `fee == 100 ETH` (`fee == DENOMINATION`) follows Tornado Cash Classic's `fee <= denomination` invariant (`recipientAmount == 0` skips `_safeTransferEth(recipient, 0)` and pays `100 ETH` to `relayer`).

### 3.2 Merkle Root Ring-Buffer Wraparound (`105` Deposits)
- Confirmed `StarkPool.ROOT_HISTORY_SIZE() == 30` (1:1 Tornado Cash Classic parity; see `R3-06` for v0.2 `100`-root recommendation).
- Inserted **105 sequential canonical deposits** (producing 106 roots `allRoots[0..105]` across 3.5 full ring-buffer wraparounds):
  - Verified ALL 76 evicted roots `allRoots[0..75]` (including `0..4` and exact eviction boundary `75`) return `isKnownRoot == false` and revert `withdraw` with `UnknownMerkleRoot`.
  - Verified ALL 30 most recent roots `allRoots[76..105]` return `isKnownRoot == true`, and withdrawals against BOTH oldest retained boundary `76` and newest root `105` succeed cleanly.
  - Verified the `106th` deposit immediately evicts `allRoots[76]` (and ONLY `allRoots[76]`) while retaining `77..106` — proving **zero off-by-one boundary error**.

### 3.3 Forced ETH / Balance Accounting Attack
- Pre-funded the deterministic `StarkPool` address with `7.77 ETH` **before deployment** (simulating pre-computed address funding / coinbase fee targeting), confirmed `direct.call{value: 1 ether}("")` reverts with `DirectEthNotAccepted`, deposited `100 ETH`, and force-sent an additional `13.37 ETH` via `selfdestruct` after deposit.
- Verified `nextIndex`, `roots`, and `getLastRoot()` remained completely uncorrupted, withdrawal paid strictly `99.5 ETH` + `0.5 ETH` (`DENOMINATION`), and the `21.14 ETH` forced ETH surplus remained strictly isolated and non-siphonable.

### 3.4 Constant-Gas & Constant-Calldata Leaf-Index Privacy Check (`leaf 0` vs `leaf 1` vs `leaf 15`)
Using a real 16-leaf depth-20 Merkle tree (`round3_16leaves.json`) and 3 real `5/7/34/20` proofs sharing the exact same 16-leaf root (`fee = 0`, `relayer = address(0)`), measured through an isolated clean-memory `Round3GasMeter` harness:

| Leaf Index (Binary Path) | Proof Size (B) | ABI Calldata (B) | Cold `withdraw()` Gas | Warm Seq. `withdraw()` Gas | Direct `verifyProof()` Gas | `StarkPool` Overhead (`Cold - Verify`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`leaf 0` (`0b0000`, all-left)** | `120,756` | `120,996` | `5,934,669` | `5,934,669` *(cold recip)* | `5,811,261` | **`123,408`** |
| **`leaf 1` (`0b0001`)** | `120,756` | `120,996` | `5,936,318` | `5,911,318` *(warm)* | `5,812,910` | **`123,408`** |
| **`leaf 15` (`0b1111`, all-right)** | `120,756` | `120,996` | `5,939,850` | `5,914,850` *(warm)* | `5,816,442` | **`123,408`** |
| **Max Spread** | **`0 B`** | **`0 B`** | **`5,181` (`0.087%` / 8 bps)** | **`3,532` (`0.060%` / 5 bps)** | **`5,181` (`0.089%`)** | **`0 gas` (exact)** |

- **Privacy Verdict:** `StarkPool` overhead is **bit-for-bit identical (`123,408` gas)** across `leaf 0`, `leaf 1`, and `leaf 15`. The `0.06–0.087%` jitter inside `verifyProof` is 100% attributable to the Hamming weight of uniformly random Keccak Fiat-Shamir `cosetIdx` values inside `KoalaBear.pow` and bears zero correlation to `leafIndex` or Merkle path bits.

### 3.5 Calldata Malleability, ABI Tricks & Front-Running
- Verified 1-bit flips on `recipient`, `relayer`, `fee`, `root`, and `nullifierHash` all revert with zero state mutation.
- Verified appending `1 B` or `32 B` to `proof` and truncating `proof` by `1 B` revert with `InvalidProofLength`.
- Verified raw ABI offset out-of-bounds corruption, overlapping ABI offset corruption (`offset = 0x20`), and corrupted dynamic proof length (`120,757`) all revert cleanly with zero state mutation.
- Verified appending outer trailing bytes after a valid ABI-encoded `withdraw(...)` call cannot modify any proof-bound parameter (`recipient`, `relayer`, `fee`) and still locks `nullifierHash` permanently (immediate replay of original calldata reverts).

### 3.6 Zero-Address, Reverting, Gas-Griefing & Reentrant Recipients
- Verified `recipient == address(0)` reverts `ZeroRecipient`; `relayer == address(0)` with `fee > 0` reverts `ZeroRelayerWithNonZeroFee`; `relayer == address(0)` with `fee == 0` succeeds cleanly.
- Verified reverting contract recipient and gas-griefing loop-then-revert contract recipient both revert with `RecipientTransferFailed` and preserve pool balance & unspent nullifier.
- Verified reentrant recipient attempting `withdraw()` and cross-function `deposit()` inside `receive()` hits exact `ReentrancyDetected` selector (`_reentrancyLock == 2`) in both caught and propagated modes.

### 3.7 EIP-7825 & L1 DevP2P 128 KiB Cap Verification (`100 ETH` Pool)
- **Proof bytes:** `120,756 B` (constant across `fee = 0.5 ETH` and `fee = 99.99 ETH`)
- **ABI calldata bytes:** `120,996 B` (`596` zero bytes, `120,400` non-zero bytes)
- **Conservative signed EIP-1559 RLP tx size:** **`121,156 B <= 131,072 B`** (**`9,916 B` headroom** below DevP2P cap)
- **EIP-2028 intrinsic gas:** `1,949,784` | **EIP-7623 Pectra floor:** `4,842,960`
- **`StarkPool.withdraw()` execution gas:** `5,971,448`
- **Total Prague L1 tx gas:** **`7,921,232` gas** (**`8,855,984` gas headroom** below EIP-7825 `16,777,216` cap; **`+3,078,272` gas** above EIP-7623 floor).

---

## 4. Deep Cryptographic Re-Verification (`R2-03` & `R2-04`)

### 4.1 Honest Cryptographic Verdict on `R2-03` (`X * D(X)` Simple Pole at $X = 0$)

- **Live Sepolia `5/7/34/20` Exploitability:** **NOT EXPLOITABLE (0 proof forgery, 0 ETH theft, 0 soundness break).**
- **Severity Reclassification:** **LOW / Defense-in-Depth (v0.2)** (code-vs-comment invariant mismatch only).
- **Formal Soundness Proof:**
  1. In `StarkVerifier.sol:471-472`, $D'(X) = X \cdot D(X)$ is tested by FRI for proximity to $\text{RS}[D_0, N]$ ($\deg \le 1023$) without checking $D'(0) = 0$. Therefore, the exact vector space accepted by DEEP-FRI is the 1025-dimensional Laurent space $V = X^{-1}\mathbb{F}[X]_{\le 1024} = \{A(X) + c/X : \deg(A) \le 1023\}$ rather than $\mathbb{F}[X]_{\le 1023}$. Higher poles ($c/X^k$, $k \ge 2$) and degrees $\ge 1024$ remain strictly rejected by FRI.
  2. Every trace leaf in `traceRoot` is enforced to consist of canonical base-field elements $\in \mathbb{F}_p$ on $D_0 \subset \mathbb{F}_p^\times$ (`_hashCalldataLimbsLeaf`, $|D_0| = 32,768 \gg 1025$), forcing any committed $T_j(X) = A_j(X) + c_j/X$ to have $A_j \in \mathbb{F}_p[X]$ and $c_j \in \mathbb{F}_p$.
  3. The maximum trace degree of any constraint in `Poseidon2Air.sol` is **4** (`active * isExt * (tc + rc)^3`). Clearing the $X^4$ denominator turns the OOD check into a genuine polynomial identity $X^4 \cdot C(T(X), T(gX), X, \alpha) \equiv X^4 (X^{1024} - 1) \sum_{k=0}^4 X^{896k} Q_k(X)$ of degree $\le 5635$ (vs. $|\mathbb{F}_{p^4}| \approx 2^{123.95}$, shifting OOD Schwartz-Zippel soundness by $< 0.002$ bits).
  4. **Crucially, $0 \notin H$** (every $x \in H$ satisfies $x^{1024} = 1 \implies x \neq 0$). Thus $T_j(x) \in \mathbb{F}_p$ and $Q_k(x) \in \mathbb{F}_{p^4}$ are finite and regular at every $x \in H$, while $(x^{1024} - 1) = 0$ vanishes identically on $H$. Evaluating the cleared rational identity at every $x \in H$ forces $C(T(x), T(gx), x, \alpha) = 0$ on all 1024 rows — extracting a **100% valid canonical $\mathbb{F}_p$ witness `(secret, nullifier, leafIndex, merkleSiblings)`** opening `(root, nullifierHash)`.
- **Conclusion:** Live Sepolia `StarkVerifier.sol` does **not** need redeployment. Replace `X * D(X)` with randomized degree adjustment `(1 + lambda_deg * X) * D(X)` in v0.2 to restore strict $\deg \le 1023$ canonicality.

### 4.2 Honest Cryptographic Verdict on `R2-04` (Verifier-Config Transcript Binding & `WhirVerifier.sol`)

- **Live Sepolia `5/7/34/20` Exploitability:** **NOT EXPLOITABLE.**
- **Detailed Breakdown:**
  1. **Omitted Verifier Config Immutables in `StarkVerifier.sol`:** Each immutable `StarkPool` binds a single immutable `VERIFIER` address and injects `(block.chainid, address(this))` into BOTH `nullifierHash` (`domainTag`) and the Fiat-Shamir transcript (`_absorbPublicInputs`). No two different verifier parameter sets can share a `(chainId, poolAddress)` pair on-chain. Moreover, a weaker verifier proof (e.g. `q = 20`) can never be promoted to a stronger verifier (`q = 34`) because the additional 14 unpredictable queries do not exist. **Status:** v0.2 Defense-in-Depth (absorb all 8 verifier config constants after `DOMAIN_SEPARATOR` in `V0.2`).
  2. **`WhirVerifier.sol:120-176` Unobserved `statement.points` / `statement.evaluations`:** Verified via repository-wide search that `WhirVerifier.sol` is **never imported or invoked** by `StarkVerifier.sol`, `StarkPool.sol`, or `Deploy.s.sol`. It is strictly an unused future-research library on live `5/7/34/20`. **Mandatory Gate:** Must observe `statement.points` and `statement.evaluations` before sampling `gamma0` prior to any v2 WHIR activation.
  3. **Constructor Soundness Floor (`StarkVerifier.sol:92`):** Checks conjectured `(friNumQueries * logBlowup + friPowBits) >= 80` instead of Johnson `(friNumQueries * logBlowup + 2 * friPowBits) >= 160`. Live `5/7/34/20` satisfies `34 * 5 + 2 * 20 = 210 >= 160` (`105.0b` proven Johnson). **Status:** v0.2 constructor guardrail upgrade.

### 4.3 Note Generation Entropy & `ethresear.ch/t/26329` Immunity Verification

| Layer | Implementation | CSPRNG Source | KoalaBear Sampling (`p = 0x7f000001`) | Modulo Bias | Entropy (`secret`, `nullifier`) | Degenerate Rejection |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| **`web/` (TS)** | `web/src/crypto/poseidon2.ts:394-412`, `note.ts:97-129` | `crypto.getRandomValues` (fresh `Uint32Array(16)` per limb, zero reuse) | `buf[j] & 0x7fffffff`, reject `>= p` (~0.78% reject rate) | **0 (exact uniform)** | `247.91b` + `247.91b` (`495.82b`) | Rejects `0` & `ZERO_LEAF` |
| **`prover-wasm/`** | `prover-wasm/src/lib.rs:217-231, 595-608` | `getrandom::fill` (`wasm_js` $\to$ `crypto.getRandomValues`) | `u32::from_be_bytes & 0x7fffffff`, reject `>= p` | **0 (exact uniform)** | `247.91b` + `247.91b` | Rejects `0` & `ZERO_LEAF` |
| **`prover-zk/` (CLI)** | `prover-zk/src/main.rs:184-190` | `rand 0.9` `OsRng` / `ThreadRng` | Lemire unbiased rejection `random_range(0..MODULUS)` | **0 (exact uniform)** | `247.91b` + `247.91b` | Info: CLI omits `~2^-247` loop check |

- **`ethresear.ch/t/26329` Immunity:** ZeroCurve eliminates elliptic-curve commitments, BabyJubjub/BN254/BLS12-381 subgroups, cofactors, invalid-curve points, twist attacks, trusted setups, and Shor discrete-log breaks by operating strictly in prime field $\mathbb{F}_p$ ($p = 2^{31} - 2^{24} + 1$) with Poseidon2-KoalaBear16 sponge commitments (`IV_COMMIT`) and Davies-Meyer feed-forward Merkle/nullifier hashes.

---

## 5. Round 3 Findings Register & Remediation Status

| ID | Severity | Component | Live `5/7/34/20` Exploitability | Root Cause | Remediation / Status |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **`R3-01`** | **MEDIUM** | `relayer/src/server.ts` | Operational / Economic (duplicate tx gas burn on RPC timeout) | When `broadcastWithdraw` threw after an RPC timeout where the upstream node actually accepted the tx into its mempool, `finally` unconditionally released `nullifierGuard`, allowing an immediate client retry to broadcast a duplicate withdrawal at `nonce + 1` (~1.93M calldata gas wasted on `NullifierAlreadySpent` revert). | **FIXED & TESTED:** `relayer/src/server.ts` now checks `postPending > nonce` (committing `nonce` and holding `in_flight`) and applies a bounded cooldown quarantine when post-error nonce state is ambiguous. Verified by new unit test in `relayer/test/unit.test.ts`. |
| **`R3-02`** | **MEDIUM** | `web/src/components/WithdrawTab.tsx` | Privacy Degradation (on-chain fee timestamp fingerprinting) | `"Fetch Quote"` set `fee = minFeeWei * 1.05`, producing a unique 15-decimal-digit wei fee (e.g., `0.025260152014314 ETH`) that uniquely fingerprints the exact 12s Ethereum block `maxFeePerGas` when the user fetched the quote and distinguishes UI quote users from standard-tier users. | **FIXED & TESTED:** Quantizes buffered quotes upward onto a coarse discrete ETH grid (`0.0005` / `0.001` / `0.005 ETH`, capped at denomination). Verified live in Playwright `T3.5` (`+0.973 ETH`). |
| **`R3-03`** | **LOW-MEDIUM** | `web/src/hooks/usePoolState.ts`, `WithdrawTab.tsx` | Integrity / UI Spoofing (malicious relayer) | Bulk-synced `Withdrawal` logs discarded `to` and `transactionHash`; `WithdrawTab` trusted relayer-returned `res.txHash` once `nullifierHash` appeared spent without checking `Withdrawal.to == validRecipient` or replacing `txHash` with the canonical on-chain event hash. | **FIXED & TESTED:** `usePoolState.ts` retains `withdrawalByNullifier` (`{ to, txHash }`) at zero extra RPC cost; `WithdrawTab.tsx` verifies recipient equality and renders the on-chain verified `txHash`. |
| **`R3-04`** | **MEDIUM** | `relayer/src/server.ts` | DoS / Upstream RPC Compute Amplification | Before calling upstream `eth_call` (`simulateWithdraw`), the relayer checks pool/root/nullifier/EOA/fee but does **not** run local Rust/WASM `verify_proof_bytes` (< 2 ms). An attacker can craft a 120,756 B fake proof with a valid public root, freshly satisfied OOD constraint (`qOod[0]` algebraically solved), 20-bit PoW (~10 ms), and trivial constant Merkle trees, forcing ~1–2M gas upstream `eth_call` work per rate-limited request. | **OPEN (Pre-Mainnet Relayer Hardening):** Embed `prover-wasm` (Node target) or native `verify_proof_bytes` in `relayer/` before `simulateWithdraw`, and cache the 30-root ring buffer locally to drop pre-sim RPC calls from 9 to 1. |
| **`R3-05`** | **LOW** | `site/dist/index.html` (`site/build.py`) | Defense-in-Depth (IPFS / static host) | While `docs-site/dist/` and `web/index.html` both ship strict `<meta http-equiv="Content-Security-Policy">` tags, `site/dist/index.html` (`zerocurve.org`) still omits a CSP meta tag (despite having zero `<script>` tags). | **OPEN (Deferred per scope):** Add `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none';">` in `site/build.py` on next site pass. |
| **`R3-06`** | **LOW** | `contracts/src/pool/IncrementalMerkleTree.sol`, `web/src/config/denominations.ts` | Mainnet UX / Griefing Resilience | `ROOT_HISTORY_SIZE = 30` matches Tornado Cash Classic 1:1, but with ~5s browser proving and `~7.9M` gas reverts, eviction griefing is costlier than Groth16 (`B-06`). Separately, `100 ETH` pools work natively in `StarkPool.sol`, `prover-zk`, `prover-wasm`, and `relayer/`, while `web/` currently exposes only the 4 Sepolia denominations (`0.01/0.1/1/10 ETH`). | **OPEN (Mainnet Roadmap):** Raise `ROOT_HISTORY_SIZE` to `100` in v0.2/v1.0 mainnet pools and add `100 ETH` to `web/src/config/denominations.ts` + `NOTE_REGEX` prior to mainnet unlock. |
| **`R3-07`** | **LOW / INFO** | `web/src/components/WithdrawTab.tsx`, `relayer/src/server.ts`, `prover-zk/src/main.rs` | UX Safety & Edge Hygiene | (a) No UI warning when relayer fee exceeds `10%` of denomination (`StarkPool` permits `fee <= DENOMINATION`); (b) `#zc-export-fee` lacked `autoComplete="off"`; (c) relayer balance check reads `latest` block without subtracting in-flight pending tx gas budgets; (d) CLI `note` omits `~2^-247` zero-commitment rejection loop. | **(a)–(b) FIXED** in `WithdrawTab.tsx`; **(c)–(d) Tracked** for v0.2 relayer/CLI polish. |
| **`R2-03`** | **LOW** *(reclassified)* | `StarkVerifier.sol`, `prover-zk/` | **Non-Exploitable** on live `5/7/34/20` | `X * D(X)` accepts 1025-dim Laurent space $A(X) + c/X$; $0 \notin H$ preserves full AIR witness extraction. | **v0.2 Defense-in-Depth:** Switch to `(1 + lambda_deg * X) * D(X)`. |
| **`R2-04`** | **LOW** *(live)* / **MED** *(v2)* | `StarkVerifier.sol`, `WhirVerifier.sol` | **Non-Exploitable** on live `5/7/34/20` | Verifier config immutables omitted from transcript (mitigated on-chain by immutable 1:1 `poolAddress -> VERIFIER` binding); `WhirVerifier.sol` omits statement observation (unreachable in live v0.1). | **v0.2 / Pre-v2 Gate:** Absorb all 8 config constants in `V0.2`; fix `WhirVerifier.sol` before any v2 WHIR activation. |

---

## 6. Relayer Economic & DoS Resilience Assessment (Including `100 ETH` Pool)

| Threat / Edge Case | `0.01 / 0.1 ETH` Pools | `1 ETH` Pool | `10 / 100 ETH` Pools | Relayer Defense Status |
| :--- | :--- | :--- | :--- | :--- |
| **Normal & Spiked EIP-1559 Fees (`10`–`1000` gwei)** | Unrelayable above `~1.0` / `~9.6` gwei (`relayable: false` surfaced cleanly) | Relayable up to `~95.9` gwei | `10 ETH` up to `~959` gwei; **`100 ETH` up to `~9,590` gwei** (`serviceFee = 0.5 ETH`, `relayable: true` at `1000` gwei tested!) | **PASS** — `freshGasPrices` re-checked inside `nonceQueue.runExclusive` right before signing (`R2-05`); rejects stale quotes with HTTP 400. |
| **Contract Recipient / EIP-7702 Revert Drain (`R2-01`)** | Blocked (`eth_getCode != 0x` -> HTTP 400, 0 gas) | Blocked (0 gas) | Blocked (0 gas) | **PASS** — Enforced by default (`ALLOW_CONTRACT_RECIPIENTS=false`) before `simulateWithdraw`; reverted nullifiers quarantined 1h. |
| **Near-Expiry 30-Root Eviction Drain** | Blocked (`MIN_ROOT_FRESHNESS_MARGIN=5`) | Blocked | Blocked | **PASS** — Oldest 5 of 30 slots rejected pre-simulation AND re-checked inside `nonceQueue`. |
| **Concurrent Same-Nullifier Race (8x Parallel)** | Strictly 1 broadcast, 7 HTTP 400 | Strictly 1 broadcast | Strictly 1 broadcast | **PASS** — Verified in Round 3 unit suite (`EphemeralNullifierGuard` + `NonceQueue` FIFO). |
| **Ambiguous Broadcast Timeout (`R3-01`)** | Nullifier locked if `postPending > nonce` or RPC fails | Locked | Locked | **PASS (FIXED in Round 3)** — Prevents duplicate tx at `nonce + 1`. |
| **Oversized Bodies & Slowloris** | HTTP 413 `> 768 KiB`; `requestTimeout=30s`, `headersTimeout=10s` | Protected | Protected | **PASS** — Streaming byte counter rejects pre-JSON-parse. |
| **Rate-Limit / `/status` Flood** | Dedicated `/status` limiter + 10s cache + request coalescing; FIFO bucket eviction | Protected | Protected | **PASS** — `TRUST_PROXY=false` default ignores spoofed `X-Forwarded-For`; set `RATE_LIMIT_PER_CLIENT_MAX=0` behind Tor `.onion`. |
| **Fake-Proof `eth_call` Compute Amplification (`R3-04`)** | Rate-limited (10/min/client, 60/min global) | Rate-limited | Rate-limited | **PARTIAL (Pre-Mainnet Gap)** — Add local native/WASM `verify_proof_bytes` (< 2 ms) before `simulateWithdraw` for public mainnet relayers. |

---

## 7. Strict Tornado Cash Classic Privacy-Parity Matrix

| Privacy Dimension | Tornado Cash Classic (Baseline) | ZeroCurve v0.1 (`5/7/34/20`, Post-Round 3) | Parity Verdict | Notes / Actionable Fix |
| :--- | :--- | :--- | :---: | :--- |
| **1. Post-Quantum & Classical Unlinkability (`ethresear.ch/t/26329`)** | Groth16 over BN254 (perfect ZK, **broken PQ soundness** via Shor + Dec 2026 BN254 advisory + trusted setup) & BabyJubjub PedersenHash (cofactor/subgroup surface) | Curve-free KoalaBear/Ext4 STARK with **3-layer perfect ZK** (`288` trace rows + `5` overlapping quotient chunks + full-degree FRI mask $M(X)$), **zero trusted setup**, **zero curves/subgroups/cofactors**, unbiased `[0, p)` CSPRNG (`495.8b` note entropy), cross-chain domain-separated nullifier hash | **EXCEEDS** | Immune to `ethresear.ch/t/26329` curve/cofactor attacks, BN254 soundness breaks, and cross-fork nullifier correlation. |
| **2. Wallet-Less Withdrawal (`app.zerocurve.org`)** | Supported via Relayer UI without connecting MetaMask | **Supported natively:** Relayer HTTP mode (default) and Raw Export mode generate WASM STARK proofs & submit/export with **zero wallet connection** (`useWallet` never auto-connects) | **PASS (PARITY)** | Verified end-to-end in Playwright `T3.5` & `T3.7` with disconnected browser. |
| **3. RPC Request Hygiene** | Original UIs queried `isSpent(nullifier)` and `eth_getTransactionReceipt(txHash)` on user RPC (known deanonymization vector) | **0** `nullifierHashes`/`isSpent`/`commitments` RPC calls; **0** filtered-topic `eth_getLogs`; **0** `eth_getTransactionReceipt` or `eth_getTransactionByHash` in Relayer mode (confirmed via jittered uniform bulk `Withdrawal` logs across all 4 pools + on-chain `to`/`txHash` check `R3-03`); **0** `eth_getBalance` on Withdraw tab | **EXCEEDS** | Strictly superior to Tornado Cash Classic default frontend. |
| **4. Relayer Fee Fingerprinting** | Exact wei dynamic quotes (`gasCost + %`) fingerprinted relayer + quote block timestamp | **Coarse upward ETH quantization (`R3-02`)** on `"Fetch Quote"` (`0.0005 / 0.001 / 0.005 ETH` grid) **plus** discrete `0.25% / 0.50% / 1.00%` fee-tier buttons | **EXCEEDS** | Eliminates sub-wei `maxFeePerGas` block-timestamp correlation. |
| **5. Constant Proof Size & Constant Withdrawal Gas** | Constant `256 B` Groth16 proof; witness-independent gas | Constant **`120,756 B` proof / `120,996 B` calldata** across all leaves; empirically verified **`0` gas** pool delta and **`0.06–0.087%`** pure random FRI `cosetIdx` jitter across `leaf 0`, `leaf 1`, `leaf 15` | **PASS (PARITY)** | Zero leaf-index, path-bit, or secret leakage via size or gas. |
| **6. On-Chain Event & Storage Footprint** | `Deposit(commitment, leafIndex, timestamp)`, `Withdrawal(to, nullifierHash, relayer, fee)`, 30-root history, zero depositor mapping | Exact 1:1 `Deposit` & `Withdrawal` event and storage parity; drops unused `_refund`; zero admin/owner/upgrade/governance keys from genesis (immune to May 2023 DAO takeover) | **EXCEEDS** | Strictly immutable from genesis with no governance contract. |
| **7. Zero-JS Static Info/Docs Sites, Zero CDNs/Analytics & CSP** | IPFS static frontend; docs/info varied by mirror | `site/dist/` & `docs-site/dist/`: **`0` `<script>` tags** (CSS-only theme toggle), zero external CDNs/fonts/analytics; `web/` has zero CDNs/telemetry, `base: './'`, `sourcemap: false`, `no-referrer`, inline SVG favicon, strict CSP (`web/` & `docs-site/`) | **PASS / MINOR GAP (`R3-05`)** | Add `<meta http-equiv="Content-Security-Policy">` to `site/build.py` (`zerocurve.org`) on next static-site update. |
| **8. Tor Browser & `.onion` Compatibility** | Worked over Tor with IPFS + `.onion` relayers | `site/` & `docs-site/` work in **Tor Browser Safest Mode** (0 JS); `web/` CSP & `validateTransportUrl` explicitly permit `http://*.onion` for both RPC and Relayer; relayer enforces zero-IP allowlisted JSON logs + `RATE_LIMIT_PER_CLIENT_MAX=0` Tor mode | **EXCEEDS** | Full Tor `.onion` transport support with zero cookie/referrer leakage (`credentials: 'omit'`, `referrerPolicy: 'no-referrer'`). |
| **9. Denominations & Backup Hygiene** | `0.1 / 1 / 10 / 100 ETH`; plaintext note string | AES-256-GCM + PBKDF2-SHA256 (`600k` iters) encrypted `.enc.json` backup with metadata-free filename, 60s focus-aware clipboard auto-clear; Sepolia exposes `0.01 / 0.1 / 1 / 10 ETH` (`100 ETH` verified in contracts/prover/relayer) | **PASS / PRE-MAINNET (`R3-06`)** | Add `100 ETH` pool selector in `web/` before Ethereum mainnet launch. |

---

## 8. Operational Privacy Recommendations for Users

Even with mathematically sound post-quantum zero-knowledge proofs and zero-leak RPC hygiene, operational behavior remains the #1 source of real-world deanonymization (chain analytics, timing correlation, and network metadata). Users should follow these strict rules:

1. **Wait for Sufficient Anonymity Set Depth & Avoid Round-Trip Timing:** Never deposit and withdraw within the same hour or with fewer than **5–20+ subsequent deposits** in the same denomination pool. Avoid predictable time-zone or exact-delay patterns (e.g., always waiting exactly 24 hours).
2. **Always Withdraw via Relayer HTTP or Raw Export to a Brand-New Recipient EOA:** Never connect your depositor wallet on the Withdraw tab and never self-relay from an EOA with prior funding history. Withdraw to a fresh, never-used recipient address (which also avoids exposing a secp256k1 public key on-chain before spending).
3. **Avoid Denomination-Splitting Fingerprints:** Depositing an unusual multi-pool fingerprint (e.g., `10 + 1 + 0.1 + 0.01 ETH` in rapid succession) and withdrawing the exact same combination to linked recipients or in a narrow window trivially collapses the anonymity set. Space deposits and withdrawals independently across time and unrelated addresses.
4. **Use Tor Browser + Self-Hosted Node or `.onion` RPC / Relayer:** Public RPC endpoints (`publicnode.com`, Infura, Alchemy) observe IP addresses and session timing. Route `app.zerocurve.org` (or a locally built/IPFS copy) through Tor Browser or a VPN, point Settings to a local Ethereum node or `.onion` RPC, and use a zero-log `.onion` relayer.
5. **Never Click Both Deposit & Withdrawal Block-Explorer Links From the Same Browser/IP:** Keep `"Enable explorer links"` disabled (default) and verify transactions via local pool log sync or over a separate Tor circuit.
6. **Protect Backups & Clear Clipboard:** Prefer password-encrypted `zerocurve-backup.enc.json` (strong unique passphrase, stored offline) over plaintext `.txt`, disable OS cloud-synced clipboard history managers, and never reuse the same secret note across pools or chains.
