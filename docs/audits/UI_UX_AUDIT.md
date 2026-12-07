# ZeroCurve Web (`web/`) — End-to-End Browser UI/UX & Functional QA Audit

**Target:** `web/` (`https://alpha.zerocurve.cash`, built `web/dist/` at commit `935be96`)
**Protocol Profile:** Wave 2A KoalaBear Ext4 ZK-STARK `5/7/34/20` (`120,756 B` proof, `< 128 KiB` L1 P2P cap, `105b` Johnson / `111.6b` conjectured)
**Test Stack:** Real headless Chromium (Playwright) against live local Anvil (Prague EVM, `chainId 31337`), Foundry `Deploy.s.sol:deploySepoliaSuite()` (`StarkVerifier` + `0.01 / 0.1 / 1 / 10 ETH` `StarkPool`), real `relayer/` HTTP server, and real browser WASM Web Worker (`prover-wasm/pkg`)
**Harness:** `web/tests/e2e-ui-audit.mjs` (`node web/tests/e2e-ui-audit.mjs`, runtime ~38s)

---

## Executive Summary

End-to-end real-browser execution confirms that the **core cryptographic, on-chain, and privacy invariants of `web/` work cleanly**:

- **Zero console errors & zero uncaught `pageerror`s** across clean desktop (`1440x900`) and mobile (`360x800`, `390x844`) boots and the entire deposit/withdraw lifecycle.
- **Zero-leak RPC privacy verified via live request interception (`416` browser JSON-RPC calls inspected):** `0` `nullifierHashes(bytes32)` / `isSpent(bytes32)` / `commitments(bytes32)` calls, `0` topic-filtered `eth_getLogs` calls, `0` RPC calls on note paste/decryption, `0` `eth_getBalance` calls while on the Withdraw tab, and `0` `127.0.0.1`/`localhost` fetches on a simulated public `https://alpha.zerocurve.cash` origin.
- **Full end-to-end STARK withdrawal parity verified in-browser:** Browser WASM Web Worker generates valid, locally self-verified `5/7/34/20` `120,756 B` (`117.9 KB`) proofs in ~3–6.5 seconds; **Mode A (Live Relayer HTTP `POST /relay`)**, **Mode B (Raw Calldata/JSON Export)**, and **Mode C (Self-Relay via Wallet)** all settle on-chain on Anvil with exact recipient and relayer balance deltas.

However, torture-testing every viewport, button, state transition, and error path uncovered **14 concrete UI/UX and functional defects** (**0 CRITICAL**, **4 HIGH**, **6 MEDIUM**, **4 LOW**), including **horizontal viewport overflow on mobile (`360x800` and `390x844`) when a wallet is connected**, **missing passphrase confirmation on encrypted backups**, **a stale `4/8/40/20` verifier auto-alignment check**, and **relayer discovery/submission UX traps** that waste proof generation time before returning HTTP `400`/`404`.

| Severity | Count | Finding IDs |
| --- | :---: | --- |
| **CRITICAL** | 0 | — |
| **HIGH** | 4 | `UI-01`, `UI-02`, `UI-03`, `UI-04` |
| **MEDIUM** | 6 | `UI-05`, `UI-06`, `UI-07`, `UI-08`, `UI-09`, `UI-10` |
| **LOW** | 4 | `UI-11`, `UI-12`, `UI-13`, `UI-14` |

---

## 1. Playwright Real-Browser E2E Pass/Fail Matrix

Executed via `node web/tests/e2e-ui-audit.mjs` (38s total): **19 PASS / 2 FAIL** (both failures are genuine mobile header overflow bugs documented in `UI-01`).

### 1.1 Boot, Public Origin Safety & Responsive Layout

| Test ID | Scope & Viewport | Result | Duration | Observed Evidence |
| --- | --- | :---: | ---: | --- |
| `T1.1` | Public origin (`https://alpha.zerocurve.cash`) boot & Anvil switch (`1440x900`) | **PASS** | 1,885 ms | Defaults to `sepolia`; `0` requests to `127.0.0.1`/`localhost` on load or after switching to `Anvil (local)`; inline SVG favicon present; `0` page errors. *(Found `UI-06` on Withdraw tab.)* |
| `T1.2` | Clean Local Anvil boot (`1440x900`) | **PASS** | 1,099 ms | `0` console errors, `0` uncaught `pageerror`s, WASM worker reaches `WASM ready`, wallet does not auto-connect (`PRIV-WEB-03`), `0 px` overflow, `0` clipped/overlapping controls. |
| `T1.3a` | Mobile `360x800` full visual/layout audit (7 states) | **FAIL** | 2,196 ms | 5 disconnected states (Deposit idle, Note+Encrypt, Security open, Withdraw+Advanced, Settings Drawer scrollable `580px+` with visible `Save`/`Reset`) have `0 px` overflow & `0` overlaps. **Connected header overflows `+35 px` (`scrollWidth=395`) clipping `Config`; Connected + Chain Mismatch overflows `+99 px` (`scrollWidth=459`) clipping `Disconnect` & `Config` (`UI-01`).** |
| `T1.3b` | Mobile `390x844` full visual/layout audit (7 states) | **FAIL** | 2,040 ms | 5 disconnected states have `0 px` overflow & `0` overlaps. **Connected header overflows `+5 px` (`scrollWidth=395`) clipping `Config`; Connected + Chain Mismatch overflows `+69 px` (`scrollWidth=459`) clipping `Disconnect` & `Config` (`UI-01`).** |

### 1.2 Deposit Tab Full Flow (Real Anvil + Mocked EIP-1193 Wallet)

| Test ID | Scope | Result | Duration | Observed Evidence |
| --- | --- | :---: | ---: | --- |
| `T2.1` | Switch across all 4 denominations (`0.01`, `0.1`, `1`, `10` ETH) | **PASS** | 437 ms | All 4 radio buttons update `aria-checked`, deployed pool short address, and `0 deposits` counter cleanly. |
| `T2.2` | Offline note gen, Copy (60s auto-clear + Clear now), Plain `.txt`, PBKDF2/AES-256-GCM `.enc.json` | **PASS** | 1,239 ms | Valid `zerocurve-eth-1-0x…-0x…` note; clipboard copies, shows countdown, and clears to `""`; generic filenames (`zerocurve-note.txt`, `zerocurve-backup.enc.json`); `PBKDF2-SHA256` 600,000 iters + `AES-256-GCM` with `0` cleartext metadata leaks; `<8` char passphrase disabled. *(Found `UI-02` — missing confirm passphrase field.)* |
| `T2.3` | EIP-1193 wallet connect (Anvil Account #1) & chain-mismatch `Switch` | **PASS** | 205 ms | Renders `0x7099...79C8` and `1000 ETH`; wrong chain (`0xaa36a7`) shows `Switch` button which invokes `wallet_switchEthereumChain` and recovers cleanly. |
| `T2.4` | Backup checkbox gating + Real Deposit #1 (`leafIndex=0`) & Deposit #2 (`leafIndex=1`) | **PASS** | 2,169 ms | Backup checkbox gates `Deposit 1 ETH`; both deposits confirm on Anvil (`Leaf #0`, `Leaf #1`), anonymity counter increments `0 → 1 → 2`, on-chain `nextIndex === 2`. *(Found `UI-05`, `UI-11`, `UI-13`.)* |

### 1.3 Withdraw Tab Full Flow (All 3 Modes, Error States & RPC Privacy)

| Test ID | Scope | Result | Duration | Observed Evidence |
| --- | --- | :---: | ---: | --- |
| `T3.0` | `PRIV-WEB-03` Depositor EOA-reuse hazard warning in Self-Relay mode | **PASS** | 278 ms | Switching to `Self-Relay` while Depositor Account #1 is connected immediately renders `CRITICAL: This wallet deposited in this session — self-relaying links deposit and withdrawal.` |
| `T3.1` | Invalid note garbage & non-canonical KoalaBear limb (`>= 0x7f000001`) | **PASS** | 91 ms | Both inputs show clear inline errors with `0` crashes and `0` RPC calls. |
| `T3.2` | Encrypted `.enc.json` upload: wrong passphrase vs correct passphrase + Show/Mask | **PASS** | 2,080 ms | Wrong passphrase shows `Incorrect passphrase or corrupted encrypted backup.`; correct passphrase decrypts `leafIndex=1` note cleanly; `Show`/`Mask` toggles `type="password"`/`type="text"`; `0` RPC calls. |
| `T3.3` | Local `leafIndex=1` inspection & privacy hygiene warning (`<5` deposits) | **PASS** | 38 ms | Renders `Unspent · 1 ETH · Leaf #1`, `local log check · 0 RPC`, and `0 subsequent deposits since #1 — wait ≥5 deposits and withdraw to a fresh address.`; `0` forbidden RPC calls. |
| `T3.4` | Invalid recipient (`0x123`) & invalid fee inputs (`-0.01`, `999`) | **PASS** | 52 ms | Renders `Invalid Ethereum address.` and disables primary Withdraw button; negative/excessive fees show validation error. |
| `T3.5` | **Mode A — Live Relayer HTTP (`POST /relay`)** wallet-less `leafIndex=1` withdrawal | **PASS** | 7,242 ms | Real browser WASM worker generated `117.9 KB` (`120,756 B`) `5/7/34/20` proof (`105b Johnson`, locally verified) and submitted via `POST /relay` in `6,491 ms` total; confirmed on Anvil; fresh recipient received exact `0.9721117980474 ETH` (`1 ETH - fee`), relayer earned `+0.015172695511731835 ETH` net after gas; `0` PII in relayer logs. *(Found `UI-03`, `UI-07`.)* |
| `T3.6` | Re-pasting just-spent note after full page reload | **PASS** | 1,104 ms | Full reload clears in-memory `locallySpentNullifiers`; bulk `Withdrawal` log sync detects spent status locally (`Spent · 1 ETH`, `local log check · 0 RPC`), Withdraw button disabled, `0` RPC calls on paste. |
| `T3.7` | **Mode B — Raw Proof/Calldata Export** (`leafIndex=0`) | **PASS** | 3,052 ms | Real browser WASM worker generated `120,756 B` proof (`locallyVerified: true`); `Calldata` clipboard copy (`>240k` hex chars), `Copy JSON` (`zerocurve-withdraw-v0.1`), and `Save JSON` (`zerocurve-withdrawal-proof.json`) all verified byte-for-byte. |
| `T3.8` | **Mode C — Self-Relay via Wallet** (`leafIndex=0`) | **PASS** | 5,639 ms | Connecting burner wallet on Withdraw tab made `0` `eth_getBalance` RPCs (`PRIV-WEB-03`); Self-Relay warning checkbox gates submission; tx confirms on Anvil and fresh recipient #2 receives full `1.0 ETH`. |

### 1.4 Settings Drawer, Network Switching, Cryptography Panel & Global RPC Privacy

| Test ID | Scope | Result | Duration | Observed Evidence |
| --- | --- | :---: | ---: | --- |
| `T4.1` | Settings Drawer open, validation (`ftp://`, `0xbadaddress`, `notanumber`), Save & close | **PASS** | 811 ms | All 3 validation errors block save cleanly; valid Save persists and closes drawer. *(Found `UI-12`.)* |
| `T4.2` | Mainnet alpha lock on Deposit & Withdraw tabs | **PASS** | 354 ms | Switching to `Mainnet (locked)` displays red lock banner and disables both Deposit and Withdraw submit buttons. |
| `T4.3` | `Verify & Cryptography` panel numbers & stale `4/8/40/20` / `140,516 B` DOM scan | **PASS** | 663 ms | Displays `5/7/34/20`, `120,756 B`, `105b Johnson`, `2 Withdrawal logs`; `0` stale `4/8/40/20` or `140,516 B` strings visible in DOM. **Reproduced `UI-04` stale `4/8/40/20` auto-alignment check in `WithdrawTab.tsx:169`.** |
| `T4.4` | Global Zero-Leak RPC Privacy & Zero Console/PageError Assertion | **PASS** | 2 ms | Across `416` total browser JSON-RPC calls (`eth_call: 336`, `eth_getLogs: 28`, `eth_getCode: 28`, `eth_blockNumber: 8`, `eth_getTransactionReceipt: 8`, `eth_getBalance: 4` [Deposit tab only], `eth_getTransactionByHash: 3`, `eth_getBlockByNumber: 1`): **`0` `nullifierHashes`/`isSpent`/`commitments` calls, `0` filtered-topic `eth_getLogs` calls, `0` console errors, `0` uncaught `pageerror`s.** |

---

## 2. Detailed Defect & UX Friction Register

### HIGH Severity

#### `UI-01` [HIGH] — Mobile Header Horizontal Overflow Clips `Config` & `Disconnect` Buttons When Wallet Connected
- **Location:** `web/src/components/Header.tsx:26-105`
- **Affected Viewports:** `360x800` (small Android) and `390x844` (standard iPhone)
- **Reproduction Steps:**
  1. Open the app at `360x800` or `390x844`.
  2. Click `Connect` to connect an EIP-1193 wallet.
  3. *(Optional)* Switch the wallet to a mismatched chain ID (e.g. Sepolia while Anvil is selected) so the `Switch` button appears.
- **Observed Behavior:**
  - Connected (`360x800`): `scrollWidth = 395 px > clientWidth = 360 px` (**+35 px overflow**). The `Config` button sits completely off-screen (`left: 363, right: 395`).
  - Connected (`390x844`): `scrollWidth = 395 px > clientWidth = 390 px` (**+5 px overflow**). The `Config` button is clipped at the right edge (`right: 395`).
  - Connected + Chain Mismatch (`360x800` / `390x844`): `scrollWidth = 459 px` (**+99 px / +69 px overflow**). Both the wallet `Disconnect` (`X`) button (`left: 398`) and the `Config` button (`left: 427`) are pushed off-screen.
- **Root Cause:** The header row (`flex items-center justify-between`) does not wrap (`flex-wrap`), the network `<select>` takes up to `120px` even on narrow screens, and the connected pill renders `0x7099...79C8` + green dot + `X` + optional `Switch` button alongside the non-shrinking wordmark and `Config` button.
- **Concrete Fix:**
  - Allow the header container to wrap gracefully on `< 420px` (`flex-wrap`) or move the `Switch` warning button into a full-width sub-bar beneath the header on mobile (`sm:inline` vs mobile banner), tighten mobile `<select>` max-width (`max-w-[96px] sm:max-w-none`), and use a shorter address format on `< sm` (e.g. `0x70…79C8`) so `scrollWidth <= clientWidth` holds down to `360px` even with wallet connected + chain mismatch.

---

#### `UI-02` [HIGH] — Encrypted Backup Lacks Passphrase Confirmation Input & Mismatch Validation
- **Location:** `web/src/components/DepositTab.tsx:68, 208-221, 550-576`
- **Reproduction Steps:**
  1. On the Deposit tab, generate a note and click `Encrypt`.
  2. Inspect the inline AES-256-GCM backup box.
- **Observed Behavior:**
  - Only a single `<input type="password" placeholder="Passphrase (min 8 chars)" />` is rendered. There is no "Confirm passphrase" input and no mismatch validation.
  - Because the input is masked (`type="password"`) and the secret note is the **sole non-recoverable withdrawal key**, a single accidental typo silently encrypts the backup with an unintended password, causing permanent loss of funds if the user discards the plaintext note.
- **Concrete Fix:**
  - Add `confirmPassphrase` state and a second `<input type="password" placeholder="Confirm passphrase" />` inside the encrypt box.
  - Disable `Save` unless `backupPassphrase.length >= 8 && backupPassphrase === confirmPassphrase`.
  - When `confirmPassphrase.length > 0 && backupPassphrase !== confirmPassphrase`, render an inline error (`Passphrases do not match.`). Clear both fields on save/reset.

---

#### `UI-03` [HIGH] — Relayer Mode Does Not Auto-Discover `relayerAddress` or `minFeeWei` from `GET /status`
- **Location:** `web/src/components/WithdrawTab.tsx:835-915` and `web/src/components/WithdrawTab.tsx:257-260`
- **Reproduction Steps:**
  1. Open the Withdraw tab, paste a valid unspent note, enter a fresh recipient, expand `Relayer / Advanced`, and paste a live relayer URL (e.g. `http://127.0.0.1:8787/relay`) into `#zc-relayer-url`.
  2. Leave `Relayer Address` and `Fee (ETH)` at their defaults (`""` / `0`) and click `Withdraw`.
- **Observed Behavior:**
  - `WithdrawTab` never queries the relayer's `GET /status` endpoint (which returns `relayerAddress`, `healthy`, and per-pool `minFeeWei`).
  - Furthermore, `relayerFeeValid` evaluates to `true` when `relayerInput === ""` and `feeEthInput === "0"` even when `broadcastMode === 'relayer'` and `relayerUrlInput` is non-empty.
  - Clicking `Withdraw` spends ~5–10 seconds generating a full STARK proof bound to `relayer = 0x0000...0000` and `fee = 0`, only for `POST /relay` to immediately reject it with `HTTP 400: Relayer address mismatch: proof must bind relayer 0x...`.
- **Concrete Fix:**
  - Add an explicit **"Fetch Quote"** button (or debounced opt-in `GET <origin>/status` fetch with `credentials: 'omit'`, `referrerPolicy: 'no-referrer'`) next to the Relayer URL input that populates `relayerInput` with `status.relayerAddress`, displays `healthy` status, and prefills `feeEthInput` from the matching pool's `minFeeWei` (with a small safety buffer).
  - In `relayer` mode when `relayerUrlInput.trim()` is non-empty, require `resolvedRelayer !== ZERO_ADDRESS` (or show an explicit warning before proving) so users cannot burn a full WASM proof with a zero relayer binding.

---

#### `UI-04` [HIGH] — Stale `4/8/40/20` Auto-Alignment Check Fails to Align Back to `5/7/34/20`
- **Location:** `web/src/components/WithdrawTab.tsx:165-174`
- **Reproduction Steps:**
  1. Connect to a live `5/7/34/20` deployment (Sepolia or Anvil).
  2. On Withdraw tab → `Relayer / Advanced`, click `3/8/50/20` (`alpha_rate8`). The mismatch warning `On-chain verifier expects 5/7/34/20. Switch profile to match.` appears.
  3. Paste a note from another denomination (e.g. `0.1 ETH`) or switch networks so `poolState.verifierInfo` updates to a live `5/7/34/20` verifier.
- **Observed Behavior:**
  - `WithdrawTab.tsx:169` still checks the obsolete pre-v0.1.1 profile:
    ```ts
    if (v.logBlowup === 4 && v.friNumQueries === 40 && v.friPowBits === 20) {
      setProfileId('alpha_default');
    }
    ```
  - Because live `StarkVerifier` contracts report `logBlowup = 5, friNumRounds = 7, friNumQueries = 34, friPowBits = 20`, the `if` branch never matches and the UI remains stuck on `alpha_rate8` (`3/8/50/20`).
- **Concrete Fix:**
  - Update `WithdrawTab.tsx:169` to match the live `alpha_default` parameters:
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

---

### MEDIUM Severity

#### `UI-05` [MEDIUM] — Deposit Button Stays Enabled After Confirmation for the Same Already-Deposited Note
- **Location:** `web/src/components/DepositTab.tsx:618-641`
- **Reproduction Steps:**
  1. Generate a note, check the backup confirmation box, and submit a real deposit on Anvil.
  2. Wait for `Deposit Confirmed` (`Leaf #0`).
  3. Inspect the primary `Deposit 1 ETH` button.
- **Observed Behavior:**
  - After confirmation (`txStage === 'confirmed'`), the button remains enabled and still reads `Deposit 1 ETH`. Clicking it a second time submits a duplicate `deposit(commitment)` transaction that reverts on-chain (`CommitmentAlreadyExists`), wasting gas.
- **Concrete Fix:**
  - Disable the Deposit button when `txStage === 'confirmed'` (or swap the primary CTA to `Generate New Note` once `receipt !== null`) so the same commitment cannot be accidentally submitted twice.

---

#### `UI-06` [MEDIUM] — `WithdrawTab` Instructs "click Sync for local Anvil" Without Rendering a `Sync` Button
- **Location:** `web/src/components/WithdrawTab.tsx:733-735`
- **Reproduction Steps:**
  1. Load the app from a non-local origin (`https://alpha.zerocurve.cash`).
  2. Switch network to `Anvil (local)` (`poolState.status === 'local-rpc-paused'`).
  3. Switch to the `Withdraw` tab and paste any valid note.
- **Observed Behavior:**
  - Status text reads `Parsed locally · click Sync for local Anvil`, but **no `Sync` button exists anywhere on the Withdraw tab** (only `DepositTab` renders one). Users also have no way to refresh pool logs from the Withdraw tab if deposits occurred after initial page load.
- **Concrete Fix:**
  - Add a compact `Sync` button (calling `allPoolsState.refreshAll()`) inline in the `WithdrawTab` note status header (matching `DepositTab.tsx:419-431`).

---

#### `UI-07` [MEDIUM] — `submitToRelayerHttp` Posts Verbatim to Base Relayer URLs (`404` After Proof Generation)
- **Location:** `web/src/crypto/withdrawalPayload.ts:112-131` and `web/src/components/WithdrawTab.tsx:849`
- **Reproduction Steps:**
  1. Paste a relayer base URL (e.g. `http://127.0.0.1:8787`) without trailing `/relay` into `#zc-relayer-url`.
  2. Generate proof and submit.
- **Observed Behavior:**
  - `submitToRelayerHttp` POSTs directly to `http://127.0.0.1:8787`, which returns `HTTP 404: Not found; available endpoints are GET /status and POST /relay` **after** the user already waited for full WASM proof generation.
  - Meanwhile, the placeholder in `WithdrawTab.tsx:849` and `SettingsDrawer.tsx:176` shows `/v1/withdraw` while `relayer/` documents `/relay` as canonical (though `relayer/src/server.ts:547` accepts both).
- **Concrete Fix:**
  - If the parsed `URL` has `pathname === '/'` or `pathname === ''`, normalize the POST endpoint to `<origin>/relay` (preserving explicit paths like `/v1/withdraw` or `/relay`), and update placeholders to `https://relayer.example.org/relay`.

---

#### `UI-08` [MEDIUM] — `DEFAULT_DEPLOYMENTS.anvil` Addresses Mismatch 4-Pool `Deploy.s.sol:deploySepoliaSuite()`
- **Location:** `web/src/config/deployments.ts:37-57`
- **Reproduction Steps:**
  1. Start local `anvil` and deploy the full 4-denomination suite (`0.01 / 0.1 / 1 / 10 ETH`) via `forge script script/Deploy.s.sol:Deploy --sig "deploySepoliaSuite()" --broadcast`.
  2. Open `web/` locally on Anvil without overriding Settings.
- **Observed Behavior:**
  - `deploySepoliaSuite()` deploys `StarkVerifier` at nonce 0, `0.01 ETH` at nonce 1 (`0xe7f1…`), `0.1 ETH` at nonce 2 (`0x9fE4…`), `1 ETH` at nonce 3 (`0xCf7E…`), and `10 ETH` at nonce 4 (`0xDc64…`).
  - `DEFAULT_DEPLOYMENTS.anvil` still targets the legacy 3-pool `deployStandardSuite()` (`0.01` is `''` and `0.1`/`1`/`10` are shifted by 1 nonce), so every denomination tab silently queries the wrong denomination's contract (`0.1 ETH` tab points to the `0.01 ETH` pool!).
- **Concrete Fix:**
  - Update `DEFAULT_DEPLOYMENTS.anvil.pools` to match `deploySepoliaSuite()` (`0.01` = `0xe7f1…`, `0.1` = `0x9fE4…`, `1` = `0xCf7E…`, `10` = `0xDc64…`), and add a denomination sanity check in `usePoolState.ts` comparing on-chain `DENOMINATION()` against `DENOMINATION_MAP[key].wei` to warn on misconfigured pool addresses.

---

#### `UI-09` [MEDIUM] — Mismatched STARK Profile Still Allows Full WASM Proof Generation
- **Location:** `web/src/components/WithdrawTab.tsx:272-281, 555-566`
- **Reproduction Steps:**
  1. On Withdraw tab with a valid unspent note & recipient, expand `Relayer / Advanced` and select `3/8/50/20` while connected to a `5/7/34/20` pool.
  2. Observe `verifierMismatchWarning` (`On-chain verifier expects 5/7/34/20. Switch profile to match.`).
- **Observed Behavior:**
  - `canProve` does not check `verifierMismatchWarning === null`, so the primary button remains enabled and allows the user to generate a `160,916 B` proof guaranteed to fail both relayer validation (`> 128 KiB` / wrong proof length) and on-chain `StarkVerifier`.
- **Concrete Fix:**
  - Gate `canProve` on `!verifierMismatchWarning` (or require explicit confirmation for offline export mode only) and provide a one-click `Match 5/7/34/20` button inside the warning banner.

---

#### `UI-10` [MEDIUM] — Switching Between Deposit & Withdraw Tabs Unmounts Active Tab and Loses Unsubmitted State
- **Location:** `web/src/App.tsx:147-166`
- **Reproduction Steps:**
  1. Generate a note on the Deposit tab (before downloading or submitting), or generate a STARK proof on the Withdraw tab.
  2. Click the other tab (`Withdraw` or `Deposit`) and immediately click back.
- **Observed Behavior:**
  - Conditional rendering (`activeTab === 'deposit' ? <DepositTab /> : <WithdrawTab />`) unmounts the inactive component, discarding any unsubmitted secret note, deposit receipt, or freshly generated STARK proof.
- **Concrete Fix:**
  - Either keep both tabs mounted with CSS `hidden` (while still passing `isActive` so `useWallet`'s `allowBalanceFetch` stays `false` whenever `activeTab === 'withdraw'`), or lift pending `note` / `proofResult` state above the tab switch.

---

### LOW Severity

#### `UI-11` [LOW] — Clicking `New` on `DepositTab` Does Not Reset `showEncryptBox`, `backupPassphrase`, or `txStage`
- **Location:** `web/src/components/DepositTab.tsx:127-138`
- **Reproduction Steps:**
  1. Generate a note, open the `Encrypt` box, enter a passphrase (or complete a deposit so `txStage === 'confirmed'`).
  2. Click `New` to generate a second note.
- **Observed Behavior:**
  - `handleGenerateNote()` resets `copied`, `receipt`, `downloadedEncrypted`, `downloadedPlaintext`, and `backupConfirmed`, but leaves `showEncryptBox` open, any typed `backupPassphrase` un-cleared, and `txStage` at `'confirmed'`.
- **Concrete Fix:**
  - Add `setShowEncryptBox(false)`, `setBackupPassphrase('')`, `setTxStage('idle')`, and `setRevealExplorerLink(false)` to `handleGenerateNote()`.

---

#### `UI-12` [LOW] — `SettingsDrawer` Lacks `Escape` Key, Backdrop Click Close, and Dialog ARIA Attributes
- **Location:** `web/src/components/SettingsDrawer.tsx:113-133`
- **Reproduction Steps:**
  1. Click `Config` to open `SettingsDrawer`.
  2. Press `Escape` or click the dimmed backdrop outside the drawer panel.
- **Observed Behavior:**
  - Neither `Escape` nor backdrop click closes the drawer; users must click the top-right `X` button. The container also omits `role="dialog"` and `aria-modal="true"`.
- **Concrete Fix:**
  - Add a `keydown` listener for `Escape` while `open === true`, add `onClick={onClose}` on the backdrop with `onClick={(e) => e.stopPropagation()}` on the inner panel, and add `role="dialog" aria-modal="true" aria-label="Network configuration"`.

---

#### `UI-13` [LOW] — Singularization Glitch (`"1 deposits"` and `"1 Withdrawal logs"`)
- **Location:** `web/src/components/DepositTab.tsx:357` and `web/src/components/SecurityPanel.tsx:72`
- **Observed Behavior:**
  - After the first deposit, `DepositTab` displays `Anonymity set: 1 deposits` (unlike `WithdrawTab.tsx:749-750`, which properly singularizes `1 subsequent deposit`). Similarly, `SecurityPanel` displays `1 Withdrawal logs` when `withdrawalCount === 1`.
- **Concrete Fix:**
  - Use `${anonymityCount.toLocaleString()} deposit${anonymityCount === 1 ? '' : 's'}` in `DepositTab.tsx:357` and `Withdrawal log${poolState.withdrawalCount === 1 ? '' : 's'}` in `SecurityPanel.tsx:72`.

---

#### `UI-14` [LOW] — `AlphaBanner` Always Displays `"Sepolia Alpha"` Regardless of Selected Network
- **Location:** `web/src/components/AlphaBanner.tsx:5`
- **Observed Behavior:**
  - Even when `Anvil (local)` or `Mainnet (locked)` is selected in the header network selector, the top banner statically says `Sepolia Alpha · Pre-audit testnet build — do not send mainnet ETH`.
- **Concrete Fix:**
  - Either generalize the copy (`ZeroCurve Alpha · Testnet build — do not send mainnet ETH`) or pass `deployment.shortName` into `AlphaBanner`.

---

## 3. Verification Summary of Cryptographic & Privacy Controls

| Control Verified | Status | Evidence |
| --- | :---: | --- |
| Zero `4/8/40/20` / `140,516 B` stale text in rendered UI | **PASS** | Full DOM text scan across Deposit, Withdraw (`Relayer / Advanced` open), and `Verify & Cryptography` found `0` stale strings. *(Code-level auto-align check flagged in `UI-04`.)* |
| Exact `5/7/34/20` proof size (`120,756 B` / `117.9 KB`) & soundness (`105b Johnson`) | **PASS** | Verified in `SecurityPanel`, `WithdrawTab` proof bar, exported JSON `meta.proofBytes === 120756`, and on-chain `StarkVerifier` acceptance on Anvil. |
| Zero single-nullifier (`nullifierHashes` / `isSpent`) or `commitments` RPC calls | **PASS** | `0` calls across `416` intercepted browser JSON-RPC requests (`T3.3`, `T3.6`, `T4.4`). |
| Zero topic-filtered `eth_getLogs` calls | **PASS** | All `28` `eth_getLogs` calls were unfiltered bulk pool scans (`T4.4`). |
| Zero `eth_getBalance` RPC calls on Withdraw tab | **PASS** | Connecting burner wallet on Withdraw tab triggered `0` `eth_getBalance` calls (`T3.8`). |
| Zero passive wallet auto-connect on page load | **PASS** | `Connect` button displayed on fresh load even with injected `window.ethereum` (`T1.2`). |
| Zero `127.0.0.1` / `localhost` fetches on public origin | **PASS** | Simulated `https://alpha.zerocurve.cash` made `0` local requests on boot and after switching to `Anvil (local)` (`T1.1`). |
| Zero PII / recipient / IP leakage in relayer logs | **PASS** | Relayer stdout/stderr contained `0` occurrences of recipient address after live `POST /relay` (`T3.5`). |
| Source-branded inline SVG favicon | **PASS** | `<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,...">` present and valid (`T1.1`). |
