# ZeroCurve `v0.2` (`Ext6` `5/7/33/20`) — Live Ethereum Sepolia Deployment, Red-Team & Anonymity Parity Verification

- **Date (UTC):** `2026-12-07`
- **Network:** Ethereum Sepolia Testnet (`chainId = 11155111`)
- **Active Security Profile (`v0.2`):** **`Ext6` `5/7/33/20` L1-P2P Default** (`LOG_TRACE_LEN = 10`, `LOG_BLOWUP = 5` / $\rho = 1/32$, `FRI_NUM_ROUNDS = 7`, `FINAL_POLY_LEN = 8`, `FRI_NUM_QUERIES = 33`, `FRI_POW_BITS = 20`, `EFFECTIVE_DIGEST_BYTES = 32`, `DOMAIN_SHIFT = 3`, `MERKLE_TREE_LEVELS = 20`, `ROOT_HISTORY_SIZE = 100`, pull-payment `StarkPool`)
- **Cryptographic Soundness (`v0.2`):** **`101.87-bit` complete proven BCIKS20 total soundness** over $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$ (`102.50-bit` Johnson query+PoW / `173.55-bit` conjectured capacity; 248-bit Poseidon2 digests `~2^124` classical / `~2^83` quantum BHT) + automated 3-layer perfect ZK joint rank proof (`197/197` + `Im(A_K) <= Im(A_M)`)
- **Proof / Calldata / RLP Size (`v0.2`):** **`124,124 B`** proof / **`124,356 B`** ABI calldata / **`~124,524 B`** signed EIP-1559 RLP transaction (**`+6,548 B` strictly below Ethereum's `131,072 B` / 128 KiB DevP2P `txMaxSize` limit**)
- **Source Verification (`v0.2`):** **6 / 6 `exact_match`** (both `creationMatch` and `runtimeMatch`) on Sourcify (shared `StarkVerifier` + `0.01`, `0.1`, `1`, `10`, `100 ETH` pools)
- **Live Zero-Log Sepolia Relayer (`v0.2`):** `https://relay-sepolia.zerocurve.org` (`0xC92dCFE401CCD2888EEA5a8aC643B334524fbc14`, local `< 2 ms` Node WASM `verify_proof_bytes` pre-check enabled)
- **Contract Immutability:** Zero admin keys, zero owner roles, zero proxies, zero upgradability, zero elliptic curves, zero trusted setup.

---

## 0. Canonical Active Live Sepolia Deployment (`v0.2`, `Ext6` `5/7/33/20`)

- **Deployment Block (`fromBlock`):** **`12289788`** (blocks `12289788`–`12289795`)
- **Initial Depth-20 Poseidon2 Merkle Root (all 5 pools):** `0x2612446c621ea39f594b1db8096010342e5949594f7cfc1978fc5f8f1a1dacf0`
- **Hardening Live On-Chain:** $\mathbb{F}_{p^6}$ `5/7/33/20` (`101.87b` complete proven BCIKS20), pole-free DEEP-ALI `(1 + lambdaDeg * X) * D(X)`, 8-constant config transcript binding, strict `>= 100b` Johnson constructor floor, `ROOT_HISTORY_SIZE = 100`, and gas-bounded (`100k` gas) pull-payment fallback (`pendingWithdrawals` + `claimPendingWithdrawal()`).

| Contract | Denomination | Sepolia Address | Block | Deploy Tx Hash | Verification |
|---|---|---|---|---|---|
| **`StarkVerifier`** (`v0.2` `Ext6` `5/7/33/20`, `124,124 B`) | Shared Verifier | `0x4fb874ad87106da26A9504bE0fF2408744357623` | `12289788` | [`0x130e015a...4fe4bf`](https://sepolia.etherscan.io/tx/0x130e015a27f2efd96663dd23d92762a2527d8dfc963beac365863171104fe4bf) | [Etherscan](https://sepolia.etherscan.io/address/0x4fb874ad87106da26A9504bE0fF2408744357623) · [Sourcify (`exact_match`, `#61104611`)](https://repo.sourcify.dev/11155111/0x4fb874ad87106da26A9504bE0fF2408744357623) |
| **`StarkPool` `0.01 ETH`** (`v0.2`) | `10000000000000000` wei | `0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587` | `12289789` | [`0x8115350f...a492d8`](https://sepolia.etherscan.io/tx/0x8115350ffa63fa1a43c8383c333daa0447fce8c477cce4ea02dcb2ad86a492d8) | [Etherscan](https://sepolia.etherscan.io/address/0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587) · [Sourcify (`exact_match`, `#61104618`)](https://repo.sourcify.dev/11155111/0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587) |
| **`StarkPool` `0.1 ETH`** (`v0.2`) | `100000000000000000` wei | `0x7373FA9630f67d56C45663dA8db31cC9c008A6cb` | `12289792` | [`0x1ae0a93e...073537`](https://sepolia.etherscan.io/tx/0x1ae0a93ee174dfd7cd7e663d3a6ace3b0955c76e3ec3de7fdeacf64aad073537) | [Etherscan](https://sepolia.etherscan.io/address/0x7373FA9630f67d56C45663dA8db31cC9c008A6cb) · [Sourcify (`exact_match`, `#61104594`)](https://repo.sourcify.dev/11155111/0x7373FA9630f67d56C45663dA8db31cC9c008A6cb) |
| **`StarkPool` `1 ETH`** (`v0.2`) | `1000000000000000000` wei | `0x1C11793231E6B2d25F51087c07dBbd1c62b57663` | `12289793` | [`0x13381e58...e897ea`](https://sepolia.etherscan.io/tx/0x13381e58f05c7234af8066d81dbfad4b00cab31237431dac2faee5d776e897ea) | [Etherscan](https://sepolia.etherscan.io/address/0x1C11793231E6B2d25F51087c07dBbd1c62b57663) · [Sourcify (`exact_match`, `#61104597`)](https://repo.sourcify.dev/11155111/0x1C11793231E6B2d25F51087c07dBbd1c62b57663) |
| **`StarkPool` `10 ETH`** (`v0.2`) | `10000000000000000000` wei | `0x73AdC5e46839A91EE8D28d64d3DE91D421e64475` | `12289794` | [`0xad0af37a...c65bc2`](https://sepolia.etherscan.io/tx/0xad0af37a017eb9692e8c6cfabf7e7bd7763c3e984ee54016f5ba406ee3c65bc2) | [Etherscan](https://sepolia.etherscan.io/address/0x73AdC5e46839A91EE8D28d64d3DE91D421e64475) · [Sourcify (`exact_match`, `#61104596`)](https://repo.sourcify.dev/11155111/0x73AdC5e46839A91EE8D28d64d3DE91D421e64475) |
| **`StarkPool` `100 ETH`** (`v0.2`) | `100000000000000000000` wei | `0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918` | `12289795` | [`0x33e3dc48...8e820`](https://sepolia.etherscan.io/tx/0x33e3dc482fd9a1f64e08a3e60ec9af39f4394002f86af8233a2c87c403f8e820) | [Etherscan](https://sepolia.etherscan.io/address/0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918) · [Sourcify (`exact_match`, `#61104617`)](https://repo.sourcify.dev/11155111/0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918) |

- **Web Client Default Wiring (`web/src/config/deployments.ts`, `zerocurve.deployments.v5`):**
  - `verifierAddress`: `0x4fb874ad87106da26A9504bE0fF2408744357623`
  - `pools`: `'0.01': 0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587`, `'0.1': 0x7373FA9630f67d56C45663dA8db31cC9c008A6cb`, `'1': 0x1C11793231E6B2d25F51087c07dBbd1c62b57663`, `'10': 0x73AdC5e46839A91EE8D28d64d3DE91D421e64475`, `'100': 0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918`
  - `deployBlock`: `12289788n`
- **Live Zero-Log Sepolia Relayer (`v0.2`):** `https://relay-sepolia.zerocurve.org` (`GET /status`, `POST /relay`, dedicated burner EOA `0xC92dCFE401CCD2888EEA5a8aC643B334524fbc14`, local `< 2 ms` Node WASM `verify_proof_bytes` enabled).

---

## Historical Superseded Baseline: ZeroCurve `v0.1` (`Ext4` `5/7/34/20`, Blocks `12285790`–`12285794` & `12288954`)

> **Superseded Notice:** Sections 1–9 below record the complete historical on-chain verification ledger of the prior **`v0.1` (`Ext4` `5/7/34/20`, `120,756 B`, `ROOT_HISTORY_SIZE = 30`)** Sepolia deployment (deployer `0xBea8aA329C10de11eDecB8967A547425a38C8AF0`, blocks `12285790`–`12285794` and `12288954`), preserved verbatim as audit evidence. Those `v0.1` addresses are **superseded** by the active `v0.2` (`Ext6` `5/7/33/20`) contracts in Section 0 above.

## 1. Critical Live L1 Discovery (v0.1): Ethereum 128 KiB (`131,072 B`) P2P Mempool Limit & Fix

### Finding
During the initial live Sepolia deployment using the prior `4/8/40/20` profile (`140,516 B` proof):
- All 5 contracts deployed cleanly (blocks `12285655`–`12285659`), verified `5/5 exact_match` on Sourcify, accepted 5 live deposits on the `0.01 ETH` pool (`0x5F742E06FDC2f206fFFBdc97A3D2c880747c3B60`) with 100% Poseidon2 Depth-20 root parity, and verified the real `140,516 B` withdrawal proof cleanly via on-chain `eth_call` (`{ ok: true }`).
- However, broadcasting the live `withdraw(...)` transaction via `eth_sendRawTransaction` was rejected at the public Ethereum Sepolia P2P mempool with:
  ```text
  RPC eth_sendRawTransaction error (-32000): oversized data: transaction size 140890, limit 131072
  ```
- **Root Cause:** Local Anvil does not enforce Ethereum client DevP2P `txMaxSize = 128 KiB (131,072 bytes)` (enforced across Geth, Reth, Nethermind, and Besu mempools). The `4/8/40/20` proof (`140,516 B`) plus ABI wrapper and EIP-1559 RLP envelope totaled `140,890 B` (`9,818 B` over the universal L1 P2P cap).

### Remediation (Zero Solidity Contract Changes)
`StarkVerifier.sol` already validated and supported `logBlowup = 5` ($\rho = 1/32$, $N \cdot 32 = 2^{15} \le 2^{24}$ KoalaBear 2-adicity) and `friNumRounds = 7` (`FINAL_POLY_LEN = 8`) with **zero Solidity contract code changes**:

| Metric | Old `4/8/40/20` (Blocked on L1 P2P) | New `5/7/34/20` (Live Verified on Sepolia) |
|---|---|---|
| Blowup / Rate $\rho$ | $16\times$ (`logBlowup = 4`) | $32\times$ (`logBlowup = 5`) |
| FRI Rounds / Final Poly / Queries / PoW | `8 / 4 / 40 / 20` | `7 / 8 / 34 / 20` |
| Proven Johnson / Conjectured Security | `100.0 b` / `111.6 b` | **`105.0 b`** / **`111.6 b`** |
| Compact Proof Size | `140,516 B` | **`120,756 B`** (`-19,760 B`) |
| `withdraw()` ABI Calldata Size | `140,772 B` | **`120,996 B`** |
| Signed EIP-1559 RLP Tx Size | `140,890 B` (**> `131,072 B` REJECTED**) | **`~121,114 B`** (**`~9.96 KiB` UNDER CAP**) |
| Foundry `StarkVerifier.verifyProof()` Gas | `6,817,068 gas` | **`5,767,377 gas`** (`-1.05M gas`) |
| Foundry `StarkPool.withdraw()` Total Gas | `9,177,038 gas` | **`7,872,741 gas`** (`-1.30M gas`) |

### Permanent Regression Guards Added
1. **Rust (`prover-zk/src/lib.rs`):** `test_alpha_default_withdrawal_rlp_tx_strictly_under_ethereum_p2p_128kib_cap` asserts `proof_bytes == 120_756`, `calldata_bytes == 120_996`, and `worst_case_rlp_tx_bytes <= 131_072`.
2. **Foundry (`contracts/test/verifier/StarkVerifier.t.sol` & `EndToEndPoolWithdraw.t.sol`):** `testWithdrawalRlpTxSizeStrictlyUnderEthereumP2p128KiBLimit()` asserts `calldataBytes + 160 <= 131_072` on `StarkVerifier.EXPECTED_PROOF_LEN()` and on `test-vectors/e2e_withdraw.json`.
3. **Full Suite Re-Verified:** `15/15` `prover-zk` tests (including exact $\mathbb{F}_p$ 3-layer ZK surjectivity rank proof and deep wire-format mutation fuzzing), all `prover-wasm` tests + rebuilt `prover-wasm/pkg`, and **`84/84` Foundry tests** passed with zero failures before redeploying.

---

## 2. Historical Superseded `v0.1` Sepolia Contracts (`5/7/34/20` Alpha L1-P2P Suite — Superseded by `v0.2` in Section 0)

- **Deployment Block (`fromBlock`):** **`12285790`** (blocks `12285790`–`12285794`; `100 ETH` pool added at block `12288954`)
- **Initial Depth-20 Poseidon2 Merkle Root (all 5 pools):** `0x2612446c621ea39f594b1db8096010342e5949594f7cfc1978fc5f8f1a1dacf0`

| Contract | Denomination | Sepolia Address | Block | Deploy Gas | Deploy Tx Hash | Verification |
|---|---|---|---|---|---|---|
| **`StarkVerifier`** (`5/7/34/20`, `120,756 B`) | Shared Verifier | `0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b` | `12285790` | `29,085,835` | [`0xe0172c19...301bb3`](https://sepolia.etherscan.io/tx/0xe0172c199ff8011fdcaf43a704fd450bb0d10a16dc096d29c3ecb24d09301bb3) | [Etherscan](https://sepolia.etherscan.io/address/0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b) |
| **`StarkPool` `0.01 ETH`** | `10000000000000000` wei | `0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a` | `12285791` | `21,016,478` | [`0x42e3db6a...608c01`](https://sepolia.etherscan.io/tx/0x42e3db6a5295602452c84d5b08fdf631b2380584cc7d084302a836a56d608c01) | [Etherscan](https://sepolia.etherscan.io/address/0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a) |
| **`StarkPool` `0.1 ETH`** | `100000000000000000` wei | `0xB9390846713517c6AEc49F22F744470E02178412` | `12285792` | `21,016,490` | [`0x11394b9c...33df89`](https://sepolia.etherscan.io/tx/0x11394b9ca12e049e7cceacac886c36ad6af4a137b31c4974af70a2f11133df89) | [Etherscan](https://sepolia.etherscan.io/address/0xB9390846713517c6AEc49F22F744470E02178412) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0xB9390846713517c6AEc49F22F744470E02178412) |
| **`StarkPool` `1 ETH`** | `1000000000000000000` wei | `0x8275c14D54eaEa0Dd584e42E4f94c5D2De72b14E` | `12285793` | `21,016,490` | [`0xcf0ff889...45fbe79`](https://sepolia.etherscan.io/tx/0xcf0ff88975ba31e823cbd4bf379ea376654b7bed42f819cae7633978c45fbe79) | [Etherscan](https://sepolia.etherscan.io/address/0x8275c14D54eaEa0Dd584e42E4f94c5D2De72b14E) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x8275c14D54eaEa0Dd584e42E4f94c5D2De72b14E) |
| **`StarkPool` `10 ETH`** | `10000000000000000000` wei | `0xE25B21BA34BeFEd23Df965C80D291a861F9d3577` | `12285794` | `21,016,490` | [`0x4fef5c82...5feffe3`](https://sepolia.etherscan.io/tx/0x4fef5c828b1e1e1e2a940ca481dd5699e8112299f8a55d170aaf45caa5feffe3) | [Etherscan](https://sepolia.etherscan.io/address/0xE25B21BA34BeFEd23Df965C80D291a861F9d3577) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0xE25B21BA34BeFEd23Df965C80D291a861F9d3577) |
| **`StarkPool` `100 ETH`** | `100000000000000000000` wei | `0x83943C91feD7c404227A4Af17451F9Cb22d93041` | `12288954` | `21,016,490` | [`0xe06d405f...48ee03`](https://sepolia.etherscan.io/tx/0xe06d405f0261c4244b8a2b1c172f654a8cc8509b43b242d2e09fe6dbda48ee03) | [Etherscan](https://sepolia.etherscan.io/address/0x83943C91feD7c404227A4Af17451F9Cb22d93041) · [Sourcify (`exact_match`, `#61093942`)](https://repo.sourcify.dev/11155111/0x83943C91feD7c404227A4Af17451F9Cb22d93041) |

> **On-chain parameter check (`cast call`):** `LOG_TRACE_LEN = 10`, `LOG_BLOWUP = 5`, `FRI_NUM_ROUNDS = 7`, `FRI_NUM_QUERIES = 34`, `FRI_POW_BITS = 20`, `EXPECTED_PROOF_LEN = 120756`, `MERKLE_TREE_LEVELS = 20`. All **6 / 6** contracts verified `exact_match` (`creationMatch` + `runtimeMatch`) on Sourcify.
>
> *Note on superseded pre-fix `4/8/40/20` deployment (blocks `12285655`–`12285659`):* `StarkVerifier` `0x5C7b962dce4CCd10C9f13B834DfC4C8DA9dd9830` and `0.01 ETH` pool `0x5F742E06FDC2f206fFFBdc97A3D2c880747c3B60` were superseded after exposing the 128 KiB P2P mempool cap (`0.05 Sepolia ETH` from the initial 5 test deposits remains recorded with its 5 private notes archived safely offline).

---

## 3. Live Sepolia Deposits & Multi-Leaf Root Parity (7 / 7 Passed)

Every live deposit was checked immediately at its confirmed block against **both** the native Rust CLI (`prover-zk root`) and the browser WASM module (`prover-wasm` `build_merkle_root`) — **7 / 7 exact 256-bit Merkle root matches**.

| Pool | Leaf | Depositor Role | Block | Gas Used | Root Parity (`EVM == CLI == WASM`) | Deposit Tx Hash |
|---|---|---|---|---|---|---|
| `0.01 ETH` | `0` | `DepositorA` | `12285807` | `2,564,190` | **EXACT MATCH** (`0x249cc388...`) | [`0xea8afe4b...ac05f5`](https://sepolia.etherscan.io/tx/0xea8afe4b95e4430dd9b34cdce2488ccf4dee677cb0113461dcef3b6b77ac05f5) |
| `0.01 ETH` | `1` | `DepositorB` | `12285808` | `2,456,208` | **EXACT MATCH** (`0x752a4bc0...`) | [`0x876bfa17...3b3ea8`](https://sepolia.etherscan.io/tx/0x876bfa17e0c138a35d2063ed57cca37f9fd98b6c69f3d661f1ba8a89a13b3ea8) |
| `0.01 ETH` | `2` | `DepositorA` | `12285809` | `2,456,198` | **EXACT MATCH** (`0x2b9399df...`) | [`0xa50f618d...f64925`](https://sepolia.etherscan.io/tx/0xa50f618d320fb6ec97ae8c15266c6e2ae3e538f97e02ff58604dad5f75f64925) |
| `0.01 ETH` | `3` | `DepositorB` | `12285810` | `2,446,136` | **EXACT MATCH** (`0x198fdc47...`) | [`0x19207a7c...47ff721`](https://sepolia.etherscan.io/tx/0x19207a7c14b4d8d1b7c1b5ef2f85e10824a7d8402df510f0c5c85ce9f47ff721) |
| `0.01 ETH` | `4` | `DepositorA` | `12285812` | `2,456,176` | **EXACT MATCH** (`0x0d0ec181...`) | [`0xbe33f0ef...807fc2`](https://sepolia.etherscan.io/tx/0xbe33f0ef423af48cc781c6bd66b78d2d2338b78b9630591e23017bb565807fc2) |
| `0.1 ETH` | `0` | `DepositorA` | `12285839` | `2,564,190` | **EXACT MATCH** | [`0xf34a2a1f...b54fa5`](https://sepolia.etherscan.io/tx/0xf34a2a1f9a83c12b70e8e5277b96f4fb5306f407a76009db57b1e18c28b54fa5) |
| `1 ETH` | `0` | `DepositorA` | `12285846` | `2,564,190` | **EXACT MATCH** | [`0x6d1d93a4...d7429`](https://sepolia.etherscan.io/tx/0x6d1d93a452deece7d7b98d7752f228645ac92d9948e97b932e083b00c84d7429) |

---

## 4. Live Sepolia Red-Team Attack Suite (6 / 6 Attack Classes — 7 Live On-Chain Reverts)

Every attack was verified **both** via `eth_call` (decoding the exact Solidity custom error selector) **and** by broadcasting a live transaction from `Attacker` (`0x22d1cdc5ED6555715689a5C199AC4C009D6175Cd`) on Sepolia and asserting `receipt.status == 0x0`:

| Attack | Target Vector | Decoded Solidity Revert Error | Status | Block | Gas Used | Live Sepolia Revert Tx Hash |
|---|---|---|---|---|---|---|
| **Attack 1** | Non-canonical commitment deposit (`limb 0 = 2130706433 = P`) | `NonCanonicalCommitment(bytes32)` | **REVERTED (`0x0`)** | `12285815` | `34,541` | [`0xf456f16d...b77f8a`](https://sepolia.etherscan.io/tx/0xf456f16d5f94e6aeaf6eda1b4c7ea8110949ec8afb9c05fed57c8b6280b77f8a) |
| **Attack 2** | Front-run recipient substitution (valid leaf-2 proof -> `Attacker`) | `AirConstraintMismatch(uint256,uint256)` | **REVERTED (`0x0`)** | `12285816` | `7,758,744` | [`0xa61da567...061207`](https://sepolia.etherscan.io/tx/0xa61da56783c41787f6131d6d31cdcfa35a4d5d0837aa7fa3060094fb93061207) |
| **Attack 3a** | Fee tampering (`+1 wei` on valid leaf-2 proof) | `AirConstraintMismatch(uint256,uint256)` | **REVERTED (`0x0`)** | `12285817` | `7,758,744` | [`0x93c360ab...a433f`](https://sepolia.etherscan.io/tx/0x93c360ab9ab75b6b93809ceed46f6b3e438711237aa3ee82de31847aa87a433f) |
| **Attack 3b** | Relayer substitution (`Attacker` as relayer on leaf-2 proof) | `AirConstraintMismatch(uint256,uint256)` | **REVERTED (`0x0`)** | `12285818` | `7,758,744` | [`0xfcc00f9f...d7412`](https://sepolia.etherscan.io/tx/0xfcc00f9fc036cb469458e7843cb721a5964ca2623537b688cada1a75a4ad7412) |
| **Attack 4** | Single-bit flip in `120,756 B` proof (`byte[1024] ^= 0x01`) | `InvalidPowWitness()` | **REVERTED (`0x0`)** | `12285819` | `7,758,744` | [`0x48f0e5e2...4786cf`](https://sepolia.etherscan.io/tx/0x48f0e5e2b4a9479e7e8f2a1159b1ed0c74490dfcce7e77d934337d6fc74786cf) |
| **Attack 5** | Unknown Merkle root (forged root bytes) | `UnknownMerkleRoot(bytes32)` | **REVERTED (`0x0`)** | `12285828` | `7,758,744` | [`0xad87d062...a675c`](https://sepolia.etherscan.io/tx/0xad87d062b423ea99b7c3d7bed6f19093cadc38ce6410708fd7e0bf479e7a675c) |
| **Attack 6** | Live double-spend replay of spent leaf-0 proof | `NullifierAlreadySpent(bytes32)` | **REVERTED (`0x0`)** | `12285830` | `7,758,744` | [`0x7d0fbed1...432ac2`](https://sepolia.etherscan.io/tx/0x7d0fbed1b365f4e67ea145c0bc3c10d653a555da26d78c0a7e5bcd2b72432ac2) |

*(Note: Reverted `withdraw` transactions with `120,996 B` calldata consume Sepolia's EIP-7623 calldata floor gas of `7,758,744 gas`.)*

---

## 5. Live Sepolia Withdrawals — Native Rust + Browser WASM + Relayer (7 / 7 Settled, Exact Wei Parity)

| Pool | Leaf | Prover Engine | Mode / Relayer | Recipient Payout | Relayer Fee | Proof Size | Calldata | Block | Gas Used | Withdrawal Tx Hash |
|---|---|---|---|---|---|---|---|---|---|---|
| `0.01 ETH` | `0` | `prover-zk` | Direct (`0` fee) | `+0.01 ETH` -> `FreshRecipient1` | `0 ETH` | **`120,756 B`** | `120,996 B` | `12285829` | `8,073,610` | [`0x8863f369...729198`](https://sepolia.etherscan.io/tx/0x8863f369aacfb55dfa83c170be6a07c8961511f3ba3f2b207a035cd224729198) |
| `0.01 ETH` | `1` | **`prover-wasm` (WASM!)** | Relayed (`Relayer`) | `+0.009 ETH` -> `FreshRecipient2` | `+0.001 ETH` | **`120,756 B`** | `120,996 B` | `12285831` | `8,081,666` | [`0x8b676992...9159cb`](https://sepolia.etherscan.io/tx/0x8b67699291a24370454569e35cbcdb6176231932c24c1436caafb882429159cb) |
| `0.01 ETH` | `2` | `prover-zk` | Relayed (`Relayer`) | `+0.0095 ETH` -> `FreshRecipient2` | `+0.0005 ETH` | **`120,756 B`** | `120,996 B` | `12285833` | `7,898,241` | [`0x28a99823...92dbc4`](https://sepolia.etherscan.io/tx/0x28a99823d389571f8454096f430f6200ca0c40d2e0c074dadd563e743492dbc4) |
| `0.01 ETH` | `3` | `prover-zk` | Relayed (`Relayer`) | `+0.0095 ETH` -> `FreshRecipient3` | `+0.0005 ETH` | **`120,756 B`** | `120,996 B` | `12285834` | `8,072,225` | [`0x4b276187...5a187d`](https://sepolia.etherscan.io/tx/0x4b2761874c8a6778fbfc947d769a26ec521457b374e9ff18f90bff52905a187d) |
| `0.01 ETH` | `4` | `prover-zk` | Relayed (`Relayer`) | `+0.0095 ETH` -> `FreshRecipient3` | `+0.0005 ETH` | **`120,756 B`** | `120,996 B` | `12285835` | `7,896,884` | [`0x753ae37e...aa00d2`](https://sepolia.etherscan.io/tx/0x753ae37e841354d320bbaef5983f738db2fd5d142bf48491ab1b82676baa00d2) |
| `0.1 ETH` | `0` | `prover-zk` | Relayed (`Relayer`) | `+0.099 ETH` -> `FreshRecipient3` | `+0.001 ETH` | **`120,756 B`** | `120,996 B` | `12285845` | `7,894,717` | [`0x6476e6f0...bfd94d`](https://sepolia.etherscan.io/tx/0x6476e6f0472b450395c05b7e95c1ef547dac52894001ea2cfb48e70640bfd94d) |
| `1 ETH` | `0` | `prover-zk` | Relayed (`Relayer`) | `+0.995 ETH` -> `FreshRecipient4` | `+0.005 ETH` | **`120,756 B`** | `120,996 B` | `12285847` | `8,088,077` | [`0x71a90fe8...88a892`](https://sepolia.etherscan.io/tx/0x71a90fe8f39e3e4475ef78d1d8ce10700d28a74d95935a71b845a7f2e488a892) |

- **Exact Wei Accounting:** Every recipient balance delta (`DENOMINATION - fee`) and every relayer gross fee delta (`fee`) matched to the **exact wei** at `(blockNumber - 1) -> blockNumber`.
- **Browser WASM End-to-End Parity:** Leaf `1` of the `0.01 ETH` pool was generated completely inside `prover-wasm/pkg` (`prover_wasm_bg.wasm` in Node v22, `5,427 ms`, local `verify_proof_profile = true`) and settled live on Ethereum Sepolia through the immutable Solidity `StarkVerifier` via `Relayer`.
- **Canonical Pool Balances After Suite:** `0.01 ETH` = **`0 wei`**, `0.1 ETH` = **`0 wei`**, `1 ETH` = **`0 wei`**, `10 ETH` = **`0 wei`**.

---

## 6. Live Tornado Cash Anonymity Parity Verification

Audited programmatically across all **14 live Sepolia transaction receipts** (7 deposits + 7 withdrawals):

1. **Minimal Event Log Footprint (100% Tornado Cash Parity):**
   - Every `deposit()` emitted **exact 1 `StarkPool` log**: `Deposit(bytes32 indexed commitment, uint32 leafIndex, uint256 timestamp)` (`2` topics, `64 B` data).
   - Every `withdraw()` emitted **exact 1 `StarkPool` log**: `Withdrawal(address to, bytes32 nullifierHash, address indexed relayer, uint256 fee)` (`2` topics, `96 B` data) — zero commitment, zero leaf index, zero path bits, zero extra metadata.
   - *(All other logs in receipts are protocol-level EIP-7708 native ETH `Transfer` logs from system address `0xfffffffffffffffffffffffffffffffffffffffe`, identically emitted on Sepolia for any native ETH transfer including Tornado Cash.)*
2. **Strictly Constant Proof & Calldata Size:**
   - Unique proof byte lengths across all 7 withdrawals (leaves `0, 1, 2, 3, 4` across `0.01 / 0.1 / 1 ETH` pools, both native Rust and browser WASM): **`[ 120,756 B ]`**.
   - Unique ABI calldata byte lengths: **`[ 120,996 B ]`**.
3. **Zero On-Chain Depositor-to-Recipient Link (Relayed Withdrawals):**
   - For all 6 relayed withdrawals (`0.01 ETH` leaves `1–4`, `0.1 ETH`, `1 ETH`), `tx.from == Relayer` and `tx.to == StarkPool`. Recipients `FreshRecipient2`, `FreshRecipient3`, and `FreshRecipient4` had zero prior on-chain transactions or ETH transfers touching `DepositorA` or `DepositorB`.
4. **Witness-Independent Gas Usage:**
   - **Warm-recipient withdrawals** (leaves `2, 4` on `0.01 ETH` + leaf `0` on `0.1 ETH`): `7,894,717` – `7,898,241 gas` (total spread **`3,524 gas` = `0.045%`**, attributable solely to random zero-byte density in FRI/Merkle proof bytes).
   - **Cold brand-new EOA withdrawals** (leaves `0, 1, 3` on `0.01 ETH` + leaf `0` on `1 ETH`): `8,072,225` – `8,088,077 gas` (spread **`15,852 gas` = `0.20%`**, reflecting Sepolia's ~`176,000 gas` new-account state-creation cost on first payout to an empty EOA).

---

## 7. Historical `v0.1` Web Interface Wiring (Superseded by `v0.2` `zerocurve.deployments.v5` in Section 0)

- Updated `web/src/config/deployments.ts` (`sepolia`, `zerocurve.deployments.v3`) with:
  - `verifierAddress`: `0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b`
  - `pools`: `'0.01': 0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a`, `'0.1': 0xB9390846713517c6AEc49F22F744470E02178412`, `'1': 0x8275c14D54eaEa0Dd584e42E4f94c5D2De72b14E`, `'10': 0xE25B21BA34BeFEd23Df965C80D291a861F9d3577`, `'100': 0x83943C91feD7c404227A4Af17451F9Cb22d93041`
  - `deployBlock`: `12285790n`
  - `defaultRpcUrl`: `https://ethereum-sepolia-rpc.publicnode.com`
  - Default Sepolia Relayer URL in `WithdrawTab.tsx`: `https://relay-sepolia.zerocurve.org`
- Updated `web/src/config/denominations.ts` and `web/src/components/SecurityPanel.tsx` for all 5 denominations (`0.01 / 0.1 / 1 / 10 / 100 ETH`) and the `5/7/34/20` (`120,756 B`) L1-P2P default profile.
- Verified `cd web && npm run typecheck && npm run build` passes with **0 TypeScript/Vite errors**, bundles the rebuilt `5/7/34/20` `prover_wasm_bg.wasm` into `web/dist/assets/`, embeds all 6 canonical Sepolia addresses, and uses strictly relative IPFS-safe `./assets/...` paths with zero localhost fetches.

---

## 8. Sepolia ETH Recovery & Final Sweep Accounting

All 8 ephemeral test wallets were swept back to `0xBea8aA329C10de11eDecB8967A547425a38C8AF0` (blocks `12285848`–`12285855`):

| Wallet Role | Swept ETH | Residual Dust | Sweep Tx Hash |
|---|---|---|---|
| `DepositorA` | `0.039436037062029228 ETH` | `0.00000042 ETH` | [`0xae4cdb74...d27c15`](https://sepolia.etherscan.io/tx/0xae4cdb7455f5366727fdbdda1a8cceece1eea53e613bfc0f4e0c04ed18d27c15) |
| `DepositorB` | `0.009803060923957352 ETH` | `0.00000042 ETH` | [`0x34922f97...3e3bd93`](https://sepolia.etherscan.io/tx/0x34922f97ab6b68501d7ef937e75bd1323609dad674caa55d5465ae6433e3bd93) |
| `FreshRecipient1` | `0.009999159901132000 ETH` | `0.00000042 ETH` | [`0x416f2b9e...71b26d3`](https://sepolia.etherscan.io/tx/0x416f2b9e3049337686419af851f60c8bc4afc52092e14aa73c021208871b26d3) |
| `FreshRecipient2` | `0.018499159889288000 ETH` | `0.00000042 ETH` | [`0xa190c21c...5e15f17`](https://sepolia.etherscan.io/tx/0xa190c21c01a3190103e0b113d5a952f56a2fd2e955f6a376487bff4855e15f17) |
| `FreshRecipient3` | `0.117999159876940000 ETH` | `0.00000042 ETH` | [`0x57856499...325694`](https://sepolia.etherscan.io/tx/0x57856499ebe704a79aa10a46d2fdf3da47696515286fc5e6cca0777523325694) |
| `FreshRecipient4` | `0.994999159867280000 ETH` | `0.00000042 ETH` | [`0xa457512f...e3a049`](https://sepolia.etherscan.io/tx/0xa457512fe859eaf36a1223a6e644cfde08f66c2f82e7b9e6a7876b8bbce3a049) |
| `Relayer` | `0.037540472772606654 ETH` | `0.00000042 ETH` | [`0xb73f861d...4bd838`](https://sepolia.etherscan.io/tx/0xb73f861d53dd172a53c9f6f7ff87c32977030c6ce6191c07455f64008f4bd838) |
| `Attacker` | `0.019066681139073443 ETH` | `0.00000042 ETH` | [`0x2e99b03c...7fd9b`](https://sepolia.etherscan.io/tx/0x2e99b03c0431ecfdb786e9233192c9048cbe6253818d7ec18c50eb183f87fd9b) |

- **Initial Deployer Balance:** `2.200000000000000000 ETH`
- **Final Recovered Deployer Balance (`0xBea8aA329C10de11eDecB8967A547425a38C8AF0`):** **`2.145062160779261849 ETH`**
- **Delta Breakdown:** `0.050000 ETH` in superseded `4/8/40/20` `0.01 ETH` pool (all 5 notes preserved offline) + `0.004937839220738151 ETH` total network gas & sweep dust across 10 contract deployments and 35+ live Sepolia transactions. **Zero Sepolia ETH lost in any canonical pool (`0 wei` remaining across all 4 pools).**

---

## 9. `100 ETH` Pool Deployment, Live Zero-Log Sepolia Relayer & 39-Leaf Ring-Buffer Rollover Verification (`2026-12-07`)

Following Round 3 adversarial verification, three live Sepolia production-readiness milestones were executed and verified on-chain:

### 9.1 `StarkPool 100 ETH` Deployment & Sourcify `exact_match`
- **Address:** `0x83943C91feD7c404227A4Af17451F9Cb22d93041` (reusing the immutable `5/7/34/20` `StarkVerifier` `0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b`)
- **Block & Deploy Tx:** Block `12288954`, tx [`0xe06d405f0261c4244b8a2b1c172f654a8cc8509b43b242d2e09fe6dbda48ee03`](https://sepolia.etherscan.io/tx/0xe06d405f0261c4244b8a2b1c172f654a8cc8509b43b242d2e09fe6dbda48ee03)
- **Verification:** Sourcify **`exact_match`** (`matchId = 61093942`) — completing all 5 classic Tornado Cash denominations (`0.01`, `0.1`, `1`, `10`, `100 ETH`) on Sepolia.

### 9.2 Live Zero-Log Sepolia Relayer (`relay-sepolia.zerocurve.org`)
- **Endpoint:** `https://relay-sepolia.zerocurve.org` (`GET /status`, `POST /relay`)
- **Dedicated Burner EOA:** `0xC92dCFE401CCD2888EEA5a8aC643B334524fbc14`
- **Confirmed Live Relayed Withdrawal:** `0.01 ETH` pool (`0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a`), `leaf 9` -> brand-new `0 ETH` recipient `0x05b844e29574BbC58b0eFB869dA47E5FdCFF938b`:
  - **Tx Hash:** [`0xd0d4acc17aaa9d4bcecc618149849b4f416d4a4a115bd07b3c0613081ad52bdd`](https://sepolia.etherscan.io/tx/0xd0d4acc17aaa9d4bcecc618149849b4f416d4a4a115bd07b3c0613081ad52bdd)
  - **Outcome:** `status = 0x1`, `gasUsed = 8,082,540`, on-chain `isSpent(nullifierHash) == true`
- **Mempool Priority-Fee Hardening:** Live Sepolia observation showed `eth_maxPriorityFeePerGas` occasionally returning `2 wei`, stalling `~121 KiB` / `~9.4M gas` withdrawal transactions in the mempool. `relayer/` now enforces a configurable `MIN_PRIORITY_FEE_WEI` floor (default `100_000_000` wei = `0.1 gwei`, with `maxFeePerGas >= 2 * maxPriorityFeePerGas`).

### 9.3 Live 39-Leaf `ROOT_HISTORY_SIZE = 30` Ring-Buffer Eviction Verification
- Executed **39 live deposits** on `StarkPool 0.01 ETH` (`0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a`), wrapping the 30-slot Merkle root ring buffer past its full capacity on live Sepolia:
  - **`prefix = 9` root (evicted boundary):** `0x0d77a4e56ce62d23354235311ae7171a563860d87874cb6546035d47408b3311` -> `isKnownRoot == false`
  - **`prefix = 10` root (oldest retained boundary):** `0x04f6a6bc481eb1e871540e264bd42fda02c921944e80b16860bcab13142733b0` -> `isKnownRoot == true`
- Confirms exact on-chain `ROOT_HISTORY_SIZE = 30` ring-buffer wraparound parity with zero off-by-one drift.
