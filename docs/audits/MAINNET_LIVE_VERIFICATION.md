# ZeroCurve `v0.2` (`Ext6` `5/7/33/20`) — First Live Ethereum Mainnet End-to-End Verification

- **Date (UTC):** `2026-12-08`
- **Network:** Ethereum Mainnet (`chainId = 1`)
- **Git Commit Deployed:** `f55e83b` (Solidity `0.8.28`, `via_ir = true`, `optimizer_runs = 200`, `evm_version = cancun`, `REPRODUCIBLE_BUILD_MANIFEST.json` `27/27` pass)
- **Active Security Profile (`v0.2`):** **`Ext6` `5/7/33/20` Curve-Free Post-Quantum ZK-STARK** — KoalaBear base field $p = 2^{31} - 2^{24} + 1 = \texttt{0x7f000001}$, degree-6 cyclotomic extension $\Phi_{18}(X) = X^6 - X^3 + 1$, `LOG_TRACE_LEN = 10`, `LOG_BLOWUP = 5`, `FRI_NUM_ROUNDS = 7`, `FRI_NUM_QUERIES = 33`, `FRI_POW_BITS = 20`, `EFFECTIVE_DIGEST_BYTES = 32`, `DOMAIN_SHIFT = 3`, `EXPECTED_PROOF_LEN = 124,124 B`
- **Cryptographic Soundness (`v0.2`):** **`101.87 bits`** proven classical BCIKS20 / **`102.5 bits`** Johnson query / **`173 bits`** conjectured / **`~51 bits`** post-quantum QROM (zero elliptic curves, zero trusted setup, immune to Shor's algorithm)
- **Source Verification:** **2 / 2 `exact_match`** on Sourcify v2 (`chainId = 1`, both `creationMatch: exact_match` and `runtimeMatch: exact_match`)
- **Live On-Chain Withdrawal Result:** **`124,124 B`** ZK-STARK proof (`124,471 B` signed EIP-1559 RLP transaction, `6,601 B` below the `131,072 B` DevP2P `eth/68` gossip limit) propagated over the public Ethereum Mainnet P2P mempool and settled in **`11,104,526 gas`** (`5,672,690 gas` / `33.8%` headroom below Ethereum Fusaka EIP-7825's `16,777,216` per-transaction gas cap)
- **Live Adversarial Suite:** **`14 / 14` PASS** executed directly against live Ethereum Mainnet state via `eth_call`
- **Contract Immutability:** Zero `owner`, zero `admin`, zero `governance`, zero `pause`, zero proxies, zero elliptic curves, zero trusted setup

> **Scope & Safety Notice:** This live Ethereum Mainnet execution verified ZeroCurve `v0.2` end-to-end with real ETH prior to deploying the upcoming **`1 ETH` Mainnet Soundness Challenge** ([`zerocurve.org/challenge.html`](https://zerocurve.org/challenge.html)). The live **`0.01 ETH` Mainnet pool** (`0x3AbDA7E930d434FF1744805186EDd09639c4aeB8`) is **live in Experimental Beta on [`app.zerocurve.org`](https://app.zerocurve.org) with direct self-withdrawal** (unaudited; experimental beta banner). Larger denominations (`0.1`, `1`, `10`, and `100 ETH`) and a public Mainnet relayer remain pending independent external human audits and private-RPC deployment.

---

## 1. Context & Scope

ZeroCurve `v0.2` is a curve-free, post-quantum Ethereum L1 ETH privacy pool verified directly in native EVM/Yul without elliptic curves or a trusted setup. Following unanimous **3/3 GO (0 Critical / 0 High / 0 Medium)** Pre-Honeypot hostile red-team audits and `27/27` reproducible build manifest verification at commit `f55e83b`, we executed the protocol's first live real-ETH end-to-end deployment, source verification, deposit, `124,124 B` ZK-STARK proof verification, withdrawal settlement, and 14-test adversarial battery directly on **Ethereum Mainnet (`chainId = 1`)** on `2026-12-08` UTC.

| Parameter | Verified Value |
|---|---|
| **Protocol & Profile** | ZeroCurve `v0.2` — `Ext6` `5/7/33/20` (`KoalaBear` $p = 2^{31} - 2^{24} + 1 = \texttt{0x7f000001}$, $\Phi_{18}(X) = X^6 - X^3 + 1$) |
| **Pinned Git Commit** | `f55e83b` (`REPRODUCIBLE_BUILD_MANIFEST.json` `27/27` pass) |
| **Compiler & EVM Target** | Solidity `0.8.28`, `via_ir = true`, `optimizer_runs = 200`, `evm_version = cancun` |
| **Soundness Bounds** | `101.87 bits` proven classical BCIKS20 · `102.5 bits` Johnson query · `173 bits` conjectured · `~51 bits` post-quantum QROM |
| **Proof Wire Size** | `124,124 B` constant (`EXPECTED_PROOF_LEN = 124124`) |
| **Network & Date** | Ethereum Mainnet (`chainId = 1`), `2026-12-08` UTC |
| **Deployer EOA** | `0xe9583bF135F86cc4D505bF62916B9aE54DF0C009` |
| **Initial Deployer Balance** | `0.020658459537379615 ETH` |
| **Final Deployer Balance** | `0.017121126457765630 ETH` (total cumulative gas across all 4 Mainnet txs = `0.003537333 ETH`) |
| **Web Client Mainnet Status** | `0.01 ETH` pool (`0x3AbDA7E930d434FF1744805186EDd09639c4aeB8`) is live in **Experimental Beta** on `app.zerocurve.org` with direct self-withdrawal; larger denominations (`0.1 / 1 / 10 / 100 ETH`) and a public Mainnet relayer remain pending independent external human audits and private-RPC deployment |

---

## 2. Live Mainnet Contracts & Sourcify `exact_match` Verification

Both contracts deployed cleanly on Ethereum Mainnet with deterministic bytecode matching `REPRODUCIBLE_BUILD_MANIFEST.json` byte-for-byte, and both achieved **Sourcify v2 `exact_match`** (`creationMatch: exact_match` and `runtimeMatch: exact_match`) on `chainId = 1`.

| Contract | Mainnet Address (`chainId = 1`) | Block & UTC Timestamp | Gas Used | Eff. Gas Price | Tx Fee | Runtime Bytecode | Verification |
|---|---|---|---|---|---|---|---|
| **Canonical `StarkVerifier` `v0.2`** (`Ext6` `5/7/33/20`) | `0xB0838abB6375157F1fbbB51283518779D2f340a3` | `26588662` (`2026-12-08T23:10:23Z`) | `4,770,065` | `175,027,878 wei` (`~0.175 gwei`) | `0.000834894 ETH` | `21,802 bytes` (`2,774 B` under `24,576 B` EIP-170 cap) | [Etherscan](https://etherscan.io/address/0xB0838abB6375157F1fbbB51283518779D2f340a3) · [Sourcify (`exact_match`, `#61233637`)](https://repo.sourcify.dev/1/0xB0838abB6375157F1fbbB51283518779D2f340a3) |
| **Smoke-Test `StarkPool`** (`0.01 ETH`, depth 20, pull-payment, `ROOT_HISTORY_SIZE = 100`) | `0x3AbDA7E930d434FF1744805186EDd09639c4aeB8` | `26588664` (`2026-12-08T23:10:47Z`) | `3,231,593` | `170,582,185 wei` (`~0.171 gwei`) | `0.000551252 ETH` | `12,275 bytes` (exact manifest match) | [Etherscan](https://etherscan.io/address/0x3AbDA7E930d434FF1744805186EDd09639c4aeB8) · [Sourcify (`exact_match`, `#61233835`)](https://repo.sourcify.dev/1/0x3AbDA7E930d434FF1744805186EDd09639c4aeB8) |

### Full Mainnet Deployment Transaction Hashes

- **`StarkVerifier` Deploy Tx (Status `0x1` Success):** [`0x64e4c19b972cd36f98a09a5ec6cbebd7791682a18a64450e578c1dfc4f2f0b9d`](https://etherscan.io/tx/0x64e4c19b972cd36f98a09a5ec6cbebd7791682a18a64450e578c1dfc4f2f0b9d) (Block `26588662`, `2026-12-08T23:10:23Z`)
- **`StarkPool` (`0.01 ETH`) Deploy Tx (Status `0x1` Success):** [`0x7f48f7eba246b6592a26ce6f6c9a45b6d646535ae59eeacdaf0b0be2256466e0`](https://etherscan.io/tx/0x7f48f7eba246b6592a26ce6f6c9a45b6d646535ae59eeacdaf0b0be2256466e0) (Block `26588664`, `2026-12-08T23:10:47Z`)

> **Canonical Verifier Reuse for the `1 ETH` Soundness Challenge:** `StarkVerifier` (`0xB0838abB6375157F1fbbB51283518779D2f340a3`) is completely stateless, immutable, and ownerless. It will directly back the upcoming **`1 ETH` Mainnet Soundness Challenge** `StarkPool` without redeploying verifier bytecode.

---

## 3. All 15 On-Chain Immutables Verified via Live Mainnet `eth_call`

Immediately after deployment, all 15 immutable configuration getters and initial state slots were queried directly against live Ethereum Mainnet via `eth_call`:

| # | Contract | On-Chain Getter | Verified Live Mainnet Return Value | Status |
|---|---|---|---|---|
| 1 | `StarkVerifier` | `EXT_DEGREE()` | `6` | PASS |
| 2 | `StarkVerifier` | `LOG_TRACE_LEN()` | `10` | PASS |
| 3 | `StarkVerifier` | `LOG_BLOWUP()` | `5` | PASS |
| 4 | `StarkVerifier` | `FRI_NUM_ROUNDS()` | `7` | PASS |
| 5 | `StarkVerifier` | `FRI_NUM_QUERIES()` | `33` | PASS |
| 6 | `StarkVerifier` | `FRI_POW_BITS()` | `20` | PASS |
| 7 | `StarkVerifier` | `EFFECTIVE_DIGEST_BYTES()` | `32` | PASS |
| 8 | `StarkVerifier` | `DOMAIN_SHIFT()` | `3` | PASS |
| 9 | `StarkVerifier` | `EXPECTED_PROOF_LEN()` | `124124` | PASS |
| 10 | `StarkPool` | `DENOMINATION()` | `10000000000000000` (`0.01 ETH`) | PASS |
| 11 | `StarkPool` | `LEVELS()` | `20` | PASS |
| 12 | `StarkPool` | `ROOT_HISTORY_SIZE()` | `100` | PASS |
| 13 | `StarkPool` | `RECIPIENT_TRANSFER_GAS_LIMIT()` | `100000` | PASS |
| 14 | `StarkPool` | `VERIFIER()` | `0xB0838abB6375157F1fbbB51283518779D2f340a3` | PASS |
| 15 | `StarkPool` | `nextIndex()` (pre-deposit) | `0` | PASS |

---

## 4. Live Mainnet `0.01 ETH` Deposit & On-Chain / Rust Merkle Root Parity

A real `0.01 ETH` deposit was broadcast to the live Mainnet smoke-test `StarkPool` (`0x3AbDA7E930d434FF1744805186EDd09639c4aeB8`) and its resulting depth-20 Poseidon2 Merkle root was checked bit-for-bit against the native Rust prover:

| Field | Verified Live Mainnet Evidence |
|---|---|
| **Deposit Tx Hash** | [`0x4b5dd51ae8cd3a66c1f01819039480a8c77f3b4c421ac2420418e566fb13a129`](https://etherscan.io/tx/0x4b5dd51ae8cd3a66c1f01819039480a8c77f3b4c421ac2420418e566fb13a129) |
| **Block & Timestamp** | Block `26588677` (`2026-12-08T23:13:23Z`), Status: `0x1` (Success) |
| **Deposited Value** | `0.01 ETH` (`10,000,000,000,000,000 wei`) |
| **Gas Used / Price / Fee** | `2,158,274 gas` · `177,430,415 wei` (`~0.177 gwei`) · `0.000382944 ETH` |
| **Commitment (Leaf Index `0`)** | `0x29cd0ced7bba2cf70aed7b5877a2675909070f8d520f18b0798f05db40e29cca` |
| **Post-Deposit `nextIndex()`** | `1` |
| **Live On-Chain `getLastRoot()`** | `0x4f8f5684380797205eb19a5f3235b63b66a22341728d00b83c20a2c734843e5a` |
| **Rust Prover `Poseidon2` Root** | `0x4f8f5684380797205eb19a5f3235b63b66a22341728d00b83c20a2c734843e5a` (**Bit-for-bit exact match**) |

---

## 5. Live Mainnet `124,124 B` ZK-STARK Proof Generation & Withdrawal Settlement

The native Rust prover (`stark-eth-pool-prover`) generated and locally self-verified the `chainId = 1` withdrawal proof in **`1,271 ms` (`1.27 s`)** at the exact constant size of **`124,124 bytes`** (`conj=173b`, `johnson_q=102.5b`, `bciks20=101.87b`).

The signed EIP-1559 withdrawal transaction propagated through the **public Ethereum Mainnet P2P mempool** (with zero private-builder special-casing required for size acceptance) and confirmed within **2 blocks**:

| Field | Verified Live Mainnet Evidence |
|---|---|
| **Prover & Proof Generation Time** | Native Rust prover (`stark-eth-pool-prover`): `1,271 ms` (`1.27 s`), locally self-verified |
| **Proof Size & Soundness Profile** | `124,124 bytes` (`conj=173b`, `johnson_q=102.5b`, `bciks20=101.87b`) |
| **Public Nullifier Hash** | `0x4155b94622eb414a66c665b520c890617831afa82f46ea312e2399f85f54cf78` |
| **Withdrawal Tx Hash** | [`0x3b70d8b9a8dfb444e1dc091377da2908a64dd8dcd4edc3edbc362c09446b0b17`](https://etherscan.io/tx/0x3b70d8b9a8dfb444e1dc091377da2908a64dd8dcd4edc3edbc362c09446b0b17) |
| **Block & Timestamp** | Block `26588704` (`2026-12-08T23:18:47Z`), Status: `0x1` (Success) |
| **Signed EIP-1559 RLP Tx Size** | **`124,471 bytes`** (**`6,601 B`** below Ethereum's `131,072 B` DevP2P `eth/68` gossip limit; propagated over public Mainnet P2P mempool and confirmed within 2 blocks) |
| **Exact Mainnet Gas Used** | **`11,104,526 gas`** (**`5,672,690 gas`** / **`33.8%`** headroom below Ethereum Fusaka EIP-7825's `16,777,216` per-tx gas cap) |
| **Effective Gas Price / Tx Fee** | `159,236,250 wei` (`~0.159 gwei`) · `0.001768243 ETH` |

### Post-Withdrawal Settlement Verification (Block `26588705`)

- **`isSpent(0x4155b94622eb414a66c665b520c890617831afa82f46ea312e2399f85f54cf78)`:** **`true`**
- **`StarkPool` (`0x3AbDA7E930d434FF1744805186EDd09639c4aeB8`) ETH Balance:** **`0 wei`** (`0.01 ETH` returned in full to recipient)
- **Deployer (`0xe9583bF135F86cc4D505bF62916B9aE54DF0C009`) Final Balance:** **`0.017121126457765630 ETH`**

### Cumulative Mainnet Gas & Cost Ledger (All 4 Live Transactions)

| # | Transaction | Block | Gas Used | Eff. Gas Price | Tx Fee (ETH) | Tx Hash |
|---|---|---|---|---|---|---|
| 1 | Deploy `StarkVerifier` | `26588662` | `4,770,065` | `175,027,878 wei` (`~0.175 gwei`) | `0.000834894` | [`0x64e4c19b...2f0b9d`](https://etherscan.io/tx/0x64e4c19b972cd36f98a09a5ec6cbebd7791682a18a64450e578c1dfc4f2f0b9d) |
| 2 | Deploy `StarkPool` (`0.01 ETH`) | `26588664` | `3,231,593` | `170,582,185 wei` (`~0.171 gwei`) | `0.000551252` | [`0x7f48f7eb...466e0`](https://etherscan.io/tx/0x7f48f7eba246b6592a26ce6f6c9a45b6d646535ae59eeacdaf0b0be2256466e0) |
| 3 | `deposit()` (`0.01 ETH`, leaf `0`) | `26588677` | `2,158,274` | `177,430,415 wei` (`~0.177 gwei`) | `0.000382944` | [`0x4b5dd51a...b13a129`](https://etherscan.io/tx/0x4b5dd51ae8cd3a66c1f01819039480a8c77f3b4c421ac2420418e566fb13a129) |
| 4 | `withdraw()` (`124,124 B` STARK) | `26588704` | `11,104,526` | `159,236,250 wei` (`~0.159 gwei`) | `0.001768243` | [`0x3b70d8b9...6b0b17`](https://etherscan.io/tx/0x3b70d8b9a8dfb444e1dc091377da2908a64dd8dcd4edc3edbc362c09446b0b17) |
| **Total** | **Full End-to-End Mainnet Lifecycle** | `26588662`–`26588704` | **`21,264,458`** | — | **`0.003537333`** | — |

---

## 6. 14 Live Adversarial & Boundary Tests on Ethereum Mainnet (`14 / 14` PASS)

All 14 adversarial, forgery, MEV, cross-chain replay, boundary, and double-spend tests were executed directly via `eth_call` against the live Ethereum Mainnet contracts and state:

| # | Test Case & Attack Vector | Target | Selector / Return | Decoded Custom Error / Outcome | Result |
|---|---|---|---|---|---|
| **#01** | Valid `StarkVerifier.verifyProof(...)` on live `chainId = 1` `124,124 B` proof | `StarkVerifier` | `0x...01` | `returns true` | **PASS** |
| **#02** | 1-bit flip mutation (proof byte offset `100`, `^= 0x01`) | `StarkVerifier` | `0xbcee93f7` | `AirConstraintMismatch(uint256,uint256)` | **PASS** |
| **#03** | Non-canonical KoalaBear limb injection (`0x7f000001 == p` at proof offset `64..68`) | `StarkVerifier` | `0xa07b203f` | `PackedExt6OutOfRange(uint256)` | **PASS** |
| **#04** | Truncated proof (`124,123 B`, 1 byte short of `124,124 B`) | `StarkVerifier` | `0x301b70fa` | `InvalidProofLength(124124, 124123)` | **PASS** |
| **#05** | MEV front-run recipient hijack (`recipient = 0x...dEaD`) | `StarkPool` | `0xbcee93f7` | `AirConstraintMismatch(uint256,uint256)` | **PASS** |
| **#06** | MEV front-run relayer/fee tamper (`relayer = 0x...dEaD`, `fee = 1 wei`) | `StarkPool` | `0xbcee93f7` | `AirConstraintMismatch(uint256,uint256)` | **PASS** |
| **#07** | Cross-chain replay (real locally-verified Sepolia `chainId = 11155111` proof submitted to Mainnet `chainId = 1`) | `StarkPool` | `0xbcee93f7` | `AirConstraintMismatch(uint256,uint256)` | **PASS** |
| **#08** | Unknown Merkle root (`0x1111...1111`) | `StarkPool` | `0x36df9094` | `UnknownMerkleRoot(bytes32)` | **PASS** |
| **#09** | Wrong deposit denomination (`msg.value = 0` vs `0.01 ETH`) | `StarkPool` | `0x506c68ee` | `InvalidDepositValue(0, 10000000000000000)` | **PASS** |
| **#10** | Duplicate commitment re-deposit (`0x29cd0ced...0e29cca`, `msg.value = 0.01 ETH`) | `StarkPool` | `0x2cdc62bd` | `CommitmentAlreadySubmitted(bytes32)` | **PASS** |
| **#11** | Zero commitment (`bytes32(0)`, `msg.value = 0.01 ETH`) | `StarkPool` | `0xcecf2554` | `InvalidZeroCommitment()` | **PASS** |
| **#12** | Pull-payment claim with zero pending balance (`claimPendingWithdrawal()`) | `StarkPool` | `0x969bf728` | `NothingToClaim()` | **PASS** |
| **#13** | Pre-broadcast full `StarkPool.withdraw(...)` simulation | `StarkPool` | `0x` | Succeeded (`0x`) | **PASS** |
| **#14** | Post-spend double-spend replay (replaying exact valid withdrawal tx after Block `26588704`) | `StarkPool` | `0x3c4f9111` | `NullifierAlreadySpent(0x4155b946...f54cf78)` | **PASS** |

---

## 7. Independent Public Verification Commands

Anyone can independently verify the deployed Ethereum Mainnet contracts, Sourcify `exact_match` metadata, on-chain immutables, and withdrawal settlement against any public Ethereum Mainnet RPC endpoint:

```bash
# 1. Verify local reproducible build manifest (27/27 checks at commit f55e83b)
./scripts/verify-reproducible-manifest.sh

# 2. Check Sourcify v2 exact_match on Ethereum Mainnet (chainId = 1)
curl -s https://sourcify.dev/server/v2/contract/1/0xB0838abB6375157F1fbbB51283518779D2f340a3 | jq '{match, creationMatch, runtimeMatch, matchId}'
curl -s https://sourcify.dev/server/v2/contract/1/0x3AbDA7E930d434FF1744805186EDd09639c4aeB8 | jq '{match, creationMatch, runtimeMatch, matchId}'

# 3. Verify live StarkVerifier immutables & post-settlement StarkPool state
RPC_URL="https://ethereum-rpc.publicnode.com"
cast call 0xB0838abB6375157F1fbbB51283518779D2f340a3 "EXPECTED_PROOF_LEN()(uint256)" --rpc-url "$RPC_URL"
cast call 0x3AbDA7E930d434FF1744805186EDd09639c4aeB8 "isSpent(bytes32)(bool)" 0x4155b94622eb414a66c665b520c890617831afa82f46ea312e2399f85f54cf78 --rpc-url "$RPC_URL"
cast balance 0x3AbDA7E930d434FF1744805186EDd09639c4aeB8 --rpc-url "$RPC_URL"

# 4. Inspect live Mainnet withdrawal receipt (Block 26588704, 11,104,526 gas)
cast receipt 0x3b70d8b9a8dfb444e1dc091377da2908a64dd8dcd4edc3edbc362c09446b0b17 --rpc-url "$RPC_URL"
```

---

## 8. Next Step: `1 ETH` Mainnet Soundness Challenge

With canonical `StarkVerifier` (`0xB0838abB6375157F1fbbB51283518779D2f340a3`) live and `exact_match`-verified on Ethereum Mainnet and the full `0.01 ETH` deposit → `124,124 B` ZK-STARK proof → P2P mempool → `11,104,526 gas` withdrawal lifecycle proven end-to-end:

1. **Next deployment:** Deploy the single-deposit **`1 ETH` Mainnet Soundness Challenge** `StarkPool` pointing directly at `0xB0838abB6375157F1fbbB51283518779D2f340a3` and publish its address, Sourcify `exact_match` link, and bait deposit tx hash on [`zerocurve.org/challenge.html`](https://zerocurve.org/challenge.html).
2. **Mainnet Experimental Beta & External Audit Gate:** The live `0.01 ETH` pool (`0x3AbDA7E930d434FF1744805186EDd09639c4aeB8`) is enabled in **Experimental Beta** on [`app.zerocurve.org`](https://app.zerocurve.org) with direct self-withdrawal. Larger denominations (`0.1`, `1`, `10`, and `100 ETH`) and a public Mainnet relayer remain pending independent external human cryptography/Solidity audits and private-RPC deployment. See [`THREAT_MODEL.md`](../THREAT_MODEL.md) and [`TORNADO_CASH_AUDIT_DELTA.md`](TORNADO_CASH_AUDIT_DELTA.md).
