# ZeroCurve `v0.1.0-alpha` — Ethereum Sepolia Testnet Deployment Plan

- **Release Target:** `v0.1.0-alpha` (Wave 2A audit-hardened contracts & prover + Wave 2B privacy-hardened browser WASM UI)
- **Target Network:** Ethereum Sepolia (`chainId = 11155111`, Prague EVM)
- **Cryptographic Profile:** Alpha Default `4/8/40/20` (`LOG_TRACE_LEN=10`, `LOG_BLOWUP=4`, `FRI_NUM_ROUNDS=8`, `FRI_NUM_QUERIES=40`, `FRI_POW_BITS=20`, `EFFECTIVE_DIGEST_BYTES=32`, `DOMAIN_SHIFT=3`, `MERKLE_TREE_LEVELS=20`, `EXPECTED_PROOF_LEN=140,516 B`)
- **Contract Immutability Guarantee:** Zero `owner`, `admin`, `guardian`, `pause`, or proxy upgrade keys. Once deployed, every contract is permanently immutable.

> **WARNING — ALPHA TESTNET ONLY**  
> This runbook is strictly for **Ethereum Sepolia testnet** (`chainId 11155111`). Mainnet (`chainId 1`) must remain `alphaLocked: true` in `web/src/config/deployments.ts` until Phase 4 external human audits and pre-mainnet hardening are complete.

---

## 1. Prerequisites & Tooling Verification

Verify exact toolchain versions before deploying so bytecode and Etherscan/Sourcify verification are 100% deterministic:

```bash
# Required tools
forge --version     # Foundry >= 1.10.x (solc 0.8.28 configured in contracts/foundry.toml)
cast --version
rustc --version     # Rust stable (for prover-zk CLI & prover-wasm)
wasm-pack --version # For rebuilding prover-wasm/pkg
node --version      # Node >= 20 LTS (for web/ static build)
ipfs --version      # Kubo / IPFS CLI (optional if pinning via Pinata API)
```

Verify local tests and contract sizes pass cleanly at the exact commit being released:

```bash
# 1. Solidity tests, fuzz suite & EIP-170 size check
cd contracts
forge build --sizes
# Expected: StarkVerifier = 18,670 B (< 24,576 B), StarkPool = 11,866 B (< 24,576 B)
forge test

# 2. Rust prover tests & release CLI build
cd prover-zk
cargo test --release
cargo build --release

# 3. Record exact release commit hash
git rev-parse HEAD
```

---

## 2. Fresh Burner Wallet, Sepolia ETH, RPC & Etherscan API Setup

Never reuse a personal or mainnet private key for testnet deployments. Use an isolated Foundry encrypted keystore (`cast wallet`) so the raw private key never sits in shell history or `.env` files.

### 2.1 Create an Isolated Deployer Burner Keystore & Test Accounts

```bash
# Generate a fresh encrypted keystore for the Sepolia deployer (prompts for password)
cast wallet new ~/.foundry/keystores --unsafe-password "" # Or omit --unsafe-password to set a strong passphrase
# Better: interactive password-protected import/creation
cast wallet new-mnemonic --words 12
cast wallet import zerocurve-sepolia-deployer --interactive

# Inspect deployer address
DEPLOYER_ADDR="$(cast wallet address --account zerocurve-sepolia-deployer)"
echo "Deployer address: $DEPLOYER_ADDR"
```

Create 3 separate fresh Sepolia test wallets (for post-deploy smoke testing — never reuse the depositor address as the withdrawal recipient):
- **Depositor A & Depositor B:** hold Sepolia ETH to test multi-leaf deposits.
- **Fresh Recipient R:** **0 ETH, zero prior transactions** (verifies clean withdrawal + relayer neutrality).
- **Relayer T:** holds ~`0.2` Sepolia ETH to pay L1 withdrawal gas (~`9.17M` gas per withdrawal).

### 2.2 Fund Wallets with Sepolia ETH

Estimated Sepolia gas & test-value budget:

| Operation | Measured Gas (Prague) | Est. Cost @ 5 gwei |
|---|---:|---:|
| Deploy shared `StarkVerifier` (`4/8/40/20`) | `4,096,636` | `~0.021 ETH` |
| Deploy 3 immutable `StarkPool` contracts (`0.01`, `0.1`, `1` ETH) | `3 × 3,143,144 = 9,429,432` | `~0.047 ETH` |
| Smoke test: 6 deposits (`2 × 0.01`, `2 × 0.1`, `2 × 1` ETH) | `6 × 2,150,000 = 12,900,000` | `~0.065 ETH` + `2.22 ETH` deposits |
| Smoke test: 3 withdrawals (direct + relayed) | `3 × 9,175,000 = 27,525,000` | `~0.138 ETH` |
| **Recommended Total Sepolia ETH Funding** | — | **`~0.25 ETH`** deployer + **`~2.5 ETH`** smoke testers |

Obtain Sepolia ETH from faucets (e.g., Alchemy Sepolia Faucet, Google Cloud Web3 Faucet, PoW Sepolia Faucet `sepolia-faucet.pk910.de`) and confirm balance:

```bash
export SEPOLIA_RPC_URL="https://eth-sepolia.g.alchemy.com/v2/<YOUR_KEY>"   # Or your own Sepolia node / Infura / Tenderly
export ETHERSCAN_API_KEY="<YOUR_ETHERSCAN_V2_API_KEY>"

cast chain-id --rpc-url "$SEPOLIA_RPC_URL"        # Must print: 11155111
cast balance "$DEPLOYER_ADDR" --ether --rpc-url "$SEPOLIA_RPC_URL"
```

---

## 3. Deploying Shared `StarkVerifier` + Faucet-Friendly Pools (`0.01`, `0.1`, `1` Sepolia ETH)

All three Sepolia pools share **one** immutable `StarkVerifier` deployment configured with the Wave 2A hardened Alpha default (`logTraceLen=10, logBlowup=4, friRounds=8, friQueries=40, friPowBits=20, digestBytes=32, domainShift=3`).

> **Why `0.01`, `0.1`, `1` Sepolia ETH?** Faucets typically dispense `0.05–0.5` Sepolia ETH per day. Deploying `0.01` and `0.1` ETH pools lets community testers try full deposit -> WASM STARK prove -> withdraw cycles immediately without hoarding testnet ETH, while the `1` ETH pool mirrors the canonical mainnet denomination.

### Step 3.1 — Deploy Shared `StarkVerifier` + `0.01 Sepolia ETH` Pool

```bash
cd contracts

# Dry-run simulation first (no --broadcast)
POOL_DENOMINATION=10000000000000000 \
MERKLE_TREE_LEVELS=20 \
VERIFIER_LOG_TRACE_LEN=10 \
VERIFIER_LOG_BLOWUP=4 \
VERIFIER_FRI_ROUNDS=8 \
VERIFIER_FRI_QUERIES=40 \
VERIFIER_FRI_POW_BITS=20 \
VERIFIER_DIGEST_BYTES=32 \
VERIFIER_DOMAIN_SHIFT=3 \
forge script script/Deploy.s.sol:Deploy \
  --rpc-url "$SEPOLIA_RPC_URL" \
  --account zerocurve-sepolia-deployer \
  -vv

# Live Sepolia broadcast + automatic Etherscan verification
POOL_DENOMINATION=10000000000000000 \
MERKLE_TREE_LEVELS=20 \
VERIFIER_LOG_TRACE_LEN=10 \
VERIFIER_LOG_BLOWUP=4 \
VERIFIER_FRI_ROUNDS=8 \
VERIFIER_FRI_QUERIES=40 \
VERIFIER_FRI_POW_BITS=20 \
VERIFIER_DIGEST_BYTES=32 \
VERIFIER_DOMAIN_SHIFT=3 \
forge script script/Deploy.s.sol:Deploy \
  --rpc-url "$SEPOLIA_RPC_URL" \
  --account zerocurve-sepolia-deployer \
  --broadcast \
  --verify \
  --etherscan-api-key "$ETHERSCAN_API_KEY" \
  -vv
```

Record the deployed addresses and exact deployment block number from `contracts/broadcast/Deploy.s.sol/11155111/run-latest.json`:

```bash
export VERIFIER_ADDR="$(jq -r '.transactions[] | select(.contractName == "StarkVerifier") | .contractAddress' broadcast/Deploy.s.sol/11155111/run-latest.json | head -n1)"
export POOL_001_ADDR="$(jq -r '.transactions[] | select(.contractName == "StarkPool") | .contractAddress' broadcast/Deploy.s.sol/11155111/run-latest.json | head -n1)"
export DEPLOY_BLOCK="$(jq -r '.receipts[0].blockNumber' broadcast/Deploy.s.sol/11155111/run-latest.json)"
export DEPLOY_BLOCK_DEC=$((DEPLOY_BLOCK))

echo "VERIFIER_ADDR=$VERIFIER_ADDR"
echo "POOL_001_ADDR=$POOL_001_ADDR"
echo "DEPLOY_BLOCK=$DEPLOY_BLOCK_DEC"
```

### Step 3.2 — Deploy `0.1 Sepolia ETH` Pool (Reusing `EXISTING_VERIFIER`)

```bash
EXISTING_VERIFIER="$VERIFIER_ADDR" \
POOL_DENOMINATION=100000000000000000 \
MERKLE_TREE_LEVELS=20 \
forge script script/Deploy.s.sol:Deploy \
  --rpc-url "$SEPOLIA_RPC_URL" \
  --account zerocurve-sepolia-deployer \
  --broadcast \
  --verify \
  --etherscan-api-key "$ETHERSCAN_API_KEY" \
  -vv

export POOL_01_ADDR="$(jq -r '.transactions[] | select(.contractName == "StarkPool") | .contractAddress' broadcast/Deploy.s.sol/11155111/run-latest.json | head -n1)"
echo "POOL_01_ADDR=$POOL_01_ADDR"
```

### Step 3.3 — Deploy `1 Sepolia ETH` Pool (Reusing `EXISTING_VERIFIER`)

```bash
EXISTING_VERIFIER="$VERIFIER_ADDR" \
POOL_DENOMINATION=1000000000000000000 \
MERKLE_TREE_LEVELS=20 \
forge script script/Deploy.s.sol:Deploy \
  --rpc-url "$SEPOLIA_RPC_URL" \
  --account zerocurve-sepolia-deployer \
  --broadcast \
  --verify \
  --etherscan-api-key "$ETHERSCAN_API_KEY" \
  -vv

export POOL_1_ADDR="$(jq -r '.transactions[] | select(.contractName == "StarkPool") | .contractAddress' broadcast/Deploy.s.sol/11155111/run-latest.json | head -n1)"
echo "POOL_1_ADDR=$POOL_1_ADDR"
```

### Step 3.4 — Verify Immutable On-Chain Invariants & Dual Verification (Etherscan + Sourcify)

Verify every constructor constant directly on Sepolia via `cast call`:

```bash
# Check StarkVerifier immutables
cast call "$VERIFIER_ADDR" "MERKLE_TREE_LEVELS()(uint32)" --rpc-url "$SEPOLIA_RPC_URL"    # Expect: 20
cast call "$VERIFIER_ADDR" "LOG_TRACE_LEN()(uint256)" --rpc-url "$SEPOLIA_RPC_URL"        # Expect: 10
cast call "$VERIFIER_ADDR" "LOG_BLOWUP()(uint256)" --rpc-url "$SEPOLIA_RPC_URL"           # Expect: 4
cast call "$VERIFIER_ADDR" "FRI_NUM_ROUNDS()(uint256)" --rpc-url "$SEPOLIA_RPC_URL"       # Expect: 8
cast call "$VERIFIER_ADDR" "FRI_NUM_QUERIES()(uint256)" --rpc-url "$SEPOLIA_RPC_URL"      # Expect: 40
cast call "$VERIFIER_ADDR" "FRI_POW_BITS()(uint256)" --rpc-url "$SEPOLIA_RPC_URL"         # Expect: 20
cast call "$VERIFIER_ADDR" "EXPECTED_PROOF_LEN()(uint256)" --rpc-url "$SEPOLIA_RPC_URL"   # Expect: 140516

# Check each StarkPool empty root matches SPEC-ZK.md zeros(20)
for P in "$POOL_001_ADDR" "$POOL_01_ADDR" "$POOL_1_ADDR"; do
  echo "Pool $P:"
  cast call "$P" "DENOMINATION()(uint256)" --rpc-url "$SEPOLIA_RPC_URL"
  cast call "$P" "VERIFIER()(address)" --rpc-url "$SEPOLIA_RPC_URL"
  cast call "$P" "LEVELS()(uint32)" --rpc-url "$SEPOLIA_RPC_URL"
  cast call "$P" "getLastRoot()(bytes32)" --rpc-url "$SEPOLIA_RPC_URL"
  # Expect: 0x2612446c621ea39f594b1db8096010342e5949594f7cfc1978fc5f8f1a1dacf0
done
```

Submit **Sourcify full-match verification** (in addition to Etherscan) so source metadata and bytecode hashes are independently verifiable on decentralized verification infrastructure:

```bash
VERIFIER_ARGS="$(cast abi-encode 'constructor(uint256,uint256,uint256,uint256,uint256,uint256,uint256)' 10 4 8 40 20 32 3)"

# Sourcify verification for StarkVerifier
forge verify-contract "$VERIFIER_ADDR" src/verifier/StarkVerifier.sol:StarkVerifier \
  --chain sepolia \
  --verifier sourcify \
  --constructor-args "$VERIFIER_ARGS"

# Sourcify verification for all 3 StarkPool instances
for PAIR in "$POOL_001_ADDR:10000000000000000" "$POOL_01_ADDR:100000000000000000" "$POOL_1_ADDR:1000000000000000000"; do
  ADDR="${PAIR%%:*}"
  DENOM="${PAIR##*:}"
  POOL_ARGS="$(cast abi-encode 'constructor(address,uint256,uint32)' "$VERIFIER_ADDR" "$DENOM" 20)"
  forge verify-contract "$ADDR" src/pool/StarkPool.sol:StarkPool \
    --chain sepolia \
    --verifier sourcify \
    --constructor-args "$POOL_ARGS"
done
```

*(If automatic `--verify` missed any contract on Etherscan due to propagation delay, re-run the same `forge verify-contract` command with `--verifier etherscan --etherscan-api-key "$ETHERSCAN_API_KEY" --watch`.)*

---

## 4. Frontend Configuration, Reproducible Build, Checksums & IPFS/ENS Release

### Step 4.1 — Update `web/src/config/deployments.ts` (and Denominations if Adding `0.01`)

1. Edit `web/src/config/deployments.ts` under `DEFAULT_DEPLOYMENTS.sepolia`:
   - Set `verifierAddress: '<VERIFIER_ADDR>'`.
   - Set `pools` to the deployed Sepolia pool addresses (`0.01`, `0.1`, `1` Sepolia ETH — if adding `'0.01'` as a Sepolia testnet denomination, ensure `web/src/config/denominations.ts` includes `'0.01'` for Sepolia or keep `'0.1'` and `'1'` primary and document `'0.01'` via Settings override).
   - Set `deployBlock: <DEPLOY_BLOCK_DEC>n` (critical so `eth_getLogs` starts at the exact deployment block rather than scanning 7M+ historical Sepolia blocks from `0n`).
   - Confirm `DEFAULT_DEPLOYMENTS.mainnet.alphaLocked === true`.
2. Ensure `prover-wasm/pkg` is compiled against the Wave 2A post-remediation `prover-zk` crate:

```bash
cd prover-wasm
wasm-pack build --target web --release
```

### Step 4.2 — Build Static Bundle & Generate SHA-256 Release Manifest

```bash
cd web
npm ci
npm run typecheck
npm run build

# Verify zero external CDN / font / telemetry references in compiled output
grep -rnE "fonts\.googleapis|cdn\.|analytics|gtag|segment\.io" dist/ && echo "FAIL: external URL found" || echo "PASS: 100% static self-contained bundle"

# Generate deterministic SHA-256 manifest for release verification
(cd dist && find . -type f | sort | xargs sha256sum) > ../SHA256SUMS-web-v0.1.0-alpha.txt
cat ../SHA256SUMS-web-v0.1.0-alpha.txt
```

### Step 4.3 — Pin `web/dist/` to IPFS & Configure DNSLink / ENS

```bash
# Option A: Local Kubo IPFS node (CIDv1 recommended for subdomain gateways)
CID="$(ipfs add -r -Q --cid-version=1 ./web/dist)"
echo "ZeroCurve v0.1.0-alpha IPFS CID: $CID"
ipfs pin add "$CID"

# Verify locally via IPFS gateway
curl -sI "http://127.0.0.1:8080/ipfs/${CID}/" | head -n 5
```

```bash
# Option B: Secondary redundancy pinning via Pinata (or Web3.Storage / Filebase)
# Upload dist/ folder via Pinata CLI or API and assert the returned CID matches $CID identically!
```

**DNSLink & ENS Configuration (`zerocurve.cash`, `zerocurve.org`, `zerocurve.eth`):**
1. **DNSLink TXT records** on `zerocurve.cash` and `zerocurve.org`:
   ```text
   _dnslink.zerocurve.cash.   300 IN TXT "dnslink=/ipfs/<CID>"
   _dnslink.zerocurve.org.    300 IN TXT "dnslink=/ipfs/<CID>"
   ```
   Verify propagation:
   ```bash
   dig +short TXT _dnslink.zerocurve.cash
   dig +short TXT _dnslink.zerocurve.org
   ```
2. **ENS Contenthash (`zerocurve.eth`):**
   - Set the ENS resolver `contenthash` record for `zerocurve.eth` to `ipfs://<CID>` (EIP-1577 codec `0xe3`).
   - Verify resolution via `zerocurve.eth.limo` and a local IPFS gateway (`ipfs resolve /ipns/zerocurve.eth`).
3. **Publish Signed Release Tag:**
   - Tag git commit `v0.1.0-alpha` (GPG-signed), publishing:
     - Exact Sepolia contract addresses + deployment block + Etherscan & Sourcify links
     - IPFS CIDv1 + `SHA256SUMS-web-v0.1.0-alpha.txt`
     - `prover-zk` CLI binary SHA-256 checksums

---

## 5. Live Sepolia Post-Deploy Smoke Test Checklist

Execute every check below on live Ethereum Sepolia before publicly announcing `v0.1.0-alpha`:

### 5.1 Contract & UI Integrity Checks
- [ ] **Alpha Safety Banner & Mainnet Lock:** Open the pinned IPFS URL in a clean incognito browser; confirm the amber Alpha / Pre-Audit Testnet banner is visible and switching to Ethereum Mainnet (`chainId 1`) displays the red Mainnet Safety Lock with Deposit/Withdraw buttons disabled.
- [ ] **Zero Network Telemetry Check:** Open Browser DevTools -> Network tab before pasting any note. Confirm zero requests to Google Fonts, CDNs, or analytics domains; confirm only requests to the configured Sepolia RPC occur.
- [ ] **Privacy Check (`PRIV-WEB-01` Verification):** Paste a note on the Withdraw tab while watching DevTools -> Network; confirm **zero** `nullifierHashes(...)` or `isSpent(...)` RPC calls are emitted (spent status checked strictly from locally synced `Withdrawal` logs).

### 5.2 End-to-End Multi-Wallet Deposit, WASM Proving & Withdrawal
- [ ] **Multi-Wallet Deposits (`0.01` & `0.1` Sepolia ETH pools):**
  - Wallet A deposits into the `0.01` ETH pool (leaf `#0`); save backup note offline.
  - Wallet B deposits into the `0.01` ETH pool (leaf `#1`); save backup note offline.
  - Wallet A deposits a second note (leaf `#2`); confirm Live Anonymity Set counter updates to `3` and on-chain `getLastRoot()` matches `stark-eth-pool-prover root --commitments ...` bit-for-bit.
- [ ] **Browser WASM STARK Proving:**
  - In a **separate clean browser profile** (no depositor wallet connected), open the pinned IPFS UI, paste Wallet B's note (leaf `#1`, non-zero path bit!), enter Fresh Recipient `R` (0 ETH, never-used address), and generate the `4/8/40/20` STARK proof in the Web Worker.
  - Confirm proof length is exactly `140,516 B` (`137.2 KiB`), local self-verification passes, and UI stays responsive during proving.
- [ ] **Relayed Withdrawal (Leaf `#1` -> Fresh Recipient `R` via Relayer `T`):**
  - Export withdrawal payload / submit via Relayer `T` (`fee = 0.001 ETH` on `0.01 ETH` pool, or `0.01 ETH` on `0.1 ETH` pool).
  - Confirm tx succeeds on Sepolia Etherscan (`status = 1`), gas used is `~9.16M–9.20M`, `R` receives exact `DENOMINATION - fee` wei, `T` receives exact `fee` wei, and `Withdrawal(R, nullifierHash, T, fee)` event is emitted cleanly.
- [ ] **Direct CLI Withdrawal (Leaf `#2` via `stark-eth-pool-prover prove`):**
  - Generate proof via Rust CLI using `--commitments` + `--leaf-index 2` and submit via `cast rpc --raw eth_sendTransaction < tx.json` (stdin, avoiding Linux `MAX_ARG_STRLEN`).
  - Confirm exact ETH settlement and `isSpent(nullifierHash) == true`.
- [ ] **Negative Security Checks on Live Sepolia:**
  - Pre-simulate (`eth_call`) double-spend of leaf `#1`'s proof -> reverts `NullifierAlreadySpent`.
  - Pre-simulate (`eth_call`) front-run with mutated `recipient` -> reverts `InvalidProof` / `InvalidPowWitness`.
  - Confirm pool ETH balance equals `(totalDeposits - totalWithdrawals) * DENOMINATION` to the exact wei.
- [ ] **Etherscan & Sourcify Verification Confirmed:** All 4 contracts (`StarkVerifier` + 3 `StarkPool` pools) display verified source code, exact compiler `0.8.28 + via_ir`, and zero admin/owner functions on both Sepolia Etherscan and Sourcify.
