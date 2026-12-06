#!/usr/bin/env bash
# StarkPool v0.1 — Live Anvil Ethereum L1 Multi-User Alpha Soak Test
#
# Performs:
#   1. Starts a clean local Anvil node (Prague EVM, clean teardown via trap)
#   2. Deploys StarkVerifier + 1 ETH StarkPool via contracts/script/Deploy.s.sol
#   3. Executes 8 sequential real 1 ETH deposits from 8 distinct accounts (leaf indices 0..7)
#   4. Verifies on-chain Poseidon2 Depth-20 Merkle root == Rust prover root after EVERY deposit
#   5. Verifies real `stark-eth-pool-prover prove` CLI output against historical root_1 on-chain
#   6. Generates real ZK-STARK proofs for leaf indices 0, 1, 5 (mixed bits), and 7 (all-1s low 3 bits)
#   7. Executes 7 live on-chain attack transactions on Anvil and asserts EVERY ONE reverts:
#        - Front-run recipient substitution
#        - Fee tampering (+1 wei)
#        - Relayer swap
#        - Single-bit-flipped proof (OOD header + FRI query region)
#        - Cross-chain replay (valid proof for chainId=1)
#        - Cross-pool replay (valid proof for wrong poolAddress)
#        - Double-spend replay of spent proof
#   8. Settles all 4 real withdrawals (zero-fee self-withdrawals + relayer-fee withdrawals)
#      and asserts exact wei-level ETH balance deltas for recipients, relayers, and pool
#   9. Prints exact live Anvil gas receipts for every deployment, deposit, withdrawal, and attack.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CONTRACTS_DIR="$REPO_ROOT/contracts"
PROVER_DIR="$REPO_ROOT/prover-zk"

ANVIL_PORT="${ANVIL_PORT:-8549}"
RPC_URL="http://127.0.0.1:${ANVIL_PORT}"
CHAIN_ID="${CHAIN_ID:-31337}"
HARDFORK="${ANVIL_HARDFORK:-prague}"

# Deploy.s.sol Alpha hardened defaults (rate 1/16, 8 FRI rounds, 40 queries, 20-bit PoW:
# 100.0b proven Johnson query+PoW / 73.0b strict BCIKS20 / 111.6b conjectured)
LOG_BLOWUP="${VERIFIER_LOG_BLOWUP:-4}"
FRI_ROUNDS="${VERIFIER_FRI_ROUNDS:-8}"
FRI_QUERIES="${VERIFIER_FRI_QUERIES:-40}"
FRI_POW_BITS="${VERIFIER_FRI_POW_BITS:-20}"

WORKDIR="$(mktemp -d -t starkpool-alpha-e2e-XXXXXX)"
ANVIL_PID=""

cleanup() {
    local rc=$?
    if [[ -n "$ANVIL_PID" ]] && kill -0 "$ANVIL_PID" 2>/dev/null; then
        kill "$ANVIL_PID" 2>/dev/null || true
        wait "$ANVIL_PID" 2>/dev/null || true
    fi
    rm -rf "$WORKDIR"
    exit "$rc"
}
trap cleanup EXIT INT TERM

for cmd in anvil forge cast cargo jq python3; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[FATAL] Missing required tool: $cmd" >&2
        exit 1
    fi
done

echo "========================================================================"
echo " StarkPool v0.1 — Live Anvil Ethereum L1 Multi-User Alpha Soak Test"
echo "========================================================================"
echo "Repo root: $REPO_ROOT"
echo "Workdir:   $WORKDIR"
echo "RPC URL:   $RPC_URL (chainId=$CHAIN_ID, hardfork=$HARDFORK)"
echo "Profile:   logBlowup=$LOG_BLOWUP friRounds=$FRI_ROUNDS friQueries=$FRI_QUERIES powBits=$FRI_POW_BITS"
echo ""

# ---------------------------------------------------------------------------
# 1. Build release Rust CLI binary (now with full multi-leaf --commitments & --leaf-index!)
# ---------------------------------------------------------------------------
echo "[1/8] Building release Rust prover CLI..."
cargo build --release --manifest-path "$PROVER_DIR/Cargo.toml" --quiet
PROVER_BIN="$PROVER_DIR/target/release/stark-eth-pool-prover"
if [[ ! -x "$PROVER_BIN" ]]; then
    echo "[FATAL] Expected release binary at $PROVER_BIN" >&2
    exit 1
fi
echo "  CLI binary:    $PROVER_BIN"

# ---------------------------------------------------------------------------
# 2. Start live local Anvil (Prague EVM, 14 funded accounts)
# ---------------------------------------------------------------------------
echo ""
echo "[2/8] Starting live Anvil node ($HARDFORK, 14 accounts, 30M gas limit)..."
anvil \
    --port "$ANVIL_PORT" \
    --chain-id "$CHAIN_ID" \
    --hardfork "$HARDFORK" \
    --accounts 14 \
    --balance 1000 \
    --gas-limit 30000000 \
    >"$WORKDIR/anvil.log" 2>&1 &
ANVIL_PID=$!

for _ in $(seq 1 50); do
    if cast block-number --rpc-url "$RPC_URL" >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done
if ! cast block-number --rpc-url "$RPC_URL" >/dev/null 2>&1; then
    echo "[FATAL] Anvil failed to start. Log:" >&2
    cat "$WORKDIR/anvil.log" >&2
    exit 1
fi
echo "  Anvil ready (PID=$ANVIL_PID, block=$(cast block-number --rpc-url "$RPC_URL"))"

# Derive standard Anvil HD accounts 0..13
MNEMONIC="test test test test test test test test test test test junk"
declare -a ACC_PK ACC_ADDR
for i in $(seq 0 13); do
    pk="$(cast wallet private-key --mnemonic "$MNEMONIC" --mnemonic-index "$i")"
    addr="$(cast wallet address --private-key "$pk")"
    ACC_PK[$i]="$pk"
    ACC_ADDR[$i]="$addr"
done

DEPLOYER_PK="${ACC_PK[0]}"
DEPLOYER_ADDR="${ACC_ADDR[0]}"
# Accounts 1..8 => 8 distinct depositors for leaf indices 0..7
REC0_ADDR="${ACC_ADDR[9]}"
REC1_ADDR="${ACC_ADDR[10]}"
RELAYER_PK="${ACC_PK[11]}"
RELAYER_ADDR="${ACC_ADDR[11]}"
REC5_ADDR="${ACC_ADDR[12]}"
REC7_ADDR="${ACC_ADDR[13]}"
ATTACKER_ADDR="0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF"
ZERO_ADDR="0x0000000000000000000000000000000000000000"

# ---------------------------------------------------------------------------
# 3. Deploy StarkVerifier + 1 ETH StarkPool via Deploy.s.sol
# ---------------------------------------------------------------------------
echo ""
echo "[3/8] Deploying StarkVerifier + 1 ETH StarkPool via contracts/script/Deploy.s.sol..."
(
    cd "$CONTRACTS_DIR"
    PRIVATE_KEY="$DEPLOYER_PK" \
    VERIFIER_LOG_BLOWUP="$LOG_BLOWUP" \
    VERIFIER_FRI_ROUNDS="$FRI_ROUNDS" \
    VERIFIER_FRI_QUERIES="$FRI_QUERIES" \
    VERIFIER_FRI_POW_BITS="$FRI_POW_BITS" \
    forge script script/Deploy.s.sol:Deploy \
        --rpc-url "$RPC_URL" \
        --broadcast \
        -vv \
        >"$WORKDIR/deploy.log" 2>&1
)

BROADCAST_JSON="$CONTRACTS_DIR/broadcast/Deploy.s.sol/${CHAIN_ID}/run-latest.json"
VERIFIER_ADDR="$(jq -r '.transactions[] | select(.contractName == "StarkVerifier") | .contractAddress' "$BROADCAST_JSON" | head -n 1)"
POOL_ADDR="$(jq -r '.transactions[] | select(.contractName == "StarkPool") | .contractAddress' "$BROADCAST_JSON" | head -n 1)"
VERIFIER_DEPLOY_TX="$(jq -r '.transactions[] | select(.contractName == "StarkVerifier") | .hash' "$BROADCAST_JSON" | head -n 1)"
POOL_DEPLOY_TX="$(jq -r '.transactions[] | select(.contractName == "StarkPool") | .hash' "$BROADCAST_JSON" | head -n 1)"

VERIFIER_DEPLOY_GAS="$(cast receipt "$VERIFIER_DEPLOY_TX" --rpc-url "$RPC_URL" --json | jq -r '.gasUsed')"
POOL_DEPLOY_GAS="$(cast receipt "$POOL_DEPLOY_TX" --rpc-url "$RPC_URL" --json | jq -r '.gasUsed')"
VERIFIER_DEPLOY_GAS_DEC=$((VERIFIER_DEPLOY_GAS))
POOL_DEPLOY_GAS_DEC=$((POOL_DEPLOY_GAS))

echo "  StarkVerifier: $VERIFIER_ADDR (deploy gas: $VERIFIER_DEPLOY_GAS_DEC)"
echo "  StarkPool:     $POOL_ADDR (deploy gas: $POOL_DEPLOY_GAS_DEC)"

# Helper functions for ABI encoding & submitting large (>100KB) calldata safely via cast rpc --raw (stdin)
WITHDRAW_SEL="$(cast sig "withdraw(bytes,bytes32,bytes32,address,address,uint256)")"
VERIFY_SEL="$(cast sig "verifyProof(bytes,(bytes32,bytes32,address,address,uint256,uint256,address))")"

encode_withdraw_tx_json() {
    local from_addr="$1"
    local to_addr="$2"
    local proof_file="$3"
    local root="$4"
    local nul="$5"
    local recipient="$6"
    local relayer="$7"
    local fee_dec="$8"
    local out_json="$9"
    local bit_flip_byte="${10:--1}"

    python3 - "$WITHDRAW_SEL" "$from_addr" "$to_addr" "$proof_file" "$root" "$nul" "$recipient" "$relayer" "$fee_dec" "$out_json" "$bit_flip_byte" <<'PY'
import json, sys

sel, from_addr, to_addr, proof_file, root, nul, recipient, relayer, fee_dec, out_json, flip_s = sys.argv[1:]
flip_idx = int(flip_s)

with open(proof_file) as f:
    vec = json.load(f)

proof_hex = vec["proof"]
if proof_hex.startswith("0x"):
    proof_hex = proof_hex[2:]
proof_bytes = bytearray(bytes.fromhex(proof_hex))
if flip_idx >= 0:
    proof_bytes[flip_idx] ^= 0x01

def pad32_hex(h):
    h = h[2:] if h.startswith("0x") else h
    return h.lower().rjust(64, "0")

def pad32_int(n):
    return f"{int(n):064x}"

head = (
    pad32_int(192)              # offset to dynamic bytes proof (6 * 32)
    + pad32_hex(root)
    + pad32_hex(nul)
    + pad32_hex(recipient)
    + pad32_hex(relayer)
    + pad32_int(fee_dec)
)
plen = len(proof_bytes)
pad_len = (32 - (plen % 32)) % 32
tail = pad32_int(plen) + proof_bytes.hex() + ("00" * pad_len)
calldata = sel.lower() + head + tail

tx = [{
    "from": from_addr,
    "to": to_addr,
    "gas": hex(15_000_000),
    "data": calldata,
}]
with open(out_json, "w") as f:
    json.dump(tx, f)
PY
}

encode_verify_call_json() {
    local to_addr="$1"
    local proof_file="$2"
    local out_json="$3"

    python3 - "$VERIFY_SEL" "$to_addr" "$proof_file" "$out_json" <<'PY'
import json, sys

sel, to_addr, proof_file, out_json = sys.argv[1:]
with open(proof_file) as f:
    vec = json.load(f)

proof_hex = vec["proof"]
if proof_hex.startswith("0x"):
    proof_hex = proof_hex[2:]
proof_bytes = bytes.fromhex(proof_hex)

def pad32_hex(h):
    h = h[2:] if h.startswith("0x") else h
    return h.lower().rjust(64, "0")

def pad32_int(n):
    return f"{int(n):064x}"

head = (
    pad32_int(256)                      # offset to dynamic bytes proof (8 * 32)
    + pad32_hex(vec["root"])
    + pad32_hex(vec["nullifier_hash"])
    + pad32_hex(vec["recipient"])
    + pad32_hex(vec["relayer"])
    + pad32_int(vec["fee"])
    + pad32_int(vec["chain_id"])
    + pad32_hex(vec["pool_address"])
)
plen = len(proof_bytes)
pad_len = (32 - (plen % 32)) % 32
tail = pad32_int(plen) + proof_bytes.hex() + ("00" * pad_len)
calldata = sel.lower() + head + tail

payload = [{"to": to_addr, "data": calldata}, "latest"]
with open(out_json, "w") as f:
    json.dump(payload, f)
PY
}

send_tx_and_get_receipt() {
    local tx_json="$1"
    local receipt_out="$2"
    local tx_hash
    tx_hash="$(cast rpc --rpc-url "$RPC_URL" --raw eth_sendTransaction < "$tx_json" | tr -d '"')"
    cast receipt "$tx_hash" --rpc-url "$RPC_URL" --json > "$receipt_out"
}

assert_attack_reverts() {
    local label="$1"
    local tx_json="$2"
    local check_nul="${3:-}"
    local expect_unspent="${4:-false}"
    local rec_file="$WORKDIR/attack_receipt.json"

    send_tx_and_get_receipt "$tx_json" "$rec_file"
    local status gas_hex gas_dec tx_hash
    status="$(jq -r '.status' "$rec_file")"
    gas_hex="$(jq -r '.gasUsed' "$rec_file")"
    gas_dec=$((gas_hex))
    tx_hash="$(jq -r '.transactionHash' "$rec_file")"

    if [[ "$status" != "0x0" ]]; then
        echo "[FAIL] Attack '$label' unexpectedly SUCCEEDED (status=$status, tx=$tx_hash)!" >&2
        exit 1
    fi

    if [[ -n "$check_nul" && "$expect_unspent" == "true" ]]; then
        local spent
        spent="$(cast call "$POOL_ADDR" "isSpent(bytes32)(bool)" "$check_nul" --rpc-url "$RPC_URL")"
        if [[ "$spent" != "false" ]]; then
            echo "[FAIL] Nullifier was marked spent after reverted attack '$label'!" >&2
            exit 1
        fi
    fi

    printf "  [PASS] %-48s | reverted (status=0x0, gas=%d)\n" "$label" "$gas_dec"
}

# ---------------------------------------------------------------------------
# 4. Perform 8 sequential real deposits (leaf indices 0..7) & verify roots
# ---------------------------------------------------------------------------
echo ""
echo "[4/8] Executing 8 sequential 1 ETH deposits from 8 distinct accounts (indices 0..7)..."

declare -a SECRETS NULLIFIERS COMMITMENTS NUL_HASHES DEPOSIT_GAS ROOTS_HISTORY
COMMS_CSV=""

for i in $(seq 0 7); do
    note_json="$WORKDIR/note_${i}.json"
    "$PROVER_BIN" note --chain-id "$CHAIN_ID" --pool-address "$POOL_ADDR" > "$note_json"

    sec="$(jq -r '.secret' "$note_json")"
    nul="$(jq -r '.nullifier' "$note_json")"
    comm="$(jq -r '.commitment' "$note_json")"
    nhash="$(jq -r '.nullifier_hash' "$note_json")"

    SECRETS[$i]="$sec"
    NULLIFIERS[$i]="$nul"
    COMMITMENTS[$i]="$comm"
    NUL_HASHES[$i]="$nhash"

    if [[ -z "$COMMS_CSV" ]]; then
        COMMS_CSV="$comm"
    else
        COMMS_CSV="${COMMS_CSV},${comm}"
    fi

    dep_idx=$((i + 1))
    dep_receipt="$WORKDIR/deposit_${i}.json"
    cast send "$POOL_ADDR" "deposit(bytes32)" "$comm" \
        --value 1ether \
        --private-key "${ACC_PK[$dep_idx]}" \
        --rpc-url "$RPC_URL" \
        --json > "$dep_receipt"

    dep_status="$(jq -r '.status' "$dep_receipt")"
    dep_gas_hex="$(jq -r '.gasUsed' "$dep_receipt")"
    dep_gas_dec=$((dep_gas_hex))
    DEPOSIT_GAS[$i]="$dep_gas_dec"

    if [[ "$dep_status" != "0x1" ]]; then
        echo "[FAIL] Deposit $i reverted!" >&2
        exit 1
    fi

    onchain_root="$(cast call "$POOL_ADDR" "getLastRoot()(bytes32)" --rpc-url "$RPC_URL" | tr 'A-Z' 'a-z')"
    rust_root="$("$PROVER_BIN" root --commitments "$COMMS_CSV" | tr -d '\r\n' | tr 'A-Z' 'a-z')"

    if [[ "$onchain_root" != "$rust_root" ]]; then
        echo "[FAIL] Root mismatch after deposit $i!" >&2
        echo "  On-chain: $onchain_root" >&2
        echo "  Rust:     $rust_root" >&2
        exit 1
    fi

    ROOTS_HISTORY[$i]="$onchain_root"
    printf "  Deposit #%d (from %s) | gas=%7d | root=%s [MATCH]\n" \
        "$i" "${ACC_ADDR[$dep_idx]}" "$dep_gas_dec" "$onchain_root"
done

FINAL_ROOT="${ROOTS_HISTORY[7]}"
POOL_BAL_AFTER_DEPS="$(cast balance "$POOL_ADDR" --rpc-url "$RPC_URL")"
if [[ "$POOL_BAL_AFTER_DEPS" != "8000000000000000000" ]]; then
    echo "[FAIL] Expected pool balance 8 ETH after 8 deposits, got $POOL_BAL_AFTER_DEPS" >&2
    exit 1
fi
echo "  Verified pool balance = 8.0 ETH ($POOL_BAL_AFTER_DEPS wei) and all 8 roots match bit-for-bit!"

# ---------------------------------------------------------------------------
# 5. Verify direct `stark-eth-pool-prover prove` CLI output on live Anvil (historical root_0)
# ---------------------------------------------------------------------------
echo ""
echo "[5/8] Verifying real stark-eth-pool-prover CLI proof for leaf 0 against historical root_0..."
CLI_VEC="$WORKDIR/cli_leaf0_root0.json"
"$PROVER_BIN" prove \
    --secret "${SECRETS[0]}" \
    --nullifier "${NULLIFIERS[0]}" \
    --recipient "$REC0_ADDR" \
    --relayer "$ZERO_ADDR" \
    --fee 0 \
    --chain-id "$CHAIN_ID" \
    --pool-address "$POOL_ADDR" \
    --log-blowup "$LOG_BLOWUP" \
    --fri-rounds "$FRI_ROUNDS" \
    --fri-queries "$FRI_QUERIES" \
    --fri-pow-bits "$FRI_POW_BITS" \
    --out "$CLI_VEC"

CLI_ROOT="$(jq -r '.root' "$CLI_VEC" | tr 'A-Z' 'a-z')"
if [[ "$CLI_ROOT" != "${ROOTS_HISTORY[0]}" ]]; then
    echo "[FAIL] CLI root ($CLI_ROOT) != historical root_0 (${ROOTS_HISTORY[0]})" >&2
    exit 1
fi
IS_KNOWN_HIST="$(cast call "$POOL_ADDR" "isKnownRoot(bytes32)(bool)" "$CLI_ROOT" --rpc-url "$RPC_URL")"
if [[ "$IS_KNOWN_HIST" != "true" ]]; then
    echo "[FAIL] Historical root_0 not recognized in 30-root ring buffer" >&2
    exit 1
fi
encode_verify_call_json "$VERIFIER_ADDR" "$CLI_VEC" "$WORKDIR/cli_verify_call.json"
CLI_VERIFY_RES="$(cast rpc --rpc-url "$RPC_URL" --raw eth_call < "$WORKDIR/cli_verify_call.json" | tr -d '"')"
if [[ "$CLI_VERIFY_RES" != "0x0000000000000000000000000000000000000000000000000000000000000001" ]]; then
    echo "[FAIL] Live StarkVerifier.verifyProof() rejected CLI proof (res=$CLI_VERIFY_RES)" >&2
    exit 1
fi
echo "  [PASS] CLI proof (leaf 0, historical root_0) verified on-chain via StarkVerifier.verifyProof()!"

# ---------------------------------------------------------------------------
# 6. Generate real multi-leaf ZK-STARK proofs against 8-leaf FINAL_ROOT
#    for leaf indices 0 (0b000), 1 (0b001), 5 (0b101), and 7 (0b111)
# ---------------------------------------------------------------------------
echo ""
echo "[6/8] Generating real ZK-STARK proofs against 8-leaf root for leaves 0, 1, 5, 7..."

generate_multi_leaf_proof() {
    local idx="$1"
    local recipient="$2"
    local relayer="$3"
    local fee="$4"
    local cid="$5"
    local paddr="$6"
    local out_file="$7"

    "$PROVER_BIN" prove \
        --secret "${SECRETS[$idx]}" \
        --nullifier "${NULLIFIERS[$idx]}" \
        --commitments "$COMMS_CSV" \
        --leaf-index "$idx" \
        --recipient "$recipient" \
        --relayer "$relayer" \
        --fee "$fee" \
        --chain-id "$cid" \
        --pool-address "$paddr" \
        --log-blowup "$LOG_BLOWUP" \
        --fri-rounds "$FRI_ROUNDS" \
        --fri-queries "$FRI_QUERIES" \
        --fri-pow-bits "$FRI_POW_BITS" \
        --out "$out_file" 2>&1 | sed 's/^/  /'
}

FEE_0="0"
FEE_1="10000000000000000"   # 0.01 ETH
FEE_5="50000000000000000"   # 0.05 ETH
FEE_7="0"

VEC_0="$WORKDIR/proof_leaf0.json"
VEC_1="$WORKDIR/proof_leaf1.json"
VEC_5="$WORKDIR/proof_leaf5.json"
VEC_7="$WORKDIR/proof_leaf7.json"
VEC_WRONG_CHAIN="$WORKDIR/proof_leaf5_chain1.json"
VEC_WRONG_POOL="$WORKDIR/proof_leaf5_wrongpool.json"

generate_multi_leaf_proof 0 "$REC0_ADDR" "$ZERO_ADDR"    "$FEE_0" "$CHAIN_ID" "$POOL_ADDR" "$VEC_0"
generate_multi_leaf_proof 1 "$REC1_ADDR" "$RELAYER_ADDR" "$FEE_1" "$CHAIN_ID" "$POOL_ADDR" "$VEC_1"
generate_multi_leaf_proof 5 "$REC5_ADDR" "$RELAYER_ADDR" "$FEE_5" "$CHAIN_ID" "$POOL_ADDR" "$VEC_5"
generate_multi_leaf_proof 7 "$REC7_ADDR" "$ZERO_ADDR"    "$FEE_7" "$CHAIN_ID" "$POOL_ADDR" "$VEC_7"

# Cross-chain (chainId=1) & cross-pool (wrong poolAddress) valid proofs for Attack 5
generate_multi_leaf_proof 5 "$REC5_ADDR" "$RELAYER_ADDR" "$FEE_5" 1           "$POOL_ADDR"     "$VEC_WRONG_CHAIN"
generate_multi_leaf_proof 5 "$REC5_ADDR" "$RELAYER_ADDR" "$FEE_5" "$CHAIN_ID" "$ATTACKER_ADDR" "$VEC_WRONG_POOL"

# ---------------------------------------------------------------------------
# 7. Live Anvil Attack Suite (Pre-Spend Attacks 2, 3, 4, 5)
# ---------------------------------------------------------------------------
echo ""
echo "[7/8] Executing live attack transactions on Anvil (all MUST revert)..."

# Attack 2: Front-run valid leaf-1 proof by substituting attacker's recipient
encode_withdraw_tx_json "$DEPLOYER_ADDR" "$POOL_ADDR" "$VEC_1" \
    "$FINAL_ROOT" "${NUL_HASHES[1]}" "$ATTACKER_ADDR" "$RELAYER_ADDR" "$FEE_1" \
    "$WORKDIR/atk_frontrun.json"
assert_attack_reverts "Attack 2: Front-run recipient substitution (leaf 1)" \
    "$WORKDIR/atk_frontrun.json" "${NUL_HASHES[1]}" true

# Attack 3a: Tamper with fee (+1 wei) on leaf-1 proof
encode_withdraw_tx_json "$DEPLOYER_ADDR" "$POOL_ADDR" "$VEC_1" \
    "$FINAL_ROOT" "${NUL_HASHES[1]}" "$REC1_ADDR" "$RELAYER_ADDR" "10000000000000001" \
    "$WORKDIR/atk_fee.json"
assert_attack_reverts "Attack 3a: Fee tamper +1 wei (leaf 1)" \
    "$WORKDIR/atk_fee.json" "${NUL_HASHES[1]}" true

# Attack 3b: Tamper with relayer address on leaf-1 proof
encode_withdraw_tx_json "$DEPLOYER_ADDR" "$POOL_ADDR" "$VEC_1" \
    "$FINAL_ROOT" "${NUL_HASHES[1]}" "$REC1_ADDR" "$ATTACKER_ADDR" "$FEE_1" \
    "$WORKDIR/atk_relayer.json"
assert_attack_reverts "Attack 3b: Relayer substitution (leaf 1)" \
    "$WORKDIR/atk_relayer.json" "${NUL_HASHES[1]}" true

# Attack 4a: Single-bit-flipped proof (header OOD byte 80) on leaf-5 proof
encode_withdraw_tx_json "$DEPLOYER_ADDR" "$POOL_ADDR" "$VEC_5" \
    "$FINAL_ROOT" "${NUL_HASHES[5]}" "$REC5_ADDR" "$RELAYER_ADDR" "$FEE_5" \
    "$WORKDIR/atk_bitflip_ood.json" 80
assert_attack_reverts "Attack 4a: 1-bit flip in OOD header (leaf 5)" \
    "$WORKDIR/atk_bitflip_ood.json" "${NUL_HASHES[5]}" true

# Attack 4b: Single-bit-flipped proof (mid-query byte 50000) on leaf-5 proof
encode_withdraw_tx_json "$DEPLOYER_ADDR" "$POOL_ADDR" "$VEC_5" \
    "$FINAL_ROOT" "${NUL_HASHES[5]}" "$REC5_ADDR" "$RELAYER_ADDR" "$FEE_5" \
    "$WORKDIR/atk_bitflip_query.json" 50000
assert_attack_reverts "Attack 4b: 1-bit flip in FRI query (leaf 5)" \
    "$WORKDIR/atk_bitflip_query.json" "${NUL_HASHES[5]}" true

# Attack 5a: Valid proof generated for chainId=1 replayed on chainId=31337
NUL_WRONG_CHAIN="$(jq -r '.nullifier_hash' "$VEC_WRONG_CHAIN")"
encode_withdraw_tx_json "$DEPLOYER_ADDR" "$POOL_ADDR" "$VEC_WRONG_CHAIN" \
    "$FINAL_ROOT" "$NUL_WRONG_CHAIN" "$REC5_ADDR" "$RELAYER_ADDR" "$FEE_5" \
    "$WORKDIR/atk_chainid.json"
assert_attack_reverts "Attack 5a: Cross-chain replay (chainId=1 proof)" \
    "$WORKDIR/atk_chainid.json" "$NUL_WRONG_CHAIN" true

# Attack 5b: Valid proof generated for different poolAddress replayed on real StarkPool
NUL_WRONG_POOL="$(jq -r '.nullifier_hash' "$VEC_WRONG_POOL")"
encode_withdraw_tx_json "$DEPLOYER_ADDR" "$POOL_ADDR" "$VEC_WRONG_POOL" \
    "$FINAL_ROOT" "$NUL_WRONG_POOL" "$REC5_ADDR" "$RELAYER_ADDR" "$FEE_5" \
    "$WORKDIR/atk_pooladdr.json"
assert_attack_reverts "Attack 5b: Cross-pool replay (wrong poolAddress)" \
    "$WORKDIR/atk_pooladdr.json" "$NUL_WRONG_POOL" true

# ---------------------------------------------------------------------------
# 8. Submit all 4 real withdrawals (leaves 0, 1, 5, 7) + Post-Spend Attack 1 (Replay)
# ---------------------------------------------------------------------------
echo ""
echo "[8/8] Submitting 4 real withdrawals (leaves 0, 1, 5, 7) & verifying exact ETH balance deltas..."

declare -a WD_GAS
assert_eq_int() {
    local label="$1"
    local actual="$2"
    local expected="$3"
    python3 - "$label" "$actual" "$expected" <<'PY'
import sys
label, actual, expected = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
if actual != expected:
    sys.stderr.write(f"[FAIL] {label}: actual={actual} != expected={expected}\n")
    sys.exit(1)
PY
}

# Withdrawal A: Leaf 0 (0b000) — zero-fee self-withdrawal (broadcaster=DEPLOYER, rec=REC0)
rec0_before="$(cast balance "$REC0_ADDR" --rpc-url "$RPC_URL")"
encode_withdraw_tx_json "$DEPLOYER_ADDR" "$POOL_ADDR" "$VEC_0" \
    "$FINAL_ROOT" "${NUL_HASHES[0]}" "$REC0_ADDR" "$ZERO_ADDR" "$FEE_0" \
    "$WORKDIR/wd_0.json"
send_tx_and_get_receipt "$WORKDIR/wd_0.json" "$WORKDIR/wd_0_rcpt.json"
[[ "$(jq -r '.status' "$WORKDIR/wd_0_rcpt.json")" == "0x1" ]] || { echo "[FAIL] Leaf 0 withdraw reverted" >&2; exit 1; }
WD_GAS[0]=$(( $(jq -r '.gasUsed' "$WORKDIR/wd_0_rcpt.json") ))
rec0_after="$(cast balance "$REC0_ADDR" --rpc-url "$RPC_URL")"
rec0_delta="$(python3 -c "print($rec0_after - $rec0_before)")"
assert_eq_int "Leaf 0 recipient delta" "$rec0_delta" "1000000000000000000"
[[ "$(cast call "$POOL_ADDR" "isSpent(bytes32)(bool)" "${NUL_HASHES[0]}" --rpc-url "$RPC_URL")" == "true" ]]
printf "  [PASS] Leaf 0 (0b000, fee=0.00 ETH)  | gas=%7d | rec delta=+1.00 ETH\n" "${WD_GAS[0]}"

# Attack 1: Replay / double-spend leaf 0's already-spent proof!
assert_attack_reverts "Attack 1: Double-spend replay (spent leaf 0)" \
    "$WORKDIR/wd_0.json" "${NUL_HASHES[0]}" false

# Withdrawal B: Leaf 1 (0b001) — relayer withdrawal (fee=0.01 ETH, submitted BY RELAYER itself!)
rec1_before="$(cast balance "$REC1_ADDR" --rpc-url "$RPC_URL")"
rel_before="$(cast balance "$RELAYER_ADDR" --rpc-url "$RPC_URL")"
encode_withdraw_tx_json "$RELAYER_ADDR" "$POOL_ADDR" "$VEC_1" \
    "$FINAL_ROOT" "${NUL_HASHES[1]}" "$REC1_ADDR" "$RELAYER_ADDR" "$FEE_1" \
    "$WORKDIR/wd_1.json"
send_tx_and_get_receipt "$WORKDIR/wd_1.json" "$WORKDIR/wd_1_rcpt.json"
[[ "$(jq -r '.status' "$WORKDIR/wd_1_rcpt.json")" == "0x1" ]] || { echo "[FAIL] Leaf 1 withdraw reverted" >&2; exit 1; }
WD_GAS[1]=$(( $(jq -r '.gasUsed' "$WORKDIR/wd_1_rcpt.json") ))
wd1_eff_price=$(( $(jq -r '.effectiveGasPrice' "$WORKDIR/wd_1_rcpt.json") ))
rec1_after="$(cast balance "$REC1_ADDR" --rpc-url "$RPC_URL")"
rel_after="$(cast balance "$RELAYER_ADDR" --rpc-url "$RPC_URL")"
rec1_delta="$(python3 -c "print($rec1_after - $rec1_before)")"
rel_net_plus_gas="$(python3 -c "print(($rel_after - $rel_before) + ${WD_GAS[1]} * $wd1_eff_price)")"
assert_eq_int "Leaf 1 recipient delta" "$rec1_delta" "990000000000000000"
assert_eq_int "Leaf 1 relayer fee (net + txGas)" "$rel_net_plus_gas" "$FEE_1"
[[ "$(cast call "$POOL_ADDR" "isSpent(bytes32)(bool)" "${NUL_HASHES[1]}" --rpc-url "$RPC_URL")" == "true" ]]
printf "  [PASS] Leaf 1 (0b001, fee=0.01 ETH)  | gas=%7d | rec=+0.99 ETH, relayer=+0.01 ETH (exact wei)\n" "${WD_GAS[1]}"

# Withdrawal C: Leaf 5 (0b101, mixed alternating bits!) — relayer withdrawal (fee=0.05 ETH, third-party broadcaster)
rec5_before="$(cast balance "$REC5_ADDR" --rpc-url "$RPC_URL")"
rel_before2="$(cast balance "$RELAYER_ADDR" --rpc-url "$RPC_URL")"
encode_withdraw_tx_json "$DEPLOYER_ADDR" "$POOL_ADDR" "$VEC_5" \
    "$FINAL_ROOT" "${NUL_HASHES[5]}" "$REC5_ADDR" "$RELAYER_ADDR" "$FEE_5" \
    "$WORKDIR/wd_5.json"
send_tx_and_get_receipt "$WORKDIR/wd_5.json" "$WORKDIR/wd_5_rcpt.json"
[[ "$(jq -r '.status' "$WORKDIR/wd_5_rcpt.json")" == "0x1" ]] || { echo "[FAIL] Leaf 5 withdraw reverted" >&2; exit 1; }
WD_GAS[2]=$(( $(jq -r '.gasUsed' "$WORKDIR/wd_5_rcpt.json") ))
rec5_after="$(cast balance "$REC5_ADDR" --rpc-url "$RPC_URL")"
rel_after2="$(cast balance "$RELAYER_ADDR" --rpc-url "$RPC_URL")"
rec5_delta="$(python3 -c "print($rec5_after - $rec5_before)")"
rel_delta2="$(python3 -c "print($rel_after2 - $rel_before2)")"
assert_eq_int "Leaf 5 recipient delta" "$rec5_delta" "950000000000000000"
assert_eq_int "Leaf 5 relayer delta" "$rel_delta2" "$FEE_5"
[[ "$(cast call "$POOL_ADDR" "isSpent(bytes32)(bool)" "${NUL_HASHES[5]}" --rpc-url "$RPC_URL")" == "true" ]]
printf "  [PASS] Leaf 5 (0b101, fee=0.05 ETH)  | gas=%7d | rec=+0.95 ETH, relayer=+0.05 ETH (exact wei)\n" "${WD_GAS[2]}"

# Withdrawal D: Leaf 7 (0b111, all 1s in low 3 bits!) — zero-fee self-withdrawal
rec7_before="$(cast balance "$REC7_ADDR" --rpc-url "$RPC_URL")"
encode_withdraw_tx_json "$DEPLOYER_ADDR" "$POOL_ADDR" "$VEC_7" \
    "$FINAL_ROOT" "${NUL_HASHES[7]}" "$REC7_ADDR" "$ZERO_ADDR" "$FEE_7" \
    "$WORKDIR/wd_7.json"
send_tx_and_get_receipt "$WORKDIR/wd_7.json" "$WORKDIR/wd_7_rcpt.json"
[[ "$(jq -r '.status' "$WORKDIR/wd_7_rcpt.json")" == "0x1" ]] || { echo "[FAIL] Leaf 7 withdraw reverted" >&2; exit 1; }
WD_GAS[3]=$(( $(jq -r '.gasUsed' "$WORKDIR/wd_7_rcpt.json") ))
rec7_after="$(cast balance "$REC7_ADDR" --rpc-url "$RPC_URL")"
rec7_delta="$(python3 -c "print($rec7_after - $rec7_before)")"
assert_eq_int "Leaf 7 recipient delta" "$rec7_delta" "1000000000000000000"
[[ "$(cast call "$POOL_ADDR" "isSpent(bytes32)(bool)" "${NUL_HASHES[7]}" --rpc-url "$RPC_URL")" == "true" ]]
printf "  [PASS] Leaf 7 (0b111, fee=0.00 ETH)  | gas=%7d | rec delta=+1.00 ETH\n" "${WD_GAS[3]}"

# Final pool invariant check: 8 deposits - 4 withdrawals = 4.0 ETH exact
POOL_BAL_FINAL="$(cast balance "$POOL_ADDR" --rpc-url "$RPC_URL")"
assert_eq_int "Final StarkPool ETH balance" "$POOL_BAL_FINAL" "4000000000000000000"

JOHNSON_BITS=$(python3 -c "print(f'{$FRI_QUERIES * $LOG_BLOWUP * 0.5 + $FRI_POW_BITS:.1f}')")
echo ""
echo "========================================================================"
echo " LIVE ANVIL GAS RECEIPT SUMMARY ($HARDFORK, blowup=2^${LOG_BLOWUP}, q=${FRI_QUERIES}, pow=${FRI_POW_BITS} => ${JOHNSON_BITS}b Johnson / 111.6b conj)"
echo "========================================================================"
printf "  Deploy StarkVerifier : %10d gas\n" "$VERIFIER_DEPLOY_GAS_DEC"
printf "  Deploy StarkPool     : %10d gas\n" "$POOL_DEPLOY_GAS_DEC"
for i in $(seq 0 7); do
    printf "  Deposit leaf #%d      : %10d gas\n" "$i" "${DEPOSIT_GAS[$i]}"
done
printf "  Withdraw leaf #0     : %10d gas (0b000, fee=0.00 ETH)\n" "${WD_GAS[0]}"
printf "  Withdraw leaf #1     : %10d gas (0b001, fee=0.01 ETH, relayer)\n" "${WD_GAS[1]}"
printf "  Withdraw leaf #5     : %10d gas (0b101, fee=0.05 ETH, relayer)\n" "${WD_GAS[2]}"
printf "  Withdraw leaf #7     : %10d gas (0b111, fee=0.00 ETH)\n" "${WD_GAS[3]}"
echo "  Final Pool Balance   : 4.00 ETH ($POOL_BAL_FINAL wei)"
echo "  All 8 roots matched, 4/4 multi-leaf withdrawals settled, 8/8 live attacks reverted!"
echo "========================================================================"
