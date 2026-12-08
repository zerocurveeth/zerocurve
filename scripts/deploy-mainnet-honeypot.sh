#!/usr/bin/env bash
# ZeroCurve v0.2 — Mainnet Honeypot Deployment & Initial 1 ETH Deposit Script
#
# Safety & OpSec guarantees:
#   1. Enforces live `cast chain-id` == EXPECTED_CHAIN_ID (default: 1 = Ethereum Mainnet).
#   2. Unsets all verifier/pool parameter env overrides so ONLY canonical v0.2
#      (5/7/33/20, Ext6, depth-20, 124,124 B proof) can ever be deployed.
#   3. Runs ./scripts/verify-reproducible-manifest.sh BEFORE broadcasting.
#   4. Reads deployer private key from a strict 0600/0400 PRIVATE_KEY_FILE,
#      passes PRIVATE_KEY strictly via env to `forge script`, and never logs secrets.
#   5. Broadcasts Deploy.s.sol:Deploy with EXPECTED_CHAIN_ID and POOL_DENOMINATION.
#   6. Strictly verifies all on-chain immutables/constants on StarkVerifier and StarkPool.
#   7. Generates a fresh offline note via stark-eth-pool-prover to a 0600 file OUTSIDE
#      the repository (never printing secret/nullifier/nullifier_hash to stdout),
#      deposits DENOMINATION_WEI, and verifies nextIndex == 1, pool balance, and root parity.
#
# Required environment variables:
#   RPC_URL            Ethereum JSON-RPC endpoint URL
#   PRIVATE_KEY_FILE   Path to 0600/0400 file containing the 32-byte hex deployer private key
#
# Optional environment variables:
#   EXPECTED_CHAIN_ID  Target EVM chain ID (default: 1)
#   DENOMINATION_WEI   Fixed pool denomination in wei (default: 1000000000000000000 = 1 ETH)
#   NOTE_OUT_FILE      Output path for the 0600 note JSON (default: ~/.zerocurve/mainnet-honeypot-note-<UTC>.json;
#                      MUST be outside this repository and MUST NOT already exist)
#   PROVER_BIN         Path to release stark-eth-pool-prover binary
#                      (default: <repo>/prover-zk/target/release/stark-eth-pool-prover)

set -euo pipefail
set +x

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CONTRACTS_DIR="${REPO_ROOT}/contracts"

EXPECTED_CHAIN_ID="${EXPECTED_CHAIN_ID:-1}"
DENOMINATION_WEI="${DENOMINATION_WEI:-1000000000000000000}"
PROVER_BIN="${PROVER_BIN:-${REPO_ROOT}/prover-zk/target/release/stark-eth-pool-prover}"
DEFAULT_NOTE_OUT_FILE="${HOME}/.zerocurve/mainnet-honeypot-note-$(date -u +%Y%m%dT%H%M%SZ).json"
NOTE_OUT_FILE="${NOTE_OUT_FILE:-${DEFAULT_NOTE_OUT_FILE}}"

WORKDIR="$(umask 077 && mktemp -d -t zerocurve-deploy-XXXXXX)"
DEPLOYER_PK=""

cleanup() {
    local rc=$?
    unset DEPLOYER_PK PRIVATE_KEY || true
    if [[ -n "${WORKDIR:-}" && -d "${WORKDIR}" ]]; then
        rm -rf "${WORKDIR}"
    fi
    exit "$rc"
}
trap cleanup EXIT INT TERM

die() {
    echo "[FATAL] $*" >&2
    exit 1
}

# ---------------------------------------------------------------------------
# 0. Pre-flight input, tool, keyfile, and OpSec path checks
# ---------------------------------------------------------------------------
for cmd in forge cast jq python3; do
    command -v "$cmd" >/dev/null 2>&1 || die "Missing required tool in PATH: ${cmd}"
done

[[ -x "$PROVER_BIN" ]] || die "Prover binary not found or not executable: ${PROVER_BIN} (build with: cargo build --release --manifest-path prover-zk/Cargo.toml)"
[[ -n "${RPC_URL:-}" ]] || die "RPC_URL must be set"
[[ -n "${PRIVATE_KEY_FILE:-}" ]] || die "PRIVATE_KEY_FILE must be set"
[[ "$EXPECTED_CHAIN_ID" =~ ^[1-9][0-9]*$ ]] || die "EXPECTED_CHAIN_ID must be a positive integer (got: '${EXPECTED_CHAIN_ID}')"
[[ "$DENOMINATION_WEI" =~ ^[1-9][0-9]*$ ]] || die "DENOMINATION_WEI must be a positive integer in wei (got: '${DENOMINATION_WEI}')"

# Verify PRIVATE_KEY_FILE exists and has strict 0600 or 0400 permissions
[[ -f "$PRIVATE_KEY_FILE" ]] || die "PRIVATE_KEY_FILE does not exist or is not a regular file: ${PRIVATE_KEY_FILE}"
PK_MODE="$(stat -L -c '%a' "$PRIVATE_KEY_FILE" 2>/dev/null || stat -L -f '%Lp' "$PRIVATE_KEY_FILE")"
if [[ "$PK_MODE" != "600" && "$PK_MODE" != "400" ]]; then
    die "PRIVATE_KEY_FILE permissions are '${PK_MODE}'; must be strictly 600 or 400 (run: chmod 600 '${PRIVATE_KEY_FILE}')"
fi

DEPLOYER_PK="$(tr -d ' \t\r\n' < "$PRIVATE_KEY_FILE")"
if [[ "$DEPLOYER_PK" =~ ^[0-9a-fA-F]{64}$ ]]; then
    DEPLOYER_PK="0x${DEPLOYER_PK}"
fi
if [[ ! "$DEPLOYER_PK" =~ ^0x[0-9a-fA-F]{64}$ ]]; then
    die "PRIVATE_KEY_FILE does not contain a valid 32-byte hex private key"
fi

# Verify NOTE_OUT_FILE does not already exist and resolves strictly outside REPO_ROOT
[[ ! -e "$NOTE_OUT_FILE" ]] || die "NOTE_OUT_FILE already exists (refusing to overwrite): ${NOTE_OUT_FILE}"
NOTE_ABS="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$NOTE_OUT_FILE")"
REPO_ABS="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$REPO_ROOT")"
if [[ "$NOTE_ABS" == "$REPO_ABS" || "$NOTE_ABS" == "${REPO_ABS}/"* ]]; then
    die "NOTE_OUT_FILE must be outside the repository (got: ${NOTE_OUT_FILE})"
fi

echo "========================================================================"
echo " ZeroCurve v0.2 — Mainnet Honeypot Deployment"
echo "========================================================================"
echo "Expected Chain ID: ${EXPECTED_CHAIN_ID}"
echo "Denomination wei:  ${DENOMINATION_WEI}"
echo "Note output file:  ${NOTE_OUT_FILE}"
echo "Prover binary:     ${PROVER_BIN}"
echo ""

# ---------------------------------------------------------------------------
# 1. Strictly enforce RPC chain ID == EXPECTED_CHAIN_ID
# ---------------------------------------------------------------------------
echo "[1/6] Verifying RPC chain ID..."
LIVE_CHAIN_ID="$(cast chain-id --rpc-url "$RPC_URL" | awk '{print $1}')"
if [[ "$LIVE_CHAIN_ID" != "$EXPECTED_CHAIN_ID" ]]; then
    die "RPC chain ID mismatch: got '${LIVE_CHAIN_ID}', expected '${EXPECTED_CHAIN_ID}'"
fi
echo "  [PASS] cast chain-id == ${LIVE_CHAIN_ID}"

DEPLOYER_ADDR="$(cast wallet address --private-key "$DEPLOYER_PK")"
DEPLOYER_BAL="$(cast balance "$DEPLOYER_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
echo "  Deployer address:  ${DEPLOYER_ADDR}"
echo "  Deployer balance:  ${DEPLOYER_BAL} wei"
python3 - "$DEPLOYER_BAL" "$DENOMINATION_WEI" <<'PY'
import sys
bal = int(sys.argv[1])
denom = int(sys.argv[2])
if bal <= denom:
    print(f"[FATAL] Deployer balance ({bal} wei) must strictly exceed DENOMINATION_WEI ({denom} wei) to cover deploy + deposit gas", file=sys.stderr)
    sys.exit(1)
PY

# ---------------------------------------------------------------------------
# 2. Unset ALL verifier / pool parameter overrides (canonical v0.2 5/7/33/20 ONLY)
# ---------------------------------------------------------------------------
echo ""
echo "[2/6] Clearing deployment override environment variables..."
unset EXISTING_VERIFIER
unset VERIFIER_LOG_TRACE_LEN
unset VERIFIER_LOG_BLOWUP
unset VERIFIER_FRI_ROUNDS
unset VERIFIER_FRI_QUERIES
unset VERIFIER_FRI_POW_BITS
unset VERIFIER_DIGEST_BYTES
unset VERIFIER_DOMAIN_SHIFT
unset MERKLE_TREE_LEVELS
unset POOL_DENOMINATION
echo "  [PASS] Unset EXISTING_VERIFIER, VERIFIER_* overrides, MERKLE_TREE_LEVELS, and POOL_DENOMINATION"

# ---------------------------------------------------------------------------
# 3. Verify reproducible build manifest BEFORE broadcasting
# ---------------------------------------------------------------------------
echo ""
echo "[3/6] Running reproducible build manifest verification..."
"${REPO_ROOT}/scripts/verify-reproducible-manifest.sh"

# ---------------------------------------------------------------------------
# 4. Broadcast Deploy.s.sol:Deploy (PRIVATE_KEY passed via env only)
# ---------------------------------------------------------------------------
echo ""
echo "[4/6] Broadcasting contracts/script/Deploy.s.sol:Deploy..."
(
    cd "$CONTRACTS_DIR"
    EXPECTED_CHAIN_ID="$EXPECTED_CHAIN_ID" \
    POOL_DENOMINATION="$DENOMINATION_WEI" \
    PRIVATE_KEY="$DEPLOYER_PK" \
    forge script script/Deploy.s.sol:Deploy \
        --rpc-url "$RPC_URL" \
        --broadcast \
        -vv
)

BROADCAST_JSON="${CONTRACTS_DIR}/broadcast/Deploy.s.sol/${EXPECTED_CHAIN_ID}/run-latest.json"
[[ -f "$BROADCAST_JSON" ]] || die "Expected broadcast artifact not found: ${BROADCAST_JSON}"

VERIFIER_ADDR="$(jq -r '[.transactions[] | select(.transactionType == "CREATE" and .contractName == "StarkVerifier") | .contractAddress][0] // empty' "$BROADCAST_JSON")"
POOL_ADDR="$(jq -r '[.transactions[] | select(.transactionType == "CREATE" and .contractName == "StarkPool") | .contractAddress][0] // empty' "$BROADCAST_JSON")"
VERIFIER_TX="$(jq -r '[.transactions[] | select(.transactionType == "CREATE" and .contractName == "StarkVerifier") | .hash][0] // empty' "$BROADCAST_JSON")"
POOL_TX="$(jq -r '[.transactions[] | select(.transactionType == "CREATE" and .contractName == "StarkPool") | .hash][0] // empty' "$BROADCAST_JSON")"

[[ "$VERIFIER_ADDR" =~ ^0x[0-9a-fA-F]{40}$ ]] || die "Failed to parse valid StarkVerifier address from ${BROADCAST_JSON}"
[[ "$POOL_ADDR" =~ ^0x[0-9a-fA-F]{40}$ ]] || die "Failed to parse valid StarkPool address from ${BROADCAST_JSON}"
[[ "$(printf '%s' "$VERIFIER_ADDR" | tr 'A-Z' 'a-z')" != "0x0000000000000000000000000000000000000000" ]] || die "Parsed zero StarkVerifier address"
[[ "$(printf '%s' "$POOL_ADDR" | tr 'A-Z' 'a-z')" != "0x0000000000000000000000000000000000000000" ]] || die "Parsed zero StarkPool address"
[[ "$(printf '%s' "$VERIFIER_ADDR" | tr 'A-Z' 'a-z')" != "$(printf '%s' "$POOL_ADDR" | tr 'A-Z' 'a-z')" ]] || die "StarkVerifier and StarkPool addresses must be distinct"

VERIFIER_CODE="$(cast code "$VERIFIER_ADDR" --rpc-url "$RPC_URL")"
POOL_CODE="$(cast code "$POOL_ADDR" --rpc-url "$RPC_URL")"
[[ "$VERIFIER_CODE" != "0x" && ${#VERIFIER_CODE} -gt 2 ]] || die "StarkVerifier has no deployed bytecode at ${VERIFIER_ADDR}"
[[ "$POOL_CODE" != "0x" && ${#POOL_CODE} -gt 2 ]] || die "StarkPool has no deployed bytecode at ${POOL_ADDR}"

echo "  StarkVerifier: ${VERIFIER_ADDR} (tx: ${VERIFIER_TX})"
echo "  StarkPool:     ${POOL_ADDR} (tx: ${POOL_TX})"

# ---------------------------------------------------------------------------
# 5. Strictly assert ALL on-chain immutables/constants via cast call
# ---------------------------------------------------------------------------
echo ""
echo "[5/6] Asserting all on-chain immutables via cast call..."

assert_uint_eq() {
    local target="$1"
    local sig="$2"
    local expected="$3"
    local label="$4"
    local raw actual
    raw="$(cast call "$target" "$sig" --rpc-url "$RPC_URL")"
    actual="$(printf '%s\n' "$raw" | awk '{print $1}')"
    if [[ "$actual" != "$expected" ]]; then
        die "On-chain immutable mismatch for ${label}: got '${actual}' (raw='${raw}'), expected '${expected}'"
    fi
    printf "  [PASS] %-44s == %s\n" "$label" "$actual"
}

assert_addr_eq() {
    local target="$1"
    local sig="$2"
    local expected="$3"
    local label="$4"
    local actual actual_lc expected_lc
    actual="$(cast call "$target" "$sig" --rpc-url "$RPC_URL" | awk '{print $1}')"
    actual_lc="$(printf '%s' "$actual" | tr 'A-Z' 'a-z')"
    expected_lc="$(printf '%s' "$expected" | tr 'A-Z' 'a-z')"
    if [[ "$actual_lc" != "$expected_lc" ]]; then
        die "On-chain immutable mismatch for ${label}: got '${actual}', expected '${expected}'"
    fi
    printf "  [PASS] %-44s == %s\n" "$label" "$actual"
}

# StarkVerifier immutables & constants (9 checks)
assert_uint_eq "$VERIFIER_ADDR" "EXT_DEGREE()(uint256)"             "6"      "StarkVerifier.EXT_DEGREE()"
assert_uint_eq "$VERIFIER_ADDR" "LOG_TRACE_LEN()(uint256)"          "10"     "StarkVerifier.LOG_TRACE_LEN()"
assert_uint_eq "$VERIFIER_ADDR" "LOG_BLOWUP()(uint256)"             "5"      "StarkVerifier.LOG_BLOWUP()"
assert_uint_eq "$VERIFIER_ADDR" "FRI_NUM_ROUNDS()(uint256)"         "7"      "StarkVerifier.FRI_NUM_ROUNDS()"
assert_uint_eq "$VERIFIER_ADDR" "FRI_NUM_QUERIES()(uint256)"        "33"     "StarkVerifier.FRI_NUM_QUERIES()"
assert_uint_eq "$VERIFIER_ADDR" "FRI_POW_BITS()(uint256)"           "20"     "StarkVerifier.FRI_POW_BITS()"
assert_uint_eq "$VERIFIER_ADDR" "EFFECTIVE_DIGEST_BYTES()(uint256)" "32"     "StarkVerifier.EFFECTIVE_DIGEST_BYTES()"
assert_uint_eq "$VERIFIER_ADDR" "DOMAIN_SHIFT()(uint256)"           "3"      "StarkVerifier.DOMAIN_SHIFT()"
assert_uint_eq "$VERIFIER_ADDR" "EXPECTED_PROOF_LEN()(uint256)"     "124124" "StarkVerifier.EXPECTED_PROOF_LEN()"

# StarkPool immutables & constants (5 checks + fresh nextIndex == 0 check)
assert_addr_eq "$POOL_ADDR" "VERIFIER()(address)"                     "$VERIFIER_ADDR"    "StarkPool.VERIFIER()"
assert_uint_eq "$POOL_ADDR" "DENOMINATION()(uint256)"                 "$DENOMINATION_WEI" "StarkPool.DENOMINATION()"
assert_uint_eq "$POOL_ADDR" "LEVELS()(uint32)"                        "20"                "StarkPool.LEVELS()"
assert_uint_eq "$POOL_ADDR" "ROOT_HISTORY_SIZE()(uint32)"             "100"               "StarkPool.ROOT_HISTORY_SIZE()"
assert_uint_eq "$POOL_ADDR" "RECIPIENT_TRANSFER_GAS_LIMIT()(uint256)" "100000"            "StarkPool.RECIPIENT_TRANSFER_GAS_LIMIT()"
assert_uint_eq "$POOL_ADDR" "nextIndex()(uint32)"                     "0"                 "StarkPool.nextIndex() [pre-deposit]"

# ---------------------------------------------------------------------------
# 6. Generate 100% fresh offline note (0600, zero secret stdout) & deposit
# ---------------------------------------------------------------------------
echo ""
echo "[6/6] Generating fresh offline note (0600) and depositing ${DENOMINATION_WEI} wei..."

NOTE_DIR="$(dirname "$NOTE_OUT_FILE")"
if [[ ! -d "$NOTE_DIR" ]]; then
    (umask 077 && mkdir -p "$NOTE_DIR")
fi

(
    umask 077
    "$PROVER_BIN" note \
        --chain-id "$EXPECTED_CHAIN_ID" \
        --pool-address "$POOL_ADDR" \
        > "$NOTE_OUT_FILE"
)
chmod 600 "$NOTE_OUT_FILE"

NOTE_MODE="$(stat -L -c '%a' "$NOTE_OUT_FILE" 2>/dev/null || stat -L -f '%Lp' "$NOTE_OUT_FILE")"
[[ "$NOTE_MODE" == "600" ]] || die "Expected NOTE_OUT_FILE mode 600, got '${NOTE_MODE}'"

# Validate note structure without ever printing secret, nullifier, or nullifier_hash
python3 - "$NOTE_OUT_FILE" "$EXPECTED_CHAIN_ID" "$POOL_ADDR" <<'PY'
import json, re, sys

path, expected_cid, expected_pool = sys.argv[1], int(sys.argv[2]), sys.argv[3].lower()
with open(path, "r", encoding="utf-8") as fh:
    note = json.load(fh)

hex32 = re.compile(r"^0x[0-9a-fA-F]{64}$")
for field in ("secret", "nullifier", "commitment", "nullifier_hash"):
    val = note.get(field)
    if not isinstance(val, str) or not hex32.match(val):
        print(f"[FATAL] Generated note missing valid 32-byte hex field: {field}", file=sys.stderr)
        sys.exit(1)

if int(note.get("chain_id", -1)) != expected_cid:
    print("[FATAL] Generated note chain_id mismatch", file=sys.stderr)
    sys.exit(1)
if str(note.get("pool_address", "")).lower() != expected_pool:
    print("[FATAL] Generated note pool_address mismatch", file=sys.stderr)
    sys.exit(1)
PY

COMMITMENT="$(jq -r '.commitment' "$NOTE_OUT_FILE")"
echo "  Note saved securely (chmod 600): ${NOTE_OUT_FILE}"
echo "  Public deposit commitment:       ${COMMITMENT}"

DEPOSIT_RECEIPT="${WORKDIR}/deposit_receipt.json"
cast send "$POOL_ADDR" "deposit(bytes32)" "$COMMITMENT" \
    --value "$DENOMINATION_WEI" \
    --private-key "$DEPLOYER_PK" \
    --rpc-url "$RPC_URL" \
    --json > "$DEPOSIT_RECEIPT"

DEPOSIT_STATUS="$(jq -r '.status // empty' "$DEPOSIT_RECEIPT")"
DEPOSIT_TX="$(jq -r '.transactionHash // empty' "$DEPOSIT_RECEIPT")"
DEPOSIT_GAS_HEX="$(jq -r '.gasUsed // "0x0"' "$DEPOSIT_RECEIPT")"
DEPOSIT_GAS_DEC=$((DEPOSIT_GAS_HEX))

[[ "$DEPOSIT_STATUS" == "0x1" ]] || die "Deposit transaction failed (status='${DEPOSIT_STATUS}', tx='${DEPOSIT_TX}')"

# Post-deposit on-chain invariant assertions
assert_uint_eq "$POOL_ADDR" "nextIndex()(uint32)" "1" "StarkPool.nextIndex() [post-deposit]"

POOL_BAL="$(cast balance "$POOL_ADDR" --rpc-url "$RPC_URL" | awk '{print $1}')"
if [[ "$POOL_BAL" != "$DENOMINATION_WEI" ]]; then
    die "Post-deposit pool balance mismatch: got '${POOL_BAL}', expected '${DENOMINATION_WEI}'"
fi
printf "  [PASS] %-44s == %s\n" "cast balance StarkPool (wei)" "$POOL_BAL"

ONCHAIN_ROOT="$(cast call "$POOL_ADDR" "getLastRoot()(bytes32)" --rpc-url "$RPC_URL" | awk '{print $1}' | tr 'A-Z' 'a-z')"
RUST_ROOT="$("$PROVER_BIN" root --commitments "$COMMITMENT" | tr -d '\r\n' | tr 'A-Z' 'a-z')"
if [[ "$ONCHAIN_ROOT" != "$RUST_ROOT" ]]; then
    die "Post-deposit Merkle root mismatch: on-chain='${ONCHAIN_ROOT}', rust='${RUST_ROOT}'"
fi
printf "  [PASS] %-44s == %s\n" "StarkPool.getLastRoot() == Rust root" "$ONCHAIN_ROOT"

echo ""
echo "========================================================================"
echo " ZeroCurve v0.2 Mainnet Honeypot Deployment COMPLETE"
echo "========================================================================"
echo "Chain ID:          ${LIVE_CHAIN_ID}"
echo "StarkVerifier:     ${VERIFIER_ADDR} (tx: ${VERIFIER_TX})"
echo "StarkPool:         ${POOL_ADDR} (tx: ${POOL_TX})"
echo "Denomination wei:  ${DENOMINATION_WEI}"
echo "Deposit tx:        ${DEPOSIT_TX} (gas: ${DEPOSIT_GAS_DEC})"
echo "Leaf index:        0 (nextIndex == 1)"
echo "Commitment:        ${COMMITMENT}"
echo "Merkle root:       ${ONCHAIN_ROOT}"
echo "Pool balance:      ${POOL_BAL} wei"
echo "Private note file: ${NOTE_OUT_FILE} (mode 0600 — back up offline!)"
echo "========================================================================"
