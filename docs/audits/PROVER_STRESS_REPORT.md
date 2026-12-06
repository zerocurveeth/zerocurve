# StarkPool v0.1 — Prover Stress-Test, Differential Verification & Live Anvil L1 Alpha Soak Report

**Date:** 2026-12-06  
**Scope:** Rust ZK-STARK prover (`prover-zk/`), Solidity verifier & pool (`contracts/src/`), `contracts/script/Deploy.s.sol`, and live Ethereum L1 Prague EVM execution via Anvil.  
**Toolchain:** `rustc 1.100.1`, `cargo 1.100.1`, `forge / cast / anvil 1.10.1`, `solc 0.8.28` (`via_ir = true`, `optimizer_runs = 200`, `evm_version = cancun`), Anvil `--hardfork prague`.

---

## Executive Summary

| Verification Track | Result | Summary |
|---|---|---|
| Multi-Leaf Proof Generation & Rust Verification (8 indices: `0, 1, 2, 5, 7, 42, 524288, 1048575`) | **PASS (8/8)** | All-left, mixed-bit, MSB-only, and all-right (`2^20 - 1`) Merkle paths prove & verify cleanly in Rust. |
| Adversarial Mutation Rejection (Public inputs, OOD, PoW, FRI, Merkle, truncation, trailing bytes, non-canonical limbs) | **PASS (100%)** | Every single mutated proof or public input is rejected by `verify_proof_bytes`. |
| Live Anvil Prague Multi-User Soak Test — **115-bit `Deploy.s.sol` default** | **PASS** | 8/8 deposit roots match bit-for-bit, 4/4 multi-leaf withdrawals (`0, 1, 5, 7`) settle exact wei deltas, 8/8 live attacks revert (`status=0x0`). |
| Live Anvil Prague Multi-User Soak Test — **100-bit rate-1/16 profile** | **PASS** | 8/8 deposit roots match bit-for-bit, 4/4 multi-leaf withdrawals (`0, 1, 5, 7`) settle exact wei deltas, 8/8 live attacks revert (`status=0x0`). |
| CLI Readiness (`prover-zk/src/main.rs`) | **FINDING (High)** | `stark-eth-pool-prover prove` hardcodes `leaf_index = 0` and single-leaf trees; multi-leaf CLI flags are required before public Alpha CLI usage. |

**Merkle Bit-Order Parity Verdict:** **Zero discrepancy found.** `IncrementalMerkleTree.sol` (`_insert`), `Poseidon2Air.sol` (`selLeft`/`selRight`), `prover-zk/src/poseidon2.rs` (`build_incremental_tree_path`), and `prover-zk/src/air.rs` (`build_blinded_trace`) all consistently use LSB-first `(leaf_index >> level) & 1` routing (`0 => left child`, `1 => right child`).

---

## Findings & Discrepancies Discovered

### [HIGH] Finding 1: `prover-zk/src/main.rs` CLI hardcodes `leaf_index = 0` and a single-leaf tree
- **Location:** `prover-zk/src/main.rs:189-199`
- **Details:** The `stark-eth-pool-prover prove` subcommand unconditionally builds a 1-leaf tree containing only the caller's commitment at index 0:
  ```rust
  let (_root_f, siblings) = build_incremental_tree_path(&[commitment_f], 0, MERKLE_DEPTH);
  let witness = WithdrawWitness { secret: secret_f, nullifier: nullifier_f, leaf_index: 0, merkle_siblings: siblings };
  ```
- **Impact:** While the underlying Rust crate (`stark_eth_pool_prover`) fully supports arbitrary depth-20 leaf indices (`0 .. 2^20 - 1`) and arbitrary deposit lists, end users invoking the `stark-eth-pool-prover prove` CLI binary directly cannot generate withdrawal proofs for any deposit after leaf index `0` (or against a root containing multiple deposits).
- **Mitigation in Soak Test:** `scripts/alpha-e2e-anvil.sh` uses `stark-eth-pool-prover note` for all 8 notes, verifies `stark-eth-pool-prover prove` directly against historical `root_0` via `StarkVerifier.verifyProof()`, and uses a release-compiled library harness (`anvil_multi_leaf_bridge` in `prover-zk/tests/adversarial_tests.rs`) linking directly against `stark_eth_pool_prover::prover::prove_withdraw` for multi-leaf proofs against the 8-leaf root.
- **Recommendation:** Add `--commitments-file <PATH>` (or `--merkle-siblings <HEX...>`) and `--leaf-index <U32>` flags to `Commands::Prove` in `prover-zk/src/main.rs` before Alpha release.

### [INFO] Finding 2: 115-bit Proof Calldata Exceeds Linux `MAX_ARG_STRLEN` (128 KiB)
- **Details:** The default `Deploy.s.sol` 115-bit proof is `104,212` bytes (`208,426` hex characters with `0x`), which exceeds Linux's single-argument `argv` limit (`MAX_ARG_STRLEN = 131,072` bytes). Passing the proof directly as a positional CLI argument to `cast send` fails with `E2BIG` (`Argument list too long`).
- **Recommendation:** Relayer and wallet scripts must pass withdrawal calldata over stdin (`cast rpc --raw eth_sendTransaction < tx.json`) or HTTP JSON-RPC POST body rather than shell argv.

### [INFO] Finding 3: Prague EIP-7623 Calldata Floor Applies to Reverted Withdrawals
- **Details:** On Ethereum Prague EVM (`--hardfork prague`), EIP-7623 enforces a minimum transaction gas floor of `21,000 + 40 * nonzero_bytes + 10 * zero_bytes`. Consequently:
  - Successful withdrawals (`~7.09M` gas at 115-bit; `~4.94M` gas at 100-bit) are **unaffected** because execution + standard calldata gas exceeds the EIP-7623 floor (`~4.18M` / `~2.93M` gas).
  - Reverted withdrawals (even an early `NullifierAlreadySpent` revert) still pay the full EIP-7623 floor (`4,180,510` gas at 115-bit; `2,930,650` gas at 100-bit), which increases the cost of on-chain griefing/spam attacks against relayers that fail to simulate first. Relayers should always pre-validate with `eth_call`.

### [INFO] Finding 4: Minor Rust-vs-Solidity Verifier Differential Notes
1. **OOD Trace-Domain Check:** `StarkVerifier.sol:151-153` explicitly rejects `z` if `z^1024 == 1` (`InvalidOodPoint`), whereas `prover-zk/src/prover.rs::verify_proof_bytes` omits this explicit check (probability $1024 / p^4 \approx 2^{-114}$).
2. **`FRI_POW_BITS == 0` Witness Canonical Check:** `StarkVerifier.sol:204` skips `tr.checkWitness` when `FRI_POW_BITS == 0`, so `powWitness >= MODULUS` is not rejected in that non-default config, whereas Rust `read_f` always enforces `pow_witness < MODULUS`. Under all standard profiles (`FRI_POW_BITS = 16`), both enforce `< MODULUS`.
3. **Unused OOD Opening `trace_ood_next[24]` (`path_bit(g*z)`):** `Poseidon2Air.sol` and `air.rs` only constrain `tc[COL_PATH_BIT]`, never `tn[COL_PATH_BIT]`. Mutating `trace_ood_next[24]` does not trip the AIR OOD check directly, but is still reliably rejected via the Fiat-Shamir transcript (`Invalid PoW witness`) and DEEP-ALI batching (`sumGZConst`).

---

## 1. Multi-Leaf Differential Verification (`prover-zk/tests/adversarial_tests.rs`)

Test function: `test_multi_leaf_indices_full_prove_and_verify` (executed in both `--release` and debug modes).

| Leaf Index | Binary Pattern (20-bit LSB-first) | Tree Setup | Config Tested | Result |
|---:|---|---|---|---|
| `0` | `00000000000000000000` (all-left) | 64-leaf incremental Poseidon2 tree | Fast + shared root parity | **PASS** |
| `1` | `00000000000000000001` (right-then-left) | 64-leaf incremental Poseidon2 tree | Fast + shared root parity | **PASS** |
| `2` | `00000000000000000010` (bit 1 set) | 64-leaf incremental Poseidon2 tree | Fast + shared root parity | **PASS** |
| `5` | `00000000000000000101` (alternating) | 64-leaf incremental Poseidon2 tree | Fast + shared root parity | **PASS** |
| `7` | `00000000000000000111` (low 3 bits set) | 64-leaf incremental Poseidon2 tree | Fast + shared root parity | **PASS** |
| `42` | `00000000000000101010` (6-bit alternating) | 64-leaf incremental Poseidon2 tree | Fast + shared root parity | **PASS** |
| `524,288` | `10000000000000000000` (`2^19`, MSB-only) | Sparse depth-20 non-zero canonical siblings | **100-bit production** (`--release`) | **PASS** |
| `1,048,575` | `11111111111111111111` (`2^20 - 1`, all-right) | Sparse depth-20 non-zero canonical siblings | **115-bit production** (`--release`) | **PASS** |

For every dense index, all 6 paths produced the exact same shared 64-leaf root, and flipping the LSB (`idx ^ 1`) or MSB (`idx ^ (1 << 19)`) with the same siblings was confirmed to diverge from the valid root.

---

## 2. Adversarial Mutation Rejection Matrix (`prover-zk/tests/adversarial_tests.rs`)

All mutations were verified against `verify_proof_bytes` (0 false accepts):

| Category | Mutation Tested | Expected Rejection | Result |
|---|---|---|---|
| **Public Inputs** | Wrong `root` (canonical lane 0 `+1 mod p`) | Rejected | **PASS** |
| **Public Inputs** | Wrong `nullifierHash` (canonical lane 7 `+1 mod p`) | Rejected | **PASS** |
| **Public Inputs** | Wrong `recipient` (1-bit flip) | Rejected | **PASS** |
| **Public Inputs** | Wrong `relayer` (1-bit flip & zero address) | Rejected | **PASS** |
| **Public Inputs** | Wrong `fee` (`fee + 1`, `fee - 1`, `0`, `u128::MAX`) | Rejected | **PASS** |
| **Public Inputs** | Wrong `chainId` (`1`, `11155111`, `31338`, `0`) | Rejected | **PASS** |
| **Public Inputs** | Wrong `poolAddress` (1-bit flip) | Rejected | **PASS** |
| **Header Roots** | Corrupted `trace_root` (offset `0`) & `quotient_root` (offset `32`) | Rejected | **PASS** |
| **OOD Evaluations** | Canonical tweak to `trace_ood_curr[0, 24, 25]`, `trace_ood_next[0, 25]`, `q_ood[0, 3]` | `AIR OOD constraint mismatch` | **PASS** |
| **OOD Evaluations** | Canonical tweak to `trace_ood_next[24]` (`path_bit(g*z)`) | Rejected (transcript/PoW/DEEP) | **PASS** |
| **FRI Commitments** | Corrupted `fri_roots[0..6]` (all 7 intermediate FRI layers) | Rejected | **PASS** |
| **FRI Final Poly** | Canonical tweak to `final_poly[0]` | Rejected | **PASS** |
| **PoW Grinding** | Canonical tweak to `pow_witness` (`+1..+16 mod p`) | `Invalid PoW witness` | **PASS** |
| **Trace Query** | Canonical tweak to `trace_lo`/`trace_hi`, bit-flip in `trace_path[0]` & `trace_path[last]` | `trace Merkle failed` | **PASS** |
| **Quotient Query** | Canonical tweak to `quot_lo`/`quot_hi`, bit-flip in `quot_path[0]` | `quotient Merkle failed` | **PASS** |
| **FRI Query Fold** | Canonical tweak to FRI round-1 `y0`, `y1`, bit-flip in `fri_r1_path[0]` & tail byte | `FRI Merkle failed` | **PASS** |
| **Truncation** | Proof sliced to `0, 1, 31, 64, off_pow, off_q0, len/2, len-1` bytes | `proof truncated` | **PASS** |
| **Trailing Bytes** | Appended `[0x00]`, `[0xff]`, `[0x00; 4]`, `[0xAA; 32]` | `Trailing proof bytes` | **PASS** |
| **Non-Canonical Limbs** | `MODULUS (2130706433)`, `MODULUS+1`, `0x80000000`, `u32::MAX` in `root`, `nullifierHash`, `trace_ood_curr/next`, `q_ood`, `final_poly`, `pow_witness`, `trace_lo/hi`, `quot_lo`, `fri_r1_y0/y1` | `non-canonical ...` | **PASS** |

---

## 3. Proving Latency & Memory Footprint Benchmarks (`--release`)

Measured across 5 full runs cycling through leaf indices `[0, 1, 5, 42, 1048575]` via `cargo test --release --test adversarial_tests test_benchmark_proving_latency_and_memory -- --nocapture`, plus standalone binary RSS via `/usr/bin/time -v ./target/release/stark-eth-pool-prover prove`.

| Profile | Proof Size | Prove Min | Prove Median | Prove Max | Verify Median (Rust) | Standalone Peak RSS (`/usr/bin/time -v`) | Test Suite Peak RSS (`VmHWM`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **100-bit rate-1/16** (`logBlowup=4`, 8 rounds, 21 queries, 16-bit PoW) | **72,820 B** | **168.72 ms** | **319.43 ms** | **406.34 ms** | **3.37 ms** | **9,596 KiB (9.37 MiB)** | 34,060 KiB (33.26 MiB) |
| **115-bit rate-1/8 (`Deploy.s.sol` default)** (`logBlowup=3`, 8 rounds, 33 queries, 16-bit PoW) | **104,212 B** | **120.07 ms** | **172.88 ms** | **330.90 ms** | **5.07 ms** | **6,912 KiB (6.75 MiB)** | 34,060 KiB (33.26 MiB) |

*Individual 5-run proving times:*
- **100-bit:** `[406.34, 319.43, 251.71, 168.72, 364.75]` ms (variance driven primarily by 16-bit parallel PoW grinding).
- **115-bit:** `[330.90, 172.88, 291.96, 159.40, 120.07]` ms (faster than 100-bit because LDE domain is `8,192` vs. `16,384` points, halving NTT & Merkle tree work).

---

## 4. Live Anvil Ethereum L1 Multi-User Alpha Soak Test (`scripts/alpha-e2e-anvil.sh`)

Executed end-to-end against a fresh local `anvil --hardfork prague --chain-id 31337 --accounts 14 --gas-limit 30000000` node using `contracts/script/Deploy.s.sol` (1 ETH `StarkPool`, Depth 20).

### 4.1 Live Anvil Gas Receipts — Deployments & 8 Sequential Deposits

| Operation | Leaf Index / Account | 115-bit Run Gas | 100-bit Run Gas | Root Parity (`getLastRoot() == Rust`) |
|---|---|---:|---:|---|
| Deploy `StarkVerifier` (`Deploy.s.sol`) | Deployer (`acc[0]`) | `3,547,999` | `3,547,999` | N/A |
| Deploy `StarkPool` (`1 ETH`, depth 20) | Deployer (`acc[0]`) | `3,024,235` | `3,024,235` | Initial zero root |
| `deposit(bytes32)` #0 (`1 ETH`) | Leaf `0` (`acc[1]`) | `2,164,873` | `2,164,873` | **MATCH** |
| `deposit(bytes32)` #1 (`1 ETH`) | Leaf `1` (`acc[2]`) | `2,127,730` | `2,127,730` | **MATCH** |
| `deposit(bytes32)` #2 (`1 ETH`) | Leaf `2` (`acc[3]`) | `2,127,707` | `2,127,707` | **MATCH** |
| `deposit(bytes32)` #3 (`1 ETH`) | Leaf `3` (`acc[4]`) | `2,124,764` | `2,124,752` | **MATCH** |
| `deposit(bytes32)` #4 (`1 ETH`) | Leaf `4` (`acc[5]`) | `2,127,685` | `2,127,685` | **MATCH** |
| `deposit(bytes32)` #5 (`1 ETH`) | Leaf `5` (`acc[6]`) | `2,124,742` | `2,124,742` | **MATCH** |
| `deposit(bytes32)` #6 (`1 ETH`) | Leaf `6` (`acc[7]`) | `2,124,719` | `2,124,719` | **MATCH** |
| `deposit(bytes32)` #7 (`1 ETH`) | Leaf `7` (`acc[8]`) | `2,121,776` | `2,121,776` | **MATCH** |

*Note:* Deposit #0 pays ~37k extra gas for first-time non-zero SSTORE initialization (`currentRootIndex`, `nextIndex`, `roots[1]`); subsequent deposits range from `2,121,776` to `2,127,730` gas depending on how many `filledSubtrees[i]` slots are updated (`popcount` of trailing ones).

### 4.2 Live Anvil Gas Receipts — 4 Multi-Leaf Withdrawals & Exact Wei Accounting

All 4 withdrawals proved membership in the final 8-leaf Merkle root (with real populated branches across levels 0, 1, and 2). Additionally, `stark-eth-pool-prover prove` CLI output for leaf `0` against historical `root_0` was verified on-chain via `isKnownRoot(root_0) == true` and `StarkVerifier.verifyProof() == true`.

| Withdrawal | Leaf Index (Bits) | Fee & Relayer | Broadcaster | 115-bit Live Gas | 100-bit Live Gas | Verified Wei Balance Deltas |
|---|---|---|---|---:|---:|---|
| Withdrawal A | Leaf `0` (`0b000`) | `0 ETH`, `relayer = 0x0` | `acc[0]` | **`7,086,149`** | **`4,940,300`** | Recipient `+1.00 ETH` exact; `isSpent = true` |
| Withdrawal B | Leaf `1` (`0b001`) | `0.01 ETH`, `relayer = acc[11]` | `acc[11]` (relayer self-submit) | **`7,098,063`** | **`4,946,559`** | Recipient `+0.99 ETH` exact; Relayer `net + gasUsed*effGasPrice == +0.01 ETH` exact |
| Withdrawal C | Leaf `5` (`0b101`, mixed) | `0.05 ETH`, `relayer = acc[11]` | `acc[0]` (3rd-party) | **`7,092,680`** | **`4,953,362`** | Recipient `+0.95 ETH` exact; Relayer `+0.05 ETH` exact |
| Withdrawal D | Leaf `7` (`0b111`, all-1s) | `0 ETH`, `relayer = 0x0` | `acc[0]` | **`7,097,648`** | **`4,938,467`** | Recipient `+1.00 ETH` exact; `isSpent = true` |
| **Pool Final Invariant** | 8 deposits − 4 withdrawals | — | — | — | — | **Pool ETH balance = `4,000,000,000,000,000,000` wei (`4.00 ETH`) exact** |

### 4.3 Live Anvil Attack Transactions (All Reverted On-Chain with `status = 0x0`)

| Attack # | Attack Vector | Target Leaf | 115-bit Revert Gas (Prague) | 100-bit Revert Gas (Prague) | On-Chain Status & Invariant |
|---|---|---|---:|---:|---|
| Attack 1 | Replay / double-spend already-spent proof | Leaf `0` (post-spend) | `4,180,510` | `2,930,650` | **REVERTED (`0x0`)** |
| Attack 2 | Front-run: substitute attacker `recipient` | Leaf `1` (pre-spend) | `4,180,780` | `2,931,010` | **REVERTED (`0x0`)**, `isSpent == false` |
| Attack 3a | Fee tamper (`+1 wei`) | Leaf `1` (pre-spend) | `4,180,780` | `2,931,010` | **REVERTED (`0x0`)**, `isSpent == false` |
| Attack 3b | Relayer substitution (swap to attacker) | Leaf `1` (pre-spend) | `4,180,750` | `2,930,980` | **REVERTED (`0x0`)**, `isSpent == false` |
| Attack 4a | Single-bit flip in proof OOD header (byte `80`) | Leaf `5` (pre-spend) | `4,183,660` | `2,931,190` | **REVERTED (`0x0`)**, `isSpent == false` |
| Attack 4b | Single-bit flip in FRI query opening (byte `50000`) | Leaf `5` (pre-spend) | `4,622,885` | `3,931,960` | **REVERTED (`0x0`)**, `isSpent == false` |
| Attack 5a | Cross-chain replay (valid proof for `chainId = 1`) | Leaf `5` (pre-spend) | `4,181,530` | `2,929,510` | **REVERTED (`0x0`)**, `isSpent == false` |
| Attack 5b | Cross-pool replay (valid proof for wrong `poolAddress`) | Leaf `5` (pre-spend) | `4,184,860` | `2,931,670` | **REVERTED (`0x0`)**, `isSpent == false` |

---

## 5. Reproduction Commands

```bash
# 1. Rust multi-leaf, adversarial mutation, and 5-run release latency/memory benchmarks
cd prover-zk
cargo test --release --test adversarial_tests -- --nocapture

# 2. Live Anvil Prague multi-user soak test (115-bit Deploy.s.sol default)
./scripts/alpha-e2e-anvil.sh

# 3. Live Anvil Prague multi-user soak test (100-bit rate-1/16 profile)
VERIFIER_LOG_BLOWUP=4 VERIFIER_FRI_ROUNDS=8 VERIFIER_FRI_QUERIES=21 VERIFIER_FRI_POW_BITS=16 \
  ./scripts/alpha-e2e-anvil.sh
```
