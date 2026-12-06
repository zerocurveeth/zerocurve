# Independent Solidity, EVM Assembly & Smart-Contract Security Audit (`stark-eth-pool` Alpha)

- **Audit Target:** `./contracts/` (`src/verifier/*`, `src/pool/*`, `src/interfaces/*`, `script/Deploy.s.sol`) + parity check against `prover-zk/src/poseidon2.rs` and Plonky3 (`koala-bear/src/poseidon2.rs`)
- **Compiler & EVM Target:** `solc 0.8.28`, `via_ir = true`, `optimizer = true` (`optimizer_runs = 200`), `evm_version = "cancun"`
- **Scope:** Full line-by-line audit of all 35 `assembly ("memory-safe")` blocks, calldata bounds, arithmetic safety, Plonky3/Rust field & Poseidon2 parity, `StarkPool` / `IncrementalMerkleTree` economic and reentrancy invariants, EIP-170 sizes, and a 2,000-run Foundry fuzz/stress suite (`contracts/test/audit/SecurityStress.t.sol`)
- **Audit Mode:** Read-only on `src/`, `prover-zk/`, and `script/`. All findings verified via compiler IR inspection (`forge inspect ... irOptimized`), Python cross-verification against Plonky3, and executable Foundry PoCs.

---

## 1. Executive Summary

The core Alpha withdrawal path (`StarkPool` -> `StarkVerifier` -> `Poseidon2Air` / `KoalaBear` / `KoalaBearExt4` / `KeccakTranscript` + `IncrementalMerkleTree` / `Poseidon2KoalaBear16`) is well-structured, strictly immutable (zero admin/owner/pause/upgrade keys), curve-free, EIP-170 compliant (`StarkVerifier` = 16,167 B, `StarkPool` = 11,442 B), and **100% bit-exact with Plonky3** across all 148 Poseidon2 round constants, internal diagonal vector, two-adic generators, `DTH_ROOT`, and all 32 precomputed Merkle `zeros(0..31)`.

However, the audit identified **2 High**, **4 Medium**, **2 Low**, and **1 Informational** findings that should be remediated before any Alpha/Mainnet deployment — including:
- A **High** Merkle path depth equivocation bug in the auxiliary `FriWhirCore.verifyFri` library (`S-02`),
- A **High** deployment footgun allowing `StarkPool` to be paired with the hardcoded depth-20 `StarkVerifier` at any mismatched tree depth `1..31` (permanently locking all deposited ETH) (`S-03`),
- **Medium** issues in live Alpha contracts: a wrong hardcoded custom error selector (`0xf512b678` instead of `0xaf036cfb`) in two inline-assembly revert paths (`S-01`), confirmed **returndata-bomb** memory expansion (`pop(extract_returndata())`) under `solc 0.8.28 --via-ir` on `StarkPool.withdraw` ETH payouts (`S-04`), insufficient constructor validation on `domainShift` and `friPowBits == 0` proof malleability in `StarkVerifier` (`S-05`), and missing calldata bounds checks in `KeccakTranscript.observeBytesCalldata` (`S-06`).

### Findings Summary

| ID | Severity | Title | Location | Affects Core Pool/Verifier? | PoC Test |
|---|---|---|---|---|---|
| **S-01** | **Medium** | Hardcoded Wrong Error Selector (`0xf512b678` vs `0xaf036cfb`) in Inline Assembly | `StarkVerifier.sol:472`, `KeccakMerkleVerifier.sol:47` | **Yes** (`StarkVerifier`) | `test_AuditPoC_S01_WrongErrorSelectorInAssembly` |
| **S-02** | **High** | Unconstrained Merkle Path Length Enables Commitment Equivocation in `FriWhirCore.verifyFri` | `FriWhirCore.sol:253-255` | Auxiliary lib (`StarkVerifier` unaffected) | `test_AuditPoC_S02_MerkleDepthEquivocationInUnconstrainedSinglePath` |
| **S-03** | **High** | No Merkle Depth Compatibility or Verifier Code Check Between `StarkPool` and Hardcoded Depth-20 `StarkVerifier` | `StarkPool.sol:63-70`, `Deploy.s.sol:156-164` | **Yes** (`StarkPool`, `Deploy.s.sol`) | `test_AuditPoC_S03_MismatchedDepthDeploymentPermitted` |
| **S-04** | **Medium** | Returndata Bomb & Relayer Gas-Griefing via `extract_returndata()` in `StarkPool.withdraw` | `StarkPool.sol:140, 145` | **Yes** (`StarkPool`) | `test_AuditPoC_S04_ReturndataBombExpandsPoolMemory` |
| **S-05** | **Medium** | `StarkVerifier` Accepts `domainShift` in Trace/LDE Subgroup & `friPowBits == 0` Allows $2^{32}$-Way Proof Malleability | `StarkVerifier.sol:81-89, 202-206` | **Yes** (`StarkVerifier`) | `test_AuditPoC_S05_DomainShiftInSubgroupAndZeroPowConfig` |
| **S-06** | **Medium** | Missing Calldata Bounds & Overflow Checks in `KeccakTranscript.observeBytesCalldata` | `KeccakTranscript.sol:46-57, 282-298` | Auxiliary lib helper | `test_AuditPoC_S06_TranscriptObserveBytesCalldataOutOfBounds` |
| **S-07** | **Low** | Unchecked Underflow & Cross-Lane Carry Corruption on Non-Canonical Inputs in `KoalaBear` / `KoalaBearExt4` | `KoalaBear.sol:27-46`, `KoalaBearExt4.sol:97-134, 223-237, 258-318` | Library boundary hardening | `test_KoalaBear*_EdgesAndNonCanonicalHazards` |
| **S-08** | **Low** | Inconsistent `effectiveDigestBytes < 32` Sibling Masking, Variable-Length `finalPolyCoeffs` Grinding, & `WhirVerifier` Unchecked `totalVars - nVars` | `KeccakMerkleVerifier.sol:122-127, 229-235`, `FriWhirCore.sol:185-188, 209-212`, `WhirVerifier.sol:386, 470` | Auxiliary libs (`StarkVerifier` unaffected) | Code & IR audit |
| **S-09** | **Info** | Defense-in-Depth: Post-Interaction `Withdrawal` Event, Unmasked `mload` in `packDigest`, Unzeroed Transcript Buffer Tail, Dead Errors, `bytes32(0)` Deposit | `StarkPool.sol:149`, `Poseidon2KoalaBear16.sol:106-117`, `KeccakTranscript.sol:18, 315-322`, `Poseidon2Air.sol:67-68` | Minor hardening | Code & IR audit |

---

## 2. Detailed Findings

### [S-01] Hardcoded Wrong Custom Error Selector in Inline Assembly (`0xf512b678` vs `0xaf036cfb`)
- **Severity:** Medium
- **Locations:**
  - `contracts/src/verifier/StarkVerifier.sol:472` (`_hashCalldataLimbsLeaf`)
  - `contracts/src/verifier/KeccakMerkleVerifier.sol:47` (`hashLeafBase`)
- **Root Cause:**
  Both contracts declare `error FieldElementOutOfRange(uint256 value);`, whose true ABI 4-byte selector is:
  ```text
  bytes4(keccak256("FieldElementOutOfRange(uint256)")) == 0xaf036cfb
  ```
  However, both inline assembly blocks hardcode the stale selector `0xf512b678`:
  ```solidity
  if iszero(lt(v, modulus)) {
      mstore(0x00, 0xf512b67800000000000000000000000000000000000000000000000000000000)
      mstore(0x04, v)
      revert(0x00, 0x24)
  }
  ```
- **Impact:** Soundness is not compromised (execution still reverts on non-canonical limbs `>= 0x7f000001`), but any on-chain `try/catch`, ABI decoder, relayer monitoring tool, or Foundry test expecting `StarkVerifier.FieldElementOutOfRange.selector` or `KeccakMerkleVerifier.FieldElementOutOfRange.selector` receives an unrecognized selector `0xf512b678`. Verified in `test_AuditPoC_S01_WrongErrorSelectorInAssembly`.
- **Concrete Fix:** Replace the hardcoded literal in both locations with `0xaf036cfb00000000000000000000000000000000000000000000000000000000`, or bind a Solidity `bytes4 private constant FIELD_ELEMENT_OUT_OF_RANGE_SELECTOR = FieldElementOutOfRange.selector;` (or revert in Solidity outside assembly) so selector drift is impossible.

---

### [S-02] Unconstrained Merkle Path Length Enables Commitment Equivocation in `FriWhirCore.verifyFri`
- **Severity:** High *(in `FriWhirCore.sol`; `StarkVerifier.sol` is **not** affected because `_verifyMerklePathCalldata` enforces fixed `depthR = depth0 - r`)*
- **Location:** `contracts/src/verifier/FriWhirCore.sol:247-258`
- **Root Cause:**
  Inside `FriWhirCore.verifyFri`, each query round `r` verifies membership of `(y0, y1)` at `cosetIdx = idx % halfSize` using:
  ```solidity
  KeccakMerkleVerifier.verifySinglePath(
      leafHash, cosetIdx, qp.merklePaths[r], roots[r], cfg.effectiveDigestBytes
  )
  ```
  `verifyFri` **never validates `qp.merklePaths[r].length == curLogSize - 1`**, and `KeccakMerkleVerifier.verifySinglePath` only checks `cosetIdx < (1 << siblings.length)` (`KeccakMerkleVerifier.sol:114`).
- **Attack / Impact:**
  A malicious prover can commit a single FRI layer root `root = H(0x01 || L || R)` where:
  - `R` is a subtree of depth `d - 1` (placing leaves of polynomial $A$ for `cosetIdx >= 2^{d-1}` at depth `d`), and
  - `L` is a full subtree of depth `d` (placing leaves of a **completely different** polynomial $B$ for `cosetIdx >= 2^{d-1}` at depth `d + 1`, with level `d` having bit `0` and sibling `R`).
  - Recursively nesting `L_k = H(0x01 || L_{k+1} || R_k)` yields arbitrarily many ($K$) distinct openings at the exact same `cosetIdx` against the exact same `roots[r]` simply by varying `qp.merklePaths[r].length` across queries (`d`, `d+1`, ..., `d+K`)!
  This breaks Merkle commitment binding in `FriWhirCore.verifyFri`. Verified deterministically in `test_AuditPoC_S02_MerkleDepthEquivocationInUnconstrainedSinglePath`.
- **Concrete Fix:** Add an explicit depth check inside `FriWhirCore.verifyFri` before `verifySinglePath`:
  ```solidity
  uint256 expectedDepth = curLogSize - 1;
  if (qp.merklePaths[r].length != expectedDepth) {
      revert InvalidMerklePathLength(expectedDepth, qp.merklePaths[r].length);
  }
  ```

---

### [S-03] Missing Merkle Depth Compatibility & Verifier Code-Existence Checks Enable Permanent Fund Lock
- **Severity:** High *(deployment/integration footgun with permanent, irreversible ETH loss due to immutability)*
- **Locations:**
  - `contracts/src/pool/StarkPool.sol:63-70`
  - `contracts/script/Deploy.s.sol:156-164`
- **Root Cause:**
  `Poseidon2Air.sol` and `StarkVerifier.sol` hardcode a **depth-20** Merkle membership circuit (Blocks `2..21`, rows `64..703`, boundary check `L_701`). However:
  1. `StarkPool`'s constructor accepts any `_merkleTreeLevels` in `1..31` and does not verify compatibility with `VERIFIER` nor check `address(_verifier).code.length > 0`.
  2. `Deploy.s.sol` reads `MERKLE_TREE_LEVELS` from the environment and allows any value in `1..31` when deploying alongside `StarkVerifier` (and casts `EXISTING_VERIFIER` without checking code existence).
- **Impact:** Because `StarkPool` is immutable with zero admin/rescue keys, deploying `StarkPool` with `MERKLE_TREE_LEVELS != 20` (e.g., `16` or `24`) alongside `StarkVerifier`, or with an undeployed/EOA `EXISTING_VERIFIER`, allows users to deposit ETH cleanly while making **every withdrawal permanently impossible**, permanently locking 100% of deposited ETH. Verified in `test_AuditPoC_S03_MismatchedDepthDeploymentPermitted`.
- **Concrete Fix:**
  1. Add `function MERKLE_TREE_LEVELS() external view returns (uint32);` (or `uint256`) to `IStarkVerifier` (returning `20` in `StarkVerifier`), and enforce in `StarkPool`'s constructor:
     ```solidity
     if (address(_verifier).code.length == 0) revert VerifierHasNoCode();
     if (_verifier.MERKLE_TREE_LEVELS() != _merkleTreeLevels) {
         revert IncompatibleVerifierDepth(_merkleTreeLevels, _verifier.MERKLE_TREE_LEVELS());
     }
     ```
  2. In `Deploy.s.sol`, reject `merkleLevels != 20` when deploying `StarkVerifier`.

---

### [S-04] Returndata Bomb & Relayer Gas-Griefing on ETH Payouts in `StarkPool.withdraw`
- **Severity:** Medium
- **Location:** `contracts/src/pool/StarkPool.sol:140, 145`
- **Root Cause:**
  `StarkPool.withdraw` executes ETH transfers using high-level `.call`:
  ```solidity
  (bool recipientOk,) = recipient.call{value: recipientAmount}("");
  ...
  (bool relayerOk,) = relayer.call{value: fee}("");
  ```
  Inspecting the actual compiled IR (`forge inspect StarkPool irOptimized`) confirms that `solc 0.8.28` with `via_ir = true` emits `pop(extract_returndata())` even though the `bytes` return value is discarded:
  ```yul
  let expr_component := call(gas(), _18, sub(_20, value_14), 0, 0, 0, 0)
  pop(extract_returndata())
  ```
  where `extract_returndata()` dynamically allocates `returndatasize()` bytes in `StarkPool`'s memory and calls `returndatacopy(add(memPtr, 0x20), 0, returndatasize())`.
- **Impact:**
  1. **Returndata Bomb:** A malicious `recipient` (or `relayer`) contract returning a large byte buffer via `assembly { return(0, sz) }` forces `StarkPool` to expand memory and copy the entire buffer, inflating gas dramatically and causing Out-Of-Gas reverts under bounded gas limits. Measured in `test_AuditPoC_S04_ReturndataBombExpandsPoolMemory`:
     - Baseline EOA `withdraw` (stub verifier): **101,880 gas**
     - 200 KB returndata-bomb recipient: **286,699 gas** (+184,819 gas)
     - 500 KB returndata-bomb recipient under 300,000 gas cap: **OOG revert**
  2. **Relayer Gas-Griefing:** Because `recipient.call` forwards 63/64ths of remaining gas, a malicious `recipient` contract can also burn gas or conditionally revert on-chain (e.g., after passing off-chain simulation via `block.number` / state-toggle) to force an honest relayer to pay ~5M–7.1M gas for a reverted STARK verification.
- **Concrete Fix:** Replace both high-level `.call{value: ...}("")` statements with a returndata-free low-level assembly call (saving gas and completely eliminating `extract_returndata()`):
  ```solidity
  function _safeTransferEth(address payable to, uint256 amount) private returns (bool ok) {
      assembly ("memory-safe") {
          ok := call(gas(), to, amount, 0, 0, 0, 0)
      }
  }
  ```
  Additionally, document relayer best practices (restricting contract recipients or requiring higher fee margins / Flashbots bundle protection against conditional reverts).

---

### [S-05] `StarkVerifier` Constructor Allows `domainShift` Inside Trace/LDE Subgroup & `friPowBits == 0` Proof Malleability
- **Severity:** Medium
- **Location:** `contracts/src/verifier/StarkVerifier.sol:81-89, 202-206`
- **Root Cause:**
  1. **Unvalidated `domainShift` Coset Disjointness (`StarkVerifier.sol:85-86`):** The constructor checks only `domainShift == 0 || domainShift >= KoalaBear.MODULUS`. It permits `domainShift = 1` or any element of the LDE subgroup $H_{\text{LDE}}$ (where $\text{domainShift}^{2^{\text{LOG\_LDE\_LEN}}} \equiv 1 \pmod p$). If `domainShift` lies in $H_{\text{LDE}}$, the LDE coset $D_0 = \text{domainShift} \cdot H_{\text{LDE}}$ collapses onto $H_{\text{LDE}} \supseteq H$, where the trace vanishing polynomial $Z_H(x) = x^{1024} - 1 = 0$, breaking disjoint coset LDE evaluation and soundness/completeness.
  2. **Proof Malleability When `FRI_POW_BITS == 0` (`StarkVerifier.sol:202-206`):**
     ```solidity
     uint256 powWitness = _readUint32(proof, cursor);
     cursor += 4;
     if (FRI_POW_BITS > 0 && !tr.checkWitness(FRI_POW_BITS, powWitness)) {
         revert InvalidPowWitness();
     }
     ```
     The constructor allows `friPowBits == 0` (and even `friNumQueries == 1, logBlowup == 1`, i.e., 1-bit FRI security). When `FRI_POW_BITS == 0`, the 4-byte `powWitness` field is neither validated (`< MODULUS`), nor checked to be `0`, nor absorbed into the transcript — allowing **$2^{32}$ distinct byte-representations** of every valid proof to verify `true`. (Note: the 100-bit and 115-bit production profiles both set `friPowBits = 16`, so they are not malleable.)
- **Impact:** Misconfigured `StarkVerifier` deployments can silently lose coset disjointness (`domainShift = 1`) or allow proof malleability / trivial 1-bit soundness. Verified in `test_AuditPoC_S05_DomainShiftInSubgroupAndZeroPowConfig`.
- **Concrete Fix:**
  - In `StarkVerifier` constructor, assert disjointness from the LDE subgroup:
    ```solidity
    if (KoalaBear.pow(domainShift, uint256(1) << (LOG_TRACE_LEN + logBlowup)) == 1) {
        revert InvalidConfig();
    }
    ```
  - Enforce `if (FRI_POW_BITS == 0 && powWitness != 0) revert InvalidPowWitness();` at line 204, and consider enforcing a minimum conjectured security floor (e.g., `friNumQueries * logBlowup + friPowBits >= 80`) in production builds.

---

### [S-06] Missing Calldata Bounds & Overflow Checks in `KeccakTranscript.observeBytesCalldata`
- **Severity:** Medium *(unused by `StarkVerifier.sol`, exposed as an internal library helper in `KeccakTranscript.sol`)*
- **Location:** `contracts/src/verifier/KeccakTranscript.sol:46-57, 282-298`
- **Root Cause:**
  `_appendBytesCalldata` executes:
  ```solidity
  assembly ("memory-safe") {
      calldatacopy(add(add(buffer, 0x20), oldLen), add(data.offset, offset), appendLen)
  }
  ```
  without verifying `offset <= data.length` or `offset + appendLen <= data.length` (or arithmetic overflow in `data.offset + offset`).
- **Impact:** Any caller passing an out-of-bounds `(offset, len)` silently absorbs adjacent calldata words or zero bytes past `calldatasize()` into the Fiat-Shamir transcript instead of reverting. Verified in `test_AuditPoC_S06_TranscriptObserveBytesCalldataOutOfBounds`.
- **Concrete Fix:** Add explicit bounds checks at the start of `observeBytesCalldata`:
  ```solidity
  if (offset > data.length || len > data.length - offset) {
      revert CalldataOutOfBounds(offset, len, data.length);
  }
  ```

---

### [S-07] Unchecked Underflow & Cross-Lane Carry Hazards on Non-Canonical Inputs in `KoalaBear` & `KoalaBearExt4`
- **Severity:** Low *(all call sites in `StarkVerifier.sol` and `Poseidon2Air.sol` validate inputs before calling arithmetic ops; hazard applies to library reuse)*
- **Locations:**
  - `contracts/src/verifier/KoalaBear.sol:27-46` (`add`, `sub`, `neg`)
  - `contracts/src/verifier/KoalaBearExt4.sol:97-134` (`add`, `sub`), `223-237` (`inv`), `258-318` (`extrapolate012`)
- **Root Cause:**
  - `KoalaBear.add(P, P)` returns non-canonical `P`; `KoalaBear.sub(0, P + 1)` and `KoalaBear.neg(P + 1)` silently underflow mod $2^{256}$ to `type(uint256).max`.
  - `KoalaBearExt4.add` and `sub` perform SIMD 256-bit `add`/`sub` over 4 packed 32-bit lanes. For canonical inputs (`< 0x7f000001`, low 128 bits zero), max lane sum is `0xfe000000 < 2^32` (carry-free) and `sub` is borrow-free. However, if any caller passes a non-canonical limb `>= 0x80000000` (e.g., `0x80000000 << 192`), `add` carries `+1` into the adjacent lane (`lane 0` becomes `1`).
  - `KoalaBearExt4.extrapolate012` uses `sub(add(add(c0, c2), twoM), add(c1, c1))` and `sub(add(shl(2, c1), fourM), add(c2, mul(c0, 3)))`, which underflow in Yul if inputs are non-canonical (`>= P`).
  - `KoalaBearExt4.inv(PACKED_MODULUS)` (or `inv(1)` with dirty low 128 bits) bypasses `if (a == 0) revert ZeroExt4Inverse()` and reverts inside `KoalaBear.inv(0)` with `KoalaBear.ZeroInverse()` instead.
  - All confirmed in `test_KoalaBear_EdgeValuesAndNonCanonicalHazards` and `test_KoalaBearExt4_EdgesAndNonCanonicalHazards`.
- **Concrete Fix:** Document canonical preconditions prominently on every unchecked SIMD helper; in `KoalaBearExt4.inv`, validate or check `(a >> 128) == 0` / map `norm == 0` to `ZeroExt4Inverse()`; in `FriWhirCore.verifySumcheckRounds`, validate initial `claimedEval` with `KoalaBearExt4.validate(claimedEval)`.

---

### [S-08] Auxiliary Library Consistency Issues (`KeccakMerkleVerifier`, `FriWhirCore`, `WhirVerifier`)
- **Severity:** Low *(does not affect `StarkVerifier.sol` or `StarkPool.sol`, which hardcode `effectiveDigestBytes == 32` and fixed `FINAL_POLY_LEN`)*
- **Locations:**
  - `contracts/src/verifier/KeccakMerkleVerifier.sol:122-127, 229-235`
  - `contracts/src/verifier/FriWhirCore.sol:185-188, 209-212`
  - `contracts/src/verifier/WhirVerifier.sol:386, 470`
- **Root Cause:**
  1. **Unmasked Siblings When `effectiveDigestBytes < 32`:** `KeccakMerkleVerifier.verifySinglePath` and `computeRootFromLeafHashes` mask leaf hashes and outputs to `effectiveDigestBytes`, but pass raw `siblings[i]` / `decommitments[j]` straight into `compressNode` (which hashes all 32 bytes). Meanwhile `verifySinglePath` masks `expectedRoot` whereas `WhirVerifier._verifyStirQueries:386` compares `computedRoot != st.prevRoot` unmasked.
  2. **Variable-Length `finalPolyCoeffs` Grinding in `FriWhirCore.verifyFri`:** Lines 186 and 209–212 accept any `1 <= proof.finalPolyCoeffs.length <= maxFinalPolyLen` and absorb only the provided length. Appending trailing zero coefficients (`[c0]`, `[c0, 0]`, ...) produces identical polynomial evaluations with up to `maxFinalPolyLen` different Fiat-Shamir transcript states.
  3. **Unchecked `totalVars - nVars` Underflow in `WhirVerifier._evaluateAllConstraints:470`:** Runs inside `unchecked`; a misconfigured `rc.numVariables > cfg.numVariables` silently underflows `offset`.
- **Concrete Fix:** Reject non-zero trailing bytes on sibling nodes when `effectiveDigestBytes < 32`; require `proof.finalPolyCoeffs.length == maxFinalPolyLen` in `FriWhirCore.verifyFri`; validate `rc.numVariables <= cfg.numVariables` in `WhirVerifier.verify`.

---

### [S-09] Defense-in-Depth & Code Hygiene Notes
- **Severity:** Informational
- **Items:**
  1. **Event Ordering (`StarkPool.sol:149`):** `emit Withdrawal(recipient, nullifierHash, relayer, fee)` is emitted *after* `recipient.call` and `relayer.call`. While CEI (`nullifierHashes[nullifierHash] = true`) and `nonReentrant` protect all state, a malicious contract recipient can emit arbitrary logs prior to `Withdrawal`. Move `emit Withdrawal(...)` before line 139.
  2. **Unmasked `mload` in `Poseidon2KoalaBear16.packDigest` (`Poseidon2KoalaBear16.sol:106-117`):** Lines 99–105 validate `uint256 el = digest[i]` (Solidity cleans upper 224 bits on `uint32` read), whereas the assembly reads raw `mload(add(digest, off))` without `& 0xffffffff`. Safe for Solidity-constructed arrays, but masking each `mload` defends against dirty upper bits from external assembly callers.
  3. **Unzeroed Buffer Tail in `KeccakTranscript._ensureCapacity` (`KeccakTranscript.sol:315-322`):** Allocates `newBuffer` at `mload(0x40)` and only copies `usedLen` bytes, leaving `[usedLen..newCapacity)` with any prior scratch bytes written past `mload(0x40)`. Internally safe because `_flush` and `debugInputHash` strictly hash `self.inputLen` bytes, and `solc 0.8.28 --via-ir` explicitly zeros all Solidity allocations (verified in IR via `calldatacopy(..., calldatasize(), ...)`).
  4. **Unused Custom Errors:** `KeccakTranscript.PackedExt4OutOfRange` (`KeccakTranscript.sol:18`), `Poseidon2Air.InvalidTraceOodWidth` (`Poseidon2Air.sol:67`), and `Poseidon2Air.InvalidQuotientChunkCount` (`Poseidon2Air.sol:68`) are declared but never referenced.
  5. **Zero Commitment Deposit (`StarkPool.sol:83`):** `commitment = bytes32(0)` passes `isCanonicalDigest` (equals empty leaf `ZERO_VALUE`). It does not corrupt the Merkle tree or allow theft, but accidentally locks the depositor's ETH; optionally reject `commitment == bytes32(0)`.

---

## 3. Complete Inline Assembly & `--via-ir` Memory Safety Matrix

All **35** `assembly ("memory-safe")` blocks across `contracts/src/` were inspected individually, together with `--via-ir` compiled Yul (`forge inspect StarkVerifier irOptimized` and `forge inspect StarkPool irOptimized`):

| File | Blocks | Memory Pattern | Dirty Bits / Bounds / Overflow Verdict |
|---|---|---|---|
| `KoalaBear.sol` | 1 (`L60`) | Pure stack (`pow`) | Safe. Reduces `a := mod(a, m)`. |
| `KoalaBearExt4.sol` | 4 (`L98, L117, L202, L266`) | Pure stack (`add`, `sub`, `mulBase`, `extrapolate012`) | Safe on canonical inputs; non-canonical input hazards documented in **S-07**. |
| `KeccakTranscript.sol` | 12 (`L66, L86, L106, L125, L142, L233, L242, L249, L275, L293, L315, L333`) | Heap-allocated `inputBuffer` with `_ensureCapacity` padding (`+12`, `+28`, `+16` so 32-byte `mstore` never overflows buffer); `_ensureCapacity` updates `0x40` to 32-byte aligned end | `L106` (`shl(96, addr)`) strips dirty address upper bits. `L293` (`_appendBytesCalldata`) lacks bounds check (**S-06**). `L315` leaves unused tail unzeroed (**S-09**). |
| `KeccakMerkleVerifier.sol` | 3 (`L32, L69, L95`) | Temporary scratch writes after `mload(0x40)` without advancing `0x40` (`keccak256` consumed inside block) | Permitted by Solidity `memory-safe` spec; verified via IR that `solc 0.8.28 --via-ir` explicitly zeros subsequent allocations. **S-01**: wrong revert selector `0xf512b678` at `L47`. |
| `StarkVerifier.sol` | 7 (`L406, L460, L491, L517, L523, L529, L540`) | `L406`: reads fixed `uint256[26]` + calldata; `L460, L491`: temporary scratch after `mload(0x40)`; `L517..L540`: zero-copy `calldataload` | All cursor offsets sum strictly to `EXPECTED_PROOF_LEN`; every `calldataload` has >= 32 bytes remaining; all limbs validated `< 0x7f000001` before `_readExt4Unchecked` (except `powWitness` when `FRI_POW_BITS == 0`, **S-05**). **S-01**: wrong revert selector `0xf512b678` at `L472`. |
| `Poseidon2KoalaBear16.sol` | 8 (`L64, L80, L88, L106, L140, L159, L215, L233`) | Operates strictly within caller-allocated `uint32[16]` (512 B) and `uint32[8]` (256 B) fixed memory arrays | Unreduced MDS outputs `< 35p < 2^{37}`, S-box `t^3 < (36p)^3 < 2^{111} \ll 2^{256}`, internal round `V[i]*s[i] + fullSum < p^2 + 16p < 2^{62}` — mathematically overflow-free. Final `mdsLightReduced` guarantees clean `< p` outputs. Minor unmasked `mload` in `L106` (**S-09**). |

---

## 4. Solidity ↔ Plonky3 / Rust Hash & Field Parity Audit

Cross-verified programmatically against `prover-zk/src/poseidon2.rs`, `prover-zk/src/transcript.rs`, and upstream Plonky3 (`koala-bear/src/poseidon2.rs`):

- **Modulus & Field Constants:** `MODULUS = 0x7f000001 = 2,130,706,433`, `W = 3`, `INV_TWO = 1,065,353,217`, `INV_32 = 2,064,121,857`, `INV_1024 = 2,128,625,665`, `DTH_ROOT = 3^{(p-1)/4} \bmod p = 0x7e010002 = 2,113,994,754` — **EXACT MATCH**.
- **Two-Adic Generators (`KoalaBear.twoAdicGenerator(0..24)`):** All 25 powers of `g_24 = 0x6ac49f88` verified against `pow(0x6ac49f88, 2^(24-k), p)` — **EXACT MATCH**.
- **Poseidon2AIR Powers (`G_TRACE`, `OMEGA_32`, `G_29`, `G_31`, `G_32`, `G_701`, `G_703`, `G_704`, `G_1023`):** All 9 constants verified against `pow(g_10, k, p)` — **EXACT MATCH**.
- **Poseidon2 Round Constants:** All 148 Grain LFSR constants (64 initial external + 20 internal + 64 final external) unpacked from `Poseidon2KoalaBear16.sol` and `Poseidon2Air.sol` match `prover-zk/src/poseidon2.rs` and Plonky3 `KOALABEAR_POSEIDON2_RC_16_*` bit-for-bit, with all values canonical `< p` — **EXACT MATCH**.
- **Poseidon2 Structure & Internal Diagonal `V[0..15]`:** Initial external MDS light layer (before rounds), 4 initial external rounds + 20 internal rounds + 4 final external rounds, 4x4 circulant MDS `[[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]]` with outer column sum, and `V = [-2, 1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/2^8, 1/8, 1/2^24, -1/2^8, -1/8, -1/16, -1/2^24] mod p` — **EXACT MATCH** across `Poseidon2KoalaBear16.sol`, `Poseidon2Air.sol`, `prover-zk`, and Plonky3.
- **Official Plonky3 Width-16 KAT (`test_default_koalabear_poseidon2_width_16`):** Verified directly in Solidity (`test_Poseidon2Plonky3ParityAndEip170Sizes`) — **EXACT MATCH**.
- **Precomputed Merkle `zeros(0..31)` (`IncrementalMerkleTree.sol`):** All 32 levels match iterative `compressBytes32(zeros(i), zeros(i))` from `zeros(0) = bytes32(0)` — **EXACT MATCH**.
- **Commitment Canonicality on Deposit:** `StarkPool.deposit(bytes32 commitment)` explicitly checks `Poseidon2KoalaBear16.isCanonicalDigest(commitment)` (all 8 big-endian `uint32` limbs `< 0x7f000001`), reverting with `NonCanonicalCommitment(commitment)` if any limb is `>= MODULUS`.

---

## 5. Smart Contract Economic, Boundary & Size Verification

| Check | Result | Evidence |
|---|---|---|
| Reentrancy via malicious `recipient` & `relayer` (`withdraw->withdraw`, `withdraw->deposit`) | **PASS** (blocked) | `nonReentrant` + CEI; inner call reverts `ReentrancyDetected` (`test_StarkPool_ReentrancyRecipientAndRelayerBlocked`) |
| Returndata bomb / gas-griefing via `recipient` or `relayer` | **FINDING S-04** | `solc 0.8.28 --via-ir` emits `pop(extract_returndata())`; 200KB bomb adds +184,819 gas; 500KB OOGs at 300k cap |
| ETH force-sending (`selfdestruct` / coinbase) | **PASS** | `StarkPool` never relies on `address(this).balance`; 5 ETH force-sent leaves withdrawals intact (`test_StarkPool_ForceSendEthDoesNotBreakAccounting`) |
| 35-deposit ring-buffer rollover & zero-root check | **PASS** | `isKnownRoot(bytes32(0))` always `false`; root `#0` expires at deposit 30 while `#1..30` remain valid; after deposit 35, `#0..5` rejected and `#6..35` accepted |
| Duplicate commitment deposit (same or different user) | **PASS** | Reverts `CommitmentAlreadySubmitted` |
| Fee edge cases (`0`, `1..DENOM-1`, `DENOM`, `> DENOM`, `relayer == 0`) | **PASS** | `fee > DENOM` reverts `FeeExceedsDenomination`; `fee > 0 && relayer == 0` reverts `ZeroRelayerWithNonZeroFee`; `fee == DENOM` skips recipient call even if recipient reverts |
| Tree-full boundary (`2^2` and `2^20 = 1,048,576`) | **PASS** | Leaf `1,048,575` succeeds, leaf `1,048,576` reverts `MerkleTreeFull` (`test_StarkPool_TreeFullBoundaryDepth2AndDepth20`) |
| Immutability / zero admin / zero curve precompiles | **PASS** | Zero owner/admin/pause/proxy/upgrade/delegatecall/BN254 ops in `src/` |
| EIP-170 runtime & EIP-3860 initcode sizes (`forge build --sizes`) | **PASS** | `StarkVerifier`: **16,167 B** runtime (8,409 B margin), 17,125 B initcode; `StarkPool`: **11,442 B** runtime (13,134 B margin), 13,256 B initcode |

---

## 6. Foundry Fuzz & Stress Suite Results (`contracts/test/audit/SecurityStress.t.sol`)

Command executed:
```sh
cd contracts
forge test --match-path test/audit/SecurityStress.t.sol --fuzz-runs 2000 -vv
```

Exact output (**20 passed, 0 failed, 0 skipped — 12,000 total fuzz executions in 6.02s**):
```text
Ran 20 tests for test/audit/SecurityStress.t.sol:SecurityStressTest
[PASS] testFuzz_KoalaBearExt4_AllOps(uint32,uint32,uint32,uint32,uint32,uint32,uint32,uint32,uint32,uint8) (runs: 2000, μ: 40905, ~: 40536)
[PASS] testFuzz_KoalaBear_FieldOps(uint32,uint32,uint32) (runs: 2000, μ: 11995, ~: 12167)
[PASS] testFuzz_StarkPool_FeeAndCanonicalCommitmentBoundaries(uint256,uint8,uint32) (runs: 2000, μ: 3672206, ~: 3612519)
[PASS] testFuzz_StarkVerifier_RandomMalformedCalldata(bytes,bytes32,bytes32,address,address,uint256) (runs: 2000, μ: 6489, ~: 6488)
[PASS] testFuzz_StarkVerifier_SingleByteMutationAlwaysRejected(uint256,uint8) (runs: 2000, μ: 6905281, ~: 6832448)
[PASS] testFuzz_StarkVerifier_TruncatedAndOversizedProof(uint16) (runs: 2000, μ: 5174625, ~: 5173411)
[PASS] test_AuditPoC_S01_WrongErrorSelectorInAssembly() (gas: 5757950)
[PASS] test_AuditPoC_S02_MerkleDepthEquivocationInUnconstrainedSinglePath() (gas: 20633)
[PASS] test_AuditPoC_S03_MismatchedDepthDeploymentPermitted() (gas: 4742461)
[PASS] test_AuditPoC_S04_ReturndataBombExpandsPoolMemory() (gas: 6769368)
Logs:
  S-04 baseline withdraw gas: 101880
  S-04 200KB returndata-bomb withdraw gas: 286699

[PASS] test_AuditPoC_S05_DomainShiftInSubgroupAndZeroPowConfig() (gas: 7173044)
[PASS] test_AuditPoC_S06_TranscriptObserveBytesCalldataOutOfBounds() (gas: 7645)
[PASS] test_KoalaBearExt4_EdgesAndNonCanonicalHazards() (gas: 62295)
[PASS] test_KoalaBear_EdgeValuesAndNonCanonicalHazards() (gas: 47638)
[PASS] test_Poseidon2Plonky3ParityAndEip170Sizes() (gas: 110252)
[PASS] test_StarkPool_35SequentialDepositsRingBufferRolloverAndZeroRoot() (gas: 39872920)
[PASS] test_StarkPool_ForceSendEthDoesNotBreakAccounting() (gas: 5205228)
[PASS] test_StarkPool_MaxFeeSkipsRevertingRecipientTransfer() (gas: 3706166)
[PASS] test_StarkPool_ReentrancyRecipientAndRelayerBlocked() (gas: 7565631)
[PASS] test_StarkPool_TreeFullBoundaryDepth2AndDepth20() (gas: 9373446)
Suite result: ok. 20 passed; 0 failed; 0 skipped; finished in 6.02s (22.96s CPU time)
```
