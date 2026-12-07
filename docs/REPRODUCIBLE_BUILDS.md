# Reproducible Builds & Deterministic Verification (`v0.2`)

This guide enables any independent researcher or auditor to reproduce ZeroCurve `v0.2` (`Ext6` `5/7/33/20`) EVM contract bytecode, browser WebAssembly, and Node WebAssembly directly from source and verify every cryptographic digest against [`REPRODUCIBLE_BUILD_MANIFEST.json`](../REPRODUCIBLE_BUILD_MANIFEST.json).

---

## 1. Pinned Toolchain Versions

| Component | Exact Pin | Source / Configuration |
| --- | --- | --- |
| Solidity (`solc`) | `0.8.28` (`0.8.28+commit.7893614a`) | [`contracts/foundry.toml`](../contracts/foundry.toml) (`via_ir = true`, `optimizer = true`, `optimizer_runs = 200`, `evm_version = "cancun"`) |
| Foundry (`forge`) | `1.10.1` (`7c15a1dd0ca75f2b4d6d7961ac55aacbe5cf6378`) | `foundryup -i v1.10.1` |
| Rust (`rustc` / `cargo`) | `1.100.1` (`profile = "minimal"`, target `wasm32-unknown-unknown`) | [`rust-toolchain.toml`](../rust-toolchain.toml) |
| `wasm-pack` | `0.15.1` (`wasm-bindgen 0.2.130`, `wasm-opt 130`) | [`prover-wasm/Cargo.toml`](../prover-wasm/Cargo.toml) (`wasm-opt = ["-O3", "--enable-mutable-globals"]`) |
| Node.js | `v22.14.0` | Used for `relayer/` and `web/` verification |

---

## 2. Clone Source & Verify Toolchain

Clone the repository with submodules (needed for `contracts/lib/forge-std`):

```bash
git clone --recursive https://github.com/zerocurveeth/zerocurve.git
cd zerocurve
```

Confirm your local toolchain matches the manifest pins (`rustup` reads [`rust-toolchain.toml`](../rust-toolchain.toml) automatically):

```bash
forge --version
rustc --version
cargo --version
wasm-pack --version
node --version
```

---

## 3. Reproduce EVM Bytecode (`contracts/`)

Build the Solidity contracts with Foundry using the exact compiler settings pinned in [`contracts/foundry.toml`](../contracts/foundry.toml):

```bash
cd contracts
forge build --sizes --skip test --skip script
cd ..
```

Expected compiled artifact digests (matching `REPRODUCIBLE_BUILD_MANIFEST.json`):

| Contract | Artifact | Creation Size & SHA-256 | Runtime Size & SHA-256 |
| --- | --- | --- | --- |
| **`StarkVerifier`** | `contracts/out/StarkVerifier.sol/StarkVerifier.json` | `23,093 B` · `5e6552071790ecc8137a76f16cfcc55dd6c718af5974f1ea06fd6276d069ac9e` | `21,802 B` · `38daaeb063d7826ba726090a29f5ccfee79eccebc1f9416fb34adf4b1255278f` |
| **`StarkPool`** | `contracts/out/StarkPool.sol/StarkPool.json` | `14,325 B` · `5b036b5bad0d9c302454564546cb4943f9ebbad36cf2936c9fb0040f27b0feec` | `12,275 B` · `93e30910168e8f9afa57f257e4e76876b7568a849d5adaffebe07080b4b2aa5f` |

> **Note on immutable placeholders:** Foundry's compiled `deployedBytecode.object` contains zeroed 32-byte slots at `immutableReferences` offsets; deployed on-chain bytecode substitutes each contract's constructor immutables (e.g., denomination, verifier address, and FRI parameters). On-chain creation + runtime bytecode parity with constructor arguments is independently proven by Sourcify v2 `exact_match` below.

---

## 4. Reproduce Browser & Node WASM (`prover-wasm/`)

Compile both the browser Web Worker package (`--target web`) and the Node relayer pre-check package (`--target nodejs`) in release mode with locked dependencies:

```bash
cd prover-wasm
wasm-pack build --target web --release
wasm-pack build --target nodejs --out-dir pkg-node --release
cd ..
```

Expected deterministic WASM artifacts (byte-identical across browser, Node, and the vendored relayer module):

| Artifact | Path | Exact Size | SHA-256 |
| --- | --- | --- | --- |
| Browser WASM | `prover-wasm/pkg/prover_wasm_bg.wasm` | `576,660 B` | `fabb10196bc41d5d1a7c892b112fa26989b0f38fa7a0936a272c5d26c8a2d4fc` |
| Node WASM | `prover-wasm/pkg-node/prover_wasm_bg.wasm` | `576,660 B` | `fabb10196bc41d5d1a7c892b112fa26989b0f38fa7a0936a272c5d26c8a2d4fc` |
| Vendored Relayer WASM | `relayer/vendor/prover-wasm-node/prover_wasm_bg.wasm` | `576,660 B` | `fabb10196bc41d5d1a7c892b112fa26989b0f38fa7a0936a272c5d26c8a2d4fc` |

---

## 5. One-Command Manifest Verification

Run the deterministic verification script from the repository root:

```bash
./scripts/verify-reproducible-manifest.sh
```

The script exits `0` only if every check passes 100%:
- `rust-toolchain.toml` and `contracts/foundry.toml` compiler pins match the manifest.
- `StarkVerifier` and `StarkPool` compiler metadata, creation bytecode lengths/SHA-256, and runtime bytecode lengths/SHA-256 match the manifest.
- Browser WASM, Node WASM, and `relayer/vendor/prover-wasm-node/prover_wasm_bg.wasm` match the manifest AND `pkg-node` is byte-identical to `relayer/vendor`.
- All 148 Poseidon2-KoalaBear16 round constants are identical across `prover-zk/src/poseidon2.rs`, `contracts/src/pool/Poseidon2KoalaBear16.sol`, and `contracts/src/verifier/Poseidon2Air.sol`, and match their canonical SHA-256 digests.

---

## 6. Live Ethereum Sepolia `v0.2` Verification Table (`chainId = 11155111`)

All 6 canonical `v0.2` (`Ext6` `5/7/33/20`) Sepolia contracts are immutable from genesis (blocks `12289788`–`12289795`, initial Depth-20 Poseidon2 root `0x2612446c621ea39f594b1db8096010342e5949594f7cfc1978fc5f8f1a1dacf0`) and verified **`exact_match`** (`creationMatch` + `runtimeMatch`) on Sourcify v2:

| Contract | Denomination | Sepolia Address | Block | Sourcify v2 Match | Verification ID |
| --- | --- | --- | --- | --- | --- |
| `StarkVerifier` | Shared Verifier | `0x4fb874ad87106da26A9504bE0fF2408744357623` | `12289788` | `exact_match` | [`61104611`](https://repo.sourcify.dev/11155111/0x4fb874ad87106da26A9504bE0fF2408744357623) |
| `StarkPool 0.01 ETH` | `10000000000000000` wei | `0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587` | `12289789` | `exact_match` | [`61104618`](https://repo.sourcify.dev/11155111/0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587) |
| `StarkPool 0.1 ETH` | `100000000000000000` wei | `0x7373FA9630f67d56C45663dA8db31cC9c008A6cb` | `12289792` | `exact_match` | [`61104594`](https://repo.sourcify.dev/11155111/0x7373FA9630f67d56C45663dA8db31cC9c008A6cb) |
| `StarkPool 1 ETH` | `1000000000000000000` wei | `0x1C11793231E6B2d25F51087c07dBbd1c62b57663` | `12289793` | `exact_match` | [`61104597`](https://repo.sourcify.dev/11155111/0x1C11793231E6B2d25F51087c07dBbd1c62b57663) |
| `StarkPool 10 ETH` | `10000000000000000000` wei | `0x73AdC5e46839A91EE8D28d64d3DE91D421e64475` | `12289794` | `exact_match` | [`61104596`](https://repo.sourcify.dev/11155111/0x73AdC5e46839A91EE8D28d64d3DE91D421e64475) |
| `StarkPool 100 ETH` | `100000000000000000000` wei | `0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918` | `12289795` | `exact_match` | [`61104617`](https://repo.sourcify.dev/11155111/0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918) |

You can independently query Sourcify v2 for any contract:

```bash
curl -s https://sourcify.dev/server/v2/contract/11155111/0x4fb874ad87106da26A9504bE0fF2408744357623 | python3 -m json.tool
```

---

## 7. Poseidon2-KoalaBear16 KAT & Round-Constant Provenance

ZeroCurve uses the exact upstream Plonky3 `p3-koala-bear` / `p3-poseidon2` permutation (`default_koalabear_poseidon2_16`):

- **Prime field:** KoalaBear $p = 2^{31} - 2^{24} + 1 = 2130706433 = \texttt{0x7f000001}$
- **Permutation parameters:** width $t = 16$, S-box degree $d = 3$ ($x \mapsto x^3 \bmod p$), full external rounds $R_F = 8$ ($4$ initial + $4$ final), partial internal rounds $R_P = 20$
- **Round-constant tables (`RC_INIT || RC_INT || RC_FINAL`, 148 big-endian `u32` elements = 592 bytes):**
  - `RC_INIT` (64 `u32` BE): `a07c131d68c92625e68e7c48242a779bdfe05ea6634f9bac04a5ada483606cfe`
  - `RC_INT` (20 `u32` BE): `8fa7dcfae5a0f0775b9dbb0844516db540176c1c1ced1d9cf950e3f0bffb5053`
  - `RC_FINAL` (64 `u32` BE): `c48d3eb97c2794f9c0695cf3cb3fa30a99c3598a729454c430f425e2bd9df595`
  - **Combined 148 constants (BE):** `786fe74136c3b20dc0af7a51443b4136c9fd04f94e895d507dbdc73818792bf6`
  - **Combined 148 constants (LE):** `d0fc41a00aca77671013be51a5d6a12087b1412bb093c37fc3b8d9d3bb644cd4`

Cross-verify the official Plonky3 KAT (`test_default_koalabear_poseidon2_width_16`) in both Solidity and Rust:

```bash
# Solidity KAT against Plonky3 reference vector
(cd contracts && forge test --match-test test_Plonky3OfficialKatWidth16 -vv)

# Rust KAT against Plonky3 reference vector
(cd prover-zk && cargo test --release --lib -- plonky3)
```

Cross-verify the 148 round constants in `prover-zk/src/poseidon2.rs`, `contracts/src/pool/Poseidon2KoalaBear16.sol`, and `contracts/src/verifier/Poseidon2Air.sol` against the canonical SHA-256 digest in one command:

```bash
./scripts/verify-reproducible-manifest.sh | grep Poseidon2
```
