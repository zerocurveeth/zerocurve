# ZeroCurve (`zerocurve-eth`)

**Curve-free, post-quantum, immutable Ethereum L1 fixed-denomination ETH privacy pool verified directly on-chain by a pure Solidity ZK-STARK verifier (zero BN254, zero elliptic curves, zero pairings, zero trusted setup).**

- **Repository:** `https://github.com/zerocurve-eth/zerocurve-eth`
- **Release:** `v0.1.0-alpha` (Wave 2A audit-hardened contracts & prover + Wave 2B privacy-hardened browser WASM UI)
- **Websites:** `zerocurve.org` / `zerocurve.cash`

> **WARNING — ALPHA TESTNET RELEASE (`v0.1.0-alpha`)**
> ZeroCurve `v0.1.0-alpha` has completed internal red-team cryptography, Solidity, prover, and client-privacy audits (see [docs/audits/FINAL_REAUDIT_SIGNOFF.md](./docs/audits/FINAL_REAUDIT_SIGNOFF.md)), but has **not** yet undergone external human audits.
> It is authorized for **local Anvil and Ethereum Sepolia testnet only**. Do **not** deploy to Ethereum mainnet or deposit real ETH. See [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md) and [docs/ROADMAP.md](./docs/ROADMAP.md) for explicit pre-mainnet gates.

---

## Design Principles

- **Zero BN254 / zero elliptic curves:** Built in direct response to the **December 6, 2026 Ethereum Foundation BN254 security advisory**. Uses zero pairings, zero elliptic-curve precompiles (`0x06`/`0x07`/`0x08`), zero BN254/BLS12-381 wrappers, and zero trusted setup ceremonies.
- **Pure hash-based ZK-STARK verification directly on L1:**
  - **Field:** KoalaBear ($p = 2^{31} - 2^{24} + 1 = \text{0x7f000001}$) and quartic extension $\mathbb{F}_{p^4} = \mathbb{F}_p[X]/(X^4 - 3)$.
  - **Hardened Poseidon2 hash suite:** Plonky3-compatible width-16 `Poseidon2KoalaBear16` with domain-separated **2-permutation sponge** note commitments (`IV_COMMIT`), **Davies-Meyer feed-forward** (`P(L || R) + L + R`) Merkle compression & nullifier hashing, and nothing-up-my-sleeve `ZERO_VALUE` empty leaves.
  - **3-Layer Perfect Zero-Knowledge:** 27-column AIR with 288 CSPRNG trace blinding rows + 716 randomized unused `path_bit` rows, 5 overlapping quotient chunks blinded by 4 independent uniform polynomials `B_0..B_3`, and a dedicated uniform degree-`<1024` FRI/DEEP masking polynomial `M(X)`.
  - **Transcript & PCS:** Pure Keccak-256 Fiat-Shamir (`KeccakTranscript`) + RFC-6962 Keccak-256 Merkle commitments (`KeccakMerkleVerifier`) + degree-tightened `X * D(X)` DEEP-ALI AIR (`Poseidon2Air`) + radix-2 FRI/WHIR verification (`FriWhirCore`, `WhirVerifier`, `StarkVerifier`).
- **Immutable & non-custodial:** Zero `owner`, `admin`, `governance`, `pause`, or proxy upgrade keys. Fixed ETH denomination (`DENOMINATION`), verifier (`VERIFIER`), and tree depth (`LEVELS = 20`, 30-root ring buffer) are immutable constructor constants.
- **Anti-frontrun & anti-replay:** `StarkPool.withdraw` binds all 7 public inputs (`root`, `nullifierHash`, `recipient`, `relayer`, `fee`, `block.chainid`, `address(this)`) into the Fiat-Shamir transcript prior to sampling challenges.
- **Tornado Cash Classic privacy parity:** Fixed denominations, witness-independent constant proof length (`140,516 B`) and verification gas, zero-CDN static IPFS-safe Web UI (`web/`), client-side Web Worker WASM proving (`prover-wasm/`), bulk local event-log spent checking (zero per-nullifier RPC leaks), and wallet-less withdrawal payload export for relayers.

---

## Documentation & Audits

- **Cryptographic Specification:** [SPEC-ZK.md](./SPEC-ZK.md)
- **Technical Paper:** [docs/paper/ZEROCURVE_PAPER.md](./docs/paper/ZEROCURVE_PAPER.md)
- **Red-Team Re-Audit & Sepolia Alpha Sign-Off:** [docs/audits/FINAL_REAUDIT_SIGNOFF.md](./docs/audits/FINAL_REAUDIT_SIGNOFF.md)
- **Audit Remediation Matrix:** [docs/audits/REMEDIATION_SUMMARY.md](./docs/audits/REMEDIATION_SUMMARY.md)
- **Privacy Parity Audit (vs. Tornado Cash Classic):** [docs/audits/PRIVACY_PARITY_AUDIT.md](./docs/audits/PRIVACY_PARITY_AUDIT.md)
- **Individual Audit Reports:** [CRYPTO_AUDIT.md](./docs/audits/CRYPTO_AUDIT.md) · [SOLIDITY_AUDIT.md](./docs/audits/SOLIDITY_AUDIT.md) · [PROVER_STRESS_REPORT.md](./docs/audits/PROVER_STRESS_REPORT.md)
- **Threat Model & Pre-Mainnet Gates:** [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md)
- **Sepolia Testnet Deployment Plan:** [docs/TESTNET_DEPLOY_PLAN.md](./docs/TESTNET_DEPLOY_PLAN.md)
- **Development Roadmap (`v0.1.0-alpha` -> `v1.0` -> `v2.0`):** [docs/ROADMAP.md](./docs/ROADMAP.md)

---

## Repository Layout

```text
zerocurve-eth/
├── contracts/                           # Foundry Solidity 0.8.28 (via_ir, Cancun) contracts & tests
│   ├── foundry.toml
│   ├── lib/forge-std/                   # Git submodule (foundry-rs/forge-std)
│   ├── script/Deploy.s.sol              # Immutable StarkVerifier + StarkPool deploy script
│   ├── src/
│   │   ├── interfaces/IStarkVerifier.sol
│   │   ├── pool/                        # StarkPool, IncrementalMerkleTree, Poseidon2KoalaBear16
│   │   └── verifier/                    # StarkVerifier, Poseidon2Air, FriWhirCore, WhirVerifier,
│   │                                    # KeccakTranscript, KeccakMerkleVerifier, KoalaBear, KoalaBearExt4
│   └── test/                            # Unit, KAT, E2E vector, and 2,000-run audit stress/fuzz suites
├── prover-zk/                           # Audit-hardened 3-layer ZK-STARK Rust prover & CLI
├── prover-wasm/                         # Browser WebAssembly (wasm-bindgen) wrapper around prover-zk
├── web/                                 # 100% static, IPFS-ready React + Vite + Web Worker frontend
├── scripts/alpha-e2e-anvil.sh           # Live Anvil Prague multi-user deposit/withdraw/attack soak test
├── test-vectors/                        # Cross-language Rust <-> Solidity proof vectors
├── docs/                                # Paper, threat model, roadmap, testnet plan & audit reports
├── SPEC-ZK.md                           # Exact wire format, field constants, AIR & soundness bounds
├── LICENSE                              # MIT License
└── README.md
```

---

## Wave 2A/2B Benchmarks & Verification Summary

Alpha default profile: `logTraceLen=10`, `logBlowup=4` ($\rho = 1/16$), `friRounds=8`, `friQueries=40`, `friPowBits=20` (`100.0b` proven Johnson query+PoW / `73.0b` strict BCIKS20 / `111.6b` conjectured union bound).

| Metric | Measured Result (`v0.1.0-alpha`) |
| --- | --- |
| `StarkPool` runtime / initcode size | **11,866 B** runtime (12,710 B EIP-170 margin) / 13,916 B initcode |
| `StarkVerifier` runtime / initcode size | **18,670 B** runtime (5,906 B EIP-170 margin) / 19,876 B initcode |
| Proof wire length (constant, witness-independent) | **140,516 B** (`137.2 KiB`) |
| Native Rust prover latency (`prover-zk --release`) | **~288 ms** (multi-threaded release) |
| Browser WASM bundle (`prover-wasm`, `wasm-opt -O3`) | **~125–150 KiB** gzipped, off-main-thread Web Worker |
| Live Anvil Prague `deposit()` gas | **~2.13M – 2.16M gas** (20-level Poseidon2 Davies-Meyer tree) |
| Live Anvil Prague `withdraw()` gas | **~9.17M – 9.18M gas** (full native L1 STARK + EIP-7623 calldata) |
| Test suites (`contracts` + `prover-zk` + `prover-wasm` + `web`) | **75/75** Foundry tests (**14,000** fuzz runs), **9/9** Rust tests, WASM tests, TypeScript + Vite build |
| Live Anvil soak (`scripts/alpha-e2e-anvil.sh`) | **8/8** deposit roots bit-exact, **4/4** multi-leaf withdrawals settled, **8/8** live attacks reverted |

---

## Quickstart

### Prerequisites

- [Foundry](https://getfoundry.sh/) (`forge`, `anvil`, `cast`) — configured for Solidity `0.8.28`, `via_ir = true`, `evm_version = "cancun"`.
- [Rust (stable)](https://rustup.rs/) (`rustc`, `cargo`) + `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`).
- [`wasm-pack`](https://rustwasm.github.io/wasm-pack/) for compiling `prover-wasm/pkg`.
- [Node.js >= 20 LTS](https://nodejs.org/) (`node`, `npm`) for the static IPFS frontend in `web/`.

Clone with submodules (or initialize `contracts/lib/forge-std` after cloning):

```bash
git clone --recursive https://github.com/zerocurve-eth/zerocurve-eth.git
cd zerocurve-eth
# Or if cloned without --recursive:
git submodule update --init --recursive
```

---

### 1. Smart Contracts (`contracts/`)

```bash
cd contracts

# Run the full Solidity test suite (pool, Poseidon2 KATs, field, transcript, FRI, WHIR, StarkVerifier, audit stress)
forge test

# Run with extended fuzzing
forge test --fuzz-runs 2000 -v

# Inspect runtime & initcode contract sizes against the 24,576-byte EIP-170 limit
forge build --sizes
```

#### Local Anvil Deployment

```bash
# Terminal 1: start a local Ethereum node
anvil

# Terminal 2: deploy StarkVerifier + 1 ETH StarkPool
# (Uses Foundry/Anvil's well-known public test account #0 — NEVER use on mainnet or public testnets)
cd contracts
PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 \
POOL_DENOMINATION=1000000000000000000 \
forge script script/Deploy.s.sol:Deploy \
  --rpc-url http://127.0.0.1:8545 \
  --broadcast
```

To deploy the standard multi-denomination suite (`0.1 ETH`, `1 ETH`, `10 ETH`) sharing one immutable `StarkVerifier`:

```bash
cd contracts
PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 \
forge script script/Deploy.s.sol:Deploy \
  --sig "deployStandardSuite()" \
  --rpc-url http://127.0.0.1:8545 \
  --broadcast
```

For full Ethereum Sepolia deployment, Etherscan + Sourcify verification, and IPFS/ENS publishing instructions, follow [docs/TESTNET_DEPLOY_PLAN.md](./docs/TESTNET_DEPLOY_PLAN.md).

#### `Deploy.s.sol` Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `POOL_DENOMINATION` | `1000000000000000000` (`1 ether`) | Fixed ETH deposit/withdrawal amount in wei. |
| `MERKLE_TREE_LEVELS` | `20` | Depth of the Poseidon2 incremental Merkle tree (strictly `20` for `StarkVerifier`). |
| `EXISTING_VERIFIER` | `address(0)` (deploy new) | Optional existing immutable `IStarkVerifier` address to reuse across pools. |
| `VERIFIER_LOG_TRACE_LEN` | `10` | `log2(N)` execution trace height (`N = 1024`). |
| `VERIFIER_LOG_BLOWUP` | `4` | `log2(rate^-1)` LDE blowup factor (`16x`, rate `1/16`). |
| `VERIFIER_FRI_ROUNDS` | `8` | Number of radix-2 FRI folding rounds. |
| `VERIFIER_FRI_QUERIES` | `40` | Number of FRI query openings (`100.0b` proven Johnson q+PoW / `111.6b` conj). |
| `VERIFIER_FRI_POW_BITS` | `20` | PoW grinding bits checked before sampling FRI queries. |
| `VERIFIER_DIGEST_BYTES` | `32` | Keccak-256 Merkle digest width in bytes (strictly `32`). |
| `VERIFIER_DOMAIN_SHIFT` | `3` | KoalaBear coset shift generator (`KoalaBear.W`, disjoint from LDE subgroup). |

---

### 2. Native Rust Prover & CLI (`prover-zk/`)

```bash
cd prover-zk

# Run full unit, exact F_p 3-layer ZK surjectivity rank, adversarial mutation, and multi-leaf suites
cargo test --release

# 1. Generate a random private note (domain-separated 2-perm sponge commitment + Davies-Meyer nullifierHash)
cargo run --release -- note --chain-id 31337 --pool-address 0x...

# 2. Compute Depth-20 Davies-Meyer Merkle root for a CSV list or JSON file of commitments
cargo run --release -- root --commitments 0xcomm0,0xcomm1,...

# 3. Generate a 3-layer ZK-STARK withdrawal proof for any leaf index in a multi-leaf pool
cargo run --release -- prove \
  --secret 0x... \
  --nullifier 0x... \
  --commitments commitments.json \
  --leaf-index 5 \
  --recipient 0x... \
  --relayer 0x... \
  --fee 10000000000000000 \
  --chain-id 31337 \
  --pool-address 0x... \
  --out withdraw_proof.json
```

---

### 3. Browser WASM Prover (`prover-wasm/`)

Compiled WASM artifacts (`prover-wasm/pkg/`) are gitignored and generated locally via `wasm-pack`:

```bash
cd prover-wasm

# Run Rust/WASM crate tests
cargo test --release

# Build optimized browser WASM package (outputs to ./prover-wasm/pkg/)
wasm-pack build --target web --release
```

---

### 4. Static IPFS Web UI (`web/`)

`web/vite.config.ts` automatically detects and bundles `../prover-wasm/pkg` into the off-main-thread Web Worker (`src/workers/prover.worker.ts`) whenever `prover-wasm/pkg` has been built locally.

```bash
cd web
npm install
npm run typecheck
npm run build
npm run preview
```

See [web/README.md](./web/README.md) for local Anvil wiring and IPFS pinning commands.

---

### 5. Live Anvil End-to-End Multi-User Soak Test (`scripts/alpha-e2e-anvil.sh`)

```bash
# Spins up local Anvil (Prague EVM), deploys StarkVerifier + 1 ETH StarkPool,
# performs 8 real deposits, verifies 8/8 roots, settles 4 multi-leaf withdrawals,
# and asserts 8/8 live on-chain attacks revert:
bash scripts/alpha-e2e-anvil.sh
```

---

## License

MIT — see [LICENSE](./LICENSE).
