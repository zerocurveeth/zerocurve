# ZeroCurve (`zerocurve-eth`)

**An immutable fork of Tornado Cash Classic built as an emergency response to the December 6, 2026 AI-assisted classical elliptic-curve / BN254 threat — verified directly on Ethereum L1 by a pure Solidity ZK-STARK verifier (zero BN254, zero elliptic curves, zero pairings, zero trusted setup).**

- **Repository:** [github.com/zerocurve-eth/zerocurve-eth](https://github.com/zerocurve-eth/zerocurve-eth)
- **Release:** `v0.1.1-alpha` (Live Ethereum Sepolia `5/7/34/20` `< 128 KiB` L1-P2P deployment, 42,500+ deep fuzz/invariant runs, zero-log reference relayer, OG static UI, and PGP warrant canary)
- **Start Reading:** [Litepaper (2–3 min plain English)](./docs/paper/ZEROCURVE_LITEPAPER.md) · [Whitepaper](./docs/paper/ZEROCURVE_PAPER.md)
- **Live Sites:** [zerocurve.org](https://zerocurve.org) · [app.zerocurve.org](https://app.zerocurve.org) · [docs.zerocurve.org](https://docs.zerocurve.org)
- **Community:** [zerocurve.org/community.html](https://zerocurve.org/community.html) · Matrix: [`#zerocurve:matrix.org`](https://matrix.to/#/#zerocurve:matrix.org) · [GitHub Discussions](https://github.com/zerocurve-eth/zerocurve-eth/discussions)
- **PGP Warrant Canary:** [zerocurve.org/canary.txt](https://zerocurve.org/canary.txt) · Key: [zerocurve.org/pgp.txt](https://zerocurve.org/pgp.txt) · Fingerprint: `66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`

> **WARNING — ALPHA TESTNET RELEASE (`v0.1.1-alpha`)**
> ZeroCurve `v0.1.1-alpha` has completed internal red-team cryptography, Solidity, prover, and client-privacy audits (28/28 findings closed; see [docs/audits/FINAL_REAUDIT_SIGNOFF.md](./docs/audits/FINAL_REAUDIT_SIGNOFF.md)), 42,500+ deep fuzz & stateful invariant runs ([docs/audits/DEEP_FUZZ_REPORT.md](./docs/audits/DEEP_FUZZ_REPORT.md)), and live end-to-end verification on Ethereum Sepolia ([docs/audits/SEPOLIA_LIVE_VERIFICATION.md](./docs/audits/SEPOLIA_LIVE_VERIFICATION.md)), but has **not** yet undergone independent external human audits.
> It is authorized for **local Anvil and Ethereum Sepolia testnet only**. Do **not** deploy to Ethereum mainnet or deposit real ETH. See [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md) and [docs/ROADMAP.md](./docs/ROADMAP.md) for mandatory pre-mainnet gates.

---

## Live Verified Ethereum Sepolia Deployment (`v0.1.2-alpha`, `5/7/34/20`)

Deployed on **Ethereum Sepolia (`chainId = 11155111`)** at blocks `12285790`–`12285794` and `12288954` (`fromBlock = 12285790`). All **6 / 6** contracts (1 shared verifier + 5 classic Tornado Cash denominations: `0.01`, `0.1`, `1`, `10`, `100 ETH`) are verified **`exact_match`** (`creationMatch` + `runtimeMatch`) on Sourcify, immutable from genesis (zero admin/owner/pause/upgrade keys), and live-verified across multi-leaf deposits (including 39 live deposits verifying the exact `ROOT_HISTORY_SIZE = 30` ring-buffer eviction boundary on-chain), settled withdrawals (including browser WASM + live zero-log relayer payouts to brand-new zero-ETH recipients), and 6/6 live on-chain red-team attack classes (7 reverted transactions).

| Contract | Denomination | Sepolia Address | Block | Verification |
| --- | --- | --- | --- | --- |
| **`StarkVerifier`** (`5/7/34/20`, `120,756 B`) | Shared Verifier | `0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b` | `12285790` | [Etherscan](https://sepolia.etherscan.io/address/0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b) |
| **`StarkPool` `0.01 ETH`** | `10000000000000000` wei | `0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a` | `12285791` | [Etherscan](https://sepolia.etherscan.io/address/0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a) |
| **`StarkPool` `0.1 ETH`** | `100000000000000000` wei | `0xB9390846713517c6AEc49F22F744470E02178412` | `12285792` | [Etherscan](https://sepolia.etherscan.io/address/0xB9390846713517c6AEc49F22F744470E02178412) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0xB9390846713517c6AEc49F22F744470E02178412) |
| **`StarkPool` `1 ETH`** | `1000000000000000000` wei | `0x8275c14D54eaEa0Dd584e42E4f94c5D2De72b14E` | `12285793` | [Etherscan](https://sepolia.etherscan.io/address/0x8275c14D54eaEa0Dd584e42E4f94c5D2De72b14E) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x8275c14D54eaEa0Dd584e42E4f94c5D2De72b14E) |
| **`StarkPool` `10 ETH`** | `10000000000000000000` wei | `0xE25B21BA34BeFEd23Df965C80D291a861F9d3577` | `12285794` | [Etherscan](https://sepolia.etherscan.io/address/0xE25B21BA34BeFEd23Df965C80D291a861F9d3577) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0xE25B21BA34BeFEd23Df965C80D291a861F9d3577) |
| **`StarkPool` `100 ETH`** | `100000000000000000000` wei | `0x83943C91feD7c404227A4Af17451F9Cb22d93041` | `12288954` | [Etherscan](https://sepolia.etherscan.io/address/0x83943C91feD7c404227A4Af17451F9Cb22d93041) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x83943C91feD7c404227A4Af17451F9Cb22d93041) |

- **Initial Depth-20 Poseidon2 Merkle Root (all 5 pools):** `0x2612446c621ea39f594b1db8096010342e5949594f7cfc1978fc5f8f1a1dacf0`
- **Live Zero-Log Sepolia Relayer:** [`https://relay-sepolia.zerocurve.org`](https://relay-sepolia.zerocurve.org/status) (`GET /status`, `POST /relay`, dedicated burner EOA `0xC92dCFE401CCD2888EEA5a8aC643B334524fbc14`) — live relayed withdrawal confirmed on `0.01 ETH` pool (`leaf 9` -> fresh `0 ETH` recipient `0x05b844e29574BbC58b0eFB869dA47E5FdCFF938b`): tx [`0xd0d4acc1...ad52bdd`](https://sepolia.etherscan.io/tx/0xd0d4acc17aaa9d4bcecc618149849b4f416d4a4a115bd07b3c0613081ad52bdd) (`gasUsed = 8,082,540`, `status = 0x1`, `isSpent = true`).
- **Live 39-Leaf Ring-Buffer Rollover Verification (`0.01 ETH` pool):** Verified exact `ROOT_HISTORY_SIZE = 30` on-chain eviction boundary after 39 live deposits (`prefix=9` root `0x0d77a4e5...08b3311` -> `isKnownRoot = false`; `prefix=10` root `0x04f6a6bc...42733b0` -> `isKnownRoot = true`).
- **Full On-Chain Transaction Ledger & Red-Team Evidence:** [docs/audits/SEPOLIA_LIVE_VERIFICATION.md](./docs/audits/SEPOLIA_LIVE_VERIFICATION.md)

---

## Design Principles

- **Tornado Cash Classic Fork & Emergency Response:** Direct minimal fork of **Tornado Cash Classic** built as an urgent open-source response to the **December 6, 2026 Ethereum Foundation BN254 security advisory** (following Justin Drake's December 3 "cryptographic war mode" warning on accelerating AI-assisted classical elliptic-curve cryptanalysis). Preserves Tornado Cash's immutable fixed-denomination ETH pools, 30-root ring buffer, nullifier double-spend guard, relayer fee design, and `deposit -> .txt note -> withdraw` UX (zero admin keys, zero token, zero VC), while ripping out 100% of its vulnerable BN254 Groth16 / Pedersen curve stack.
- **Zero BN254 / zero elliptic curves:** Uses zero pairings, zero elliptic-curve precompiles (`0x06`/`0x07`/`0x08`), zero BN254/BLS12-381 wrappers, and zero trusted setup ceremonies — resilient against both classical AI-assisted elliptic-curve attacks and future quantum computers.
- **Pure hash-based ZK-STARK verification directly on L1:**
  - **Field:** KoalaBear ($p = 2^{31} - 2^{24} + 1 = \text{0x7f000001}$) and quartic extension $\mathbb{F}_{p^4} = \mathbb{F}_p[X]/(X^4 - 3)$.
  - **Hardened Poseidon2 hash suite:** Plonky3-compatible width-16 `Poseidon2KoalaBear16` with domain-separated **2-permutation sponge** note commitments (`IV_COMMIT`), **Davies-Meyer feed-forward** (`P(L || R) + L + R`) Merkle compression & nullifier hashing, and nothing-up-my-sleeve `ZERO_VALUE` empty leaves.
  - **3-Layer Perfect Zero-Knowledge:** 27-column AIR with 288 CSPRNG trace blinding rows + 716 randomized unused `path_bit` rows, 5 overlapping quotient chunks blinded by 4 independent uniform polynomials `B_0..B_3`, and a dedicated uniform degree-`<1024` FRI/DEEP masking polynomial `M(X)`.
  - **Transcript & PCS:** Pure Keccak-256 Fiat-Shamir (`KeccakTranscript`) + RFC-6962 Keccak-256 Merkle commitments (`KeccakMerkleVerifier`) + degree-tightened `X * D(X)` DEEP-ALI AIR (`Poseidon2Air`) + radix-2 FRI/WHIR verification (`FriWhirCore`, `WhirVerifier`, `StarkVerifier`).
- **L1 P2P Mempool Safe (`< 128 KiB`):** The `5/7/34/20` profile produces a strictly constant **`120,756 B`** proof (`120,996 B` ABI calldata, **`~121.1 KiB`** signed EIP-1559 RLP transaction) — staying `~9.96 KiB` strictly beneath Ethereum's universal `131,072 B` (128 KiB) DevP2P `txMaxSize` limit.
- **Immutable & non-custodial:** Zero `owner`, `admin`, `governance`, `pause`, or proxy upgrade keys. Fixed ETH denomination (`DENOMINATION`), verifier (`VERIFIER`), and tree depth (`LEVELS = 20`, 30-root ring buffer) are immutable constructor constants.
- **Anti-frontrun & anti-replay:** `StarkPool.withdraw` binds all 7 public inputs (`root`, `nullifierHash`, `recipient`, `relayer`, `fee`, `block.chainid`, `address(this)`) into the Fiat-Shamir transcript prior to sampling challenges.
- **Tornado Cash Classic privacy parity:** Fixed denominations, witness-independent constant proof length (`120,756 B`) and verification gas, zero-CDN static IPFS-safe Web UI (`web/`), client-side Web Worker WASM proving (`prover-wasm/`), bulk local event-log spent checking (zero per-nullifier RPC leaks), and wallet-less withdrawal payload export + zero-log HTTP/`.onion` reference relayer (`relayer/`).

---

## Documentation, Audits & Launch Materials

- **Litepaper (Plain English, 2–3 min read):** [docs/paper/ZEROCURVE_LITEPAPER.md](./docs/paper/ZEROCURVE_LITEPAPER.md)
- **Whitepaper (Math, Proofs & Benchmarks):** [docs/paper/ZEROCURVE_PAPER.md](./docs/paper/ZEROCURVE_PAPER.md)
- **Cryptographic Specification:** [SPEC-ZK.md](./SPEC-ZK.md)
- **Independent Second-Model Audit (`OPUS-01..OPUS-14`):** [docs/audits/OPUS_INDEPENDENT_AUDIT.md](./docs/audits/OPUS_INDEPENDENT_AUDIT.md)
- **Consolidated External Auditor Handoff Dossier:** [docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md](./docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md)
- **Live Ethereum Sepolia Verification (`5/7/34/20`):** [docs/audits/SEPOLIA_LIVE_VERIFICATION.md](./docs/audits/SEPOLIA_LIVE_VERIFICATION.md)
- **Round 3 Deep Adversarial Security & Privacy-Parity Audit (`100 ETH` pool, ring buffer, `R3-01..R3-07`):** [docs/audits/ROUND3_ADVERSARIAL_PRIVACY_AUDIT.md](./docs/audits/ROUND3_ADVERSARIAL_PRIVACY_AUDIT.md)
- **Round 2 Red-Team, Blue-Team & UI/UX Audits:** [REDTEAM_ROUND2.md](./docs/audits/REDTEAM_ROUND2.md) · [BLUETEAM_AUDIT.md](./docs/audits/BLUETEAM_AUDIT.md) · [UI_UX_AUDIT.md](./docs/audits/UI_UX_AUDIT.md)
- **Deep Cryptographic Fuzzing & Invariant Report (42,500+ runs, 0 bugs):** [docs/audits/DEEP_FUZZ_REPORT.md](./docs/audits/DEEP_FUZZ_REPORT.md)
- **Red-Team Re-Audit & Sepolia Alpha Sign-Off (28/28 closed):** [docs/audits/FINAL_REAUDIT_SIGNOFF.md](./docs/audits/FINAL_REAUDIT_SIGNOFF.md)
- **Audit Remediation Matrix:** [docs/audits/REMEDIATION_SUMMARY.md](./docs/audits/REMEDIATION_SUMMARY.md)
- **Privacy Parity Audit (vs. Tornado Cash Classic):** [docs/audits/PRIVACY_PARITY_AUDIT.md](./docs/audits/PRIVACY_PARITY_AUDIT.md)
- **Individual Audit Reports:** [CRYPTO_AUDIT.md](./docs/audits/CRYPTO_AUDIT.md) · [SOLIDITY_AUDIT.md](./docs/audits/SOLIDITY_AUDIT.md) · [PROVER_STRESS_REPORT.md](./docs/audits/PROVER_STRESS_REPORT.md)
- **Zero-Log Reference Relayer Guide:** [relayer/README.md](./relayer/README.md)
- **Threat Model & Pre-Mainnet Gates:** [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md)
- **Sepolia Testnet Deployment Plan:** [docs/TESTNET_DEPLOY_PLAN.md](./docs/TESTNET_DEPLOY_PLAN.md)
- **Development Roadmap (`v0.1.1-alpha` -> `v1.0` -> `v2.0`):** [docs/ROADMAP.md](./docs/ROADMAP.md)
- **Launch Announcement Drafts (`ethresear.ch` + X/Farcaster):** [docs/LAUNCH_ANNOUNCEMENT.md](./docs/LAUNCH_ANNOUNCEMENT.md)
- **PGP Warrant Canary:** [site/canary.txt](./site/canary.txt) · [site/pgp.txt](./site/pgp.txt)

---

## Repository Layout

```text
zerocurve-eth/
├── contracts/                           # Foundry Solidity 0.8.28 (via_ir, Cancun) contracts & tests
│   ├── foundry.toml
│   ├── lib/forge-std/                   # Git submodule (foundry-rs/forge-std)
│   ├── script/Deploy.s.sol              # Immutable StarkVerifier (5/7/34/20) + StarkPool deploy script
│   ├── src/
│   │   ├── interfaces/IStarkVerifier.sol
│   │   ├── pool/                        # StarkPool, IncrementalMerkleTree, Poseidon2KoalaBear16
│   │   └── verifier/                    # StarkVerifier, Poseidon2Air, FriWhirCore, WhirVerifier,
│   │                                    # KeccakTranscript, KeccakMerkleVerifier, KoalaBear, KoalaBearExt4
│   └── test/                            # Unit, KAT, E2E vector, audit stress, 5k fuzz & 500-seq invariants
├── prover-zk/                           # Audit-hardened 3-layer ZK-STARK Rust prover, CLI & deep fuzzer
├── prover-wasm/                         # Browser WebAssembly (wasm-bindgen) wrapper around prover-zk
├── relayer/                             # Minimal stateless zero-IP-logging HTTP/.onion reference relayer
├── web/                                 # 100% static, IPFS-ready React + Vite + Web Worker UI (app.zerocurve.org)
├── site/                                # Zero-JS, Tor-Safest static site generator (zerocurve.org + PGP canary)
├── docs-site/                           # Zero-JS, Tor-Safest GitBook documentation portal (docs.zerocurve.org)
├── scripts/alpha-e2e-anvil.sh           # Live Anvil Prague multi-user deposit/withdraw/attack soak test
├── test-vectors/                        # Cross-language Rust <-> Solidity proof vectors
├── docs/                                # Paper, launch drafts, threat model, roadmap, deploy plan & audits
├── SPEC-ZK.md                           # Exact wire format, field constants, AIR & soundness bounds
├── LICENSE                              # MIT License
└── README.md
```

---

## Live `5/7/34/20` Benchmarks & Verification Summary

Canonical L1-P2P Alpha default profile (`Deploy.s.sol` & live Sepolia): `logTraceLen=10` ($N=1024$), `logBlowup=5` ($\rho = 1/32$), `friRounds=7` (`finalPoly=8`), `friQueries=34`, `friPowBits=20` (**`~69.5 bits`** complete proven BCIKS20 soundness on $\mathbb{F}_{p^4}$ · `105.0 bits` query+PoW Johnson component · `111.6 bits` conjectured; $\mathbb{F}_{p^5}$/$\mathbb{F}_{p^6}$ for $\ge 100$b proven total soundness required before Mainnet; 248-bit Poseidon2 digests provide `~2^124` classical / `~2^83` quantum BHT collision & preimage bounds).

| Metric | Measured Result (`v0.1.1-alpha`, `5/7/34/20`) |
| --- | --- |
| `StarkPool` runtime / initcode size | **11,866 B** runtime (12,710 B EIP-170 margin) / 13,916 B initcode |
| `StarkVerifier` runtime / initcode size | **18,670 B** runtime (5,906 B EIP-170 margin) / 19,876 B initcode |
| Proof / Calldata / EIP-1559 RLP Tx Size | **`120,756 B`** proof · **`120,996 B`** calldata · **`~121.1 KiB`** RLP tx (`~9.96 KiB` under L1 128 KiB P2P cap) |
| Native Rust prover latency (`prover-zk --release`) | **~1.2 s** (multi-threaded release) |
| Browser WASM prover (`prover-wasm`, `wasm-opt -O3`) | **~425 KB** raw (`~145 KB` gzip), off-main-thread Web Worker (~5.4 s Node/V8, verified live on Sepolia!) |
| Live Sepolia `StarkPool.deposit()` gas (Depth 20) | **2.45M – 2.56M gas** (Foundry: **2.17M gas**) |
| Live Sepolia `StarkPool.withdraw()` gas (all 7 txs) | **7.89M – 8.08M gas** (`7.89M` warm recipient / `8.07M–8.08M` brand-new EOA; Foundry: **7.87M**, Verifier: **5.77M**) |
| Deep Fuzz & Stateful Invariants (`DEEP_FUZZ_REPORT.md`) | **42,500+ runs** (30,000 Foundry fuzz + 12,500 stateful invariant calls + 2,317 Rust wire mutations) — **0 bugs** |
| Live Ethereum Sepolia Verification (`SEPOLIA_LIVE_VERIFICATION.md`) | **6/6** Sourcify `exact_match` (incl. `100 ETH` pool), live zero-log relayer (`relay-sepolia.zerocurve.org`), 39-leaf ring-buffer rollover verified, **6/6** attack classes blocked (**7** reverts) |

---

## PGP Warrant Canary Verification

ZeroCurve publishes a monthly, Ethereum-Mainnet-block-anchored Ed25519 clearsigned warrant canary at `https://zerocurve.org/canary.txt` (`site/canary.txt`):

- **Signing Identity:** `ZeroCurve Security <security@zerocurve.org>`
- **Primary Key Fingerprint:** `6648 5DA3 363C D04C D8EC 4AB9 D44C 1E24 8EDC 5BCE` (`66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`)

```bash
# Verify over Tor (recommended):
torsocks curl -s https://zerocurve.org/pgp.txt | gpg --import
torsocks curl -s https://zerocurve.org/canary.txt | gpg --verify
```

---

## Quickstart

### Prerequisites

- [Foundry](https://getfoundry.sh/) (`forge`, `anvil`, `cast`) — configured for Solidity `0.8.28`, `via_ir = true`, `evm_version = "cancun"`.
- [Rust (stable)](https://rustup.rs/) (`rustc`, `cargo`) + `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`).
- [`wasm-pack`](https://rustwasm.github.io/wasm-pack/) for compiling `prover-wasm/pkg`.
- [Node.js >= 22 LTS](https://nodejs.org/) (`node`, `npm`) for `web/` and `relayer/`.
- Python 3 (`markdown-it-py` for `site/build.py`; pure stdlib for `docs-site/build.py`).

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

# Run the full Solidity test suite (pool, Poseidon2 KATs, field, transcript, FRI, WHIR, StarkVerifier, audit stress & deep invariants)
forge test

# Run the 5,000-run stateless crypto/verifier fuzz + 500-sequence stateful invariant suite
forge test --match-path test/audit/DeepInvariant.t.sol --fuzz-runs 5000 -vv

# Inspect runtime & initcode contract sizes against the 24,576-byte EIP-170 limit
forge build --sizes
```

#### Local Anvil Deployment

```bash
# Terminal 1: start a local Ethereum node
anvil --hardfork prague

# Terminal 2: deploy StarkVerifier (5/7/34/20) + 1 ETH StarkPool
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

#### `Deploy.s.sol` Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `POOL_DENOMINATION` | `1000000000000000000` (`1 ether`) | Fixed ETH deposit/withdrawal amount in wei. |
| `MERKLE_TREE_LEVELS` | `20` | Depth of the Poseidon2 incremental Merkle tree (strictly `20` for `StarkVerifier`). |
| `EXISTING_VERIFIER` | `address(0)` (deploy new) | Optional existing immutable `IStarkVerifier` address to reuse across pools. |
| `VERIFIER_LOG_TRACE_LEN` | `10` | `log2(N)` execution trace height (`N = 1024`). |
| `VERIFIER_LOG_BLOWUP` | `5` | `log2(rate^-1)` LDE blowup factor (`32x`, rate `1/32`). |
| `VERIFIER_FRI_ROUNDS` | `7` | Number of radix-2 FRI folding rounds (`finalPolyLen = 8`). |
| `VERIFIER_FRI_QUERIES` | `34` | Number of FRI query openings (`~69.5b` complete proven BCIKS20 on $\mathbb{F}_{p^4}$; `105.0b` query+PoW Johnson component; `111.6b` conj; `120,756 B` proof `< 128 KiB` L1 P2P cap). |
| `VERIFIER_FRI_POW_BITS` | `20` | PoW grinding bits checked before sampling FRI queries. |
| `VERIFIER_DIGEST_BYTES` | `32` | Keccak-256 Merkle digest width in bytes (strictly `32`). |
| `VERIFIER_DOMAIN_SHIFT` | `3` | KoalaBear coset shift generator (`KoalaBear.W`, disjoint from LDE subgroup). |

---

### 2. Native Rust Prover & CLI (`prover-zk/`)

```bash
cd prover-zk

# Run full unit, exact F_p 3-layer ZK surjectivity rank, adversarial mutation, multi-leaf, and deep fuzz suites
cargo test --release

# 1. Generate a random private note (domain-separated 2-perm sponge commitment + Davies-Meyer nullifierHash)
cargo run --release -- note --chain-id 11155111 --pool-address 0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a

# 2. Compute Depth-20 Davies-Meyer Merkle root for a CSV list or JSON file of commitments
cargo run --release -- root --commitments 0xcomm0,0xcomm1,...

# 3. Generate a 3-layer ZK-STARK withdrawal proof (5/7/34/20, 120,756 B) for any leaf index
cargo run --release -- prove \
  --secret 0x... \
  --nullifier 0x... \
  --commitments commitments.json \
  --leaf-index 5 \
  --recipient 0x... \
  --relayer 0x... \
  --fee 1000000000000000 \
  --chain-id 11155111 \
  --pool-address 0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a \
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

### 4. Zero-Log Reference Relayer (`relayer/`)

Minimal, stateless Node 22 + `viem` HTTP/`.onion` relayer that pre-simulates every STARK withdrawal via `eth_call` (`0` gas griefing), enforces the L1 `<= 131,072 B` tx cap and dynamic fee floors, and never logs client IPs, headers, proofs, roots, or nullifiers. See [relayer/README.md](./relayer/README.md).

```bash
cd relayer
npm install
npm run typecheck
npm test            # Runs unit tests + live Anvil E2E test with real 5/7/34/20 STARK proof
npm run build
npm start
```

---

### 5. Static IPFS Web UI (`web/`) & Zero-JS Sites (`site/`, `docs-site/`)

`web/vite.config.ts` automatically detects and bundles `../prover-wasm/pkg` into the off-main-thread Web Worker (`src/workers/prover.worker.ts`) whenever `prover-wasm/pkg` has been built locally.

```bash
# Build static IPFS-safe dApp (app.zerocurve.org)
cd web && npm install && npm run typecheck && npm run build

# Build zero-JS Tor-Safest main website (zerocurve.org -> site/dist/)
python3 site/build.py

# Build zero-JS Tor-Safest GitBook docs portal (docs.zerocurve.org -> docs-site/dist/)
python3 docs-site/build.py
```

---

### 6. Live Anvil End-to-End Multi-User Soak Test (`scripts/alpha-e2e-anvil.sh`)

```bash
bash scripts/alpha-e2e-anvil.sh
```

---

## Community, Governance & Security Research

Full community directory: [zerocurve.org/community.html](https://zerocurve.org/community.html) · [docs.zerocurve.org/community.html](https://docs.zerocurve.org/community.html)

- **Live Privacy Chat (Matrix):** [`#zerocurve:matrix.org`](https://matrix.to/#/#zerocurve:matrix.org) — open, federated room for Ethereum/ZK engineers and privacy researchers (no phone number required; works over Tor).
- **Research, Proposals & Technical Forum:** [GitHub Discussions](https://github.com/zerocurve-eth/zerocurve-eth/discussions) and [ethresear.ch](https://ethresear.ch) — permanent linkable threads for cryptography critique, protocol improvement proposals, and audit reviews.
- **Governance & Immutability Principle:** **ZeroCurve's core ETH pools are immutable forever** (zero admin keys, zero upgradable governance over deposited ETH—structurally eliminating the May 2023 Tornado Cash governance-takeover attack vector). Any future community signaling or proposals (such as off-chain Snapshot signaling or separate new pool deployments) will never hold custody or upgrade power over existing pool funds.
- **Security Research & "Break the Verifier":** Inspect [SPEC-ZK.md](./SPEC-ZK.md) and all published internal audit reports ([Audit Hub](https://zerocurve.org/audits.html) · [Final Re-Audit Sign-Off](./docs/audits/FINAL_REAUDIT_SIGNOFF.md)), verify the PGP-signed Warrant Canary ([zerocurve.org/canary.html](https://zerocurve.org/canary.html), fingerprint `66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`), and encrypt sensitive disclosures to `security@zerocurve.org` using [zerocurve.org/pgp.txt](https://zerocurve.org/pgp.txt).

---

## License

MIT — see [LICENSE](./LICENSE).
