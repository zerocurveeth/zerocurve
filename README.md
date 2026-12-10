# ZeroCurve (`zerocurve`)

**An immutable fork of Tornado Cash Classic built as an emergency response to the December 6, 2026 AI-assisted classical elliptic-curve / BN254 threat — verified directly on Ethereum L1 by a pure Solidity ZK-STARK verifier (zero BN254, zero elliptic curves, zero pairings, zero trusted setup).**

- **Repository:** [github.com/zerocurveeth/zerocurve](https://github.com/zerocurveeth/zerocurve)
- **Release:** **`v0.2`** (`Ext6` `5/7/33/20`, **`101.87-bit` complete proven BCIKS20 soundness**, `124,124 B` proof `< 128 KiB` L1 DevP2P cap, pull-payment `StarkPool`, 100-root history, local `< 2 ms` Node WASM relayer pre-check, automated Layer-3 joint ZK rank proof — **live on Ethereum Sepolia** at blocks `12289788`–`12289795`, 6/6 Sourcify `exact_match`)
- **Start Reading:** [Litepaper (2–3 min plain English)](./docs/paper/ZEROCURVE_LITEPAPER.md) · [Whitepaper](./docs/paper/ZEROCURVE_PAPER.md)
- **Live Sites:** [zerocurve.org](https://zerocurve.org) · [app.zerocurve.org](https://app.zerocurve.org) · [docs.zerocurve.org](https://docs.zerocurve.org)
- **Community:** [zerocurve.org/community.html](https://zerocurve.org/community.html) · Matrix: [`#zerocurve:matrix.org`](https://matrix.to/#/#zerocurve:matrix.org) · [GitHub Discussions](https://github.com/zerocurveeth/zerocurve/discussions)
- **X:** [https://x.com/zer0curve](https://x.com/zer0curve) (`@zer0curve`)
- **Contact & Security Disclosure:** [`hello@zerocurve.org`](mailto:hello@zerocurve.org)
- **PGP Warrant Canary:** [zerocurve.org/canary.txt](https://zerocurve.org/canary.txt) · Key: [zerocurve.org/pgp.txt](https://zerocurve.org/pgp.txt) · Fingerprint: `66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`

> **WARNING — PRE-EXTERNAL-AUDIT RELEASE (`v0.2`, TESTNET ONLY)**
> ZeroCurve `v0.2` closes every technical, soundness, contract, and relayer pre-mainnet hardening item surfaced across internal red-team audits and independent dual-model reviews (`OPUS-01`, `OPUS-06`/`C-02`, `OPUS-07`, `OPUS-11`, `R2-03`, `R2-04`, `R3-04`/`G4-01`, `R3-06`/`B-06`; see [docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md](./docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md)), reaching **`101.87 bits` complete proven BCIKS20 soundness** over $\mathbb{F}_{p^6}$. However, it has **not** yet undergone independent external human audits.
> It is authorized for **local Anvil and Ethereum Sepolia testnet only**. Do **not** deploy to Ethereum Mainnet or deposit real ETH. See [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md) and [docs/ROADMAP.md](./docs/ROADMAP.md) for remaining mandatory pre-mainnet gates.

---

## Live Verified Ethereum Sepolia Deployment (`v0.2`, `Ext6` `5/7/33/20`)

Live on **Ethereum Sepolia (`chainId = 11155111`)** at blocks `12289788`–`12289795` (`fromBlock = 12289788`, running **`v0.2`** `Ext6` `5/7/33/20`, `124,124 B` proof, **`101.87-bit`** complete proven BCIKS20 soundness, `ROOT_HISTORY_SIZE = 100`, pull-payment `StarkPool`). All **6 / 6** contracts (1 shared verifier + 5 classic Tornado Cash denominations: `0.01`, `0.1`, `1`, `10`, `100 ETH`) are verified **`exact_match`** (`creationMatch` + `runtimeMatch`) on Sourcify and immutable from genesis (zero admin/owner/pause/upgrade keys).

| Contract | Denomination | Sepolia Address | Block | Deploy Tx | Verification |
| --- | --- | --- | --- | --- | --- |
| **`StarkVerifier`** (`v0.2` `Ext6` `5/7/33/20`, `124,124 B`) | Shared Verifier | `0x4fb874ad87106da26A9504bE0fF2408744357623` | `12289788` | [`0x130e015a...4fe4bf`](https://sepolia.etherscan.io/tx/0x130e015a27f2efd96663dd23d92762a2527d8dfc963beac365863171104fe4bf) | [Etherscan](https://sepolia.etherscan.io/address/0x4fb874ad87106da26A9504bE0fF2408744357623) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x4fb874ad87106da26A9504bE0fF2408744357623) |
| **`StarkPool` `0.01 ETH`** | `10000000000000000` wei | `0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587` | `12289789` | [`0x8115350f...a492d8`](https://sepolia.etherscan.io/tx/0x8115350ffa63fa1a43c8383c333daa0447fce8c477cce4ea02dcb2ad86a492d8) | [Etherscan](https://sepolia.etherscan.io/address/0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587) |
| **`StarkPool` `0.1 ETH`** | `100000000000000000` wei | `0x7373FA9630f67d56C45663dA8db31cC9c008A6cb` | `12289792` | [`0x1ae0a93e...073537`](https://sepolia.etherscan.io/tx/0x1ae0a93ee174dfd7cd7e663d3a6ace3b0955c76e3ec3de7fdeacf64aad073537) | [Etherscan](https://sepolia.etherscan.io/address/0x7373FA9630f67d56C45663dA8db31cC9c008A6cb) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x7373FA9630f67d56C45663dA8db31cC9c008A6cb) |
| **`StarkPool` `1 ETH`** | `1000000000000000000` wei | `0x1C11793231E6B2d25F51087c07dBbd1c62b57663` | `12289793` | [`0x13381e58...e897ea`](https://sepolia.etherscan.io/tx/0x13381e58f05c7234af8066d81dbfad4b00cab31237431dac2faee5d776e897ea) | [Etherscan](https://sepolia.etherscan.io/address/0x1C11793231E6B2d25F51087c07dBbd1c62b57663) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x1C11793231E6B2d25F51087c07dBbd1c62b57663) |
| **`StarkPool` `10 ETH`** | `10000000000000000000` wei | `0x73AdC5e46839A91EE8D28d64d3DE91D421e64475` | `12289794` | [`0xad0af37a...c65bc2`](https://sepolia.etherscan.io/tx/0xad0af37a017eb9692e8c6cfabf7e7bd7763c3e984ee54016f5ba406ee3c65bc2) | [Etherscan](https://sepolia.etherscan.io/address/0x73AdC5e46839A91EE8D28d64d3DE91D421e64475) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x73AdC5e46839A91EE8D28d64d3DE91D421e64475) |
| **`StarkPool` `100 ETH`** | `100000000000000000000` wei | `0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918` | `12289795` | [`0x33e3dc48...8e820`](https://sepolia.etherscan.io/tx/0x33e3dc482fd9a1f64e08a3e60ec9af39f4394002f86af8233a2c87c403f8e820) | [Etherscan](https://sepolia.etherscan.io/address/0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918) · [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918) |

- **Initial Depth-20 Poseidon2 Merkle Root (all 5 pools):** `0x2612446c621ea39f594b1db8096010342e5949594f7cfc1978fc5f8f1a1dacf0`
- **Live Zero-Log Sepolia Relayer (`v0.2`):** [`https://relay-sepolia.zerocurve.org`](https://relay-sepolia.zerocurve.org/status) (`GET /status`, `POST /relay`, dedicated burner EOA `0xC92dCFE401CCD2888EEA5a8aC643B334524fbc14`, local `< 2 ms` Node WASM `verify_proof_bytes` pre-check enabled).
- **Superseded Historical `v0.1.2-alpha` (`5/7/34/20`) Ledger:** Prior v0.1 Sepolia contracts (blocks `12285790`–`12285794` & `12288954`), 39-leaf ring-buffer rollover, relayed withdrawals, and 6/6 live on-chain red-team attack reverts (7 reverts) are preserved as historical baseline evidence in [docs/audits/SEPOLIA_LIVE_VERIFICATION.md](./docs/audits/SEPOLIA_LIVE_VERIFICATION.md).

---

## Design Principles (`v0.2`)

- **Tornado Cash Classic Fork & Emergency Response:** Direct minimal fork of **Tornado Cash Classic** built as an urgent open-source response to the **December 6, 2026 Ethereum Foundation BN254 security advisory** (following Justin Drake's December 3 "cryptographic war mode" warning on accelerating AI-assisted classical elliptic-curve cryptanalysis). Preserves Tornado Cash's immutable fixed-denomination ETH pools, nullifier double-spend guard, relayer fee design, and `deposit -> .txt note -> withdraw` UX (zero admin keys, zero token, zero VC), while ripping out 100% of its vulnerable BN254 Groth16 / Pedersen curve stack.
- **Zero BN254 / zero elliptic curves:** Uses zero pairings, zero elliptic-curve precompiles (`0x06`/`0x07`/`0x08`), zero BN254/BLS12-381 wrappers, and zero trusted setup ceremonies — resilient against both classical AI-assisted elliptic-curve attacks and future quantum computers.
- **Pure hash-based ZK-STARK verification directly on L1 (`101.87b` strict proven BCIKS20):**
  - **Field (`OPUS-06` / `C-02`):** KoalaBear ($p = 2^{31} - 2^{24} + 1 = \texttt{0x7f000001}$) and **sextic cyclotomic extension $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$** (`6 × 32 = 192` bits packed in a single EVM `uint256`, zero-mul reduction & Frobenius; $|\mathbb{F}_{p^6}| \approx 2^{185.93}$).
  - **Hardened Poseidon2 hash suite:** Plonky3-compatible width-16 `Poseidon2KoalaBear16` with domain-separated **2-permutation sponge** note commitments (`IV_COMMIT`), **Davies-Meyer feed-forward** (`P(L || R) + L + R`) Merkle compression & nullifier hashing (`~2^124` classical / `~2^83` quantum BHT 248-bit digest bounds), and nothing-up-my-sleeve `ZERO_VALUE` empty leaves.
  - **3-Layer Perfect Zero-Knowledge (`OPUS-11`):** 27-column AIR with 288 CSPRNG trace blinding rows + 716 randomized unused `path_bit` rows, 5 overlapping quotient chunks blinded by 4 independent uniform $\mathbb{F}_{p^6}$ polynomials `B_0..B_3`, and a dedicated uniform degree-`<1024` FRI/DEEP masking polynomial `M(X)` — proven by automated exact $\mathbb{F}_{p^6}$ joint full-rank Gaussian elimination (`197/197` + `Im(A_K) <= Im(A_M)`).
  - **Transcript & PCS (`R2-03`, `R2-04`, `OPUS-07`, `OPUSV2-06`):** Pure Keccak-256 Fiat-Shamir (`KeccakTranscript`) absorbing `DOMAIN_SEPARATOR = "STARK_ETH_POOL_KOALABEAR_EXT6_V0_2"` + **all 8 verifier config constants** + all 7 public inputs, RFC-6962 32-byte Keccak-256 Merkle commitments, randomized pole-free DEEP-ALI `(1 + lambdaDeg * X) * D(X)` (`zero 1/X pole`), Johnson query+PoW `>= 100 bits` constructor floor (`q * logBlowup + 2 * pow >= 200`, excluding slack and commit phase), and radix-2 FRI verification (`FriWhirCore`, `StarkVerifier`; dead `WhirVerifier.sol` removed).
- **L1 P2P Mempool Safe (`< 128 KiB`):** The active v0.2 **`5/7/33/20`** profile produces a strictly constant **`124,124 B`** proof (`124,356 B` ABI calldata, **`~124,524 B`** signed EIP-1559 RLP transaction) — **`+6,548 B` strictly beneath Ethereum's universal `131,072 B` (128 KiB) DevP2P `txMaxSize` limit**.
- **Immutable, non-custodial & grief-resistant (`OPUS-01`, `R3-06`):** Zero `owner`, `admin`, `governance`, `pause`, or proxy upgrade keys. Fixed ETH denomination (`DENOMINATION`), verifier (`VERIFIER`), and tree depth (`LEVELS = 20`, **`ROOT_HISTORY_SIZE = 100`** ring buffer) are immutable constructor constants. `StarkPool.withdraw()` uses a non-reverting gas-bounded (`100k` gas) pull-payment fallback (`pendingWithdrawals` + `claimPendingWithdrawal()`) so reverting or gas-griefing recipients cannot drain relayer gas.
- **Tornado Cash Classic privacy parity & DoS-hardened relayer (`R3-04` / `G4-01`):** Fixed denominations, witness-independent constant proof length (`124,124 B`) and verification gas, zero-CDN static IPFS-safe Web UI (`web/`), client-side Web Worker WASM proving (`prover-wasm/`), bulk local event-log spent checking (zero per-nullifier or post-relay receipt RPC leaks), and wallet-less withdrawal payload export + zero-log HTTP/`.onion` reference relayer (`relayer/`) with local `< 2 ms` Node WASM `verify_proof_bytes` pre-check before `eth_call` and global relay rate-limit buckets.

---

## Documentation, Audits & Launch Materials

- **Litepaper (Plain English, 2–3 min read):** [docs/paper/ZEROCURVE_LITEPAPER.md](./docs/paper/ZEROCURVE_LITEPAPER.md)
- **Whitepaper (Math, Proofs & Benchmarks):** [docs/paper/ZEROCURVE_PAPER.md](./docs/paper/ZEROCURVE_PAPER.md)
- **Cryptographic Specification (`v0.2` `Ext6`):** [SPEC-ZK.md](./SPEC-ZK.md)
- **Consolidated External Auditor Handoff Dossier:** [docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md](./docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md)
- **v0.2 Dual-Model Independent Audits (`Ext6` `5/7/33/20`):** [GEMINI4_V02_AUDIT.md](./docs/audits/GEMINI4_V02_AUDIT.md) · [OPUS_V02_AUDIT.md](./docs/audits/OPUS_V02_AUDIT.md)
- **v0.1 Dual-Model Independent Audits & Re-Audits:** [GEMINI4_NEON_REAUDIT.md](./docs/audits/GEMINI4_NEON_REAUDIT.md) · [OPUS_ROUND2_REAUDIT.md](./docs/audits/OPUS_ROUND2_REAUDIT.md) · [OPUS_INDEPENDENT_AUDIT.md](./docs/audits/OPUS_INDEPENDENT_AUDIT.md)
- **Live Ethereum Sepolia Verification (`v0.2` `Ext6` `5/7/33/20` + historical `v0.1` ledger):** [docs/audits/SEPOLIA_LIVE_VERIFICATION.md](./docs/audits/SEPOLIA_LIVE_VERIFICATION.md)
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
- **Development Roadmap (`v0.1` -> `v0.2` -> `v1.0` -> `v2.0`):** [docs/ROADMAP.md](./docs/ROADMAP.md)
- **Launch Announcement Drafts (`ethresear.ch` + X/Farcaster):** [docs/LAUNCH_ANNOUNCEMENT.md](./docs/LAUNCH_ANNOUNCEMENT.md)
- **PGP Warrant Canary:** [site/canary.txt](./site/canary.txt) · [site/pgp.txt](./site/pgp.txt)

---

## Repository Layout

```text
zerocurve/
├── contracts/                           # Foundry Solidity 0.8.28 (via_ir, Cancun) contracts & tests
│   ├── foundry.toml
│   ├── lib/forge-std/                   # Git submodule (foundry-rs/forge-std)
│   ├── script/Deploy.s.sol              # Immutable StarkVerifier (v0.2 5/7/33/20) + StarkPool deploy script
│   ├── src/
│   │   ├── interfaces/IStarkVerifier.sol
│   │   ├── pool/                        # StarkPool (OPUS-01 pull-payment), IncrementalMerkleTree (100 roots), Poseidon2KoalaBear16
│   │   └── verifier/                    # StarkVerifier, Poseidon2Air, FriWhirCore,
│   │                                    # KeccakTranscript, KeccakMerkleVerifier, KoalaBear, KoalaBearExt6
│   └── test/                            # Unit, KAT, E2E vector, audit stress, 5k fuzz & 500-seq invariants
├── prover-zk/                           # ZeroCurve v0.2 Ext6 3-layer ZK-STARK Rust prover, CLI & deep fuzzer
├── prover-wasm/                         # Browser & Node WebAssembly (wasm-bindgen) wrapper around prover-zk
├── relayer/                             # Minimal stateless zero-IP-logging HTTP/.onion relayer (< 2 ms WASM pre-check)
├── web/                                 # 100% static, IPFS-ready React + Vite + Web Worker UI (app.zerocurve.org)
├── site/                                # Zero-JS, Tor-Safest static site generator (zerocurve.org + PGP canary)
├── docs-site/                           # Zero-JS, Tor-Safest GitBook documentation portal (docs.zerocurve.org)
├── scripts/alpha-e2e-anvil.sh           # Live Anvil Prague multi-user deposit/withdraw/attack soak test
├── test-vectors/                        # Cross-language Rust <-> Solidity v0.2 Ext6 proof vectors
├── docs/                                # Paper, launch drafts, threat model, roadmap, deploy plan & audits
├── SPEC-ZK.md                           # Exact v0.2 Ext6 wire format, field constants, AIR & soundness bounds
├── LICENSE                              # MIT License
└── README.md
```

---

## ZeroCurve v0.2 (`Ext6` `5/7/33/20`) Benchmarks & Verification Summary

Active ZeroCurve v0.2 L1-P2P default profile (`Deploy.s.sol` & `test-vectors/e2e_withdraw.json`): `logTraceLen=10` ($N=1024$), `logBlowup=5` ($\rho = 1/32$), `friRounds=7` (`finalPoly=8`), `friQueries=33`, `friPowBits=20` over **$\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$** (**`101.87 bits` classical proven BCIKS20 soundness** · `~51 bits` proven PQ soundness in QROM under Chiesa–Manohar–Spooner TCC 2019 · `102.50 bits` Johnson query+PoW · `173.55 bits` conjectured capacity — zero elliptic curves, immune to Shor's algorithm; 248-bit Poseidon2 digests provide `~2^124` classical / `~2^83` quantum BHT collision & preimage bounds, and 32-byte Keccak-256 digests provide `128-bit` classical / `~85-bit` BHT collision & `128-bit` PQ preimage resistance).

| Metric | Measured Result (`v0.2`, `Ext6` `5/7/33/20`) |
| --- | --- |
| `StarkPool` runtime / initcode size | **`12,275 B`** runtime (`12,301 B` EIP-170 margin) / `14,325 B` initcode (`100`-root buffer + `OPUS-01` pull-payment) |
| `StarkVerifier` runtime / initcode size | **`21,802 B`** runtime (`2,774 B` EIP-170 margin) / `23,093 B` initcode (`Ext6` + 8-const config binding + pole-free DEEP) |
| Proof / Calldata / EIP-1559 RLP Tx Size | **`124,124 B`** proof · **`124,356 B`** calldata · **`~124,524 B`** RLP tx (`+6,548 B` under L1 128 KiB P2P cap) |
| Soundness (Classical Proven BCIKS20 / QROM PQ / Conj.) | **`101.87 bits`** classical proven BCIKS20 (`>= 100b` strict proven; `102.50b` Johnson Q+PoW; `173.55b` conjectured) · **`~51 bits`** proven PQ in QROM (Grover transcript/query loss, Chiesa–Manohar–Spooner TCC 2019; `92.23b` reflects PoW-halving only) · zero elliptic curves (immune to Shor) |
| Native Rust prover latency (`prover-zk --release`) | **`396 ms`** (`~0.33–1.31 s` across PoW variance; `170 ms` on `3/8/54/20`) |
| Browser & Node WASM artifact (`prover-wasm`, `wasm-opt -O3`) | **`576,660 B`** raw (`~563 KiB`) / **`188,467 B`** (`~184 KiB`) gzip; relayer `verify_proof_bytes` pre-check `< 2 ms` |
| Foundry `StarkPool.deposit()` gas (Depth 20) | **`2,168,277 gas`** |
| Foundry `StarkVerifier.verifyProof()` gas | **`9,022,390 gas`** |
| Foundry `StarkPool.withdraw()` gas / Est. Prague L1 Tx Gas | **`11,183,835 gas`** exec / **`~13.19M gas`** Prague L1 tx (`+3.59M` under EIP-7825 `16.77M` cap; EIP-7623 floor `~4.97M`) |
| Automated 3-Layer ZK Proof (`OPUS-11`) | Exact Gaussian elimination: Layer 1 `144/144` ($\mathbb{F}_p$), Layer 2 `67/67` ($\mathbb{F}_{p^6}$), Layer 3 joint `197/197` + `Im(A_K) <= Im(A_M)` |
| Live Sepolia Deployment (`v0.2`, `SEPOLIA_LIVE_VERIFICATION.md`) | **6/6** `v0.2` Sourcify `exact_match` (blocks `12289788`–`12289795`: verifier + `0.01/0.1/1/10/100 ETH` pools), live zero-log relayer (`relay-sepolia.zerocurve.org`, `< 2 ms` WASM pre-check), plus historical `v0.1` 39-leaf rollover & **6/6** attack-class reverts |

---

## PGP Warrant Canary Verification

ZeroCurve publishes a monthly, Ethereum-Mainnet-block-anchored Ed25519 clearsigned warrant canary at `https://zerocurve.org/canary.txt` (`site/canary.txt`):

- **Signing Key UID (PGP):** `ZeroCurve Security <security@zerocurve.org>` *(literal UID on the existing signed key; send all email & encrypted disclosures to [`hello@zerocurve.org`](mailto:hello@zerocurve.org))*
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
- [`wasm-pack`](https://rustwasm.github.io/wasm-pack/) for compiling `prover-wasm/pkg` and `prover-wasm/pkg-node`.
- [Node.js >= 22 LTS](https://nodejs.org/) (`node`, `npm`) for `web/` and `relayer/`.
- Python 3 (`markdown-it-py` for `site/build.py`; pure stdlib for `docs-site/build.py`).

Clone with submodules (or initialize `contracts/lib/forge-std` after cloning):

```bash
git clone --recursive https://github.com/zerocurveeth/zerocurve.git
cd zerocurve
# Or if cloned without --recursive:
git submodule update --init --recursive
```

---

### 1. Smart Contracts (`contracts/`)

```bash
cd contracts

# Run the full Solidity test suite (pool, pull-payment, 100-root ring buffer, Poseidon2 KATs, Ext6 field, transcript, FRI, StarkVerifier, audit stress & deep invariants)
forge test

# Run the 5,000-run stateless crypto/verifier fuzz + 500-sequence stateful invariant suite
forge test --match-path test/audit/DeepInvariant.t.sol --fuzz-runs 5000 -vv

# Inspect runtime & initcode contract sizes against the 24,576-byte EIP-170 limit
forge build --sizes --skip test --skip script
```

#### Local Anvil Deployment

```bash
# Terminal 1: start a local Ethereum node
anvil --hardfork prague

# Terminal 2: deploy StarkVerifier (v0.2 Ext6 5/7/33/20) + 1 ETH StarkPool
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

#### `Deploy.s.sol` Environment Variables (`v0.2`)

| Variable | Default | Description |
| --- | --- | --- |
| `POOL_DENOMINATION` | `1000000000000000000` (`1 ether`) | Fixed ETH deposit/withdrawal amount in wei. |
| `MERKLE_TREE_LEVELS` | `20` | Depth of the Poseidon2 incremental Merkle tree (strictly `20` for `StarkVerifier`; `ROOT_HISTORY_SIZE = 100`). |
| `EXISTING_VERIFIER` | `address(0)` (deploy new) | Optional existing immutable `IStarkVerifier` address to reuse across pools. |
| `VERIFIER_LOG_TRACE_LEN` | `10` | `log2(N)` execution trace height (`N = 1024`). |
| `VERIFIER_LOG_BLOWUP` | `5` | `log2(rate^-1)` LDE blowup factor (`32x`, rate `1/32`). |
| `VERIFIER_FRI_ROUNDS` | `7` | Number of radix-2 FRI folding rounds (`finalPolyLen = 8`). |
| `VERIFIER_FRI_QUERIES` | `33` | Number of FRI query openings (`101.87b` complete proven BCIKS20 on $\mathbb{F}_{p^6}$; `102.50b` Johnson query+PoW; `173.55b` conj.; `124,124 B` proof `< 128 KiB` L1 P2P cap). |
| `VERIFIER_FRI_POW_BITS` | `20` | PoW grinding bits checked before sampling FRI queries (constructor enforces Johnson query+PoW `>= 100 bits`: `q * logBlowup + 2 * pow >= 200`, excluding slack and commit phase). |
| `VERIFIER_DIGEST_BYTES` | `32` | Keccak-256 Merkle digest width in bytes (strictly `32`). |
| `VERIFIER_DOMAIN_SHIFT` | `3` | KoalaBear coset shift generator (`KoalaBear.W`, disjoint from LDE subgroup). |

---

### 2. Native Rust Prover & CLI (`prover-zk/`)

```bash
cd prover-zk

# Run full unit, automated Layer-3 joint ZK rank proof, adversarial mutation, multi-leaf, and deep fuzz suites
cargo test --release

# 1. Generate a random private note (domain-separated 2-perm sponge commitment + Davies-Meyer nullifierHash)
cargo run --release -- note --chain-id 11155111 --pool-address 0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587

# 2. Compute Depth-20 Davies-Meyer Merkle root for a CSV list or JSON file of commitments
cargo run --release -- root --commitments 0xcomm0,0xcomm1,...

# 3. Generate a v0.2 Ext6 3-layer ZK-STARK withdrawal proof (5/7/33/20, 124,124 B) for any leaf index
cargo run --release -- prove \
  --secret 0x... \
  --nullifier 0x... \
  --commitments commitments.json \
  --leaf-index 5 \
  --recipient 0x... \
  --relayer 0x... \
  --fee 1000000000000000 \
  --chain-id 11155111 \
  --pool-address 0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587 \
  --out withdraw_proof.json
```

---

### 3. Browser & Node WASM Prover/Verifier (`prover-wasm/`)

Compiled WASM artifacts (`prover-wasm/pkg/`, `prover-wasm/pkg-node/`) are gitignored and generated locally via `wasm-pack`:

```bash
cd prover-wasm

# Run Rust/WASM crate tests
cargo test --release

# Build optimized browser WASM package (outputs to ./prover-wasm/pkg/)
wasm-pack build --target web --release

# Build Node WASM package for relayer local < 2 ms verify_proof_bytes pre-check
wasm-pack build --target nodejs --out-dir pkg-node --release
```

---

### 4. Zero-Log Reference Relayer (`relayer/`)

Minimal, stateless Node 22 + `viem` HTTP/`.onion` relayer that runs a local `< 2 ms` Node WASM `verify_proof_bytes` pre-check before upstream `eth_call` and before charging the global relay rate-limit bucket (`R3-04`/`G4-01`), pre-simulates every STARK withdrawal via `eth_call`, enforces the L1 `<= 131,072 B` tx cap and dynamic fee floors, and never logs client IPs, headers, proofs, roots, or nullifiers. See [relayer/README.md](./relayer/README.md).

```bash
cd relayer
npm install
npm run typecheck
npm test            # Runs unit tests + live Anvil E2E test with real v0.2 5/7/33/20 STARK proof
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
- **Official X Account:** [X (@zer0curve)](https://x.com/zer0curve) (`https://x.com/zer0curve`) — official technical release notes and open review pointers.
- **Research, Proposals & Technical Forum:** [GitHub Discussions](https://github.com/zerocurveeth/zerocurve/discussions) and [ethresear.ch](https://ethresear.ch) — permanent linkable threads for cryptography critique, protocol improvement proposals, and audit reviews.
- **Governance & Immutability Principle:** **ZeroCurve's core ETH pools are immutable forever** (zero admin keys, zero upgradable governance over deposited ETH—structurally eliminating the May 2023 Tornado Cash governance-takeover attack vector). Any future community signaling or proposals (such as off-chain Snapshot signaling or separate new pool deployments) will never hold custody or upgrade power over existing pool funds.
- **Email & Security Contact:** [`hello@zerocurve.org`](mailto:hello@zerocurve.org) — general inquiries, research coordination, and PGP-encrypted disclosures.
- **Security Research & "Break the Verifier":** Inspect [SPEC-ZK.md](./SPEC-ZK.md) and all published internal & dual-model audit reports ([Audit Hub](https://zerocurve.org/audits.html) · [Auditor Handoff Dossier](./docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md)), verify the PGP-signed Warrant Canary ([zerocurve.org/canary.html](https://zerocurve.org/canary.html), fingerprint `66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`), and encrypt sensitive disclosures to [`hello@zerocurve.org`](mailto:hello@zerocurve.org) using [zerocurve.org/pgp.txt](https://zerocurve.org/pgp.txt).

---

## License

MIT — see [LICENSE](./LICENSE).
