# ZeroCurve Launch Plan (`docs/LAUNCH_PLAN.md`)

**Release:** `v0.2` (`Ext6` `5/7/33/20`, Ethereum Sepolia Testnet Only — Pre-External-Audit Open Technical Review)  
**Target Channels:** `ethresear.ch`, X (`@zer0curve` / `https://x.com/zer0curve`), Matrix (`#zerocurve:matrix.org`), GitHub Discussions, Ethereum Magicians / PQ working groups, Hacker News (`Show HN`), Lobste.rs, and privacy-engineering forums  
**License & Structure:** MIT open source. No token. No VC. No foundation treasury. No admin keys. No governance. No fee extraction.

> **Core Framing:** This is **not** a product launch and **not** a marketing campaign. It is an **open technical review and break-it invitation** for cryptographers, Ethereum researchers, and privacy-pool engineers responding to the December 6, 2026 BN254 warning.

---

## 1. Core Positioning & Rules of Engagement

### 1.1 The Concrete Engineering Trigger (Lead With Facts, Not Vision)

Every public communication leads with the two verified December 2026 technical facts that forced this work into existence:

1. **Proof-forgery risk on BN254 (`alt_bn128`):** Following Justin Drake's December 3, 2026 warning on AI-assisted classical elliptic-curve cryptanalysis and the **December 6, 2026 Ethereum Foundation BN254 advisory** (Drake & Sanso), immutable L1 pools relying on BN254 Groth16 cannot patch their verifiers in place. Wrapping a hash-based STARK inside a BN254 SNARK does not solve this: outer-curve soundness upper-bounds total soundness, so breaking BN254 forges withdrawals without ever breaking the inner STARK.
2. **Retroactive anonymity shrinkage on Baby Jubjub Pedersen (`ethresear.ch/t/26329`):** Classic Tornado Cash's 248-bit `secret` and `nullifier` scalars fall ~2.6 bits short of Baby Jubjub's ~250.6-bit subgroup order. A discrete-log adversary can compute linear group subtractions ($C - N$) and apply 62-dimensional lattice pruning to discard ~6/7 of decoy deposits (**~7x retroactive anonymity shrinkage**). Swapping only the SNARK verifier is therefore insufficient—commitments, Merkle trees, nullifiers, and proofs must *all* be curve-free.

**ZeroCurve's concrete thesis:** Take the smallest, most battle-tested immutable Ethereum L1 privacy kernel (Tornado Cash Classic's fixed-denomination ETH pools, nullifier guard, relayer fee design, and `.txt` note workflow), expand root history to `100` with pull-payment payout protection, strip out 100% of its elliptic curves and trusted setup, and verify a hash-only 3-layer ZK-STARK (KoalaBear $\mathbb{F}_{p^6}$ + Poseidon2-16 + Keccak-256 DEEP-ALI/FRI, **`101.87b`** complete proven BCIKS20) directly on Ethereum L1 in pure Solidity + Yul (`21,802 B` runtime).

### 1.2 Radical Honesty Boundary: Verified Today vs. Explicitly NOT Mainnet-Ready

Privacy researchers detect selective disclosure immediately. Every long-form post and thread must present both columns explicitly:

| Verified Live Today (`v0.2`, Sepolia Only) | Explicitly NOT Ready for Mainnet Yet |
| --- | --- |
| Live Sepolia `v0.2` `Ext6` `5/7/33/20` immutable pools (`0.01 / 0.1 / 1 / 10 / 100 ETH`) sharing one `StarkVerifier` (`0x4fb874ad87106da26A9504bE0fF2408744357623`), 6/6 Sourcify `exact_match`, `ROOT_HISTORY_SIZE = 100`, pull-payment `StarkPool`, zero admin/upgrade keys | **Zero independent external human audits** (all audits so far are internal red-team/blue-team and dual-model passes; independent cryptographer + Solidity/Yul audits are a hard pre-mainnet gate) |
| **`101.87 bits` classical proven BCIKS20 total soundness** over sextic $\mathbb{F}_{p^6}$ (`102.50b` Johnson Q+PoW / `173.55b` conj.; **`~51b` proven PQ in QROM** [Chiesa–Manohar–Spooner TCC 2019], zero elliptic curves / immune to Shor; 248-bit Poseidon2 digests `~2^124` classical / `~2^83` quantum BHT) at strictly constant **`124,124 B`** proof (`~124,524 B` EIP-1559 RLP tx, `+6,548 B` below Ethereum's `131,072 B` DevP2P cap) | **Revert-protected private block-builder submission (`OPUS2-03`):** On Pectra/Prague EVM, early reverts (`NullifierAlreadySpent` / `UnknownMerkleRoot`) carrying a `124,124 B` proof burn EIP-7623 calldata-floor gas (`~4.97M`), so Mainnet relayers must code-enforce private revert-protected submission alongside `v0.2` pull-payment |
| All `v0.2` technical/soundness/relayer hardening gates closed (`OPUS-01` pull-payment, `OPUS-06`/`C-02` $\mathbb{F}_{p^6}$, `OPUS-07` Johnson query+PoW `>= 100b` floor [`q * logBlowup + 2 * pow >= 200`, excluding slack & commit phase], `OPUS-11` automated Layer-3 joint ZK rank proof `197/197`, `R2-03` pole-free DEEP-ALI, `R2-04` 8-const config binding, `R3-04`/`G4-01` local relayer WASM pre-check, `R3-06` 100-root history) | **L1 gas economics & hardfork headroom:** `v0.2` withdrawals cost `11.18M` Foundry exec / `~13.19M` Prague L1 tx gas (`+3.59M` under EIP-7825 `16.77M` cap), making `0.01/0.1 ETH` unrelayable at higher L1 gwei (`R2-08`); LeanIMT deposit reduction, WHIR proof compression (`< 65–80 KiB`), target-hardfork deploy-gas dry-runs (`B-06`), and formal verification are pre-mainnet / `v1.0` work |
| **42,500+** automated fuzz/invariant runs (`0` bugs); all internal & dual-model audit reports published verbatim in `docs/audits/` | **Operational & build hardening (`B-11`):** Pinned `rust-toolchain.toml` + deterministic Nix/Docker reproducible WASM/bytecode manifests, out-of-band canary fingerprint anchoring, multi-operator decentralized relayer network, and funded Immunefi bug bounty are required before removing `alphaLocked: true` on Mainnet |
| Zero-JS, Tor-Safest static site & docs (`zerocurve.org`, `docs.zerocurve.org`), static IPFS-safe app (`app.zerocurve.org`), live zero-log Sepolia relayer (`relay-sepolia.zerocurve.org`, `< 2 ms` WASM pre-check), and Ethereum-block-anchored PGP warrant canary (`zerocurve.org/canary.txt`) | **Poseidon2 round-margin review:** External cryptographer review of retaining Plonky3 `R_F = 8, R_P = 20` vs. bumping $R_P \to 22\text{–}24$ ahead of `v1.0` Mainnet freeze |

### 1.3 Rules of Engagement (Do's & Don'ts)

The privacy community (cypherpunks, EF researchers, Tornado Cash / Railgun / Privacy Pools / Monero / Zcash contributors, and ZK cryptographers) evaluates projects on **engineering honesty, falsifiability, and restraint**.

**DO:**
- **Write like an engineer sharing a draft paper and reference code** with peers who will immediately inspect `StarkVerifier.sol` and `prover-zk/src/prover.rs`.
- **Lead with limitations and remaining mainnet gates.** Mentioning zero external human audits, `OPUS2-03` EIP-7623 early-revert floors (`~4.97M` gas requiring private builders on Mainnet), and `~13.19M` Prague L1 withdrawal gas *before* anyone asks turns skepticism into collaborative review.
- **Give concrete, reproducible numbers and artifacts.** Exact byte counts (`124,124 B`), exact gas measurements, exact `v0.2` Sepolia contract addresses, exact Sourcify `exact_match` links, and exact audit report paths.
- **Credit prior work generously.** Cite Tornado Cash Classic, Plonky3 (KoalaBear / Poseidon2-16), BCIKS20, Habock & Kindi (`ePrint 2024/1037`), EF Poseidon Cryptanalysis Initiative, `ethresear.ch/t/26329`, `t/25291`, `t/26358`, and EIP-8288 accurately.
- **Invite falsification.** Ask specific cryptographic questions ("Can you bypass `Poseidon2Air`?", "Is `R_P = 20` sufficient against EFPG Phase 2?", "Which WHIR parameterization pairs cleanest with $\mathbb{F}_{p^6}$ to bring calldata `< 80 KiB`?").
- **State explicitly in every top-level announcement:** no token, no VC, no admin keys, no governance, no fee extraction, MIT open source, Sepolia testnet only.

**DO NOT:**
- **Zero emojis.** No rockets, fire, locks, shields, eyes, sirens, or thread-spool icons anywhere.
- **Zero commercial/crypto-marketing buzzwords.** Never write "revolutionary", "game-changer", "next-gen", "LFG", "disruptive", "unstoppable", "100x", "future of privacy", "built different", or "wagmi".
- **Zero engagement bait.** Never write "A thread [1/N]:", "Bookmark this!", "RT for visibility", "Follow for alpha", or "Drop a comment if you agree".
- **Zero tribal dunking.** Never attack Railgun, 0xbow Privacy Pools, Aztec, Zcash, or Monero. Describe architectural trade-offs neutrally and accurately; those engineers are our peers and best potential reviewers.
- **Zero unsolicited spam.** No cold-DMing researchers, no tagging lists of 10 famous accounts in a reply, no dropping links into unrelated discussions, no paid KOLs or syndication services.
- **Zero inflated security claims.** Never call `v0.2` "externally audited", "battle-tested", "128-bit post-quantum proven" (classical BCIKS20 proven soundness is `101.87b` / `173.55b` conjectured, immune to Shor; under conservative QROM analysis of non-interactive Fiat-Shamir / BCS STARKs [Chiesa–Manohar–Spooner, TCC 2019], generic Grover search over transcript/query choices yields `~51b` proven PQ soundness — `92.23b` reflects only halving the 20-bit PoW without QROM query-search loss; 248-bit Poseidon2 digests are `~2^124` classical / `~2^83` quantum BHT, and 32-byte Keccak-256 digests are `128b` classical / `~85b` BHT collision), or "ready for mainnet".

---

## 2. Pre-Announcement Technical Checklist

Do **not** publish on `ethresear.ch` or X until every gate below is verified green.

### 2.1 Code, Repository & Community Channels
- [ ] **GitHub repo public & clean (`https://github.com/zerocurveeth/zerocurve`):** MIT `LICENSE` present, tagged release (`v0.2`) matches deployed Sepolia bytecode and live static builds, all internal & dual-model audit reports (`docs/audits/*`), `SPEC-ZK.md`, Litepaper, and Whitepaper readable with working relative links.
- [ ] **GitHub Discussions enabled:** Categories created (`Cryptography & Soundness`, `Break the Verifier`, `EVM & Gas`, `Client Privacy & Relayers`, `General`) and the pinned *"Break the Sepolia Pools (`v0.2`)"* review thread published.
- [ ] **Matrix room `#zerocurve:matrix.org` active:** Public joinable alias live, room topic lists repo + `ethresear.ch` + PGP fingerprint + "Sepolia testnet only / no token", federation working, zero analytics bots, moderation/anti-spam baseline set.

### 2.2 Live Ethereum Sepolia Contracts & Seeding (`v0.2` `Ext6` `5/7/33/20`)
- [x] **All 6 `v0.2` contracts deployed (blocks `12289788`–`12289795`) & verified Sourcify `exact_match` (`5/7/33/20`):**
  - `StarkVerifier` (`v0.2` `Ext6` `5/7/33/20`, `124,124 B`): `0x4fb874ad87106da26A9504bE0fF2408744357623` (block `12289788`, tx `0x130e015a27f2efd96663dd23d92762a2527d8dfc963beac365863171104fe4bf`)
  - `StarkPool` `0.01 ETH` (`v0.2`): `0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587` (block `12289789`, tx `0x8115350ffa63fa1a43c8383c333daa0447fce8c477cce4ea02dcb2ad86a492d8`)
  - `StarkPool` `0.1 ETH` (`v0.2`): `0x7373FA9630f67d56C45663dA8db31cC9c008A6cb` (block `12289792`, tx `0x1ae0a93ee174dfd7cd7e663d3a6ace3b0955c76e3ec3de7fdeacf64aad073537`)
  - `StarkPool` `1 ETH` (`v0.2`): `0x1C11793231E6B2d25F51087c07dBbd1c62b57663` (block `12289793`, tx `0x13381e58f05c7234af8066d81dbfad4b00cab31237431dac2faee5d776e897ea`)
  - `StarkPool` `10 ETH` (`v0.2`): `0x73AdC5e46839A91EE8D28d64d3DE91D421e64475` (block `12289794`, tx `0xad0af37a017eb9692e8c6cfabf7e7bd7763c3e984ee54016f5ba406ee3c65bc2`)
  - `StarkPool` `100 ETH` (`v0.2`): `0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918` (block `12289795`, tx `0x33e3dc482fd9a1f64e08a3e60ec9af39f4394002f86af8233a2c87c403f8e820`)
- [ ] **Seed deposits live across pools:** At least 3–5 test deposits seeded in the faucet-friendly pools (`0.01`, `0.1`, `1 ETH`, plus initial test deposits in `10` and `100 ETH` as Sepolia test ETH permits) so external testers immediately see non-zero Merkle trees and real anonymity sets on `app.zerocurve.org`.

### 2.3 Zero-Log Sepolia Reference Relayer (`https://relay-sepolia.zerocurve.org`, `v0.2`)
- [ ] **Live health & config check:** `curl -s https://relay-sepolia.zerocurve.org/status` returns HTTP `200`, `healthy: true`, `chainId: 11155111`, `relayerAddress: 0xC92dCFE401CCD2888EEA5a8aC643B334524fbc14`, `allowContractRecipients: false`, `maxL1TxBytes: 131072`, local `< 2 ms` Node WASM `verify_proof_bytes` enabled, and all 5 `v0.2` Sepolia pools listed with accurate `minFeeWei` and `relayable` flags.
- [ ] **Relayer hot wallet funded & isolated:** Dedicated Sepolia-only burner key funded with sufficient testnet ETH for reviewer withdrawals; never shares a key with any deployer or personal wallet.
- [ ] **Zero-IP logging & headers verified:** Reverse proxy access logs disabled (`access_log off;` / discarded), `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `CORS` restricted to `https://app.zerocurve.org` (and configured IPFS gateway origins), and end-to-end relayed withdrawal tested cleanly from `app.zerocurve.org`.

### 2.4 Static Sites, IPFS/ENS & PGP Warrant Canary
- [ ] **Zero-JS Tor-Safest sites live:** `https://zerocurve.org` and `https://docs.zerocurve.org` load with zero JavaScript, zero third-party network requests, strict CSP `<meta>` headers, and valid TLS.
- [ ] **Static IPFS Alpha UI live (`https://app.zerocurve.org`):** Clean browser test confirms deposit -> `.txt` note -> browser WASM Web Worker proof (`~145 KB` gzip) -> withdrawal via `https://relay-sepolia.zerocurve.org` works end-to-end; Mainnet remains hard-locked (`alphaLocked: true`).
- [ ] **Origin-isolated IPFS CIDs & ENS/DNSLink published:** Deterministic CIDv1 hashes and SHA-256 checksums for `web/dist/`, `site/dist/`, and `docs-site/dist/` pinned across at least two independent pinning providers and served **strictly via origin-isolated channels** (subdomain gateways `<cid>.ipfs.dweb.link`, ENS `alpha.zerocurve.eth.limo`, or `https://app.zerocurve.org` — never shared-origin path-style `/ipfs/<cid>` gateways, `OPUS-04`).
- [ ] **PGP Warrant Canary verified:** `https://zerocurve.org/pgp.txt` and `https://zerocurve.org/canary.txt` verify cleanly via `gpg --verify` over both clearnet and Tor against fingerprint `66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`, anchored to a fresh Ethereum Mainnet block hash, with an offline revocation certificate generated and stored safely.

### 2.5 Infrastructure Lockdown & OpSec Scrub
- [ ] **Temporary bootstrap surfaces torn down:** Any temporary `.onion` noVNC / remote desktop / debug proxy used during initial setup is permanently stopped, disabled, removed from systemd/torrc, and verified closed (`ss -tulpn`).
- [ ] **VPS hardened:** SSH key-only auth (root password login disabled), minimal firewall open ports (only what public HTTPS/Tor services strictly require), unattended security updates enabled, zero plaintext secrets in world-readable paths, and zero HTTP visitor access logs.
- [ ] **Final OpSec grep pass:** Confirm zero local filesystem paths, zero server IP addresses, zero internal task/session IDs, and zero API keys exist anywhere in the public repo, static HTML builds, or announcement drafts.

---

## 3. Channel-by-Channel Strategy & Sequence (Day 0 -> Week 2)

### Sequence Overview

| Timing | Channel | Objective | Primary Link Shared |
| --- | --- | --- | --- |
| **Day 0 (T+0h)** | **`ethresear.ch`** (Privacy / Security) | Establish primary peer-reviewed technical record *before* social media | GitHub repo, `SPEC-ZK.md`, Sepolia Sourcify links, audit reports |
| **Day 0 (T+1h)** | **GitHub Discussions** + **Matrix (`#zerocurve:matrix.org`)** | Open canonical review & break-it intake channels | Pinned "Break the Sepolia Pools" thread + `ethresear.ch` URL |
| **Day 0 (T+4–6h) or Day 1** | **X (`@zer0curve`)** (7-post thread, all `<= 280` chars) | Concise technical pointer to the `ethresear.ch` write-up and code | `ethresear.ch` post + `zerocurve.org` + GitHub + `app.zerocurve.org` |
| **Days 2–4** | **Respectful researcher engagement** on X & `ethresear.ch` | Reply substantively to active BN254 / PQ / `t/26329` / EIP-8288 discussions | Relevant technical benchmark or specific question |
| **Days 4–7** | **Hacker News (`Show HN`)** & **Lobste.rs** | Attract systems, cryptography, and security-engineering reviewers | `zerocurve.org/litepaper.html` or GitHub repo + `ethresear.ch` |
| **Week 2** | **Ethereum Magicians / PQ working groups** & **privacy forums** | Share measured L1 STARK P2P/EIP-7623 telemetry and invite `v0.2` input | Measured Sepolia data + `v0.2` (`F_{p^5}` / WHIR / `R2-03`/`R2-04`) notes |

**Why `ethresear.ch` MUST go first:** If an unknown account posts a crypto-privacy thread on X with no primary research artifact behind it, experienced researchers rightly ignore it or assume it is a token launch in disguise. Posting a rigorous, limitation-first write-up on `ethresear.ch` first—and then linking directly to that `ethresear.ch` thread from X, HN, and Lobste.rs—signals immediately that the authors expect cryptographic scrutiny rather than social hype.

---

### Phase 1 — `ethresear.ch` First (Day 0, Category: Privacy / Security)

#### Ready-to-Post `ethresear.ch` Technical Post

**Title:** `ZeroCurve v0.2: A Curve-Free Tornado Cash Fork Verified Directly on Ethereum L1 (KoalaBear Ext6 101.87b Proven BCIKS20, < 128 KiB P2P-Safe)`

**Body:**

Following the December 6, 2026 Ethereum Foundation BN254 advisory (and the December 3 warning on AI-assisted elliptic-curve cryptanalysis), immutable L1 privacy pools face a double failure mode:

1. **Verifier forgery:** Legacy pools using BN254 Groth16 burned admin keys by design and cannot swap verifiers in place. Wrapping a STARK inside an outer BN254 SNARK does not resolve this, because outer-curve soundness bounds total soundness.
2. **Retroactive commitment shrinkage (`ethresear.ch/t/26329`):** Classic Tornado Cash's 248-bit `secret`/`nullifier` inputs fall ~2.6 bits short of Baby Jubjub's ~250.6-bit subgroup order, allowing a discrete-log adversary to compute $C - N$ and prune ~6/7 of decoy deposits (~7x anonymity shrinkage). Swapping only the verifier is insufficient; commitments, Merkle trees, nullifiers, and proofs all have to leave elliptic curves.

We built **ZeroCurve (`v0.2`)** as an open-source (MIT) minimal fork of Tornado Cash Classic that removes 100% of elliptic curves, pairings, `0x06`/`0x07`/`0x08` precompiles, and trusted setups, verifying a hash-only 3-layer ZK-STARK directly on Ethereum L1 in pure Solidity + Yul (`21,802 B` runtime). There is no token, no VC, no governance, no admin keys, and no fee extraction.

**Scope warning:** `v0.2` has **zero independent external human audits** and is **Sepolia testnet only**. Do not deploy to mainnet or deposit real ETH. We are posting here for adversarial cryptographic and EVM review ahead of external human audits and `v1.0`.

#### 1. Architecture Summary (`v0.2` `Ext6` `5/7/33/20`)

- **Field & hash:** KoalaBear ($p = 2^{31} - 2^{24} + 1 = \texttt{0x7f000001}$), sextic cyclotomic extension $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$ (`192` bits packed in a single EVM `uint256` word, zero-mul reduction & Frobenius), and Plonky3-compatible width-16 `Poseidon2-KoalaBear16` ($R_F = 8, R_P = 20$).
- **Hardened in-circuit hashing (no truncated raw permutation):** Note commitments use a domain-separated 2-permutation sponge with fixed 240-bit capacity (`IV_COMMIT`); depth-20 Merkle nodes (`ROOT_HISTORY_SIZE = 100`) and `(chainId, poolAddress)`-bound nullifiers use Davies-Meyer feed-forward $(P(L \mathbin{\|} R) + L + R)[0..8]$ (248-bit digests: `~2^124` classical / `~2^83` quantum BHT). Secrets are rejection-sampled uniformly across canonical $[0, p)^8$, avoiding any additive group homomorphism or subgroup-order shortfall (1x / zero `t/26329` shrinkage).
- **27-column AIR ($N = 1024$) + 3-layer ZK blinding (Habock & Kindi `2024/1037`, `OPUS-11`):**
  1. 288 CSPRNG trace blinding rows + 716 randomized unused `path_bit` rows ($4q + 12 = 144 < 288$ at $q = 33$, exact $\mathbb{F}_p$ Gaussian-elimination surjectivity rank `144/144`).
  2. 5 overlapping quotient chunks (`stride = 896`, `overlap = 128`) blinded by 4 uniform degree-$<128$ polynomials over $\mathbb{F}_{p^6}$ ($2q + 1 = 67 < 128$, exact $\mathbb{F}_{p^6}$ rank `67/67`).
  3. Uniform degree-$<1024$ FRI/DEEP masking polynomial $M(X)$ committed inside `quotientRoot`, verified by an automated exact $\mathbb{F}_{p^6}$ joint full-rank Gaussian elimination proof (`197/197` + `Im(A_K) <= Im(A_M)`).
- **Outside the AIR (`R2-03`, `R2-04`, `OPUS-01`, `OPUS-07`, `OPUSV2-06`):** Pure Keccak-256 Fiat-Shamir transcript absorbing `DOMAIN_SEPARATOR`, **all 8 verifier config immutables**, and all 7 public inputs before any challenge; pole-free DEEP-ALI `(1 + lambdaDeg * X) * D(X)`; Johnson query+PoW `>= 100 bits` constructor floor (`q * logBlowup + 2 * pow >= 200`, excluding slack and commit phase); RFC-6962 Keccak-256 Merkle commitments (full 32-byte digests); and gas-bounded (`100k` gas) pull-payment `StarkPool` (`pendingWithdrawals` + `claimPendingWithdrawal()`).

#### 2. Live L1 P2P Measurement (`128 KiB` `txMaxSize` Cap) & `v0.2` $\mathbb{F}_{p^6}$ Profile

Our initial `v0.1` `4/8/40/20` deployment (`140,516 B` proof) passed Foundry, Anvil, and Sepolia `eth_call`, then hit the universal DevP2P mempool cap (`oversized data: transaction size 140890, limit 131072`). In **`v0.2`**, migrating challenges to $\mathbb{F}_{p^6}$ at **`5/7/33/20`** (`logBlowup = 5`, `7` FRI rounds, `finalPoly = 8`, `33` queries, `20`-bit PoW) clears **`100b` complete proven BCIKS20** while staying strictly below Ethereum's `131,072 B` DevP2P cap:

| Metric | Live Sepolia `v0.2` `Ext6` `5/7/33/20` |
| --- | --- |
| Proof / Calldata / Signed EIP-1559 RLP Tx | `124,124 B` / `124,356 B` / `~124,524 B` (`+6,548 B` under 128 KiB cap) |
| Soundness (Classical Proven BCIKS20 / QROM PQ / Conjectured) | **`101.87 b` classical proven BCIKS20** on $\mathbb{F}_{p^6}$ (`102.50 b` Johnson Q+PoW / `173.55 b` conj.) · **`~51 b` proven PQ in QROM** (Chiesa–Manohar–Spooner TCC 2019; `92.23 b` PoW-halving only) · zero elliptic curves (immune to Shor); 248-bit Poseidon2 digests `~2^124` classical / `~2^83` quantum BHT |
| `StarkVerifier` / `StarkPool` Runtime Size | `21,802 B` / `12,275 B` (under 24,576 B EIP-170) |
| Foundry `deposit()` / `withdraw()` Gas / Est. Prague L1 Tx | `2.17M` / `11.18M` Foundry exec (`9.02M` verifier) / `~13.19M` Prague L1 tx (`+3.59M` under EIP-7825) |
| Proving Latency (`prover-zk` native / `prover-wasm` browser) | `~396 ms` / browser WASM worker (`~190 KB` gzip); `< 2 ms` Node WASM relayer pre-check |

#### 3. Known Limitations & Published Internal/Dual-Model Audit Findings

We ran multiple internal adversarial rounds and independent dual-model audits (`docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md`) plus `42,500+` fuzz/invariant runs (`0` bugs in `DEEP_FUZZ_REPORT.md`) and published every finding verbatim. **`v0.2`** closes the `v0.1` cryptographic, contract, and relayer blockers (`OPUS-01` pull-payment, `OPUS-06`/`C-02` $\mathbb{F}_{p^6}$ `101.87b` complete proven BCIKS20, `OPUS-07`, `OPUS-11` joint Layer-3 ZK rank proof, `R2-03` pole-free DEEP-ALI, `R2-04` 8-const config binding, `R3-04`/`G4-01` `< 2 ms` relayer WASM pre-check, `R3-06` 100-root history).

Three hard gaps remain open and block mainnet:

1. **Independent external human audits & bug bounty:** Minimum two independent external human audits (ZK cryptography + Solidity/Yul + relayer/client) + funded bug bounty.
2. **Revert-protected private builders (`OPUS2-03`) & L1 gas reduction:** On Pectra/Prague EVM, early reverts (`NullifierAlreadySpent` / `UnknownMerkleRoot`) carrying a `124,124 B` proof still burn EIP-7623 calldata-floor gas (`~4.97M`), requiring code-enforced revert-protected private block-builder submission on Mainnet alongside `v0.2` pull-payment. `~13.19M` Prague L1 withdrawal gas also makes `0.01`/`0.1 ETH` pools unrelayable whenever base fee rises (`R2-08`); LeanIMT on deposit and WHIR (`ePrint 2024/1586`) to bring proofs `< 65–80 KiB` and withdrawal gas `< 4M` are next.
3. **Reproducible builds & decentralized relayers (`B-11`):** Pinned `rust-toolchain.toml`, deterministic Nix/Docker WASM/bytecode manifests, target-hardfork deploy-gas dry-runs (`B-06`), and multi-operator decentralized relayers.

#### 4. Live Sepolia Contracts (`v0.2` `Ext6` `5/7/33/20`, 6/6 Sourcify `exact_match`)

- `StarkVerifier`: `0x4fb874ad87106da26A9504bE0fF2408744357623` (block `12289788`)
- `StarkPool 0.01 ETH`: `0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587` (block `12289789`)
- `StarkPool 0.1 ETH`: `0x7373FA9630f67d56C45663dA8db31cC9c008A6cb` (block `12289792`)
- `StarkPool 1 ETH`: `0x1C11793231E6B2d25F51087c07dBbd1c62b57663` (block `12289793`)
- `StarkPool 10 ETH`: `0x73AdC5e46839A91EE8D28d64d3DE91D421e64475` (block `12289794`)
- `StarkPool 100 ETH`: `0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918` (block `12289795`)

Links:
- Code & `SPEC-ZK.md`: `https://github.com/zerocurveeth/zerocurve`
- Audit reports: `https://github.com/zerocurveeth/zerocurve/tree/main/docs/audits`
- Static Sepolia App (browser WASM): `https://app.zerocurve.org`
- Zero-Log Sepolia Relayer (`v0.2`): `https://relay-sepolia.zerocurve.org/status` (`0xC92dCFE401CCD2888EEA5a8aC643B334524fbc14`, `< 2 ms` WASM pre-check)
- Zero-JS Site & Docs (Tor Safest): `https://zerocurve.org` · `https://docs.zerocurve.org`
- X: `https://x.com/zer0curve`
- PGP Canary (`66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`): `https://zerocurve.org/canary.txt`

#### 5. Specific Open Questions for Reviewers

1. **AIR & verifier soundness:** Can anyone construct an under-constrained witness bypass in `Poseidon2Air.sol`, a non-canonical KoalaBear/`Ext6` limb acceptance, or a cross-layer mismatch between `prover-zk` and `StarkVerifier.sol`?
2. **Poseidon2-KoalaBear16 round margin:** Given EFPG Phase 2 (`ePrint 2025/954`, `2025/950`, `2026/150` reaching 10/28 rounds on KoalaBear), should an immutable L1 pool keep Plonky3's $R_F = 8, R_P = 20$ or bump $R_P \to 22\text{–}24$ (which fits inside our existing 32-row Poseidon2 block schedule at nearly zero AIR cost)?
3. **$\mathbb{F}_{p^6}$ + WHIR under the 128 KiB cap:** For `v1.0` / `v2.0`, what WHIR parameterization (`sol-whir-p3`) over $\mathbb{F}_{p^6}$ is the cleanest path to bring proofs `< 80 KiB` and withdrawal gas `< 4M` while remaining `< 24,576 B` EIP-170?
4. **EIP-8288 alignment:** Are there transcript or proof-layout conventions we should adopt so ZeroCurve proofs remain straightforward to fold once in-mempool STARK aggregation matures?

---

### Phase 2 — X (`@zer0curve` / `https://x.com/zer0curve`) Announcement (Day 0 +4–6h or Day 1, After `ethresear.ch` Is Live)

#### Thread Rules
- Publish **only after** the `ethresear.ch` post is live so Post 1 links directly to it.
- Keep it to **7 tight posts, every post strictly <= 280 X characters** (counting URLs as 23 chars via `t.co`) so it publishes cleanly from a free, non-KYC X account without attaching a payment method for X Premium.
- Zero emojis. Zero exclamation marks used for hype. Plain, readable technical prose.
- Pin the thread to the profile; make sure the profile bio states clearly: *"Curve-free open-source fork of Tornado Cash verified natively on Ethereum L1 via Solidity ZK-STARK. Pre-audit Sepolia testnet. No token, no VC, no admin keys. MIT."*

#### Ready-to-Post X / Twitter Thread (7 Posts, All <= 280 X-Chars)

**Post 1/7**
ZeroCurve v0.2 is live on Sepolia for open technical review.

An immutable, curve-free fork of Tornado Cash Classic verified directly on L1 by a pure Solidity ZK-STARK verifier.

No token, no VC, no admin keys, no governance. Testnet only.
`<INSERT_ETHRESEARCH_URL>`

**Post 2/7**
Built in response to the Dec 6 EF BN254 warning and ethresear.ch/t/26329 (~7x Baby Jubjub Pedersen shrinkage).

Wrapping a STARK in BN254 keeps outer-curve risk. ZeroCurve removes every curve: KoalaBear Ext6, Poseidon2-16 (sponge + Davies-Meyer), Keccak FRI in 21.8 KB Solidity.

**Post 3/7**
ZeroCurve v0.2 upgrades challenges to sextic F_{p^6} (5/7/33/20):
- 101.87-bit complete proven BCIKS20 soundness (173.55b conj)
- 124,124 B proof (~124.5 KiB RLP tx, +6.5 KiB under Ethereum's 128 KiB DevP2P cap)
- 100-root history + pull-payment StarkPool

**Post 4/7**
What is NOT ready for mainnet yet:
- Zero independent external human audits.
- Mainnet relayers need revert-protected private builders for EIP-7623 early-revert floors (~4.97M gas).
- ~13.19M Prague L1 withdraw gas needs WHIR + LeanIMT before mainnet small pools.

**Post 5/7**
Transparency over hype:
- All internal & dual-model audits (OPUS-01/06/07/11, R2-03/04, R3-04/06 closed in v0.2) published verbatim.
- Automated Layer-3 joint ZK rank proof (197/197) + 42,500+ fuzz/invariant runs (0 bugs).
- Local < 2 ms WASM proof pre-check in relayer.

**Post 6/7**
Live on Sepolia (v0.2 Ext6 5/7/33/20, 6/6 Sourcify exact_match):
- 5 immutable pools: 0.01 / 0.1 / 1 / 10 / 100 ETH
- Static browser WASM app (~190 KB gzip): https://app.zerocurve.org
- Zero-log relayer: https://relay-sepolia.zerocurve.org/status
- Zero-JS site: https://zerocurve.org

**Post 7/7**
We invite cryptographers, STARK researchers, and EVM auditors to try to break StarkVerifier.sol (0x4fb8...7623), Poseidon2Air.sol, prover-zk, or the relayer.

Repo & audits (MIT): https://github.com/zerocurveeth/zerocurve
Matrix: #zerocurve:matrix.org
Canary: https://zerocurve.org/canary.txt

#### Respectful Engagement Playbook on X (Days 1–7)

- **When to reply:** Only when an existing researcher or builder is actively discussing one of the exact technical problems ZeroCurve measured—e.g., BN254 migration urgency, `ethresear.ch/t/26329`, DevP2P `128 KiB` limits for L1 STARK proofs, EIP-7623 calldata floors, Poseidon2 KoalaBear round margins, or WHIR/FRI EVM gas costs.
- **How to reply:** Contribute a standalone, useful technical data point first (e.g., *"We hit the exact same 131,072 B DevP2P cap on Sepolia with a 140.5 KB FRI proof; moving from logBlowup 4/40q to 5/34q dropped it to 120,756 B and cut verifier gas by 1.05M, though it lowered strict BCIKS20 on F_{p^4} to 69.5 b."*). Add a link to the `ethresear.ch` post *only* if it directly backs the measurement.
- **Hard redlines:**
  - Never reply-spam every tweet mentioning "BN254", "Tornado", or "privacy". Cap thoughtful, substantive replies at 2–3/day max where genuinely relevant.
  - Never cold-DM EF researchers, auditors, or founders asking for retweets or shoutouts.
  - Never quote-tweet another privacy team's announcement to contrast ZeroCurve favorably against them.

---

### Phase 3 — Privacy-Native & Technical Communities (Days 1–14)

#### 3.1 GitHub Discussions — Pinned "Break the Sepolia Pools" Thread (Day 0)

Open and pin a discussion in `github.com/zerocurveeth/zerocurve/discussions` titled:
`Open Technical Review: Break the Sepolia v0.2 Ext6 5/7/33/20 Verifier, AIR, Prover, or Relayer`

Include:
1. **Exact targets in scope:**
   - **Soundness / Forgery:** Forge any proof accepted by `StarkVerifier` (`0x4fb874ad87106da26A9504bE0fF2408744357623`) without a valid depth-20 preimage, or find an under-constrained row/selector bypass in `Poseidon2Air.sol`.
   - **Zero-Knowledge / Unlinkability:** Distinguish two `124,124 B` proofs across different leaves or recover witness bits from trace/quotient/FRI openings or `prover-wasm` CSPRNG paths.
   - **EVM / Yul / Pool / Relayer / Client Privacy:** Non-canonical KoalaBear/`Ext6` limb acceptance, calldata OOB / memory corruption, `StarkPool` pull-payment accounting break, relayer ETH drain/DoS, or browser IP/RPC metadata leak.
2. **Already known & out of novelty scope (disclosed transparently):** `OPUS2-03` (Mainnet EIP-7623 early-revert calldata floor requiring revert-protected private builders), `R2-08` (small-pool L1 relay economics at elevated gwei), and `B-11` (reproducible build manifests / out-of-band canary anchoring). (Concrete `v1.0` design improvements are very welcome.)
3. **Reporting path:** Public GitHub Issues/Discussions for non-sensitive bugs and spec critique; PGP-encrypted email to `security@zerocurve.org` (`66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`) for severe exploitable vulnerabilities.

#### 3.2 Matrix (`#zerocurve:matrix.org`) (Day 0)

- **Room topic:** `ZeroCurve (v0.2 Ext6) | Curve-free L1 ZK-STARK fork of Tornado Cash | SEPOLIA TESTNET ONLY — NO TOKEN, NO ADMIN KEYS | Repo: github.com/zerocurveeth/zerocurve | Canary PGP: 66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`
- **Operational habit:** Keep Matrix focused on live developer troubleshooting, Sepolia faucet/relayer coordination, and quick Q&A. Whenever a deep cryptographic critique or design decision arises in Matrix, summarize it and move it to GitHub Discussions or `ethresear.ch` so technical context stays permanently linkable and auditable.

#### 3.3 Hacker News (`Show HN`) & Lobste.rs (Days 4–7, After Initial `ethresear.ch` Feedback)

Wait 3–5 days after `ethresear.ch` so any early feedback or clarifications from Ethereum researchers are already incorporated.

- **Recommended `Show HN` Title (ultra-sober, zero hype):**
  - `Show HN: ZeroCurve – Curve-free Tornado Cash fork with a pure Solidity ZK-STARK verifier`
  - *(Link directly to `https://github.com/zerocurveeth/zerocurve` or `https://zerocurve.org/litepaper.html`—never a marketing landing page.)*
- **Ready-to-Post `Show HN` First Comment (Author Context):**
  > Following the Dec 6 Ethereum Foundation advisory on BN254 and recent research showing ~7x retroactive anonymity shrinkage on Tornado Cash's Baby Jubjub Pedersen commitments (ethresear.ch/t/26329), we built a minimal open-source (MIT) fork that removes all elliptic curves and trusted setups and verifies a hash-only ZK-STARK natively in 21.8 KB of Solidity + Yul.
  >
  > ZeroCurve v0.2 uses KoalaBear (p = 2^31 - 2^24 + 1) + sextic F_{p^6} (101.87-bit complete proven BCIKS20 soundness), Plonky3-compatible width-16 Poseidon2 (Davies-Meyer + 2-perm sponge), Keccak-256 Fiat-Shamir/Merkle, 3-layer ZK blinding (with an automated Layer-3 joint rank proof), 100-root history, pull-payment StarkPool, and a ~190 KB gzipped browser WASM prover (plus Rust CLI and stateless zero-log HTTP/.onion relayer with local < 2 ms WASM pre-check).
  >
  > Two honest engineering caveats up front:
  > 1. This is pre-external-audit Sepolia testnet only — do not use on mainnet. Two independent external human audits, revert-protected private block-builder submission on Mainnet (for EIP-7623 early-revert calldata floors), and reproducible build manifests remain mandatory pre-mainnet gates.
  > 2. Native L1 STARK verification is expensive today (~11.18M Foundry exec / ~13.19M Prague L1 tx gas for a 124,124 B proof, +6.5 KiB under Ethereum's 128 KiB DevP2P txMaxSize cap). That is a real trade-off; LeanIMT and WHIR compression are the next engineering steps.
  >
  > There is no token, no VC, and no admin keys. Happy to answer questions on the AIR constraints, the 128 KiB P2P mempool cap, or the internal and dual-model audit findings (all published in `docs/audits/`).
- **Lobste.rs Guidance:**
  - Tag strictly under `crypto` / `security` (avoid generic web/blockchain framing).
  - Submit the technical write-up (`ethresear.ch` post or `SPEC-ZK.md` / Litepaper) rather than the dApp UI. Lobste.rs readers strongly respect concrete implementation post-mortems (the 128 KiB DevP2P cap, `solc --via-ir` `extract_returndata()` memory-bomb fix `S-04`, exact $\mathbb{F}_p$ Gaussian-elimination ZK surjectivity testing).

#### 3.4 Ethereum Magicians, PQ Working Groups & Privacy Communities (Week 2)

- **Ethereum Magicians / PQ & EIP-7623 / EIP-8288 Threads:** Do not post standalone promos. Contribute real measured Sepolia L1 STARK telemetry where relevant:
  - Concrete EIP-7623 / EIP-7825 interaction data (`120,756 B` proof hitting `7,758,744` floor gas on reverted withdrawals, leaving narrow execution headroom; `StarkVerifier` initcode/deploy gas under state-creation repricing — `B-06`).
  - Real-world L1 DevP2P `131,072 B` ceiling impact on non-wrapped hash-based STARK transactions.
- **Privacy Guides / Cypherpunk & Cryptography Mailing Lists:** Only post where peer technical review is explicitly welcomed. Emphasize zero-JS Tor-Safest static builds, zero-PII `.onion`-compatible relayers, bulk local log sync (eliminating single-nullifier RPC leaks), and verifiable PGP warrant canaries—and always label clearly as **pre-audit testnet research software** (Privacy Guides and similar venues strictly exclude unaudited alpha tools from user recommendations, so never ask to be "listed" before `v1.0` external audits).

---

## 4. How to Handle Criticism & Skepticism

**General rule:** Never get defensive, never dismiss a valid critique as "FUD", and never move goalposts. If a critic spots a real flaw we missed, thank them publicly, open an issue immediately, and credit them.

### Q1: "Isn't ~11–13M gas too expensive for Ethereum L1?"

**Honest technical answer:**
Yes—for small denominations (`0.01` and `0.1 ETH`) at elevated L1 base fees, `11.18M` Foundry exec / `~13.19M` Prague L1 withdrawal gas (and `2.17M` Foundry deposit gas) is uneconomical to relay on L1 today. We explicitly documented this as finding `R2-08` in `docs/audits/REDTEAM_ROUND2.md` and expose a live `relayable` boolean per pool in the relayer `/status` endpoint.

That number is the **honest un-wrapped L1 baseline** for verifying a full `101.87b`-proven 3-layer ZK FRI STARK over $\mathbb{F}_{p^6}$ directly in EVM bytecode with zero BN254 precompiles. At moderate L1 base fees (`1–5 gwei`), `13M` gas is `0.013–0.065 ETH`, which is already viable for larger pools (`10` / `100 ETH`) as a curve-free fallback—and there is a concrete three-stage path to cut it substantially:
1. **Deposit gas (`v1.0`):** Replace fixed depth-20 empty-subtree hashing with a Davies-Meyer Poseidon2 **LeanIMT**, cutting early/mid deposit gas by ~40–65% while keeping the fixed depth-20 withdrawal circuit unchanged for anonymity parity.
2. **Withdrawal gas (`v1.0` / `v1.5`):** Migrate the polynomial commitment from radix-2 FRI to **WHIR** (`ePrint 2024/1586`), targeting `< 65–80 KiB` proofs and `< 4M` L1 withdrawal gas.
3. **Longer-term & L2s:** **EIP-8288** in-mempool recursive STARK aggregation folds raw hash-based STARKs off-chain, and deploying the same audited contracts on Ethereum L2s drops execution cost to pennies while keeping `chainId`-isolated nullifiers.

### Q2: "Why build a custom STARK verifier instead of using Plonky3, RISC0, Halo2, or Noir?"

**Honest technical answer:**
Each existing stack hits a specific constraint for an immutable, curve-free L1 verifier:
- **Halo2 / Noir (UltraHonk over BN254):** Depend on BN254 or Pasta elliptic curves, which reintroduces the exact classical/quantum curve exposure we are removing.
- **RISC0 / SP1:** General-purpose zkVMs wrap their inner STARK inside a **BN254 Groth16 SNARK** to verify on Ethereum L1—so breaking BN254 breaks withdrawal soundness. Verifying a general zkVM's raw recursion STARK directly in Solidity neither fits EIP-170 (`24,576 B`) nor stays under the `128 KiB` DevP2P `txMaxSize` cap.
- **Plonky3:** We *did* adopt Plonky3's core primitives—exact KoalaBear prime, exact Plonky3 `default_koalabear_poseidon2_16()` constants, and `SerializingChallenger32`-compatible Keccak-256 transcript. Writing a minimal, single-purpose 27-column AIR ($N = 1024$) rather than a general zkVM is what keeps the entire Solidity + Yul verifier at `21,802 B`, proof size at `124,124 B` (`< 128 KiB`), browser WASM at `~190 KB` gzip, and total auditing surface small enough for line-by-line review.

The legitimate counter-argument is that custom verifier + AIR code carries higher bug risk than a mature verifier. We agree completely—which is why `v0.2` is testnet-only, every audit finding is public, and two independent external human audits + formal verification are mandatory before mainnet.

### Q3: "How did `v0.2` close the `v0.1` `R2-03` DEEP-ALI `1/X` pole and $\mathbb{F}_{p^4}$ BCIKS20 proximity gap?"

**Honest technical answer:**
Both were real, publicly documented `v0.1` gaps and both are **closed and live on Sepolia in `v0.2`**:
- **`R2-03` (`X * D(X)` -> pole-free `(1 + lambdaDeg * X) * D(X)`):** In `v0.2`, `StarkVerifier.sol` and `prover-zk` replace `X * D(X)` with randomized pole-free degree adjustment `(1 + lambdaDeg * X) * D(X)` (`lambdaDeg != 0` sampled from the transcript after `gamma`), eliminating the `1/X` pole completely, alongside `R2-04` (absorbing all 8 verifier config immutables into the transcript and enforcing strict `>= 100b` Johnson constructor bounds).
- **$\mathbb{F}_{p^4}$ -> $\mathbb{F}_{p^6}$ (`101.87b` complete proven BCIKS20):** `v0.2` upgrades all extension challenges to sextic cyclotomic $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$ (`5/7/33/20`, `192` bits packed into one EVM `uint256`), lifting complete proven BCIKS20 total soundness from `69.5 b` to **`101.87 b`** (`173.55 b` conj.; `124,124 B` proof `< 128 KiB` DevP2P cap). Remaining pre-mainnet blockers are independent external human audits, revert-protected private block-builder submission (`OPUS2-03`), reproducible builds (`B-11`), and L1 gas optimization.

### Q4: "Why fork Tornado Cash instead of building on Privacy Pools, Railgun, or Aztec?"

**Honest technical answer:**
Privacy Pools (0xbow), Railgun, and Aztec solve harder, richer problems (voluntary compliance ASPs, shielded DeFi, programmable private L2 smart contracts), and we respect that work. However, in December 2026, Privacy Pools and Railgun are still on BN254 Groth16, and Aztec relies on BN254 (+ its Oxide TEE safety net) with a multi-year PQ roadmap.

As `ethresear.ch/t/25291` explains, a general variable-amount shielded pool requires migrating five distinct cryptographic primitives off elliptic curves (note encryption, re-randomizable spend signatures, homomorphic value commitments, note commitments, and ZK proofs). Tornado Cash Classic's fixed-denomination kernel eliminates homomorphic value commitments and spend signatures completely—requiring only a hash commitment, hash nullifier, and hash STARK. That made it the fastest credible path to a working, curve-free Ethereum L1 pool *today*. On our roadmap (`docs/ROADMAP.md`), opt-in **curve-free Privacy Pools Association Sets** (dual-root Poseidon2 AIR) and variable-amount UTXO pools are planned as **separate, immutable `v2.0` companion deployments** without ever adding governance or blacklists to the minimal `v1.0` core.

### Q5: "How do we know the web frontend or relayer isn't logging IPs or stealing notes?"

**Honest technical answer:**
**Do not trust our hosted endpoints.** Treat every hosted web server and hosted relayer as potentially observable or compellable:
1. **Frontend:** `zerocurve.org` and `docs.zerocurve.org` serve zero JavaScript and zero external assets (verifiable in DevTools or Tor Browser Safest Mode). `app.zerocurve.org` is a static, zero-CDN, IPFS-safe bundle whose WASM prover runs strictly locally in a Web Worker—you can inspect the source, build it locally, load it from an **origin-isolated** IPFS subdomain gateway (`<cid>.ipfs.dweb.link`) or ENS (`alpha.zerocurve.eth.limo`)—never a shared-origin path-style `/ipfs/<cid>` gateway (`OPUS-04`)—or bypass the browser entirely with the standalone air-gapped Rust CLI (`prover-zk`).
2. **RPC metadata:** The frontend syncs `Deposit` and `Withdrawal` logs uniformly in bulk across all pools (never calling single-nullifier `nullifierHashes(h)` RPCs), removes direct public-RPC `eth_getTransactionReceipt(txHash)` lookups (`R2-02`), and polls ONLY the relayer's own `GET /job/:txHash` endpoint with zero post-relay RPC bursts (`OPUS-03`). Still, point the app at your own node or a Tor-routed RPC if you care about IP privacy.
3. **Relayer (`relay-sepolia.zerocurve.org`):** The open-source `relayer/` code enforces an explicit zero-PII allowlisted logger, no database, and `Referrer-Policy: no-referrer`, but no remote server can cryptographically prove it isn't logging at the network edge. For real operational privacy, submit proofs over Tor/`.onion`, self-host `relayer/`, or wait for an independent multi-operator relayer set.

### Q6: "Is there a token? Who is behind this?"

**Honest technical answer:**
**No token, no presale, no airdrop, no VC, no foundation, no DAO, no protocol fee, and no admin keys.** Anyone claiming a "ZeroCurve token" is running a scam.

The project is built by pseudonymous open-source Ethereum and ZK contributors as an urgent engineering response to the December 6, 2026 BN254 warning. Do not trust our pseudonym—verify the MIT source code, the Sourcify `exact_match` bytecode, the 42,500+ fuzz/invariant tests, the published audit reports, and (before mainnet) independent external human audits. Immutability with zero governance keys is specifically designed so neither the authors nor a May-2023-style governance attacker can ever alter pool rules or touch deposited ETH.

---

## 5. Post-Launch Ops & Security Discipline

### 5.1 Vulnerability Disclosure & PGP Triage (`security@zerocurve.org`)

- **Encrypted intake:** All sensitive vulnerability reports go to `security@zerocurve.org` encrypted with PGP key `6648 5DA3 363C D04C D8EC 4AB9 D44C 1E24 8EDC 5BCE` (`https://zerocurve.org/pgp.txt`).
- **Triage SLA:**
  - **Within 24 hours:** Encrypted acknowledgement confirming receipt and reproduction status.
  - **Within 72 hours:** Written severity assessment (Critical / High / Medium / Low) and concrete remediation plan or public testnet advisory.
- **No NDAs, no suppression, full credit:** Never demand silence on an alpha testnet bug. Once reproduced and mitigated (or immediately if users are actively exposed), publish the full technical root cause, reproduction test, and fix in `docs/audits/` with researcher credit (or pseudonym/anonymous per reporter preference).
- **Pre-mainnet bounty transition:** Before Phase 5 (`v1.0` Mainnet), graduate from open testnet review to a funded Immunefi bug bounty program alongside two independent external audits.

### 5.2 Monthly PGP Warrant Canary Cadence

- **Schedule:** Renew `site/canary.txt` (`https://zerocurve.org/canary.txt`) on the **1st of every calendar month (UTC)** and on every tagged release.
- **Freshness anchor:** Every update must embed a **fresh Ethereum Mainnet block number, block hash, and UTC timestamp** observed on the day of signing.
- **Signing hygiene:** Sign with the dedicated Ed25519 key (`66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`) in an isolated signing environment; keep the revocation certificate strictly offline.
- **Verification after publish:** Immediately verify the live served file over Tor (`torsocks curl -s https://zerocurve.org/canary.txt | gpg --verify`) and archive a copy in the git repository (so users do not rely solely on a single web origin — addressing Blue-Team finding `B-11`).
- **Failure rule:** If a renewal is ever missed, fails `gpg --verify`, or lacks a fresh Mainnet block hash, users must treat hosted infrastructure as compromised and verify only from reproducible source builds.

### 5.3 Operational Separation & Post-Bootstrap Hardening

- **Permanent teardown of temporary access:** Ensure any temporary VPS browser/noVNC/`.onion` remote-GUI setup used during initial testing is completely deleted before any public announcement—never leave interactive desktop/VNC services running on a public-facing host.
- **Strict compartment separation:**
  1. **Signing & Git Identity:** Dedicated pseudonymous maintainer identity and isolated PGP key; never cross-linked with personal accounts, personal domains, or personal wallets.
  2. **Sepolia Relayer Host (`relay-sepolia.zerocurve.org`):** Minimal stateless Node 22 service, isolated burner Sepolia EOA holding only small testnet ETH top-ups, zero visitor IP logs, automatic health monitoring on `/status` (alerting on balance drop or nonce stall without logging user requests).
  3. **Static Publishing (`zerocurve.org`, `docs.zerocurve.org`, `app.zerocurve.org`):** Pure static files served with `access_log off`, strict CSP, and redundant IPFS pinning + ENS/DNSLink so no single VPS outage takes down documentation or the client.
- **Week 1–2 Review Synthesis:** Collect every valid critique from `ethresear.ch`, GitHub Discussions, Matrix, HN, and Lobste.rs into a public **`v0.2` Hardening Spec** (`R2-03`, `R2-04`, $\mathbb{F}_{p^5}$/$\mathbb{F}_{p^6}$ strict BCIKS20 upgrade, Poseidon2 $R_P$ decision, LeanIMT/WHIR path) before scheduling external human audits.

---

## 6. OpSec Redlines & Pre-Publish Sanitization Check

Every public artifact (repository files, `ethresear.ch` post, X thread, HN/Lobste.rs comments, Matrix messages, and static site builds) must strictly pass these redlines:

- **Zero local host paths** (no `/home/...`, `/var/lib/...`, `/root/...`, or local username leaks).
- **Zero server / VPS IP addresses** or private hostnames.
- **Zero internal tooling, session, task, or workspace IDs.**
- **Zero RPC API keys, private keys, mnemonics, or personal contact metadata.**
- **Zero temporary `.onion` admin/noVNC URLs or credentials.**

Run a quick read-only sanitization scan on docs and drafts before publishing:

```bash
# Verify no accidental IPv4 literals, home/var paths, or API key tokens appear in launch docs
grep -En "([0-9]{1,3}\.){3}[0-9]{1,3}|/home/|/var/lib/|/root/|novnc|alchemy\.com/v2/[A-Za-z0-9]|infura\.io/v3/[A-Za-z0-9]" \
  docs/LAUNCH_PLAN.md docs/LAUNCH_ANNOUNCEMENT.md
```

*(Note: `127.0.0.1` loopback examples in code docs are fine; any public IP or host path must be removed before publishing.)*
