# ZeroCurve Litepaper: Emergency Curve-Free Privacy for Ethereum

**A Minimal, Immutable Tornado Cash Fork Built Without Elliptic Curves**  
**Version:** `v0.2` (`Ext6` `5/7/33/20`, `101.87b` Strict Proven BCIKS20 — Pre-External-Audit Testnet Only)  
**Date:** December 7, 2026  
**Whitepaper:** [ZEROCURVE_PAPER.md](./ZEROCURVE_PAPER.md) · **Source:** [github.com/zerocurve-eth/zerocurve-eth](https://github.com/zerocurve-eth/zerocurve-eth)

---

## 1. What Happened: The AI Threat & the December 6, 2026 BN254 Warning

For years, Ethereum's on-chain privacy pools—most famously Tornado Cash Classic—relied on a single elliptic curve called **BN254** (`alt_bn128`) to verify zero-knowledge proofs cheaply on Layer 1.

In early December 2026, that assumption broke down. Following Justin Drake's December 3 warning that accelerating AI-assisted classical cryptanalysis had pushed elliptic curves into "cryptographic war mode," the **Ethereum Foundation issued a formal security warning on December 6, 2026**, advising protocols securing real value to abandon BN254.

In a fixed-denomination privacy pool, a broken curve is catastrophic: an attacker does not need anyone's private note—they can **forge a withdrawal proof out of thin air and drain 100% of the ETH in one block**. Because Tornado Cash Classic burned all admin and upgrade keys by design, legacy BN254 pools **cannot be patched in place**. Wrapping a STARK inside a BN254 SNARK does not solve the problem either: breaking the outer curve still forges withdrawals without ever breaking the inner STARK.

Even beyond proof-forgery theft, Ethereum Research ([`ethresear.ch/t/26329`](https://ethresear.ch/t/26329), *"A quantum adversary shrinks Tornado Cash anonymity set by 7x"*) shows that classic Tornado Cash's Baby Jubjub Pedersen commitments also suffer **~7× retroactive anonymity shrinkage** under discrete-log adversaries: because 248-bit `secret` and `nullifier` values fall ~2.5 bits short of Baby Jubjub's ~250.6-bit subgroup order, an attacker can compute linear group subtractions ($C - N$) and use discrete-log range filtering to discard most candidate deposits. Together with the December 6, 2026 BN254 advisory, this proves **replacing only the SNARK verifier is not enough**—commitments, Merkle trees, nullifiers, and proofs must all be curve-free.

---

## 2. What ZeroCurve Is

**ZeroCurve is an urgent, open-source fork of Tornado Cash Classic built as an emergency response to the December 6, 2026 BN254 threat.**

We kept everything that made Tornado Cash Classic clean, minimal, and censorship-resistant:
- Fixed ETH denominations (`0.01`, `0.1`, `1`, `10`, `100` ETH),
- The exact same simple workflow: **deposit ETH → save a private `.txt` note → withdraw to a fresh address**,
- A depth-20 Merkle tree with an expanded **100-root history buffer**, nullifier double-spend protection, non-reverting gas-bounded pull-payment fallback (`claimPendingWithdrawal()`), and optional relayer fees,
- **Zero admin keys, zero owner, zero governance token, zero pause switch, zero upgrade proxy, and zero VC backing.**

Then we **ripped out 100% of Tornado Cash's vulnerable elliptic-curve stack** (BN254 Groth16, Pedersen/BabyJubjub commitments, and the trusted setup ceremony) and replaced it with a **curve-free, hash-only 3-layer zero-knowledge STARK** built from KoalaBear sextic extension arithmetic ($\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$), hardened Poseidon2 hashing, and Keccak-256 FRI commitments—**verified directly on Ethereum Layer 1 in pure Solidity** (`21,802 B` verifier bytecode, achieving **`101.87 bits` classical proven BCIKS20 soundness** and **`173.55 bits` conjectured capacity soundness**).

Because ZeroCurve uses zero elliptic curves and zero trusted setup ceremonies, it is immune to Shor's algorithm and classical elliptic-curve breaks. Under conservative QROM analysis of non-interactive Fiat-Shamir / BCS STARKs (Chiesa–Manohar–Spooner, TCC 2019), generic Grover search over prover transcript/query choices incurs a quadratic loss, yielding **`~51 bits` proven post-quantum soundness** (roughly half the classical proven bound; `92.23 bits` reflects only halving the 20-bit PoW without QROM query-search loss), alongside `~2^124` classical / `~2^83` quantum (BHT) collision resistance for 248-bit Poseidon2 digests (`128b` classical / `~85b` BHT for 32-byte Keccak-256).

---

## 3. Same Privacy as Original Tornado Cash (Verified)

Replacing BN254 with a raw Layer 1 STARK does not sacrifice privacy:

- **Fixed Denominations & Identical On-Chain Logs:** Deposits emit only commitment, leaf index, and timestamp; withdrawals emit only recipient, nullifier hash, relayer, and fee—matching Tornado Cash Classic 1:1.
- **100% Immune to 7× Commitment Anonymity Shrinkage ([`ethresear.ch/t/26329`](https://ethresear.ch/t/26329)):** Unlike Tornado Cash's additively homomorphic Baby Jubjub Pedersen commitments, ZeroCurve computes commitments with a non-linear 2-permutation Poseidon2-16 sponge (`IV_COMMIT`), derives nullifiers via an independent domain-separated Davies-Meyer compression (no additive $C - N$ group subtraction), and samples secrets uniformly across the exact full canonical KoalaBear field $[0, p)^8$ (`~2^124` classical / `~2^83` quantum BHT 248-bit digest bounds)—achieving **1× shrinkage (zero degradation)** with zero elliptic curves anywhere.
- **Constant Proof Size & Witness-Independent Gas:** Every ZeroCurve `v0.2` (`5/7/33/20`) withdrawal proof is **exactly `124,124 bytes`** (`~124,524 B` signed EIP-1559 RLP transaction, `+6,548 B` strictly below Ethereum's `131,072 B` / `128 KiB` DevP2P cap). Neither proof size nor verification gas (`11.18M` Foundry exec / `~13.19M` Prague L1 tx gas, strictly below EIP-7825's `16.77M` cap) reveals which deposit is yours, and three blinding layers (verified via automated Layer-3 joint full-rank Gaussian elimination) hide all trace, quotient, and FRI openings.
- **Zero-Backend Browser Proving:** Notes and STARK proofs run entirely inside your browser via a `~184 KiB` gzipped WebAssembly worker from a static IPFS bundle—no server ever sees your secret.
- **Relayer & RPC Privacy Built In:** A stateless, zero-IP-logging HTTP and Tor `.onion` reference relayer runs a local `< 2 ms` Node WASM `verify_proof_bytes` pre-check before `eth_call` and lets you withdraw to a fresh zero-ETH address, while the app syncs spent nullifiers in bulk from public event logs with zero per-nullifier or post-relay receipt RPC leaks.

*(Operational note: Cryptography cannot defeat bad habits. Always wait for other deposits before withdrawing, withdraw to a fresh never-used address, and connect over Tor or your own RPC node.)*

---

## 4. Hardened v0.2 Architecture & Honest Pre-Audit Warning

ZeroCurve is verified end-to-end across both live Ethereum Sepolia (`v0.1.2-alpha` baseline) and the hardened `v0.2` (`Ext6` `5/7/33/20`) codebase:

- **v0.2 Hardening Closed:** Sextic $\mathbb{F}_{p^6}$ verifier reaching **`101.87 bits` classical proven BCIKS20 soundness** (`~51 bits` proven PQ in QROM; `173.55b` conj.), non-reverting gas-bounded (`100k` gas) pull-payment fallback (`pendingWithdrawals` + `claimPendingWithdrawal()`), `ROOT_HISTORY_SIZE = 100`, randomized pole-free DEEP-ALI `(1 + lambdaDeg * X) * D(X)`, all 8 verifier config constants absorbed into Fiat-Shamir + Johnson query+PoW `>= 100 bits` constructor floor (`q * logBlowup + 2 * pow >= 200`, excluding slack and commit phase), dead `WhirVerifier.sol` removed, relayer local `< 2 ms` Node WASM pre-check, and automated Layer-3 joint ZK full-rank proof.
- **Live Ethereum Sepolia Baseline (`fromBlock = 12285790`, v0.1 `5/7/34/20` pending v0.2 redeploy):** **6 / 6 contracts verified `exact_match` on Sourcify** (`StarkVerifier` + immutable `0.01 / 0.1 / 1 / 10 / 100 ETH` pools), live zero-log relayer payouts to fresh zero-ETH EOAs, 39-leaf on-chain ring-buffer rollover verification, and **6 / 6 live attack classes blocked on-chain** (`7` reverted transactions).
- **Extensive Internal & Dual-Model Review:** All internal red-team findings disclosed and closed, dual-model independent re-audits confirming `0` Critical/High findings, and **42,500+ automated fuzz and stateful invariant runs with 0 bugs found**.

> **PRE-EXTERNAL-AUDIT WARNING — TESTNET ONLY:** Although ZeroCurve `v0.2` achieves **`101.87-bit` complete proven BCIKS20 soundness** on $\mathbb{F}_{p^6}$ and closes every internal and dual-model contract/verifier/relayer finding, it still has **zero independent external human audits**. It is authorized for **local Anvil and Ethereum Sepolia testing only**. Do **not** deploy to Ethereum Mainnet or deposit real ETH until independent external human cryptographer and Solidity audits, Mainnet revert-protected private builder enforcement, reproducible builds, and a public bug bounty are complete.

---

## 5. How to Test, Verify & Try to Break It

Everything is MIT-licensed, reproducible, and open for adversarial review. Try the Sepolia testnet app, inspect the verifier, or attempt to forge a proof:

- **Sepolia Alpha App (Static IPFS):** [https://app.zerocurve.org](https://app.zerocurve.org)
- **Project Website (Zero JS, Tor Safest):** [https://zerocurve.org](https://zerocurve.org)
- **Documentation Portal (Zero JS, Tor Safest):** [https://docs.zerocurve.org](https://docs.zerocurve.org)
- **Community, Matrix Chat & Governance:** [https://zerocurve.org/community.html](https://zerocurve.org/community.html) · Matrix [`#zerocurve:matrix.org`](https://matrix.to/#/#zerocurve:matrix.org) · [GitHub Discussions](https://github.com/zerocurve-eth/zerocurve-eth/discussions)
- **Whitepaper (Math, Proofs & Benchmarks):** [ZEROCURVE_PAPER.md](./ZEROCURVE_PAPER.md)
- **PGP-Signed Warrant Canary:** [https://zerocurve.org/canary.txt](https://zerocurve.org/canary.txt) (`66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`)
- **Source Code & Audit Reports:** [https://github.com/zerocurve-eth/zerocurve-eth](https://github.com/zerocurve-eth/zerocurve-eth)
