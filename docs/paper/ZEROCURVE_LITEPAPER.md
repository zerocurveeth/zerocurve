# ZeroCurve Litepaper: Emergency Curve-Free Privacy for Ethereum

**A Minimal, Immutable Tornado Cash Fork Built Without Elliptic Curves**  
**Version:** `v0.1.1-alpha` (Live on Ethereum Sepolia — Pre-Audit Testnet Only)  
**Date:** December 7, 2026  
**Full Technical Whitepaper:** [ZEROCURVE_PAPER.md](./ZEROCURVE_PAPER.md) · **Source:** [github.com/zerocurve-eth/zerocurve-eth](https://github.com/zerocurve-eth/zerocurve-eth)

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
- Fixed ETH denominations (`0.01`, `0.1`, `1`, `10` ETH),
- The exact same simple workflow: **deposit ETH → save a private `.txt` note → withdraw to a fresh address**,
- A depth-20 Merkle tree with a 30-root history buffer, nullifier double-spend protection, and optional relayer fees,
- **Zero admin keys, zero owner, zero governance token, zero pause switch, zero upgrade proxy, and zero VC backing.**

Then we **ripped out 100% of Tornado Cash's vulnerable elliptic-curve stack** (BN254 Groth16, Pedersen/BabyJubjub commitments, and the trusted setup ceremony) and replaced it with a **curve-free, hash-only 3-layer zero-knowledge STARK** built from KoalaBear field arithmetic, hardened Poseidon2 hashing, and Keccak-256 FRI commitments—**verified directly on Ethereum Layer 1 in pure Solidity** (`18,670 B` contract bytecode).

Because ZeroCurve uses zero elliptic curves and zero trusted setup ceremonies, it is designed to remain sound against **both classical AI-assisted elliptic-curve attacks and future quantum computers**.

---

## 3. Same Privacy as Original Tornado Cash (Verified)

Replacing BN254 with a raw Layer 1 STARK does not sacrifice privacy:

- **Fixed Denominations & Identical On-Chain Logs:** Deposits emit only commitment, leaf index, and timestamp; withdrawals emit only recipient, nullifier hash, relayer, and fee—matching Tornado Cash Classic 1:1.
- **100% Immune to 7× Commitment Anonymity Shrinkage ([`ethresear.ch/t/26329`](https://ethresear.ch/t/26329)):** Unlike Tornado Cash's additively homomorphic Baby Jubjub Pedersen commitments, ZeroCurve computes commitments with a non-linear 2-permutation Poseidon2-16 sponge (`IV_COMMIT`), derives nullifiers via an independent domain-separated Davies-Meyer compression (no additive $C - N$ group subtraction), and samples secrets uniformly across the exact full canonical KoalaBear field $[0, p)^8$—achieving **1× shrinkage (zero degradation)** with zero elliptic curves anywhere.
- **Constant Proof Size & Witness-Independent Gas:** Every withdrawal proof is **exactly `120,756 bytes`** (`~121.1 KiB` Ethereum transaction, safely below Ethereum's `128 KiB` P2P cap). Neither proof size nor verification gas (`7.89M–8.08M` live Sepolia gas) reveals which deposit is yours, and three blinding layers hide all trace, quotient, and FRI openings.
- **Zero-Backend Browser Proving:** Notes and STARK proofs run entirely inside your browser via a `~145 KB` gzipped WebAssembly worker from a static IPFS bundle—no server ever sees your secret.
- **Relayer & RPC Privacy Built In:** A stateless, zero-IP-logging HTTP and Tor `.onion` reference relayer lets you withdraw to a fresh zero-ETH address, and the app syncs spent nullifiers in bulk from public event logs instead of leaking single-nullifier RPC queries.

*(Operational note: Cryptography cannot defeat bad habits. Always wait for other deposits before withdrawing, withdraw to a fresh never-used address, and connect over Tor or your own RPC node.)*

---

## 4. Proven Live on Ethereum Sepolia — Honest Alpha Warning

ZeroCurve `v0.1.1-alpha` is not a slide deck; it is live and verified on **Ethereum Sepolia** (`fromBlock = 12285790`):

- **5 / 5 contracts verified `exact_match` on Sourcify** (`StarkVerifier` + immutable `0.01 / 0.1 / 1 / 10 ETH` pools).
- **7 / 7 live deposits & 7 / 7 live withdrawals settled** to exact wei parity—including multi-leaf withdrawals and a full browser-WASM proof relayed to a fresh zero-ETH address.
- **6 / 6 live attack classes blocked on-chain** (7 reverted Sepolia transactions covering front-running, fee/relayer tampering, 1-bit proof corruption, unknown roots, non-canonical commitments, and double-spend replays).
- **28 / 28 internal red-team findings disclosed and fixed** (including a critical raw Poseidon2 inversion flaw and browser RPC leaks), backed by **42,500+ automated fuzz and stateful invariant runs with 0 bugs found**.

> **PRE-AUDIT ALPHA WARNING — SEPOLIA TESTNET ONLY:** ZeroCurve `v0.1.1-alpha` has **zero independent external human audits**. Its current quartic-field parameters (`105.0-bit` proven Johnson / `111.6-bit` conjectured / `69.5-bit` strict BCIKS20) are authorized for **Ethereum Sepolia testing only**. Do **not** deploy to Ethereum Mainnet or deposit real ETH until independent cryptographer and Solidity audits and the planned quintic/sextic-field strict-soundness upgrade are complete.

---

## 5. How to Test, Verify & Try to Break It

Everything is MIT-licensed, reproducible, and open for adversarial review. Try the Sepolia testnet app, inspect the verifier, or attempt to forge a proof:

- **Sepolia Alpha App (Static IPFS):** [https://alpha.zerocurve.cash](https://alpha.zerocurve.cash)
- **Project Website (Zero JS, Tor Safest):** [https://zerocurve.org](https://zerocurve.org)
- **Documentation Portal (Zero JS, Tor Safest):** [https://docs.zerocurve.org](https://docs.zerocurve.org)
- **Community, Matrix Chat & Governance:** [https://zerocurve.org/community.html](https://zerocurve.org/community.html) · Matrix [`#zerocurve:matrix.org`](https://matrix.to/#/#zerocurve:matrix.org) · [GitHub Discussions](https://github.com/zerocurve-eth/zerocurve-eth/discussions)
- **Full Technical Whitepaper (Math, Proofs & Benchmarks):** [ZEROCURVE_PAPER.md](./ZEROCURVE_PAPER.md)
- **PGP-Signed Warrant Canary:** [https://zerocurve.org/canary.txt](https://zerocurve.org/canary.txt) (`66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`)
- **Source Code & Audit Reports:** [https://github.com/zerocurve-eth/zerocurve-eth](https://github.com/zerocurve-eth/zerocurve-eth)
