# ZeroCurve Domain Mastery Research Dossier: Tornado Cash, Ethereum Privacy Pools, Post-Quantum & AI-Resistant ZK Cryptography, Deanonymization, and Late-2026 `ethresear.ch` Frontier

**Prepared for:** ZeroCurve Protocol Research & Security Engineering  
**Date:** December 7, 2026  
**Research Coverage Cutoff:** December 7, 2026 (including December 2026 Ethereum Foundation BN254 advisory, `ethresear.ch/t/26329`–`t/26358`, EF Poseidon Cryptanalysis Initiative Phase 2, and 2024–2026 IACR ePrint / arXiv literature)  
**Target Protocol Baseline:** ZeroCurve `v0.1.1-alpha` (Curve-free KoalaBear / Poseidon2-16 / Keccak-256 3-layer ZK-blinded DEEP-ALI + FRI STARK, canonical L1-P2P `5/7/34/20` profile verified live on Ethereum Sepolia)

---

## Table of Contents

- [Executive Synthesis: Top 5 Highest-Impact Technical Insights for ZeroCurve](#executive-synthesis-top-5-highest-impact-technical-insights-for-zerocurve)
- [Pillar 1: Latest `ethresear.ch` Privacy & Post-Quantum Research (2025–Dec 2026)](#pillar-1-latest-ethresearch-privacy--post-quantum-research-2025dec-2026)
  - [1.1 The December 2026 BN254 Classical-Break Crisis & Wrapper Soundness](#11-the-december-2026-bn254-classical-break-crisis--wrapper-soundness)
  - [1.2 `ethresear.ch/t/26329`: 7× Retroactive Tornado Cash Anonymity Shrinkage](#12-ethresearcht26329-7-retroactive-tornado-cash-anonymity-shrinkage)
  - [1.3 `ethresear.ch/t/25291`: Towards Native Post-Quantum Private ETH & Why Turnstiles Fail](#13-ethresearcht25291-towards-native-post-quantum-private-eth--why-turnstiles-fail)
  - [1.4 EIP-7503 (Private Proof of Burn / Wormholes): The 160-Bit Birthday-Attack Wall](#14-eip-7503-private-proof-of-burn--wormholes-the-160-bit-birthday-attack-wall)
  - [1.5 EIP-8288 (In-Mempool Recursive STARK Aggregation) & EIP-8141 Frame Transactions](#15-eip-8288-in-mempool-recursive-stark-aggregation--eip-8141-frame-transactions)
  - [1.6 Stealth Addresses (ERC-5564 / ERC-8441) After secp256k1 Falls & Glamsterdam Pricing](#16-stealth-addresses-erc-5564--erc-8441-after-secp256k1-falls--glamsterdam-pricing)
  - [1.7 BLS12-381 & secp256k1 PQ Migration: The `ecrecover` Permit Trap (`t/26358`)](#17-bls12-381--secp256k1-pq-migration-the-ecrecover-permit-trap-t26358)
- [Pillar 2: Tornado Cash Architecture, Variants & Historical Exploits](#pillar-2-tornado-cash-architecture-variants--historical-exploits)
  - [2.1 Tornado Cash Classic vs. Tornado Cash Nova](#21-tornado-cash-classic-vs-tornado-cash-nova)
  - [2.2 The May 2023 TORN Governance Takeover (`CREATE2` + `SELFDESTRUCT` Metamorphic Proposal)](#22-the-may-2023-torn-governance-takeover-create2--selfdestruct-metamorphic-proposal)
  - [2.3 Operational Resilience: 1,114-Party Trusted Setup, OFAC / *Van Loon* Ruling, and IPFS/ENS](#23-operational-resilience-1114-party-trusted-setup-ofac--van-loon-ruling-and-ipfsens)
- [Pillar 3: Academic Deanonymization & AI/ML Privacy-Leakage Literature](#pillar-3-academic-deanonymization--aiml-privacy-leakage-literature)
  - [3.1 Foundational Empirical Studies (Béres et al., Tutela, Wang et al. WWW '23)](#31-foundational-empirical-studies-béres-et-al-tutela-wang-et-al-www-23)
  - [3.2 Taxonomy of On-Chain, Off-Chain, and Behavioral Deanonymization Vectors](#32-taxonomy-of-on-chain-off-chain-and-behavioral-deanonymization-vectors)
  - [3.3 Modern AI & Graph Neural Network (GNN) Deanonymization (2024–2026)](#33-modern-ai--graph-neural-network-gnn-deanonymization-20242026)
  - [3.4 Mitigations That Actually Work vs. Privacy Placebos](#34-mitigations-that-actually-work-vs-privacy-placebos)
- [Pillar 4: Post-Quantum & Classical-Break ZK Proof Systems + Hash Cryptanalysis](#pillar-4-post-quantum--classical-break-zk-proof-systems--hash-cryptanalysis)
  - [4.1 Why BN254 & Pairing Curves Degraded (exTNFS, AI Classical Search, Shor)](#41-why-bn254--pairing-curves-degraded-extnfs-ai-classical-search-shor)
  - [4.2 Hash-Based STARKs & Polynomial IOPs (FRI, BCIKS20/23, Circle STARKs, STIR/WHIR, Ligero/Brakedown)](#42-hash-based-starks--polynomial-iops-fri-bciks2023-circle-starks-stirwhir-ligerobrakedown)
  - [4.3 Three-Layer Zero-Knowledge Blinding Pitfalls in Small-Field STARKs](#43-three-layer-zero-knowledge-blinding-pitfalls-in-small-field-starks)
  - [4.4 Poseidon2 Algebraic Cryptanalysis (CRITICAL FOR ZEROCURVE)](#44-poseidon2-algebraic-cryptanalysis-critical-for-zerocurve)
  - [4.5 Lattice-Based SNARKs & Folding Schemes (LaBRADOR, Greyhound, LatticeFold+, Neo)](#45-lattice-based-snarks--folding-schemes-labrador-greyhound-latticefold-neo)
  - [4.6 Post-Quantum Wallets & Ethereum L1 Execution/Consensus Integration](#46-post-quantum-wallets--ethereum-l1-executionconsensus-integration)
- [Pillar 5: Competitive & Ecosystem Privacy Landscape (Late 2026)](#pillar-5-competitive--ecosystem-privacy-landscape-late-2026)
  - [5.1 Side-by-Side Architecture & Cryptographic Comparison Matrix](#51-side-by-side-architecture--cryptographic-comparison-matrix)
  - [5.2 Protocol-by-Protocol Strategic Assessment](#52-protocol-by-protocol-strategic-assessment)
- [Pillar 6: Actionable Engineering & Security Roadmap for ZeroCurve (`v0.1` → `v1.0` → `v2.0`)](#pillar-6-actionable-engineering--security-roadmap-for-zerocurve-v01--v10--v20)
  - [6.1 Literature-to-ZeroCurve Action Matrix](#61-literature-to-zerocurve-action-matrix)
  - [6.2 Prioritized Engineering Roadmap (`v0.1` → `v1.0` Mainnet Gate → `v2.0`)](#62-prioritized-engineering-roadmap-v01--v10-mainnet-gate--v20)
- [Verified Master Bibliography & Primary References](#verified-master-bibliography--primary-references)

---

## Executive Synthesis: Top 5 Highest-Impact Technical Insights for ZeroCurve

1. **Swapping only the verifier is broken twice over—full curve elimination is mandatory.** The December 6, 2026 Ethereum Foundation advisory (Justin Drake & Antonio Sanso) establishes that BN254 (`alt_bn128`) is now treated as classically insecure (exposing both raw BN254 pools and STARK-in-BN254-SNARK wrappers to single-block proof-forgery drains), while [`ethresear.ch/t/26329`](https://ethresear.ch/t/26329) (Dec 3, 2026) proves that Baby Jubjub Pedersen commitments shrink Tornado Cash's retroactive anonymity set by **$\approx 7\times$** via discrete-log subtraction ($C - N$) and 62-dimensional lattice pruning. ZeroCurve's end-to-end curve-free design (Poseidon2-KoalaBear16 sponge commitments + Davies-Meyer compression + native L1 Solidity STARK verifier) is currently **unique on Ethereum L1** in simultaneously closing both attack surfaces.
2. **Strict proven BCIKS20 soundness over $\mathbb{F}_{p^4}$ is ZeroCurve's #1 mathematical pre-mainnet gate.** In `v0.1.1-alpha` (`5/7/34/20`), the $\mathbb{F}_{p^4}$ field size ($p^4 \approx 2^{123.95}$) caps the conservative BCIKS20 parameterized-curve commit-phase bound at **69.47 bits** (even though conjectured security is **111.57 bits** and proven Johnson query+PoW is **105.00 bits**). Migrating extension-field challenges to the quintic trinomial $\mathbb{F}_{p^5} = \mathbb{F}_p[X]/(X^5 + X^2 - 1)$ ($|\mathbb{F}_{p^5}| \approx 2^{154.94}$, 160 bits in one EVM word) lifts strict proven BCIKS20 soundness past **100 bits post-quantum** (`103.93 b`), and $\mathbb{F}_{p^6}$ / $\mathbb{F}_{p^8}$ clears **>128 bits strict proven PQ** (`129.74 b`+).
3. **Poseidon2-KoalaBear16 (`R_F=8, R_P=20`) retains an 18-round margin over 2026 practical attacks, *because* ZeroCurve uses Davies-Meyer feed-forward and keeps Keccak-256 outside the AIR.** The best EF Poseidon Cryptanalysis Initiative attack on KoalaBear Poseidon2 (Bak, Bariant et al., [ePrint 2026/150](https://eprint.iacr.org/2026/150)) broke $R_F=6, R_P=4$ (**10 of 28 rounds**, 32-bit bounty) via bivariate resultants, while Graeffe-accelerated interpolation ([ePrint 2025/950](https://eprint.iacr.org/2025/950)) proved memory/FFT costs scale $\ge N^{4/3}$. ZeroCurve's `C-01` Davies-Meyer fix (`P(L||R) + L + R`), fixed Plonky3 Grain-LFSR constants (immune to adaptive-MDS "Midpoint Reset" attacks), and pure **Keccak-256** Fiat-Shamir/Merkle commitments confine algebraic-hash exposure strictly to the in-circuit state transition.
4. **Even with unbreakable cryptography, AI/GNN graph attacks and legacy `ecrecover` permits destroy careless users.** Empirical studies (Béres et al. [`arXiv:2005.14051`](https://arxiv.org/abs/2005.14051), Tutela [`arXiv:2201.06811`](https://arxiv.org/abs/2201.06811), Wang et al. [`arXiv:2201.09035`](https://arxiv.org/abs/2201.09035)) plus modern GNN frameworks (*StealthLink* [`arXiv:2505.09892`](https://arxiv.org/abs/2505.09892), *HiLoMix* [`arXiv:2511.07759`](https://arxiv.org/abs/2511.07759)) show that address reuse, timing correlation, split-recombine denominations, and anonymity-mining incentives increase linkability by **51.94% on ETH**. Meanwhile, [`ethresear.ch/t/26358`](https://ethresear.ch/t/26358) (Dec 6, 2026) reveals that **359 of 406 permit-capable tokens (93% of non-USDC market cap)** plus Seaport and Safe still honor legacy ECDSA `ecrecover` even after an EOA migrates to PQ code—validating ZeroCurve's strict rule to withdraw only to **fresh, never-spent addresses**.
5. **Near-term L1 gas breakthroughs (LeanIMT + WHIR) and medium-term L1 enshrinement (EIP-8288) directly solve ZeroCurve's gas footprint.** Today's live Sepolia costs (`2.45M–2.56M` deposit gas; `7.89M` warm / `8.08M` cold withdrawal gas; `120,756 B` proof under the `128 KiB` DevP2P cap) are immediately improvable via **LeanIMT** on deposit (eliminating empty-branch hashing) and **WHIR** ([ePrint 2024/1586](https://eprint.iacr.org/2024/1586), `sol-whir-p3`) on withdrawal (`< 80 KiB` proofs). Longer-term, **EIP-8288** in-mempool recursive STARK aggregation ([`ethresear.ch/t/26263`](https://ethresear.ch/t/26263)) turns ZeroCurve's pure hash-based STARK into a first-class native L1 dependency folded off-chain by mempool provers.

---

## Pillar 1: Latest `ethresear.ch` Privacy & Post-Quantum Research (2025–Dec 2026)

Between late 2025 and December 7, 2026, Ethereum's research agenda underwent an abrupt transition from long-horizon post-quantum planning ("2030+ roadmaps") to acute classical and post-quantum remediation across curves, execution-layer accounts, stealth addresses, wormholes, and recursive STARK mempools.

### 1.1 The December 2026 BN254 Classical-Break Crisis & Wrapper Soundness

- **AI-Assisted Cryptanalysis & EF BN254 Security Advisory (December 3–6, 2026):**
  - On **December 3, 2026**, Ethereum researcher **Justin Drake** warned that accelerating AI-assisted algebraic search and automated special-number-field sieve optimization had pushed classical elliptic-curve security into "cryptographic war mode."
  - On **December 6, 2026**, Ethereum Foundation researchers **Justin Drake** and **Antonio Sanso** issued an urgent security warning advising that the **BN254 (`alt_bn128`)** pairing-friendly elliptic curve—deployed via EIP-196/EIP-197 precompiles (`0x06`, `0x07`, `0x08`) since 2017—should now be treated as **insecure even against classical (non-quantum) attackers**.
  - **Vitalik Buterin** underscored that BN254's effective classical security margin has eroded far below its original 128-bit target (reassessed around ~78 bits or worse depending on structural sieve improvements).
  - **Scope of Fallout:** Ethereum L1 consensus and standard ETH balances were unaffected, but immutable BN254 privacy pools (**Tornado Cash Classic**, where users were advised to calmly withdraw one transaction per deposit to fresh addresses), **RAILGUN**, **Privacy Pools (0xbow)**, and BN254-wrapped ZK-rollups (**Base**, **Linea**, **ZKsync**, **Aztec**) faced immediate exposure. Aztec responded by open-sourcing **Oxide** (a TEE + cryptographic proof safety net).
- **Exactness Bugs in BN254 Wrapper Circuits — `ethresear.ch/t/24313`:**
  - **Title:** *When $L = D + pQ$ Is Not Enough: Exactness Repair for BN254 Wrappers*
  - **Author & Date:** `@junbyjun1238` (Jun), March 8, 2026 ([`https://ethresear.ch/t/24313`](https://ethresear.ch/t/24313))
  - **Technical Takeaway:** Even before the December 2026 curve warning, wrapping small-field STARKs (e.g., Mersenne-31 or KoalaBear) inside a BN254 outer circuit introduces subtle non-native arithmetic soundness bugs: a deferred-quotient row $L = D + pQ \pmod r$ over the BN254 scalar field $\mathbb{F}_r$ is algebraically vacuous unless the quotient $Q$ is range-bound, residue $D$ is canonical, and no-wrap bounds are enforced. Combined with the outer BN254 soundness cliff ($\Pr[\text{forge outer SNARK}] \ge \Pr[\text{break BN254}]$), this validates ZeroCurve's decision to **never wrap its STARK in a BN254 SNARK** and verify directly on L1.

### 1.2 `ethresear.ch/t/26329`: 7× Retroactive Tornado Cash Anonymity Shrinkage

- **Title:** *A quantum adversary shrinks Tornado Cash anonymity set by 7x*
- **Authors & Date:** `@Pierre`, `@keewoolee`, and `@donnoh`, December 3, 2026 ([`https://ethresear.ch/t/26329`](https://ethresear.ch/t/26329))
- **Why It Overturns Conventional Wisdom:** Cryptographers long assumed that while a cryptographically relevant quantum computer (CRQC) breaks Groth16 **soundness** (enabling counterfeit withdrawals), historical **privacy** would survive because Groth16 is perfectly zero-knowledge and Pedersen commitments are perfectly hiding. `t/26329` proves this assumption **false** for Tornado Cash Classic due to a **2.6-bit entropy shortfall** in Baby Jubjub Pedersen hashing.
- **Exact Mathematical Mechanism:**
  1. A Tornado Cash note contains two 248-bit random integers: nullifier secret $n$ and secret $s$. Both are sliced into 4-bit windows mapped to 62 signed digits $n_0,\dots,n_{61}$ and $m_0,\dots,m_{61} \in \{\pm 1, \dots, \pm 8\}$ across 50-window segments weighted by $32^j$ over Baby Jubjub prime-order subgroup generators $P_0, P_1, P_2$ (subgroup order $r \approx 2^{250.6}$).
  2. The deposit commitment is $C = e_0 P_0 + e_1 P_1 + s_1 P_1 + s_2 P_2$ and the withdrawal nullifier hash is $N = e_0 P_0 + e_1 P_1$, where $s_1 = 32^{12}\sum_{j=0}^{37} 32^j m_j$ and $s_2 = \sum_{j=38}^{61} 32^{j-38} m_j$. Therefore:
     $$C - N = s_1 P_1 + s_2 P_2.$$
  3. Because $s$ has only $2^{248}$ possible values while Baby Jubjub's subgroup has $r \approx 2^{250.6}$ points, **only $2^{248}/2^{250.6} \approx 16.5\%$ of subgroup points correspond to a valid secret $s$**—breaking perfect hiding!
  4. An adversary who can solve discrete logs on Baby Jubjub computes $\lambda = \log_{P_1}(P_2)$ once, $c = \log_{P_1}(C)$ per deposit, and $v = \log_{P_1}(N)$ per withdrawal, setting $\delta = c - v \pmod r$. Testing whether $(C, N)$ is linked reduces to checking whether the 62-dimensional shifted lattice
     $$\sum_{j=0}^{61} w_j m_j \equiv \delta \pmod r \quad (w_j = 32^{12+j} \text{ for } j \le 37;\; w_j = \lambda \cdot 32^{j-38} \text{ for } j \ge 38)$$
     contains a short vector $m \in \{\pm 1, \dots, \pm 8\}^{62}$.
  5. A valid secret has expected Euclidean norm $\|m\| = \sqrt{62 \times 25.5} \approx 40$ (99.6% satisfy $\|m\| \le 45$). Precomputing $K$ randomized reduced bases of the pair-independent lattice $L$ and applying **Gama–Nguyen–Regev (2010) extreme pruning** runs in **seconds per $(C, N)$ pair on commodity hardware**, eliminating $\approx 6/7$ of decoy deposits and **shrinking Tornado Cash's historical anonymity set by $\approx 7\times$** *before* combining with intersection attacks or timing heuristics.
- **Direct Implication for ZeroCurve:** ZeroCurve is **100% immune ($1\times$ shrinkage)** because it uses a non-linear 2-permutation Poseidon2 sponge commitment (`IV_COMMIT`), an independent domain-separated Davies-Meyer nullifier hash, and uniform sampling over the full canonical KoalaBear domain $[0, p)^8$ with zero group homomorphism or subgroup-order gap.

### 1.3 `ethresear.ch/t/25291`: Towards Native Post-Quantum Private ETH & Why Turnstiles Fail

- **Title:** *Towards Native Post-Quantum Private ETH*
- **Author & Date:** `@Pierre` (with feedback from `@winderica`, `@mmjahanara`, Kenny Paterson, Varun Maram, `@keewoolee`), June 24, 2026 ([`https://ethresear.ch/t/25291`](https://ethresear.ch/t/25291))
- **Core Technical Argument:**
  - Defending only against **Harvest-Now-Decrypt-Later (HNDL)** or relying on reactive **post-quantum turnstiles** (forcing users to migrate shielded funds into a new pool upon quantum arrival) fails catastrophically: a CRQC can counterfeit shielded supply *undetectably*, destroying fungibility before a turnstile activates, while turnstiles freeze user liquidity and require years of social-layer coordination to verify absence of inflation.
  - Using Zcash Sapling (`~620k` shielded ZEC) as a template, the post decomposes a full shielded transfer system into **five distinct cryptographic primitives** that must *all* be migrated off curves: (1) IND-CCA2 / IK-CCA2 note plaintext encryption (replacing DHAES), (2) SURK-CMA re-randomizable spend authorization (replacing RedDSA on Jubjub), (3) non-adaptive SU-CMA key-monomorphic non-inflation binding, (4) hiding+binding note commitments (replacing windowed Pedersen), and (5) linearly homomorphic value commitments + ZK proofs.
- **Takeaway for ZeroCurve:** Fixed-denomination pools like ZeroCurve `v0.1` deliberately avoid homomorphic value commitments and re-randomizable spend signatures altogether—requiring only a hash-based commitment, hash-based nullifier, and hash-based STARK—which is precisely why ZeroCurve could ship a complete, curve-free L1 protocol *today*, whereas general variable-amount shielded ETH (`v2.0`) requires solving the full `t/25291` primitive stack.

### 1.4 EIP-7503 (Private Proof of Burn / Wormholes): The 160-Bit Birthday-Attack Wall

- **Core Proposal:** [EIP-7503: Zero-Knowledge Wormholes](https://eips.ethereum.org/EIPS/eip-7503) (see also early discussions [`ethresear.ch/t/18664`](https://ethresear.ch/t/18664), Feb 2024, and *Burnth/WormCash* [`ethresear.ch/t/18875`](https://ethresear.ch/t/18875), Mar 2024). Users "burn" ETH by transferring it to an unspendable address $\text{Addr}_{\text{burn}}(s) = \operatorname{trunc}_{160}(H(\texttt{"worm"} \mathbin{\|} s))$, making the deposit indistinguishable from a normal EOA transfer (plausible deniability), and later re-mint via a ZK proof of state-trie inclusion and secret knowledge.
- **Critical Flaw Exposed — `ethresear.ch/t/23728`:**
  - **Title:** *Wormholes and the cost of plausible deniability*
  - **Authors & Date:** `@mmjahanara` and `@Pierre`, December 23, 2025 ([`https://ethresear.ch/t/23728`](https://ethresear.ch/t/23728))
  - **Mechanism:** Because Ethereum addresses are only **160 bits**, a classical birthday collision requires only $\approx 2^{80}$ work (within reach of nation-state ASIC arrays) to find a pair $(sk_{\text{ECDSA}}, s)$ such that $\operatorname{Addr}_{\text{EOA}}(sk_{\text{ECDSA}}) = \operatorname{trunc}_{160}(H(\texttt{"worm"} \mathbin{\|} s))$. An attacker who finds one collision can fund that address, withdraw via normal ECDSA *and* re-mint via the EIP-7503 wormhole proof—**inflating ETH supply indefinitely**! Furthermore, the authors demonstrate that EIP-7503's *effective* anonymity set is far smaller than "all Ethereum addresses," because fresh addresses that never transact again with specific gas/value shapes are trivially distinguishable from ordinary EOA activity.
- **Mitigation Attempt — `ethresear.ch/t/24566`:**
  - **Title:** *Dual-Mode Remint: An EIP-7503 Birthday-Attack Mitigation That Preserves Token Composability*
  - **Author & Date:** `@doublespending` (Jason Cui), April 1, 2026 ([`https://ethresear.ch/t/24566`](https://ethresear.ch/t/24566))
  - **Takeaway:** Applied to ERC-8065 (`ZWToken`, wrapping ETH/ERC-20/721/1155), Dual-Mode Remint mitigates the 160-bit birthday attack for wrapped tokens at the expense of adding wrapper-contract visibility (partially trading away L1 native plausible deniability). Meanwhile, `t/23728` suggested exploring Beacon Chain deposits as an alternative domain.

### 1.5 EIP-8288 (In-Mempool Recursive STARK Aggregation) & EIP-8141 Frame Transactions

- **Core Architecture:** Proposed by **Vitalik Buterin** and **Thomas Coratger**, **EIP-8288** builds on **EIP-8141 (Frame Transactions)** to allow transactions to declare cryptographic dependencies (post-quantum signatures or STARK proofs) as lightweight hashes. Mempool nodes and block builders recursively fold these proofs into a **single recursive STARK** per block, transforming the Ethereum P2P mempool into a distributed proving network.
- **Key Late-2026 `ethresear.ch` Studies:**
  - **Networking & Bandwidth Analysis — [`ethresear.ch/t/26263`](https://ethresear.ch/t/26263)** (*"EIP-8288: the networking side of recursive aggregation"*, Csaba Kiraly / `@cskiraly`, Nov 18, 2026): Simulates gossip latency, fanout, and proof-aggregation throughput; finds today's mempool can already carry raw PQ signatures at current load, while recursive aggregation becomes critical as throughput scales.
  - **Signature Aggregation Compatibility — [`ethresear.ch/t/26261`](https://ethresear.ch/t/26261)** (*"Exploring post-quantum signature aggregation for EIP-8288"*, Manuel B. Santos / `@manel1874`, MultiVM Labs, Nov 16, 2026): Benchmarks Threshold ML-DSA, Threshold Raccoon, Raccoon-G HD wallets, and Falcon on Ledger Nano S+ against hash-based signatures inside EIP-8288 aggregation circuits.
  - **Heterogeneous Recursion — [`ethresear.ch/t/26170`](https://ethresear.ch/t/26170)** (*"Paranoid EIP-8288: heterogeneous recursion with an authenticated class bank"*, Oct 22, 2026) and **PQ Proof ISA — [`ethresear.ch/t/26136`](https://ethresear.ch/t/26136)** (*"Exposing an ISA for post-quantum proofs on Ethereum"*, Oct 8, 2026).
- **Strategic Value for ZeroCurve:** Because ZeroCurve's withdrawal proof is already a pure KoalaBear/Keccak STARK, once EIP-8288 ships on Ethereum L1, ZeroCurve withdrawals can be folded directly in the mempool—potentially cutting on-chain withdrawal gas by **10×–50×** without ever reintroducing elliptic curves.

### 1.6 Stealth Addresses (ERC-5564 / ERC-8441) After secp256k1 Falls & Glamsterdam Pricing

- **Baseline Standard:** [ERC-5564](https://eips.ethereum.org/EIPS/eip-5564) (Stealth Addresses) + ERC-6538 (Stealth Meta-Address Registry) use ECDH on secp256k1 (`schemeId 1`) so payers derive one-time recipient addresses without on-chain linkability.
- **Quantum Collapse & Hybrid PQ Repair — [`ethresear.ch/t/26305`](https://ethresear.ch/t/26305):**
  - **Title:** *Stealth addresses after secp256k1 falls: payer clawback, signature-derived keys, and a recovery statement for ERC-8441 outputs*
  - **Author & Date:** `@siriusthemaster` (Sirius · ephemeral), November 27, 2026
  - **Key Finding:** Under ERC-5564 `schemeId 1`, a quantum adversary can **link and steal every unspent stealth output from public announcement data alone**—leaving stealth outputs strictly *worse* than ordinary never-used EOAs! Hybrid **ERC-8441 (`schemeId 3`, ML-KEM-768 + ECDH)** restores passive security back to the unused-EOA baseline, *except* for **payer clawback** (after a discrete-log break, the payer who knows the ML-KEM shared secret can recover the stealth spending key and claw back funds unless closed by key-derivation changes).
- **Post-Glamsterdam Gas Shock — [`ethresear.ch/t/26337`](https://ethresear.ch/t/26337):**
  - **Title:** *Post-quantum stealth payments after Glamsterdam: measured ERC-8441 costs and a one-slot registry commitment* (`@siriusthemaster`, Dec 4, 2026).
  - **Empirical Data:** After **Glamsterdam** activated EIP-8037 on Sepolia (October 6, 2026), ERC-8441 `schemeId 3` registration jumped **4.7×** (`964,761` → `4,563,569 gas`), and first payment to a fresh stealth EOA jumped **9.7×** (`21,000` → `204,600 gas`), motivating one-slot registry commitments.
- **Wallet Ecosystem Readiness & Backup Paths:**
  - [`ethresear.ch/t/26345`](https://ethresear.ch/t/26345) (Dec 5, 2026): *State of stealth payment readiness across 22 Ethereum wallets* — shows mainstream wallet support remains sparse despite `ethereum/kohaku` and 0xbow stealth-withdrawal PRs.
  - [`ethresear.ch/t/26353`](https://ethresear.ch/t/26353) (Dec 6, 2026): *Binding a one-time stealth address to a pre-registered PQ commitment: two constructions, and what an SLH-DSA backup path costs on a 7702 delegate*.

### 1.7 BLS12-381 & secp256k1 PQ Migration: The `ecrecover` Permit Trap (`t/26358`)

- **Consensus-Layer BLS12-381 Deprecation:** [`ethresear.ch/t/22285`](https://ethresear.ch/t/22285) (May 8, 2025, *"Deprecating BLS: Post-Quantum Recovery via Deposit Address"*) and the EF **`pq-devnet-2`** testnet (65,536 validators across 182 nodes) test replacing BLS12-381 validator signatures with **`leanXMSS`** hash-based signatures aggregated via **`leanVM`** STARKs (validator keystores standardized in ERC-8517 / ERC-8519).
- **Execution-Layer Hegotá Fork Paths (`bogota-devnet-2`):**
  - [`ethresear.ch/t/26304`](https://ethresear.ch/t/26304) (*"Paths to post-quantum execution in Hegotá: an experimental comparison"*, Ivan Litteri / `@ilitteri`, Nov 27, 2026): Evaluates **EIP-8141** (Frame Transactions), **EIP-8298** (`SETCODEFROM`), **EIP-8151** (Account Code Restricted `ecRecover`), and enshrined **`leanSPHINCS`** (stateless hash-based signatures derived from SPHINCS+).
  - [`ethresear.ch/t/26356`](https://ethresear.ch/t/26356) (*"A plausible, much faster path towards PQ-EL key rotation exists. And here's what it'll cost us"*, `@CPerezz`, Dec 6, 2026): Compares `SETCODEFROM` against Toni Wahrstätter's lighter frame-embedded EOA PQ key rotation.
  - [`ethresear.ch/t/26324`](https://ethresear.ch/t/26324) (Dec 2, 2026): *"Quantum Recoverability, Formally Verified in Lean"*.
- **The Behavioral `ecrecover` Permit Census — [`ethresear.ch/t/26358`](https://ethresear.ch/t/26358):**
  - **Title:** *In-place account migration leaves ECDSA authority alive in tokens, Seaport and Safe: a behavioral census*
  - **Author & Date:** Vansh Sahay (`@VanshSahay`), December 6, 2026
  - **Critical Empirical Finding:** Even if a quantum-vulnerable EOA migrates in-place to a post-quantum wallet contract (via EIP-7702 or `SETCODEFROM`), any contract calling raw `ecrecover` without checking `extcodesize == 0` still accepts forged ECDSA signatures! Across the 3,000 most active tokens, **359 of 406 permit-capable tokens ($96.2B of $103.5B non-USDC market cap — 93%)**, plus **Seaport 1.5/1.6** and **Safe 1.3.0/1.4.1**, still honor legacy ECDSA signatures from accounts with code (only Permit2 and 21 tokens including USDC refuse).
  - **Direct Takeaway for ZeroCurve:** Reinforces ZeroCurve's threat model (Blocker 5): withdrawing privacy-pool funds into a **brand-new, never-spent address** (or a fresh PQ smart account with no exposed secp256k1 key) is strictly safer than migrating an already-exposed EOA in place.

---

## Pillar 2: Tornado Cash Architecture, Variants & Historical Exploits

### 2.1 Tornado Cash Classic vs. Tornado Cash Nova

Tornado Cash introduced two distinct cryptographic architectures on Ethereum and Gnosis Chain. Understanding both clarifies what ZeroCurve deliberately preserved from Classic and what informs ZeroCurve's `v2.0` variable-amount research.

| Dimension | Tornado Cash Classic (2019–2020) | Tornado Cash Nova (Dec 2021 Beta) | ZeroCurve `v0.1.1-alpha` (Dec 2026) |
|---|---|---|---|
| **Deployment Chain** | Ethereum L1 (+ L2/sidechain clones) | Gnosis Chain (formerly xDai) | Ethereum L1 (live Sepolia verified) |
| **Asset / Value Model** | Fixed denominations (`0.1 / 1 / 10 / 100 ETH`) | Variable/arbitrary amounts + shielded internal transfers (UTXO JoinSplit: `2-in/2-out` & `16-in/2-out`) | Fixed denominations (`0.01 / 0.1 / 1 / 10 ETH`) |
| **Proof System** | Groth16 over **BN254** (`0x06`/`0x07`/`0x08`) | Groth16 over **BN254** (`0x06`/`0x07`/`0x08`) | **3-Layer ZK DEEP-ALI + FRI STARK** (pure Solidity/Yul, zero precompiles) |
| **Trusted Setup** | Required (May 2020 MPC, 1,114 participants) | Required (Groth16 SRS ceremony) | **None** (100% transparent) |
| **Commitment & Nullifier Hash** | Baby Jubjub Pedersen hash (248-bit inputs → **7× quantum shrinkage**, `t/26329`) | Poseidon over BN254 scalar field $\mathbb{F}_r$ | **Poseidon2-KoalaBear16** 2-perm sponge (`IV_COMMIT`) + Davies-Meyer nullifier (`domainTag`) |
| **Merkle Tree Hash** | MiMC-7 (`MiMCSponge`) over BN254 $\mathbb{F}_r$ | Poseidon over BN254 $\mathbb{F}_r$ | Davies-Meyer **Poseidon2-KoalaBear16** (`P(L\|\|R) + L + R`) |
| **Tree Depth & Root History** | Depth 20 ($2^{20}$ leaves), 30-root ring buffer | Depth 20 UTXO commitment tree, 30-root history | Depth 20 ($2^{20}$ leaves), 30-root ring buffer (`bytes32(0)` rejected) |
| **Cross-Chain Replay Isolation** | None (`Pedersen(nullifier)` identical across chains) | Pool-scoped registration / chain bridge | Native `chainId` + `poolAddress` bound in nullifier & Fiat-Shamir |
| **Relayer Model** | Relayer address & fee constrained via R1CS dummy square | Relayer + shielded registered public keys | All 7 public inputs absorbed in Keccak-256 Fiat-Shamir before challenges |
| **Post-Dec-2026 BN254 Status** | **Vulnerable** (classical + quantum forgery & 7× commitment shrinkage) | **Vulnerable** (BN254 Groth16 soundness exposed) | **Immune** (zero elliptic curves anywhere in protocol) |

*Reference:* A. Pertsev, R. Semenov, R. Storm, *Tornado Cash Privacy Solution (v1.4)*, 2019.

### 2.2 The May 2023 TORN Governance Takeover (`CREATE2` + `SELFDESTRUCT` Metamorphic Proposal)

On **May 20, 2023**, an attacker executed one of the most sophisticated smart-contract governance exploits in Ethereum history against the **Tornado Cash DAO**, minting **1.2 million fake TORN votes** (overwhelming ~700,000 legitimate votes) and seizing complete control of the governance contract.

**Exact Technical Mechanism (Metamorphic Contract Bait-and-Switch):**
1. **Factory + Intermediate Deployer Setup:** The attacker deployed a master factory contract that used **`CREATE2`** (deterministic address based on factory address, salt, and initcode) to deploy an intermediate deployer contract $D$, which in turn used standard **`CREATE`** (address based on deployer address $D$ and nonce `1`) to deploy **Proposal #20** at address $P$.
2. **Benign Review Phase:** Proposal #20 contained seemingly innocuous governance logic copied from an earlier passed proposal, *except* for a hidden `emergencyStop()` function invoking `SELFDESTRUCT`. Community reviewers inspected the verified bytecode at $P$ and approved the proposal during the voting window.
3. **Nonce Reset via `SELFDESTRUCT`:** Immediately before the proposal executed, the attacker triggered `emergencyStop()`, executing `SELFDESTRUCT` on both Proposal $P$ and its intermediate `CREATE` deployer $D$—wiping $D$'s bytecode and **resetting $D$'s nonce back to `0`**.
4. **Malicious Redeployment at Exact Same Address:** The attacker called the `CREATE2` factory with the same salt to recreate $D$ at the exact same address (now with nonce `0`), and instructed $D$ to deploy **malicious bytecode** via `CREATE` at the **exact previously approved proposal address $P$**.
5. **Storage Corruption via `delegatecall`:** When Tornado Cash Governance executed Proposal $P$ via `delegatecall`, the swapped malicious bytecode overwrote the governance contract's `lockedBalance` mapping, crediting the attacker's dummy accounts with **1,200,000 fake TORN votes**.
6. **Aftermath & Protocol Lesson:** The attacker drained ~483,000 TORN from the governance vault, swapped a large share for ~430 ETH (~$750k–$1M), and later submitted a reversal proposal returning DAO control. The incident directly accelerated Ethereum's adoption of **EIP-6780** (activated in the March 2024 Dencun upgrade), which restricted `SELFDESTRUCT` to delete code/storage only when executed in the same transaction as contract creation.

**Why Immutable Pools Remained 100% Safe:** Tornado Cash Classic's core ETH and ERC-20 mixer pools had permanently burned their operator/admin keys during the May 2020 ceremony. Governance *only* controlled the TORN treasury, relayer registry, and anonymity-mining contracts—never pool deposits, Merkle trees, or verifier addresses. **ZeroCurve adopts this lesson unconditionally:** zero governance token, zero DAO, zero upgrade proxy, zero admin/pause keys from genesis block 0.

### 2.3 Operational Resilience: 1,114-Party Trusted Setup, OFAC / *Van Loon* Ruling, and IPFS/ENS

1. **May 2020 Trusted Setup Ceremony (1,114 Contributors):** Tornado Cash Classic conducted a landmark multi-party computation (MPC) Groth16 trusted setup with **1,114 participants**—meaning Groth16 soundness held so long as at least 1 of 1,114 contributors destroyed their toxic waste—and permanently burned admin keys. While legally decisive for proving immutability (below), an MPC setup still introduces an operational trust assumption and prevents parameter updates without a fresh ceremony. ZeroCurve's STARK requires **zero trusted setup**.
2. **OFAC Sanctions (Aug 2022) → Fifth Circuit *Van Loon* Reversal (Nov 26, 2024) → SDN Delisting (Mar 2025):**
   - On August 8, 2022, U.S. Treasury's OFAC placed Tornado Cash smart contract addresses on the SDN list under IEEPA, citing laundering by North Korea's Lazarus Group.
   - Six users challenged the designation in *Van Loon v. Department of the Treasury*. On **November 26, 2024**, a unanimous three-judge panel of the **U.S. Court of Appeals for the Fifth Circuit** (opinion by Judge Don R. Willett) reversed the district court. Citing the Supreme Court's *Loper Bright v. Raimondo* decision (ending Chevron deference), the court held that IEEPA only authorizes blocking "property" capable of being owned (including the right to exclude). Highlighting Tornado Cash's 1,114-participant ceremony and irrevocable immutability, the panel ruled that **immutable smart contracts are not ownable "property"** under IEEPA.
   - In **March 2025**, OFAC officially removed Tornado Cash smart contracts from the SDN list (while separate DOJ criminal proceedings against individual developers proceeded independently).
3. **Frontend & Infrastructure Censorship Resilience:** Following the 2022 sanctions, GitHub suspended repositories, centralized RPC providers (Infura, Alchemy) blocked pool contract calls, and centralized web domains went offline. Tornado Cash remained accessible solely through **deterministic static frontends pinned to IPFS**, resolved via **ENS** (`.eth` / `.eth.limo`), paired with local CLI provers and user-supplied RPC endpoints. ZeroCurve replicates this architecture from day one: a 100% static, zero-CDN, IPFS-safe (`base: './'`) Vite + `~145 KB` gzip WASM bundle, standalone Rust CLI prover, custom RPC configuration, and Tor `.onion` relayer support.

---

## Pillar 3: Academic Deanonymization & AI/ML Privacy-Leakage Literature

Zero-knowledge proofs guarantee **cryptographic unlinkability** of the smart-contract state transition, *not* end-to-end user anonymity. A decade of empirical blockchain-forensics research proves that user operational mistakes, network metadata, and modern Graph Neural Networks (GNNs) systematically collapse nominal anonymity sets.

### 3.1 Foundational Empirical Studies (Béres et al., Tutela, Wang et al. WWW '23)

1. **Béres, Seres, Benczúr, Quintyne-Collins (2020/2021) — *"Blockchain is Watching You: Profiling and Deanonymizing Ethereum Users"*** ([`https://arxiv.org/abs/2005.14051`](https://arxiv.org/abs/2005.14051), IEEE DAPPS 2021):
   - Demonstrated that Ethereum's account-based model leaks far richer behavioral fingerprints than Bitcoin's UTXO model.
   - Using ENS names as ground truth, built user-profiling models combining **time-of-day activity distributions**, **gas-price preferences**, and **graph representation learning** (`node2vec` / `role2vec`) to cluster addresses belonging to the same entity.
   - Applied these heuristics to Tornado Cash, proving that careless timing, gas-price reuse, and address interactions allow linking deposit and withdrawal addresses directly across the ZK shield.
2. **Wu, McTighe, Wang, Seres, Bax et al. (2022) — *"Tutela: An Open-Source Tool for Assessing User-Privacy on Ethereum and Tornado Cash"*** ([`https://arxiv.org/abs/2201.06811`](https://arxiv.org/abs/2201.06811)):
   - Operationalized academic deanonymization heuristics into an open-source privacy auditor for Ethereum users.
   - Computed **true (effective) anonymity sets** by stripping away compromised deposits/withdrawals linked via address clustering, exact multi-denomination matching, gas-price fingerprints, and TORN anonymity-mining linkages—revealing that a large fraction of Tornado Cash deposits contributed zero real cover to honest users.
3. **Wang, Chaliasos, Qin, Zhou, Gao, Berrang, Livshits, Gervais (2022/2023) — *"On How Zero-Knowledge Proof Blockchain Mixers Improve, and Worsen User Privacy"*** ([`https://arxiv.org/abs/2201.09035`](https://arxiv.org/abs/2201.09035), ACM WWW '23):
   - Formalized **five quantitative linking heuristics** ($H_1$–$H_5$):
     - **$H_1$ (Address Reuse):** Depositing from and withdrawing to the exact same address.
     - **$H_2$ (Improper Withdrawal Sender):** Funding a fresh withdrawal address directly from the depositor (or linked entity) to pay gas instead of using a relayer.
     - **$H_3$ (Related Deposit–Withdrawal Pair):** Tight temporal correlation or behavioral link between depositor and recipient.
     - **$H_4$ (Intermediary Deposit Address):** Using single-purpose transit EOAs that create unique funding graphs.
     - **$H_5$ (Cross-Pool Deposit / Multi-Denomination Fingerprinting):** Splitting an arbitrary sum (e.g., `13.4 ETH` → `1×10 + 3×1 + 4×0.1 ETH`) across fixed pools and recombining the exact sequence on withdrawal.
   - **Headline Quantitative Result:** Combining $H_1$–$H_5$ increased the average probability of correctly linking a depositor to a withdrawer by **+51.94% on Ethereum** and **+108.63% on BSC**.
   - **The Anonymity Mining Paradox:** Proved empirically that Tornado Cash's **TORN anonymity-mining rewards actually *degraded* overall privacy**—financial subsidies attracted privacy-ignorant yield farmers who carelessly reused addresses and claimed TORN rewards to linked wallets, creating a massive false sense of security in the nominal deposit count.

### 3.2 Taxonomy of On-Chain, Off-Chain, and Behavioral Deanonymization Vectors

| Attack Vector | Mechanism | Impact on Effective Anonymity Set | Primary Literature |
|---|---|---|---|
| **Timing Correlation ($H_3$)** | Depositing at block $t$ and withdrawing at $t + \Delta t$ with small $\Delta t$ or during low-activity UTC windows | Collapses anonymity set to $O(1)$–$O(5)$ deposits | Béres et al. (`2005.14051`), Wang et al. (`2201.09035`) |
| **Multi-Denomination Split–Recombine ($H_5$)** | Depositing unusual tuples (e.g., `2×10 + 3×1 + 1×0.1 ETH`) within minutes and withdrawing the same tuple to one recipient | Near-deterministic linkage ($>90\%$ precision on rare tuples) | Wang et al. (`2201.09035`), Tutela (`2201.06811`) |
| **Gas-Price & EIP-1559 Tip Fingerprinting** | Custom `maxPriorityFeePerGas`, wallet-specific gas estimation formulas, or identical nonce/relayer-fee ratios | Clusters addresses across deposits and withdrawals | Béres et al. (`2005.14051`) |
| **Same-Address / Gas-Funding Graph ($H_1, H_2$)** | Sending ETH from depositor to recipient to cover withdrawal gas, or reusing addresses | 100% deterministic break | Wang et al. (`2201.09035`) |
| **Anonymity-Mining Linkage** | Claiming TORN mining rewards to an address linked with deposit/withdrawal activity | Exposes deposit block range + clusters notes | Wang et al. (`2201.09035`), Tutela (`2201.06811`) |
| **CEX Deposit-Address Clustering** | Sweeping withdrawn ETH directly into a KYC exchange deposit address (which clusters with historical exchange sweeps) | Links fresh recipient straight to KYC identity | Béres et al., Chainalysis/forensics |
| **RPC / IP Metadata Correlation** | Browser UI calling `nullifierHashes(h)` or fetching single `Deposit` leaf indices from Infura/Alchemy/public RPC | Links user IP / API key directly to their exact note commitment or nullifier | ZeroCurve `PRIV-WEB-01` audit, Tutela |
| **Relayer IP / Timing Logging** | Submitting proof to a centralized relayer over clearnet HTTP without Tor/mixnet | Relayer learns `(client_IP, nullifierHash, recipient)` | Operational security literature |

### 3.3 Modern AI & Graph Neural Network (GNN) Deanonymization (2024–2026)

Classic heuristic pipelines required hand-crafted rules ($H_1$–$H_5$). By 2024–2026, blockchain forensics shifted to **deep graph learning and transfer learning**, which automate soft-signal correlation across millions of accounts:

- **MixBroker / Mixing Interaction Graph (MIG) Link Prediction:** Frames Tornado Cash deanonymization as node-pair link prediction over a Mixing Interaction Graph combining on-chain transaction topology, gas/fee distributions, token interaction profiles, and temporal features.
- **StealthLink (May 2025) — *"Correlating Account on Ethereum Mixing Service via Domain-Invariant Feature Learning"*** ([`https://arxiv.org/abs/2505.09892`](https://arxiv.org/abs/2505.09892)): Solves the historic bottleneck of mixer ML—scarce and noisy ground-truth deposit/withdrawal labels—by using a **MixFusion** module and adversarial domain-discrepancy minimization to transfer learned behavioral embeddings from abundant Ethereum phishing/anomaly-detection datasets onto Tornado Cash mixing subgraphs.
- **HiLoMix (November 2025) — *"HiLoMix: Robust High- and Low-Frequency Graph Learning Framework for Mixing Address Association"*** ([`https://arxiv.org/abs/2511.07759`](https://arxiv.org/abs/2511.07759)): Constructs a **Heterogeneous Attributed Mixing Interaction Graph (HAMIG)** and runs frequency-aware graph contrastive learning—capturing both low-frequency homophilic neighborhood signals (shared counterparties, DeFi routers, DEX usage) and high-frequency heterophilic behavioral differences—paired with confidence-weighted pseudo-labeling to defeat label noise.
- **Temporal & Heterogeneous Ethereum GNNs (Wu, Zhou, Lin et al.):** Temporal-biased random walks (*T-edge*) and behavior-aware heterogeneous GNNs model dynamic multi-digraph transaction timestamps, active-hour circadian rhythms, and ERC-20/DeFi call patterns to re-identify fresh withdrawal addresses within days of post-withdrawal activity.

### 3.4 Mitigations That Actually Work vs. Privacy Placebos

- **What Actually Works (Defends Against Both Heuristics and GNNs):**
  1. **Multi-Epoch / Deposit-Count Randomized Delays:** Never withdraw until at least $k \ge 5\text{–}20+$ unrelated deposits have occurred in the same pool *and* draw withdrawal delay from a heavy-tailed distribution spanning days/weeks (breaking circadian/time-of-day alignment).
  2. **Standardized Relayer Fees & Zero-Log Tor/`.onion` Relayers:** Eliminates $H_2$ gas-funding links and prevents unique fee-percentage fingerprinting (e.g., standardized fixed relayer fee tiers rather than arbitrary user-typed wei fees).
  3. **Bulk Local Event-Log Sync:** Sync *all* `Deposit` and `Withdrawal` logs locally (or over a private node / Tor) so the RPC never sees which `leafIndex` or `nullifierHash` belongs to the user (already implemented in ZeroCurve `PRIV-WEB-01`).
  4. **Never Recombine Fixed Notes to One Address (or Migrate to Variable-Amount UTXO Pools in `v2.0`):** Each fixed-denomination note must withdraw to an independent fresh address with staggered delays; long-term, variable-amount UTXO shielded pools (like Tornado Nova / Zcash Orchard, rebuilt curve-free) eliminate $H_5$ split-recombine fingerprints structurally.
  5. **Post-Withdrawal Behavioral Compartmentalization:** Never interact immediately with the exact same niche dApps, ENS resolvers, or KYC CEX deposit addresses used by the funding wallet (defeating *HiLoMix* / *StealthLink* neighborhood matching).
  6. **Mixnets / Dandelion++ / Cover Traffic:** Submitting proofs over Tor/`.onion` or Nym/mixnet transport prevents passive ISP/RPC timing correlation.
- **Privacy Placebos (Do NOT Rely On):**
  - *Anonymity-mining token incentives* (actively *worsen* privacy per Wang et al. WWW '23).
  - *Single-hop intermediate EOAs* (trivially collapsed by $H_4$ and GNN 2-hop aggregation).
  - *Zero-knowledge proof alone with instant withdrawal* (zero defense against $H_3$ and *HiLoMix*).

---

## Pillar 4: Post-Quantum & Classical-Break ZK Proof Systems + Hash Cryptanalysis

### 4.1 Why BN254 & Pairing Curves Degraded (exTNFS, AI Classical Search, Shor)

1. **Extended Tower Number Field Sieve (exTNFS):** At **CRYPTO 2016**, **Taechan Kim and Razvan Barbulescu** (*Extended Tower Number Field Sieve: A New Complexity for the Medium Prime Case*) dramatically reduced the complexity of solving the discrete logarithm problem in finite extension fields $\mathbb{F}_{p^n}^*$ of composite degree $n$—directly hitting BN254's embedding degree $k = 12$ target group $\mathbb{F}_{p^{12}}^*$. Subsequent concrete assessments by **Barbulescu & Duquesne** (2019), **Guillevic et al.**, and IETF/CFRG downgraded BN254 from its intended 128-bit security level down to **$\approx 100$ bits classical** (and under conservative cost models / recent assessments, closer to **$\sim 78\text{–}96$ bits**).
2. **December 2026 AI-Assisted Classical Cryptanalysis Cliff:** Justin Drake (Dec 3, 2026) and the Ethereum Foundation advisory by Justin Drake & Antonio Sanso (Dec 6, 2026) warned that AI-guided polynomial selection, relation-collection heuristics, and algebraic search have compressed classical attack horizons on weakened curves like BN254 into immediate operational risk—triggering formal deprecation for high-value ZK protocols.
3. **Quantum Collapse via Shor's Algorithm:** On a CRQC, Shor's algorithm solves ECDLP and pairing target-group DLP in polynomial time $O((\log p)^3)$, breaking **every** elliptic-curve ZK system simultaneously—BN254, BLS12-381, Baby Jubjub, Pasta (Pallas/Vesta), and Helios/Selene—allowing single-block counterfeit minting in any curve-verified privacy pool.

### 4.2 Hash-Based STARKs & Polynomial IOPs (FRI, BCIKS20/23, Circle STARKs, STIR/WHIR, Ligero/Brakedown)

Hash-based Interactive Oracle Proofs (IOPs) require **zero elliptic curves, zero pairings, and zero trusted setup**, resting exclusively on collision/preimage resistance of cryptographic hash functions (Keccak-256) and algebraic coding theory (Reed-Solomon proximity).

#### Core FRI / DEEP-ALI Soundness Theory (Proven vs. Conjectured Bounds)
- **Foundational Specifications:** StarkWare Team, *ethSTARK Documentation (v1.2)* ([`ePrint 2021/582`](https://eprint.iacr.org/2021/582)) and Ulrich Haböck, *A Summary on the FRI Low Degree Test* ([`ePrint 2022/1216`](https://eprint.iacr.org/2022/1216)).
- **BCIKS20 / BCIKS23 Proximity Gaps:** Eli Ben-Sasson, Dan Carmon, Yuval Ishai, Swastik Kopparty, and Shubhangi Saraf, *"Proximity Gaps for Reed-Solomon Codes"* ([`ePrint 2020/654`](https://eprint.iacr.org/2020/654), FOCS 2020 / JACM 2023).
  - **Conjectured Capacity Bound** (ethSTARK Conjecture 2.3): Assumes Reed-Solomon proximity gaps hold up to capacity $\delta < 1 - \rho$, giving per-query soundness error $\rho$ and small commit error $\frac{L+R}{F}$. For ZeroCurve `5/7/34/20` ($\rho=1/32, q=34, w=20$ over $\mathbb{F}_{p^4}$), query+PoW error is $2^{-190}$ classical ($2^{-180}$ PQ), so conjectured union soundness is capped at **111.57 bits** solely by the OOD/AIR term $\frac{M_{\text{AIR}}-1+d_{\max}}{|\mathbb{F}_{p^4}|}$.
  - **Proven Johnson Bound:** Proven unconditionally up to the Johnson radius $\delta < 1 - \sqrt{\rho}$, giving query+PoW soundness $-\log_2(\sqrt{\rho}) \cdot q + w$ (**105.00 bits** classical / **95.00 bits** PQ for ZeroCurve `5/7/34/20`).
  - **Why Strict BCIKS20 Over $\mathbb{F}_{p^4}$ Caps Near ~69–76 Bits, While $\mathbb{F}_{p^5}$ / $\mathbb{F}_{p^6}$ Breaks Past 100–128 Bits:** Under BCIKS20 Theorems 1.4, 1.5, and 7.2 for parameterized curves of degree $L$ (in ZeroCurve, $L = 59$ from batching $2 \times 27 + 6 - 1$ DEEP terms with powers of $\gamma$), optimizing slack parameter $m \ge 3$ ($1-\delta = \sqrt{\rho}(1+\frac{1}{2m})$) yields a commit-phase error term
    $$\varepsilon_{\text{commit}} = \frac{(m + \tfrac{1}{2})^7 \bigl(L\,|D_0|^2 + \sum_{r=0}^{R-1} |D_r|^2\bigr)}{3\,\rho^{3/2}\,|\mathbb{F}_{p^k}|}.$$
    Because $|D_0|^2 = 2^{30}$ (at $N=1024, \rho=1/32$) and $(m+1/2)^7 L / (3\rho^{3/2})$ consumes $\approx 24.5$ bits, dividing by $|\mathbb{F}_{p^4}| \approx 2^{123.95}$ leaves a **strict proven ceiling of 69.47 bits** (`76.46 b` at $\rho=1/8$) regardless of how many queries $q$ are added!
    - Upgrading to **$\mathbb{F}_{p^5} = \mathbb{F}_p[X]/(X^5 + X^2 - 1)$** ($|\mathbb{F}_{p^5}| \approx 2^{154.94}$, +31 bits of field size, packing in 160 bits of one EVM word) immediately raises strict BCIKS20 soundness by +31 bits to **103.93 bits PQ** (and $>110$ bits with affine-space batching removing the factor $L = 59$).
    - Upgrading to **$\mathbb{F}_{p^6}$** ($2^{185.93}$) or **$\mathbb{F}_{p^8} = \mathbb{F}_p[X]/(X^8 - 3)$** ($2^{247.91}$, packing 8 limbs in one 256-bit EVM word) pushes strict proven BCIKS20 post-quantum soundness past **128 bits** (`129.74 b`+ at $\mathbb{F}_{p^6}, q=64, w=24$).

#### Next-Generation Hash-Based IOPs & Polynomial Commitments
- **Circle STARKs & `Stwo`:** Ulrich Haböck, David Levit, Shahar Papini, *"Circle STARKs"* ([`ePrint 2024/278`](https://eprint.iacr.org/2024/278)). Replaces smooth multiplicative subgroups with the circle curve $x^2 + y^2 = 1$ over Mersenne-31 ($p = 2^{31}-1$), eliminating 2-adicity constraints and powering StarkWare's ultra-fast **`Stwo`** prover. (KoalaBear $2^{31}-2^{24}+1$ achieves comparable 31-bit SIMD proving speed while retaining standard radix-2 FFTs, simplifying EVM Solidity verification.)
- **STIR & WHIR (`sol-whir-p3`):**
  - **STIR** (Gal Arnon, Alessandro Chiesa, Giacomo Fenzi, Eylon Yogev, *"STIR: Reed–Solomon Proximity Testing with Fewer Queries"*, [`ePrint 2024/390`](https://eprint.iacr.org/2024/390), CRYPTO 2024): Boosts code rate at every folding round via domain shifting, slashing query complexity below FRI.
  - **WHIR** (Arnon, Chiesa, Fenzi, Yogev, *"WHIR: Reed–Solomon Proximity Testing with Super-Fast Verification"*, [`ePrint 2024/1586`](https://eprint.iacr.org/2024/1586), EUROCRYPT 2025): Unifies STIR's rate-boosting with BaseFold's sumcheck folding for constrained Reed-Solomon codes, delivering sub-millisecond verification and substantially smaller proofs (`< 80 KiB`). EVM Solidity verifiers (`ethereum/sol-whir-p3`, `privacy-ethereum/sol-whir`, and ZeroCurve's own prototyped `WhirVerifier.sol`) already target KoalaBear/BabyBear over `ext4`.
- **Ligero & Brakedown:** Ames, Hazay, Ishai, Venkitasubramaniam (*Ligero*, ACM CCS 2017) and Golovnev, Lee, Setty, Thaler, Wahby (*Brakedown*, [`ePrint 2021/1043`](https://eprint.iacr.org/2021/1043)) achieve linear-time $O(N)$ field-agnostic hash-based commitments using tensor/expander linear codes, but suffer $O(\sqrt{N})$ proof sizes (hundreds of KB to MBs)—unsuitable for Ethereum L1's `128 KiB` DevP2P `txMaxSize` cap compared to FRI/WHIR's $O(\log^2 N)$ proofs.

### 4.3 Three-Layer Zero-Knowledge Blinding Pitfalls in Small-Field STARKs

- **Key Literature:** Ulrich Haböck and Al Kindi, *"A note on adding zero-knowledge to STARKs"* ([`ePrint 2024/1037`](https://eprint.iacr.org/2024/1037)) and StarkWare *ethSTARK* §5.10 ([`ePrint 2021/582`](https://eprint.iacr.org/2021/582)).
- **Why Naive Trace-Only Blinding Fails:** Adding random rows to the execution trace alone does *not* yield zero-knowledge in a univariate DEEP-ALI + FRI STARK:
  1. **Trace Opening Leak:** Each FRI query opens $(x_i, -x_i)$ and implicitly constrains $T(gx_i), T(-gx_i)$ through $Q(\pm x_i)$, plus 2 $\mathbb{F}_{p^4}$ OOD evaluations ($8$ base-field equations)—requiring strictly $> 4q + 8$ blinding rows per secret column (`288 > 144` in ZeroCurve `5/7/34/20`).
  2. **Quotient Chunk Boundary Leak:** Splitting $Q(X) = \sum_k X^{Nk} Q_k(X)$ without overlapping blinding leaks exact linear relations across chunks at the opened points. Overlapping chunks (`QUOTIENT_CHUNKS = 5`, stride `896`, overlap `128`, blinded by 4 degree-$<128$ telescoping polynomials $B_0..B_3$) restore full surjectivity whenever $2q + 1 < 128$ (`69 < 128` at $q=34$).
  3. **FRI Layer & Final-Poly Leak:** Without an independent full-degree masking polynomial $M(X)$ batched into DEEP, intermediate FRI folding layers and `finalPoly` correlate deterministically with $T$ and $Q$.
  4. **Off-by-One Degree Slack & OOD Exclusion:** Failing to tighten DEEP via $D'(X) = X \cdot D(X)$ or failing to exclude $z \in \{0\} \cup H \cup D_0 \cup g^{-1}D_0$ breaks either soundness or ZK simulatability.
- **Validation of ZeroCurve:** ZeroCurve's `C-03`, `C-05`, and `C-10` audit fixes implement the exact 3-layer Haböck/ethSTARK defense, verified by exact $\mathbb{F}_p$ Gaussian-elimination surjectivity tests (`144/144` Layer 1, `276/276` Layer 2, full 7-round Vandermonde Layer 3).

### 4.4 Poseidon2 Algebraic Cryptanalysis (CRITICAL FOR ZEROCURVE)

ZeroCurve's in-circuit Merkle tree, note commitment, and nullifier hash all rely on **Poseidon2-KoalaBear16** (Plonky3 `default_koalabear_poseidon2_16()`: $p = 2^{31} - 2^{24} + 1$, width $t = 16$, S-box $x \mapsto x^3$, $R_F = 8$ external rounds + $R_P = 20$ internal rounds = **28 total rounds**). Monitoring Poseidon2 cryptanalysis is therefore **mission-critical**.

#### Timeline of Major 2023–2026 Cryptanalysis Results
1. **Poseidon2 Specification (2023):** Lorenzo Grassi, Dmitry Khovratovich, Markus Schofnegger, *"Poseidon2: A Faster Version of the Poseidon Hash Function"* ([`ePrint 2023/323`](https://eprint.iacr.org/2023/323), AFRICACRYPT 2023). Replaced full MDS matrices in internal rounds with $M_I = \mathbf{1}\mathbf{1}^T + \operatorname{Diag}(V)$ and added an initial linear layer for faster native/circuit evaluation.
2. **HADES Algebraic Analysis (2023):** Tomer Ashur, Thomas Buschman, Mohammad Mahzoun, *"Algebraic Cryptanalysis of HADES Design Strategy: Application to POSEIDON and Poseidon2"* ([`ePrint 2023/537`](https://eprint.iacr.org/2023/537)). Mapped Gröbner-basis degree growth across partial rounds, establishing tighter algebraic modeling baselines.
3. **Ethereum Foundation Poseidon Cryptanalysis Initiative (2024–2026):** Managed by EFPG (George Kadianakis, Dmitry Khovratovich, Antonio Sanso; advisory board Eli Ben-Sasson, Jean-Philippe Aumasson, Daira-Emma Hopwood, Daniel Lubarov, Ron Rothblum — [`poseidon-initiative.info`](https://www.poseidon-initiative.info)). Deployed structured CICO bounties, Gröbner-basis grants, and Phase 2 targets specifically over **KoalaBear (`Poseidon2-31k`, $t=16, \alpha=3$)**.
4. **Subspace-Trail Gröbner Basis Attacks (2025):** Lorenzo Grassi, Katharina Koschatko, Christian Rechberger, *"Poseidon and Neptune: Gröbner Basis Cryptanalysis Exploiting Subspace Trails"* ([`ePrint 2025/954`](https://eprint.iacr.org/2025/954), IACR *ToSC*). Exploited invariant subspace trails to linearize partial rounds; showed original security formulas could either under- or overestimate required rounds depending on instantiation, and demonstrated that compression-mode preimage security does not always reduce cleanly to standard CICO.
5. **Graeffe-Transform Interpolation & FFT Memory Lower Bounds (2025):** Ziyu Zhao and Jintai Ding, *"Breaking Poseidon Challenges with Graeffe Transforms and Complexity Analysis by FFT Lower Bounds"* ([`ePrint 2025/950`](https://eprint.iacr.org/2025/950)). Accelerated univariate root-finding on round-reduced CICO challenges by **$>2^{13}\times$** in wall-clock time—*yet simultaneously proved* that memory-access / NTT lower bounds scale at least as **$N^{4/3}$**, meaning memory bandwidth is a far harsher practical wall against large-degree interpolation attacks than naive RAM-model estimates assumed!
6. **Resultant-Based Attacks on EF KoalaBear Bounties (Early 2026):** Antoine Bak, Augustin Bariant, Aurélien Boeuf, Maël Hostettler, Guilhem Jazeron, *"Claiming bounties on small scale Poseidon and Poseidon2 instances using resultant-based algebraic attacks"* ([`ePrint 2026/150`](https://eprint.iacr.org/2026/150)). Solved the EF KoalaBear Poseidon2 **32-bit bounty** ($R_F = 6, R_P = 4$ — **10 out of 28 rounds**) via bivariate resultant CICO-2 elimination at $\sim 2^{32}$ complexity (following claimed 24-bit $R_F=4, R_P=1$ and 28-bit $R_F=4, R_P=3$ tiers).
7. **"Midpoint Reset" Full-Round Adaptive-MDS Collision (Mid-2026):** Demonstrated an explicit 28-round collision on KoalaBear Poseidon *only when an attacker can adaptively choose the MDS matrix after round constants are fixed* (canceling the midpoint against round constants across cubic S-boxes). **Not applicable** to Plonky3's fixed Grain-LFSR round constants + fixed Poseidon2 linear layers, but a stark warning never to allow user-chosen or non-standard linear layers.

#### Safety Margin & Mode-of-Operation Verdict for ZeroCurve
- **Round Margin:** Practical algebraic/resultant attacks on KoalaBear width-16 ($x^3$) currently reach **$R_F=6, R_P=4$ (10 rounds)** vs. ZeroCurve's **$R_F=8, R_P=20$ (28 rounds)**—an **18-round security margin** (16 internal + 2 external rounds). No attack threatens full-round Plonky3 Poseidon2-KoalaBear16.
- **Davies-Meyer vs. Sponge Mode:** ZeroCurve's audit finding `C-01` proved that **raw truncated permutation `P(L||R)[0..8]` is trivially invertible in $50\,\mu\text{s}$** over KoalaBear (since $\gcd(3, p-1) = 1$ and $M_E, M_I$ are invertible). ZeroCurve's hardened constructions—**Davies-Meyer feed-forward** `(P(L||R) + L + R)[0..8]` for 2-to-1 Merkle/nullifier compression and a **capacity-8 (240-bit fixed `IV_COMMIT`) 2-permutation sponge** for note commitments—eliminate raw permutation inversion and achieve $O(p^4) \approx 2^{124}$ indifferentiability in the ideal-permutation model.
- **When SHA-256 / Keccak / BLAKE3 Is Safer vs. Poseidon2:** In mid-2026, Ethereum core researchers began steering *consensus-layer* commitments back toward battle-tested hashes (SHA-256, Keccak, BLAKE3) as lookup-accelerated provers (Binius, Jolt, Stwo) closed the binary-hash gap. **ZeroCurve already captures the best of both worlds:**
  - **Outside the AIR (Fiat-Shamir transcript & all STARK/FRI Merkle commitments):** Pure **Keccak-256** (full 32-byte digests, RFC-6962 `0x00`/`0x01`). Even a future algebraic break in Poseidon2 **cannot forge a STARK proof** of a false AIR trace!
  - **Inside the AIR (Merkle path, commitment, nullifier):** Poseidon2-KoalaBear16 keeps trace length at $N = 1024$, enabling `~1.2 s` native / `~5.4 s` browser WASM proving and `120.8 KB` L1-P2P proofs. If EFPG Phase 2 ever erodes Poseidon2-KoalaBear16's margin, ZeroCurve can raise $R_P$ (e.g., $20 \to 26$ with minimal row impact inside the existing 32-row block schedule!) or migrate `v2.0` to a lookup-table BLAKE3/Keccak AIR.

### 4.5 Lattice-Based SNARKs & Folding Schemes (LaBRADOR, Greyhound, LatticeFold+, Neo)

Lattice-based SNARKs (Module-SIS / Ajtai commitments) are the primary post-quantum alternative to hash-based STARKs. Comparing late-2026 maturity explains why ZeroCurve chose hash-based STARKs for Ethereum L1:

| System | Reference & Authors | Proof Size | Verifier Complexity | Late-2026 Maturity & L1 EVM Viability |
|---|---|---|---|---|
| **LaBRADOR** | [`ePrint 2022/1341`](https://eprint.iacr.org/2022/1341) (Beullens & Seiler, CRYPTO '23) | ~50 KB | $O(\sqrt{N})$ / heavy ring ops | Compact proofs, but 2026 security audits flagged subtle NTT-ring soundness pitfalls; no practical EVM verifier |
| **Greyhound** | [`ePrint 2024/1293`](https://eprint.iacr.org/2024/1293) (Nguyen & Seiler, CRYPTO '24) | 53–93 KB (up to $N=2^{30}$) | Sublinear $O(\sqrt{N})$ via LaBRADOR | Major lattice PCS breakthrough, but matrix-vector / ring-NTT arithmetic is prohibitively expensive in EVM Solidity |
| **LatticeFold / LatticeFold+** | [`ePrint 2024/257`](https://eprint.iacr.org/2024/257) & [`ePrint 2025/247`](https://eprint.iacr.org/2025/247) (Boneh & Chen) | Compact IVC fold | Sumcheck + algebraic range proof | 5–10× faster than LatticeFold via double commitments; designed for off-chain IVC / recursion, not raw L1 verification |
| **Neo / SuperNeo** | [`ePrint 2025/294`](https://eprint.iacr.org/2025/294) & [`ePrint 2026/242`](https://eprint.iacr.org/2026/242) (Nguyen & Setty) | Pay-per-bit Ajtai CCS | Sumcheck over small fields | Eliminates NTTs / cyclotomic packing overhead for Goldilocks/small fields; cutting-edge research, pre-production for L1 EVM |
| **ZeroCurve FRI STARK** | BCIKS20 [`2020/654`](https://eprint.iacr.org/2020/654) + Haböck [`2024/1037`](https://eprint.iacr.org/2024/1037) | **120.8 KB** (`< 128 KiB` L1 P2P) | **5.77M verifier gas (`18.7 KB` Solidity)** | **Live-verified on Ethereum Sepolia L1 today**; relies solely on Keccak-256 + coding theory |

**Verdict:** Lattice SNARKs are rapidly maturing for off-chain recursive IVC, PQ signature aggregation, and verifiable FHE, but **hash-based STARKs (FRI/WHIR) remain the only battle-tested, live-verifiable post-quantum proof system on Ethereum L1 in December 2026**.

### 4.6 Post-Quantum Wallets & Ethereum L1 Execution/Consensus Integration

- **Consensus Layer (`pq-devnet-2`):** ethPandaOps and the EF Post-Quantum team scaled `pq-devnet-2` to **65,536 validators across 182 nodes**, validating **`leanXMSS`** hash-based validator signatures folded by **`leanVM`** STARKs with ERC-8517/ERC-8519 keystores (targeting full Ethereum PQ consensus protection by ~2029).
- **Execution Layer (`bogota-devnet-2`, Hegotá Fork & Account Abstraction):**
  - **ERC-4337** (Account Abstraction bundlers/`EntryPoint`) + **EIP-7702** (Pectra EOA code delegation) + **EIP-8141** (Frame Transactions) provide the migration highway for PQ user accounts.
  - **Draft PQ Account & Precompile Standards:** **ERC-8801** (PQ smart accounts), **EIP-8355** (ML-DSA / Dilithium precompile), **EIP-8800** (SLH-DSA / SPHINCS+ precompile), **EIP-8298** (`SETCODEFROM`), **EIP-8151** (Account-Code-Restricted `ecRecover` closing the `t/26358` permit hole), and enshrined **`leanSPHINCS`** + hardware-friendly **Falcon** research.
  - **ZeroCurve Compatibility:** ZeroCurve's `StarkPool.withdraw()` sends ETH via returndata-free assembly `call` to any `recipient` address (EOA or smart contract wallet). Once ERC-8801 / Hegotá PQ smart accounts go live, ZeroCurve users can withdraw directly to native PQ accounts with **zero changes to `StarkPool.sol`**.

---

## Pillar 5: Competitive & Ecosystem Privacy Landscape (Late 2026)

### 5.1 Side-by-Side Architecture & Cryptographic Comparison Matrix

| Protocol (Late 2026) | Layer & Trust Model | Proof System & Curves | Curve-Free / PQ Safe? | Amount Model | Compliance / Association Model | L1 Gas / Proof Footprint | Anonymity Set & Maturity |
|---|---|---|---|---|---|---|---|
| **ZeroCurve (`v0.1.1-alpha`)** | **Ethereum L1 native**, immutable, 0 admin keys | **DEEP-ALI + FRI STARK** (KoalaBear, Poseidon2-16, Keccak-256) | **100% Curve-Free** (PQ-safe; $\mathbb{F}_{p^5}$ upgrade pre-mainnet) | Fixed (`0.01 / 0.1 / 1 / 10 ETH`) | Permissionless minimal v1 (optional immutable v2 ASPs) | `120.8 KB` proof (`<128 KiB` P2P); `~2.5M` dep / `~7.9M` wdr | Sepolia testnet live (`0` external audits yet) |
| **Tornado Cash Classic** | Ethereum L1 native, immutable | Groth16 over **BN254** + Baby Jubjub Pedersen + MiMC | **NO** (Dec 2026 BN254 advisory + **7×** `t/26329` shrinkage) | Fixed (`0.1 / 1 / 10 / 100 ETH`) | Permissionless (OFAC delisted Mar 2025) | `256 B` proof; `~1.0M` dep / `~300k` wdr | Largest historical L1 set, now deprecated due to BN254 |
| **Privacy Pools (0xbow v1 & v2)** | Ethereum L1 + L2s (Arb, Base, OP, BNB) + Aztec bridge | Groth16 over **BN254** | **NO** (exposed to Dec 2026 BN254 advisory) | v1 fixed/partial; v2 multi-asset UTXO + Aave yield | **Association Set Providers (ASPs)** / Proof of Innocence (Buterin et al.) | Low L1/L2 SNARK gas (`~300k–500k`) | Production live across L1/L2s; needs curve migration |
| **RAILGUN** | Ethereum L1 & EVM L2s (shielded DeFi) | Groth16 over **BN254** | **NO** (explicitly flagged in Dec 2026 BN254 advisory) | Variable-amount UTXO + arbitrary DeFi calls | **Private Proofs of Innocence (PPOI)** (list-based screening) | `~400k–1M+` gas depending on DeFi action | High TVL shielded DeFi; acute BN254 migration urgency |
| **Starknet STRK20** | **Starknet L2** (sequencer / L2 bridge) | **Circle STARKs (`Stwo`)**, hash-based | **Yes (STARK-native)** (inherits L2 bridge/sequencer trust) | Variable-amount private ERC-20, swaps (Ekubo), staking | Opt-in viewing/compliance hooks for private stablecoins | Very low L2 fees (amortized STARK batching) | Live L2 native privacy; not L1-native immutable |
| **Aztec (Alpha)** | **Aztec L2** privacy ZK-rollup | UltraHonk / Noir (**BN254** currently + **Oxide** TEE safety net) | **In Progress** (PQ roadmap targeting end of 2030) | Programmable private smart contracts + 0xbow Privacy Pools | Programmable / ASP-compatible via 0xbow integration | L2 rollup amortization | Alpha phase; strongest programmable privacy UX |
| **Zcash (Orchard)** | Sovereign L1 UTXO chain | **Halo 2** over **Pasta** (Pallas/Vesta) curves (no trusted setup) | **NO** (quantum-vulnerable curves; Shielded Labs **Epoch** / Binius PQ R&D) | Variable-amount shielded UTXO (`~620k`+ ZEC) | Optional viewing keys / selective disclosure | Native L1 tx fees (non-EVM) | Battle-tested shielded pool; not ETH-native |
| **Monero (FCMP++)** | Sovereign L1 UTXO chain (mandatory default privacy) | **Curve Trees** (Helios/Selene) + Generalized Bulletproofs | **NO** (classical curves; PQ roadmap: Jamtis + FRI + SPHINCS+ + MIKE) | Variable-amount Confidential Transactions | None (fungible default privacy) | Native L1 tx fees (non-EVM) | **150M+ output full-chain anonymity set** (beta stressnets 2025–2026) |
| **EIP-7503 (Wormholes / ERC-8065)** | Proposed Ethereum L1 hard fork / ERC-8065 wrapper | Proof-system agnostic (ZK inclusion of burn address) | Depends on verifier (vulnerable to **160-bit birthday attack**, `t/23728`) | Arbitrary ETH / wrapped token burns | Plausible deniability on burn; optional ASP on remint | Requires L1 hard fork (or wrapper contract) | Research / prototype (`ZWToken` Dual-Mode Remint `t/24566`) |

### 5.2 Protocol-by-Protocol Strategic Assessment

- **ZeroCurve's Unique Strategic Niche:** In December 2026, **no other live Ethereum L1 privacy pool is simultaneously curve-free, trusted-setup-free, immutable, and verified directly on L1 without an outer BN254 wrapper.**
  - **Privacy Pools (0xbow)** and **RAILGUN** lead in compliance UX (ASPs / PPOI) and DeFi composability, *but* both remain anchored to BN254 Groth16—making them directly vulnerable to the December 6, 2026 classical-break advisory.
  - **Starknet STRK20** shares ZeroCurve's curve-free STARK philosophy (via `Stwo`), *but* requires bridging assets onto Starknet L2 rather than holding immutable L1 ETH.
  - **Aztec** leads in general private smart contracts and bridged 0xbow Privacy Pools, *but* relied on BN254 (requiring its emergency **Oxide** TEE safety net) with full PQ migration slated for 2030.
  - **Zcash (Orchard)** and **Monero (FCMP++)** set the gold standard for variable-amount UTXO privacy and massive anonymity sets (`150M+` outputs in FCMP++), *but* remain non-Ethereum sovereign chains still dependent on classical elliptic curves (Pasta / Helios-Selene) while researching multi-year PQ transitions (Shielded Labs Epoch; Monero Jamtis+FRI).
  - **EIP-7503 (Wormholes)** offers the theoretical ideal of plausible deniability on deposit, *but* remains blocked from L1 enshrinement by the 160-bit address birthday-attack inflation vector (`t/23728`).

---

## Pillar 6: Actionable Engineering & Security Roadmap for ZeroCurve (`v0.1` → `v1.0` → `v2.0`)

### 6.1 Literature-to-ZeroCurve Action Matrix

| Source / Attack / Research Milestone | Concrete Threat or Breakthrough | ZeroCurve `v0.1.1-alpha` Posture | Required Action / Target Version |
|---|---|---|---|
| **EF Dec 6, 2026 Advisory & exTNFS (Kim–Barbulescu '16)** | Classical/AI + quantum BN254 pairing break → single-block 100% pool drain | **DEFEATED** — Zero elliptic curves, zero pairings, zero BN254 wrappers | Maintain strict zero-curve invariant in CI/audits |
| **`ethresear.ch/t/26329` (Dec 2026)** | Baby Jubjub Pedersen 2.6-bit shortfall → **7×** retroactive anonymity shrinkage | **DEFEATED** — Non-linear Poseidon2 sponge + Davies-Meyer + full $[0,p)^8$ sampling | Maintain 1× zero-degradation invariant in v2 UTXO design |
| **Audit `C-01` (Raw Poseidon2 Inversion)** | Truncated `Poseidon2_16(L\|\|R)[0..8]` invertible in $50\,\mu\text{s}$ → 100% drain | **DEFEATED** — Davies-Meyer `P(L\|\|R)+L+R` + 2-perm `IV_COMMIT` sponge + `ZERO_VALUE` | External formal verification of AIR constraints (`v1.0`) |
| **Haböck & Kindi `2024/1037` / ethSTARK §5.10** | Unblinded quotient chunks & FRI layers break STARK zero-knowledge | **DEFEATED (`C-03`, `C-10`)** — 3-layer blinding (288 rows, 5 overlap $Q$, FRI mask $M$, $D'=XD$) | Independent human review of ZK simulator & CSPRNG (`v1.0`) |
| **May 2023 TORN Governance Takeover** | `CREATE2` + `SELFDESTRUCT` metamorphic proposal minting 1.2M DAO votes | **DEFEATED** — Zero DAO, zero token, zero admin/owner/proxy keys from genesis | Preserve strict immutability across all future deployments |
| **DevP2P `128 KiB` `txMaxSize` Cap** | Standard L1 P2P mempools reject RLP transactions $> 131,072$ bytes | **DEFEATED** — `5/7/34/20` produces `120,756 B` proof (`~121.1 KiB` RLP tx) + CI guards | Enforce `< 128 KiB` guard through $\mathbb{F}_{p^5}$/WHIR upgrades |
| **Single-Nullifier RPC Leak (`PRIV-WEB-01`)** | Public RPC correlates IP with pasted note via `nullifierHashes(h)` | **DEFEATED** — Bulk local `Withdrawal` event sync + AES-256-GCM notes + `.onion` relayer | Add optional Tor/light-client sync documentation (`v1.0`) |
| **BCIKS20 (`2020/654`) Commit Ceiling** | $\mathbb{F}_{p^4} \approx 2^{124}$ caps strict proven BCIKS20 soundness at **69.47 b** | **OPEN PRE-MAINNET GATE** (conjectured `111.6b` / Johnson `105.0b` OK; strict BCIKS20 `< 100b`) | **P0 (`v1.0`):** Upgrade extension field to $\mathbb{F}_{p^5}$ (`>100b` PQ) or $\mathbb{F}_{p^6}$/$\mathbb{F}_{p^8}$ (`>128b` PQ) + affine-space DEEP |
| **EF Poseidon Initiative (`2025/950`, `2025/954`, `2026/150`)** | Resultant CICO-2 broke 10/28 KoalaBear rounds (`32b` bounty); subspace-trail GB models | **18-ROUND MARGIN** (`R_F=8, R_P=20`); Keccak-256 isolates STARK soundness | **P0 (`v1.0`):** External cryptanalyst audit of $R_P=20$ margin; evaluate $R_P=24\text{–}26$ (fits existing 32-row block!) |
| **PSE LeanIMT (`@zk-kit/lean-imt.sol`)** | Fixed depth-20 empty-branch hashing costs `2.45M–2.56M` L1 deposit gas | **NOT YET INTEGRATED** (uses fixed depth-20 `IncrementalMerkleTree.sol`) | **P0/P1 (`v1.0`):** Adopt LeanIMT (active height $\lceil\log_2(n+1)\rceil$) to slash early/mid deposit gas by ~40–65% |
| **Béres (`2005.14051`), Wang (`2201.09035`), *StealthLink* (`2505.09892`), *HiLoMix* (`2511.07759`)** | Timing, split-recombine, gas fingerprints, and GNN graph clustering collapse effective anonymity | **PARTIAL** (Privacy Hygiene Coach warns `< 5` deposits; fixed denominations) | **P0 (`v1.0`):** Randomized multi-epoch scheduling UX, standardized fixed relayer fee tiers, GNN-aware warnings; **P2 (`v2.0`):** curve-free UTXO |
| **`ethresear.ch/t/26358` (Dec 6, 2026)** | 93% of permit tokens + Seaport + Safe honor legacy `ecrecover` on migrated EOAs | **MITIGATED BY POLICY** (fresh recipient EOA guidance) | **P0 (`v1.0`):** Enforce fresh zero-nonce recipient check in UI + document EIP-8151/Hegotá PQ account migration |
| **WHIR (`2024/1586`) / STIR (`2024/390`) / `sol-whir-p3`** | Rate-boosted sumcheck proximity cuts proof size `< 80 KiB` and EIP-7623 calldata gas | **PROTOTYPED** (`WhirVerifier.sol` audited/fixed in `C-06`, not yet wired to main verifier) | **P1 (`v1.5`):** Replace radix-2 FRI with WHIR to cut withdrawal gas from `~7.9M` toward `< 4M` and keep $\mathbb{F}_{p^5}$/$\mathbb{F}_{p^6}$ `< 128 KiB` |
| **Privacy Pools (Buterin et al. 2023/2024; 0xbow)** | Voluntary Association Set membership proofs without admin blacklists | **DEFERRED BY DESIGN** (`v0.1` is minimal immutable pool) | **P2 (`v2.0`):** Separate immutable companion deployment adding dual-root ASP membership inside the same Poseidon2 AIR |
| **EIP-8288 (`t/26263`) & EIP-7503 (`t/23728`, `t/24566`)** | In-mempool recursive STARK folding; burn-address plausible deniability | **RESEARCH HORIZON** | **P2 (`v2.0`):** Native EIP-8288 frame/proof compatibility + monitor Dual-Mode Remint / Beacon-chain wormhole fixes |

### 6.2 Prioritized Engineering Roadmap (`v0.1` → `v1.0` Mainnet Gate → `v2.0`)

#### Phase 1 — `v1.0` Mainnet Security Gate (Mandatory Before Any Mainnet ETH)
1. **Extension-Field Upgrade ($\mathbb{F}_{p^5}$ or $\mathbb{F}_{p^6}$/$\mathbb{F}_{p^8}$) + Affine-Space DEEP Batching:**
   - Replace $\mathbb{F}_{p^4}$ challenges with quintic trinomial $\mathbb{F}_{p^5} = \mathbb{F}_p[X]/(X^5 + X^2 - 1)$ (160-bit single-word EVM packing, **103.93-bit strict BCIKS20 PQ**, `142.56-bit` conjectured) or $\mathbb{F}_{p^8} = \mathbb{F}_p[X]/(X^8 - 3)$ (256-bit single-word packing, **>128-bit strict BCIKS20 PQ**).
   - Switch DEEP batching from powers of $\gamma$ (parameterized curve degree $L = 59$) to independent / affine-space batching to shave $\log_2(59) \approx 5.9$ bits off the BCIKS20 commit denominator.
   - Verify proof size stays strictly `< 128 KiB` DevP2P cap (e.g., via higher blowup or pairing with WHIR below).
2. **Poseidon2-KoalaBear16 Cryptanalysis Review & Optional Free Round-Margin Bump:**
   - Commission external cryptographic review specifically checking Plonky3's $R_F=8, R_P=20$ parameters against EFPG Phase 2 (`2025/954`, `2025/950`, `2026/150`).
   - *Key Architectural Opportunity:* ZeroCurve's AIR allocates **32 rows per Poseidon2 block** (`8` external + `20` internal + `4` feed-forward/carry/routing steps). Confirming whether $R_P = 20$ provides ample 128-bit margin—or evaluating $R_P = 22\text{–}24$ if cryptanalysts recommend extra headroom—should be locked before immutable Mainnet deployment.
3. **Two Independent External Human Audits + Reproducible Builds + Bug Bounty:**
   - Audit 1: Cryptography, STARK soundness, Poseidon2 AIR completeness, 3-layer ZK blinding.
   - Audit 2: Solidity + Yul assembly (`StarkVerifier`, `StarkPool`, `KeccakTranscript`, `KeccakMerkleVerifier`), memory safety, and pool invariants.
   - Ship deterministic reproducible `prover-wasm` & `prover-zk` builds with signed SHA-256 manifests and IPFS CIDs.
4. **LeanIMT Deposit Gas Optimization:**
   - Adopt a Davies-Meyer Poseidon2 **LeanIMT** (inspired by PSE `@zk-kit/lean-imt.sol`) so deposits hash only active depth $\lceil \log_2(\text{nextIndex} + 1) \rceil$ instead of 20 levels on every insertion—cutting early-pool L1 deposit gas from `~2.5M` down toward `~0.6M–1.4M` while preserving depth-20 padded circuit compatibility.
5. **Anti-AI / Anti-GNN Client UX & Fresh-Address Enforcement:**
   - Upgrade Privacy Hygiene Coach with GNN-aware guardrails: warn on `< 10` subsequent deposits, warn on short wall-clock delays (`< 24h`), warn on multi-note same-recipient withdrawals ($H_5$), standardize relayer fee tiers (preventing unique-fee fingerprinting), and enforce an explicit UI warning if the withdrawal recipient has `nonce > 0` or prior outgoing transactions (defending against both `t/26358` `ecrecover` permit leaks and quantum EOA public-key exposure).

#### Phase 2 — `v1.5` Proof Compression & Gas Efficiency
6. **WHIR Polynomial Commitment Migration (`WhirVerifier.sol` / `sol-whir-p3`):**
   - Replace radix-2 FRI with **WHIR** ([ePrint 2024/1586](https://eprint.iacr.org/2024/1586)) to compress proof size from `120.8 KB` to **`< 65–80 KiB`**, cutting EIP-7623 calldata floor gas and total L1 withdrawal gas from `~7.9M` toward **`< 4M gas`** while simultaneously giving plenty of byte headroom for $\mathbb{F}_{p^5}$ / $\mathbb{F}_{p^6}$ challenges!

#### Phase 3 — `v2.0` Ecosystem & Native Ethereum L1 PQ Convergence
7. **Opt-In Companion Privacy Pools v2 (Curve-Free Association Sets):**
   - Deploy a separate, immutable companion pool supporting **Buterin et al. Association Set Providers (ASPs)** by adding a second depth-20 Davies-Meyer Poseidon2 Merkle membership branch inside the AIR (expanding trace from $N=1024$ to $N=2048$)—delivering voluntary proof-of-innocence compliance with **zero BN254 curves and zero admin blacklists**.
8. **Curve-Free Variable-Amount UTXO Shielded Pool (Post-Quantum Tornado Nova):**
   - Research a 2-in/2-out curve-free UTXO pool informed by [`ethresear.ch/t/25291`](https://ethresear.ch/t/25291) (hash-based note commitments + ML-KEM-768 encrypted note outputs + STARK spend/balance proofs) to eliminate $H_5$ split-recombine fingerprinting permanently.
9. **Native Ethereum L1 PQ & Aggregation Integration:**
   - Align withdrawal proof format with **EIP-8288** recursive STARK mempool aggregation (`t/26263`) and **EIP-8141 / Hegotá** PQ smart accounts (`leanSPHINCS`, ERC-8801), while tracking **EIP-7503** birthday-attack mitigations (`t/23728`, `t/24566`) for future plausible-deniability burn-address interoperability.

---

## Verified Master Bibliography & Primary References

### A. Ethereum Research (`ethresear.ch`) & EIPs (2024–Dec 2026)
1. **Ethereum Foundation Security Advisory (J. Drake, A. Sanso)**, *BN254 (`alt_bn128`) Classical & Post-Quantum Insecurity Warning*, December 6, 2026 (following J. Drake's December 3, 2026 AI-assisted cryptanalysis warning).
2. **`@Pierre`, `@keewoolee`, `@donnoh`**, *A quantum adversary shrinks Tornado Cash anonymity set by 7x*, December 3, 2026 — [https://ethresear.ch/t/26329](https://ethresear.ch/t/26329).
3. **`@Pierre`** (feedback `@winderica`, `@mmjahanara`, K. Paterson, V. Maram, `@keewoolee`), *Towards Native Post-Quantum Private ETH*, June 24, 2026 — [https://ethresear.ch/t/25291](https://ethresear.ch/t/25291).
4. **`@mmjahanara`, `@Pierre`**, *Wormholes and the cost of plausible deniability*, December 23, 2025 — [https://ethresear.ch/t/23728](https://ethresear.ch/t/23728).
5. **J. Cui (`@doublespending`)**, *Dual-Mode Remint: An EIP-7503 Birthday-Attack Mitigation That Preserves Token Composability*, April 1, 2026 — [https://ethresear.ch/t/24566](https://ethresear.ch/t/24566).
6. **C. Kiraly (`@cskiraly`)**, *EIP-8288: the networking side of recursive aggregation*, November 18, 2026 — [https://ethresear.ch/t/26263](https://ethresear.ch/t/26263).
7. **M. B. Santos (`@manel1874`)**, *Exploring post-quantum signature aggregation for EIP-8288*, November 16, 2026 — [https://ethresear.ch/t/26261](https://ethresear.ch/t/26261).
8. **`@siriusthemaster`**, *Stealth addresses after secp256k1 falls: payer clawback, signature-derived keys, and a recovery statement for ERC-8441 outputs*, November 27, 2026 — [https://ethresear.ch/t/26305](https://ethresear.ch/t/26305).
9. **`@siriusthemaster`**, *Post-quantum stealth payments after Glamsterdam: measured ERC-8441 costs and a one-slot registry commitment*, December 4, 2026 — [https://ethresear.ch/t/26337](https://ethresear.ch/t/26337).
10. **`@siriusthemaster`**, *State of stealth payment readiness across 22 Ethereum wallets*, December 5, 2026 — [https://ethresear.ch/t/26345](https://ethresear.ch/t/26345).
11. **V. Sahay (`@VanshSahay`)**, *In-place account migration leaves ECDSA authority alive in tokens, Seaport and Safe: a behavioral census*, December 6, 2026 — [https://ethresear.ch/t/26358](https://ethresear.ch/t/26358).
12. **I. Litteri (`@ilitteri`)**, *Paths to post-quantum execution in Hegotá: an experimental comparison*, November 27, 2026 — [https://ethresear.ch/t/26304](https://ethresear.ch/t/26304).
13. **`@CPerezz`**, *A plausible, much faster path towards PQ-EL key rotation exists. And here's what it'll cost us*, December 6, 2026 — [https://ethresear.ch/t/26356](https://ethresear.ch/t/26356).
14. **Jun (`@junbyjun1238`)**, *When $L = D + pQ$ Is Not Enough: Exactness Repair for BN254 Wrappers*, March 8, 2026 — [https://ethresear.ch/t/24313](https://ethresear.ch/t/24313).
15. **Ethereum Research**, *Deprecating BLS: Post-Quantum Recovery via Deposit Address*, May 8, 2025 — [https://ethresear.ch/t/22285](https://ethresear.ch/t/22285); *Quantum Recoverability, Formally Verified in Lean*, Dec 2, 2026 — [https://ethresear.ch/t/26324](https://ethresear.ch/t/26324); *Binding a one-time stealth address to a pre-registered PQ commitment*, Dec 6, 2026 — [https://ethresear.ch/t/26353](https://ethresear.ch/t/26353).
16. **Ethereum Standards:** [EIP-7503](https://eips.ethereum.org/EIPS/eip-7503) (Zero-Knowledge Wormholes), [ERC-5564](https://eips.ethereum.org/EIPS/eip-5564) (Stealth Addresses), EIP-6780 (`SELFDESTRUCT` restriction), EIP-7623 (Calldata floor gas), EIP-7702 (EOA delegation), EIP-8141 (Frame Transactions), EIP-8288 (In-Mempool Recursive STARK Aggregation).

### B. Tornado Cash, Privacy Pools & Legal/Governance History
17. **A. Pertsev, R. Semenov, R. Storm**, *Tornado Cash Privacy Solution (v1.4)*, 2019.
18. **V. Buterin, J. Illum, M. Nadler, F. Schär, A. Soleimani**, *Blockchain Privacy and Regulatory Compliance: Towards a Practical Equilibrium (Privacy Pools)*, 2023/2024 (SSRN / *Blockchain: Research and Applications*).
19. ***Van Loon v. Department of the Treasury***, U.S. Court of Appeals for the Fifth Circuit, Case No. 23-50669, November 26, 2024 (holding immutable smart contracts are not ownable "property" under IEEPA; followed by March 2025 OFAC SDN delisting).

### C. Academic Deanonymization & AI/GNN Forensics
20. **F. Béres, I. A. Seres, A. A. Benczúr, M. Quintyne-Collins**, *Blockchain is Watching You: Profiling and Deanonymizing Ethereum Users*, IEEE DAPPS 2021 — [https://arxiv.org/abs/2005.14051](https://arxiv.org/abs/2005.14051).
21. **M. Wu, W. McTighe, K. Wang, I. A. Seres, N. Bax et al.**, *Tutela: An Open-Source Tool for Assessing User-Privacy on Ethereum and Tornado Cash*, 2022 — [https://arxiv.org/abs/2201.06811](https://arxiv.org/abs/2201.06811).
22. **Z. Wang, S. Chaliasos, K. Qin, L. Zhou, L. Gao, P. Berrang, B. Livshits, A. Gervais**, *On How Zero-Knowledge Proof Blockchain Mixers Improve, and Worsen User Privacy*, ACM WWW 2023 — [https://arxiv.org/abs/2201.09035](https://arxiv.org/abs/2201.09035).
23. **StealthLink Authors**, *Correlating Account on Ethereum Mixing Service via Domain-Invariant Feature Learning*, May 2025 — [https://arxiv.org/abs/2505.09892](https://arxiv.org/abs/2505.09892).
24. **HiLoMix Authors**, *HiLoMix: Robust High- and Low-Frequency Graph Learning Framework for Mixing Address Association*, November 2025 — [https://arxiv.org/abs/2511.07759](https://arxiv.org/abs/2511.07759).

### D. Pairing Cryptanalysis, STARKs, IOPs, Poseidon2 & Lattice SNARKs
25. **T. Kim, R. Barbulescu**, *Extended Tower Number Field Sieve: A New Complexity for the Medium Prime Case*, CRYPTO 2016.
26. **E. Ben-Sasson, D. Carmon, Y. Ishai, S. Kopparty, S. Saraf**, *Proximity Gaps for Reed-Solomon Codes* (**BCIKS20**), FOCS 2020 / JACM 2023 — [https://eprint.iacr.org/2020/654](https://eprint.iacr.org/2020/654).
27. **StarkWare Team**, *ethSTARK Documentation (v1.2)*, 2021 — [https://eprint.iacr.org/2021/582](https://eprint.iacr.org/2021/582).
28. **U. Haböck**, *A Summary on the FRI Low Degree Test*, 2022 — [https://eprint.iacr.org/2022/1216](https://eprint.iacr.org/2022/1216).
29. **U. Haböck, D. Levit, S. Papini**, *Circle STARKs*, 2024 — [https://eprint.iacr.org/2024/278](https://eprint.iacr.org/2024/278).
30. **U. Haböck, Al Kindi**, *A note on adding zero-knowledge to STARKs*, 2024 — [https://eprint.iacr.org/2024/1037](https://eprint.iacr.org/2024/1037).
31. **G. Arnon, A. Chiesa, G. Fenzi, E. Yogev**, *STIR: Reed–Solomon Proximity Testing with Fewer Queries*, CRYPTO 2024 — [https://eprint.iacr.org/2024/390](https://eprint.iacr.org/2024/390).
32. **G. Arnon, A. Chiesa, G. Fenzi, E. Yogev**, *WHIR: Reed–Solomon Proximity Testing with Super-Fast Verification*, EUROCRYPT 2025 — [https://eprint.iacr.org/2024/1586](https://eprint.iacr.org/2024/1586).
33. **A. Golovnev, J. Lee, S. Setty, J. Thaler, R. Wahby**, *Brakedown: Linear-time and field-agnostic SNARKs for R1CS*, 2021 — [https://eprint.iacr.org/2021/1043](https://eprint.iacr.org/2021/1043).
34. **L. Grassi, D. Khovratovich, M. Schofnegger**, *Poseidon2: A Faster Version of the Poseidon Hash Function*, AFRICACRYPT 2023 — [https://eprint.iacr.org/2023/323](https://eprint.iacr.org/2023/323).
35. **T. Ashur, T. Buschman, M. Mahzoun**, *Algebraic Cryptanalysis of HADES Design Strategy: Application to POSEIDON and Poseidon2*, 2023 — [https://eprint.iacr.org/2023/537](https://eprint.iacr.org/2023/537).
36. **Ethereum Foundation Poseidon Group (EFPG)**, *Poseidon Cryptanalysis Initiative (Phase 1 & Phase 2)*, 2024–2026 — [https://www.poseidon-initiative.info](https://www.poseidon-initiative.info).
37. **Z. Zhao, J. Ding**, *Breaking Poseidon Challenges with Graeffe Transforms and Complexity Analysis by FFT Lower Bounds*, 2025 — [https://eprint.iacr.org/2025/950](https://eprint.iacr.org/2025/950).
38. **L. Grassi, K. Koschatko, C. Rechberger**, *Poseidon and Neptune: Gröbner Basis Cryptanalysis Exploiting Subspace Trails*, IACR ToSC, 2025 — [https://eprint.iacr.org/2025/954](https://eprint.iacr.org/2025/954).
39. **A. Bak, A. Bariant, A. Boeuf, M. Hostettler, G. Jazeron**, *Claiming bounties on small scale Poseidon and Poseidon2 instances using resultant-based algebraic attacks*, 2026 — [https://eprint.iacr.org/2026/150](https://eprint.iacr.org/2026/150).
40. **W. Beullens, G. Seiler**, *LaBRADOR: Compact Proofs for R1CS from Module-SIS*, CRYPTO 2023 — [https://eprint.iacr.org/2022/1341](https://eprint.iacr.org/2022/1341).
41. **N. K. Nguyen, G. Seiler**, *Greyhound: Fast Polynomial Commitments from Lattices*, CRYPTO 2024 — [https://eprint.iacr.org/2024/1293](https://eprint.iacr.org/2024/1293).
42. **D. Boneh, B. Chen**, *LatticeFold: A Lattice-based Folding Scheme and its Applications to Succinct Proof Systems*, 2024 — [https://eprint.iacr.org/2024/257](https://eprint.iacr.org/2024/257); *LatticeFold+: Faster, Simpler, Shorter Lattice-Based Folding for Succinct Proof Systems*, 2025 — [https://eprint.iacr.org/2025/247](https://eprint.iacr.org/2025/247).
43. **W. Nguyen, S. Setty**, *Neo: Lattice-based folding scheme for CCS over small fields and pay-per-bit commitments*, 2025 — [https://eprint.iacr.org/2025/294](https://eprint.iacr.org/2025/294); *SuperNeo*, 2026 — [https://eprint.iacr.org/2026/242](https://eprint.iacr.org/2026/242).
