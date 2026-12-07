# ZeroCurve `v0.1.2-alpha` — Public Launch Announcement Drafts

> Ready-to-publish technical announcement drafts for **`ethresear.ch`** and **X / Farcaster**. Tone: strictly technical, zero emojis, zero hype, transparent about pre-audit Sepolia Alpha boundaries, open `v0.2` verifier items (`R2-03` / `R2-04`), and the $\mathbb{F}_{p^4}$ strict BCIKS20 soundness ceiling.
>
> For full rollout sequencing, pre-announcement checklist, HN/Lobste.rs/Matrix/GitHub Discussions templates, skeptical Q&A responses, and post-launch OpSec discipline, see [docs/LAUNCH_PLAN.md](./LAUNCH_PLAN.md).

---

## 1. Technical `ethresear.ch` Post Draft

**Title:** ZeroCurve (`v0.1.2-alpha`): A Curve-Free Tornado Cash Fork Verified Directly on Ethereum L1 (Zero BN254, `< 128 KiB` P2P-Safe, 3-Layer ZK)

### Context: The December 2026 BN254 Advisory, Wrapper Soundness & `ethresear.ch/t/26329`

Following Justin Drake's December 3, 2026 warning on accelerating AI-assisted classical cryptanalysis against elliptic curves and the **December 6, 2026 Ethereum Foundation BN254 security advisory**, immutable Ethereum L1 privacy pools face an acute asymmetry: unlike rollups with upgradeable verifiers, an immutable pool like Tornado Cash Classic burned all governance keys by design and cannot swap out its BN254 verifier in place. If BN254 soundness falls—via AI-assisted classical algebraic attacks, TNFS advances, or quantum Shor's algorithm—an adversary can forge a withdrawal proof and drain 100% of locked ETH in a single block.

Wrapping a hash-based STARK inside a BN254 Groth16/PLONK verifier does not remove this exposure: the soundness of a wrapped verifier is bounded above by the outer curve. Breaking BN254 lets an attacker forge the outer proof without ever producing a valid inner STARK.

Nor is proof forgery the only elliptic-curve failure mode. As shown in [`ethresear.ch/t/26329`](https://ethresear.ch/t/26329) (*"A quantum adversary shrinks Tornado Cash anonymity set by 7x"*), classic Tornado Cash's Baby Jubjub Pedersen commitments also suffer **~7x retroactive anonymity-set shrinkage** under discrete-log adversaries: because 248-bit `secret` and `nullifier` scalars fall ~2.6 bits short of Baby Jubjub's ~250.6-bit subgroup order, an attacker can compute linear group subtractions ($C - N$) and apply discrete-log lattice pruning to discard most decoy deposits. ZeroCurve is **100% immune (1x shrinkage / zero degradation)**: commitments use a non-linear 2-permutation Poseidon2-16 sponge (`IV_COMMIT`), nullifiers use an independent domain-separated Davies-Meyer compression (no additive group homomorphism), and secrets are rejection-sampled uniformly across the exact full canonical KoalaBear field $[0, p)^8$ with zero elliptic curves anywhere. Together with the December 6, 2026 EF BN254 advisory, this shows replacing only the SNARK verifier is insufficient—commitments, Merkle trees, nullifiers, and proofs must *all* be curve-free.

**ZeroCurve (`zerocurve-eth` `v0.1.2-alpha`)** is a minimal open-source (MIT) fork of Tornado Cash Classic built as a direct engineering response to this threat. It preserves Tornado Cash's immutable fixed-denomination ETH pools (`0.01 / 0.1 / 1 / 10 / 100 ETH`), 30-root ring buffer, nullifier double-spend guard, relayer fee design, and `deposit -> .txt note -> withdraw` UX (**no token, no VC, no admin keys, no governance, no fee extraction**), while removing 100% of its BN254 Groth16 / Pedersen curve stack and verifying a **curve-free, hash-only 3-layer ZK-STARK natively on Ethereum L1 in pure Solidity + Yul (`StarkVerifier.sol`)** with **zero elliptic curves, zero pairings, zero `0x06`/`0x07`/`0x08` precompiles, and zero trusted setup**.

- **Repository (MIT):** `https://github.com/zerocurve-eth/zerocurve-eth`
- **Litepaper (2–3 min read):** `https://zerocurve.org/litepaper.html` (`docs/paper/ZEROCURVE_LITEPAPER.md`)
- **Whitepaper:** `https://zerocurve.org/paper.html` (`docs/paper/ZEROCURVE_PAPER.md`)
- **Website & Docs (0 JS, Tor Safest Mode):** `https://zerocurve.org` · `https://docs.zerocurve.org`
- **Static IPFS Alpha UI (Sepolia Only):** `https://app.zerocurve.org`
- **Live Zero-Log Sepolia Reference Relayer:** `https://relay-sepolia.zerocurve.org` (`GET /status`)
- **Community & Matrix Chat:** `https://zerocurve.org/community.html` · `#zerocurve:matrix.org` (`https://matrix.to/#/#zerocurve:matrix.org`) · `https://github.com/zerocurve-eth/zerocurve-eth/discussions`
- **PGP Warrant Canary:** `https://zerocurve.org/canary.txt` (`66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`)

> **Honest Scope Notice:** `v0.1.2-alpha` has **zero independent external human audits** and is **Ethereum Sepolia testnet only**. Do not deploy to Ethereum mainnet or deposit real ETH.

---

### Cryptographic Architecture

1. **Field & Permutation:** KoalaBear prime $p = 2^{31} - 2^{24} + 1 = \texttt{0x7f000001}$ with quartic binomial extension $\mathbb{F}_{p^4} = \mathbb{F}_p[X]/(X^4 - 3)$ (`~123.95` bits, 4 limbs packed into the upper 128 bits of one EVM `uint256` word), and Plonky3-compatible width-16 `Poseidon2-KoalaBear16` ($R_F = 8, R_P = 20$).
2. **Hardened Hash Constructions (no raw permutation truncation):**
   - **Note commitment:** Domain-separated 2-permutation sponge with 240-bit fixed capacity `IV_COMMIT`.
   - **Depth-20 Merkle compression & domain-separated nullifier:** Davies-Meyer feed-forward $\operatorname{compress}(L, R)[i] = (P(L \mathbin{\|} R)[i] + L[i] + R[i]) \bmod p$, binding `(chainId, poolAddress)` inside `nullifierHash`.
   - **Nothing-up-my-sleeve `ZERO_VALUE`** empty leaves (rejecting `bytes32(0)` and `ZERO_VALUE` on deposit).
3. **27-Column AIR (`N = 1024`) & 3-Layer Perfect Zero-Knowledge:**
   - **Layer 1 (Trace):** 288 CSPRNG blinding rows (`736..1023`) + 716 randomized unused `path_bit` rows. At $q = 34$, $4q + 8 = 144 < 288$ (exact $\mathbb{F}_p$ Gaussian-elimination surjectivity rank `144/144` checked in `prover-zk`).
   - **Layer 2 (Quotient):** 5 overlapping degree-`<1024` chunks (`stride = 896`, `overlap = 128`) blinded by 4 telescoping uniform polynomials $B_0 \dots B_3 \in \mathbb{F}_{p^4}[X]_{<128}$ ($2q + 1 = 69 < 128$, exact $\mathbb{F}_p$ rank `276/276` per boundary polynomial).
   - **Layer 3 (DEEP/FRI):** Dedicated uniform degree-`<1024` masking polynomial $M(X)$ committed inside `quotientRoot`.
4. **Fiat-Shamir & PCS:** Pure Keccak-256 transcript absorbing all 7 public inputs `(root, nullifierHash, recipient, relayer, fee, chainId, poolAddress)` before any challenge, RFC-6962 Keccak-256 Merkle trees (`0x00`/`0x01`, full 32-byte digests), direct DEEP-to-FRI Round 0, and zero-copy `calldataload` verification in Solidity.
5. **EIP-170 Bytecode:** `StarkVerifier.sol` is **`18,670 B`** runtime (`5,906 B` under EIP-170); `StarkPool.sol` is **`11,866 B`** runtime.

---

### Real Live L1 Engineering Lesson: Ethereum's 128 KiB (`131,072 B`) DevP2P `txMaxSize` Cap

Our first Sepolia deployment used `4/8/40/20` (`logBlowup=4`, `8` FRI rounds, `40` queries, `20`-bit PoW), producing a `140,516 B` proof. Every contract deployed cleanly, verified `exact_match` on Sourcify, and verified real proofs via on-chain `eth_call` (`{ ok: true }`).

When we broadcast `withdraw(...)` via `eth_sendRawTransaction`, the public Sepolia P2P mempool immediately rejected it:

```text
oversized data: transaction size 140890, limit 131072
```

Local Anvil does not enforce the universal DevP2P `txMaxSize = 128 KiB (131,072 B)` cap enforced by Geth, Reth, Nethermind, and Besu. Because `StarkVerifier.sol` is parameterized at construction, switching to **`5/7/34/20`** (`logBlowup = 5` / $\rho = 1/32$, `7` FRI rounds, `finalPoly = 8`, `34` queries, `20`-bit PoW) required **zero Solidity code changes** and improved every L1 metric simultaneously:

| Metric | Old `4/8/40/20` (Rejected by L1 P2P) | Live `5/7/34/20` (Sepolia Verified) |
| --- | --- | --- |
| Proof / ABI Calldata / RLP Tx | `140,516 B` / `140,772 B` / `140,890 B` | **`120,756 B`** / **`120,996 B`** / **`~121,114 B`** (`~9.96 KiB` under cap) |
| Complete Proven BCIKS20 / Johnson Q+PoW / Conj | `73.0 b` / `100.0 b` / `111.6 b` | **`~69.5 b` proven** / `105.0 b` q+PoW / `111.6 b` conj. |
| Foundry `StarkVerifier.verifyProof()` Gas | `6,817,068` | **`5,767,377`** (`-1.05M`) |
| Live Sepolia `StarkPool.withdraw()` Gas | Blocked by P2P | **`7.89M – 8.08M gas`** (`7.87M` Foundry) |

---

### Internal Audit Transparency, Open `v0.2` Gates & Deep Fuzz Verification

We ran two full internal adversarial audit rounds and published every report verbatim under `docs/audits/`:

- **Round 1 (`CRYPTO_AUDIT.md`, `SOLIDITY_AUDIT.md`, `PROVER_STRESS_REPORT.md`, `PRIVACY_PARITY_AUDIT.md`):** **28 / 28** findings closed (`FINAL_REAUDIT_SIGNOFF.md`), including a **CRITICAL** raw truncated Poseidon2 inversion attack (`C-01`), incomplete quotient/FRI blinding (`C-03`), `solc --via-ir` `extract_returndata()` memory-bomb griefing (`S-04`), and browser per-note RPC nullifier leakage (`PRIV-WEB-01`).
- **Round 2 Red-Team & Blue-Team (`REDTEAM_ROUND2.md`, `BLUETEAM_AUDIT.md`, `UI_UX_AUDIT.md`):** All off-chain relayer, browser, and operational findings—including `R2-01` (contract-recipient relayer ETH drain), `R2-02` (relayer-mode direct public-RPC `eth_getTransactionReceipt` leak), `R2-05`–`R2-07`, and `B-01`–`B-15`—were fixed and shipped in **`v0.1.2-alpha`**.
- **Deep Fuzzing (`DEEP_FUZZ_REPORT.md`):** **42,500+** automated fuzz and stateful invariant executions (**30,000** Foundry stateless crypto/verifier runs, **12,500** stateful `StarkPool` invariant calls, **2,317** systematic Rust wire-format mutations with `100%` rejection, and **16** same-witness ZK unlinkability proofs) with **0 bugs found**.

**Three hard gates remain explicitly open before any Mainnet deployment:**

1. **Complete proven BCIKS20 soundness over $\mathbb{F}_{p^4}$ (`~69.5 bits`):** Over $|\mathbb{F}_{p^4}| \approx 2^{123.95}$, the commit-phase term caps complete proven BCIKS20 soundness at `~69.5 bits` (`69.47 bits`) regardless of query count (`105.0 bits` counts only the query+PoW component; `111.6 bits` is conjectured; 248-bit Poseidon2 digests provide `~2^124` classical / `~2^83` quantum BHT bounds). Upgrading extension challenges to $\mathbb{F}_{p^5}$ or $\mathbb{F}_{p^6}$ for $\ge 100$ bits complete proven total soundness is a mandatory pre-mainnet gate.
2. **`v0.2` verifier & pool hardening (`OPUS-01`, `R2-03`, `R2-04`):**
   - **`OPUS-01`:** Convert failed recipient payout in `v0.2` `StarkPool` to pull-payment (`pendingWithdrawals[recipient]`) so CREATE2 / EIP-7702 recipient code appearing after relayer `eth_getCode` cannot burn `~7.8M` relayer gas.
   - **`R2-03`:** Degree-tightened DEEP $D'(X) = X \cdot D(X)$ does not enforce $D'(0) = 0$, permitting a 1025-dimensional Laurent polynomial $A(X) + c/X$. Because $0 \notin H$, clearing $X^4$ still forces the AIR identity on $H$ (no ETH theft or witness forgery), but it breaks strict $\deg \le N-1$. Planned `v0.2` fix: randomized degree adjustment $D'(X) = (1 + \lambda_{\text{deg}} \cdot X) \cdot D(X)$.
   - **`R2-04`:** Absorb all 8 verifier configuration immutables into the initial Fiat-Shamir transcript, observe statement points/evals inside standalone `WhirVerifier.sol`, and tighten the constructor floor to proven Johnson security.
3. **Independent external human audits & L1 gas reduction:** Two independent external audits (ZK cryptography + Solidity/Yul), formal verification, LeanIMT deposit optimization, and WHIR proof compression (`< 65–80 KiB` / `< 4M` gas; `R2-08` documents why `0.01`/`0.1 ETH` pools are uneconomical to relay at elevated L1 gwei today).

---

### Live Ethereum Sepolia Contracts (`5/7/34/20`, Sourcify `exact_match`)

Deployed on Ethereum Sepolia (`chainId = 11155111`, zero admin/owner/upgrade keys), sharing one immutable `StarkVerifier` (`fromBlock = 12285790`):

| Contract | Denomination | Sepolia Address | Verification |
| --- | --- | --- | --- |
| `StarkVerifier` (`5/7/34/20`, `120,756 B`) | Shared Verifier | `0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b) |
| `StarkPool` `0.01 ETH` | `10000000000000000` wei | `0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a) |
| `StarkPool` `0.1 ETH` | `100000000000000000` wei | `0xB9390846713517c6AEc49F22F744470E02178412` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0xB9390846713517c6AEc49F22F744470E02178412) |
| `StarkPool` `1 ETH` | `1000000000000000000` wei | `0x8275c14D54eaEa0Dd584e42E4f94c5D2De72b14E` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x8275c14D54eaEa0Dd584e42E4f94c5D2De72b14E) |
| `StarkPool` `10 ETH` | `10000000000000000000` wei | `0xE25B21BA34BeFEd23Df965C80D291a861F9d3577` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0xE25B21BA34BeFEd23Df965C80D291a861F9d3577) |
| `StarkPool` `100 ETH` | `100000000000000000000` wei | `0x83943C91feD7c404227A4Af17451F9Cb22d93041` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x83943C91feD7c404227A4Af17451F9Cb22d93041) |

- **Static Sepolia App (Browser WASM):** `https://app.zerocurve.org`
- **Live Zero-Log Sepolia Relayer:** `https://relay-sepolia.zerocurve.org` (`GET /status`)
- **Full On-Chain Verification Ledger:** `docs/audits/SEPOLIA_LIVE_VERIFICATION.md`

---

### Open Call: "Break the Verifier"

We invite cryptographers, FRI/STARK researchers, and EVM assembly auditors to try to break `StarkVerifier.sol`, `Poseidon2Air.sol`, `StarkPool.sol`, `prover-zk`, or `relayer/` before we freeze `v0.2`:

1. **Soundness / Forgery:** Produce a proof accepted by `0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b` for any witness without a valid depth-20 preimage, or bypass any AIR/DEEP/FRI/transcript check.
2. **Zero-Knowledge / Unlinkability:** Distinguish two proofs for different leaves or extract witness information from `120,756 B` proofs or on-chain traces.
3. **EVM / Yul / Relayer / Client Privacy:** Find any non-canonical limb acceptance, memory-safety bug, calldata OOB read, relayer griefing vector, or client RPC/IP leak.

Open an issue or discussion at `https://github.com/zerocurve-eth/zerocurve-eth` (or encrypt sensitive disclosures to `security@zerocurve.org` using PGP fingerprint `66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`). Feedback on the $\mathbb{F}_{p^5}$/$\mathbb{F}_{p^6}$ strict soundness upgrade, Poseidon2-KoalaBear16 round margin ($R_P = 20$ vs. $22\text{–}24$), and WHIR L1 gas reduction path is especially welcome.

---

## 2. X / Farcaster Thread Draft (7 Posts, All <= 280 X-Chars, Zero Emojis, Zero Hype)

> *Pre-publish check: publish the `ethresear.ch` post first and replace `<INSERT_ETHRESEARCH_URL>` before posting this thread. Every post is sized `<= 280` X characters (`t.co` URL = 23 chars) so it posts cleanly from a free, non-KYC X account.*

**1/7**
ZeroCurve v0.1.2-alpha is live on Sepolia for open technical review.

An immutable, curve-free fork of Tornado Cash Classic verified directly on L1 by a pure Solidity ZK-STARK verifier.

No token, no VC, no admin keys, no governance. Testnet only.
`<INSERT_ETHRESEARCH_URL>`

**2/7**
Built in response to the Dec 6 EF BN254 warning and ethresear.ch/t/26329 (~7x Baby Jubjub Pedersen shrinkage).

Wrapping a STARK in BN254 keeps outer-curve risk. ZeroCurve removes every curve: KoalaBear, Poseidon2-16 (sponge + Davies-Meyer), Keccak-256 FRI in 18.6 KB Solidity.

**3/7**
Live Sepolia lesson: our first 4/8/40/20 proof (140.5 KB) passed Anvil and eth_call, then hit Ethereum's 128 KiB (131,072 B) DevP2P txMaxSize cap.

Switching constructor params to 5/7/34/20 (zero Solidity edits): 120,756 B proof (~121.1 KiB tx), 7.89M-8.08M withdraw gas.

**4/7**
What is NOT ready for mainnet yet:
- Zero external human audits.
- Over F_{p^4}, strict BCIKS20 caps at 69.5b (105b Johnson / 111.6b conj); mainnet needs F_{p^5}/F_{p^6} (>100-128b PQ).
- Round 2 verifier items R2-03 (DEEP 1/X pole) & R2-04 (config transcript) queued for v0.2.

**5/7**
Transparency over hype:
- All internal red-team & blue-team audits (incl. R1 critical C-01 Poseidon2 inversion & R2 relayer/RPC leaks R2-01/R2-02, fixed in v0.1.2-alpha) published verbatim.
- 42,500+ fuzz & invariant runs: 0 bugs.
- 8M gas needs WHIR + LeanIMT before L1 mainnet.

**6/7**
Live on Sepolia (5/7/34/20, Sourcify exact_match):
- 5 immutable pools: 0.01 / 0.1 / 1 / 10 / 100 ETH
- Static browser WASM app (~145 KB gzip): https://app.zerocurve.org
- Zero-log relayer: https://relay-sepolia.zerocurve.org/status
- Zero-JS site (Tor Safest): https://zerocurve.org

**7/7**
We invite cryptographers, STARK researchers, and EVM auditors to try to break StarkVerifier.sol, Poseidon2Air.sol, prover-zk, or the relayer.

Repo & audits (MIT): https://github.com/zerocurve-eth/zerocurve-eth
Matrix: #zerocurve:matrix.org
Canary: https://zerocurve.org/canary.txt
