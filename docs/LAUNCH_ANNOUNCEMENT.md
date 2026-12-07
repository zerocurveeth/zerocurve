# ZeroCurve `v0.2` (`Ext6` `5/7/33/20`) — Public Launch Announcement Drafts

> Ready-to-publish technical announcement drafts for **`ethresear.ch`** and **X / Farcaster**. Tone: strictly technical, zero emojis, zero hype, transparent about pre-external-audit Sepolia testnet boundaries, `v0.2` closed gates (`Ext6` `101.87b` complete proven BCIKS20, `OPUS-01` pull-payment, `ROOT_HISTORY_SIZE = 100`, pole-free DEEP-ALI, 8-const config binding, `< 2 ms` relayer WASM pre-check), and remaining pre-mainnet gates (external human audits, revert-protected private builders, L1 gas reduction, reproducible builds).
>
> For full rollout sequencing, pre-announcement checklist, HN/Lobste.rs/Matrix/GitHub Discussions templates, skeptical Q&A responses, and post-launch OpSec discipline, see [docs/LAUNCH_PLAN.md](./LAUNCH_PLAN.md).

---

## 1. Technical `ethresear.ch` Post Draft

**Title:** ZeroCurve (`v0.2`): A Curve-Free Tornado Cash Fork Verified Directly on Ethereum L1 (`Ext6` `101.87b` Proven BCIKS20, `< 128 KiB` P2P-Safe, 3-Layer ZK)

### Context: The December 2026 BN254 Advisory, Wrapper Soundness & `ethresear.ch/t/26329`

Following Justin Drake's December 3, 2026 warning on accelerating AI-assisted classical cryptanalysis against elliptic curves and the **December 6, 2026 Ethereum Foundation BN254 security advisory**, immutable Ethereum L1 privacy pools face an acute asymmetry: unlike rollups with upgradeable verifiers, an immutable pool like Tornado Cash Classic burned all governance keys by design and cannot swap out its BN254 verifier in place. If BN254 soundness falls—via AI-assisted classical algebraic attacks, TNFS advances, or quantum Shor's algorithm—an adversary can forge a withdrawal proof and drain 100% of locked ETH in a single block.

Wrapping a hash-based STARK inside a BN254 Groth16/PLONK verifier does not remove this exposure: the soundness of a wrapped verifier is bounded above by the outer curve. Breaking BN254 lets an attacker forge the outer proof without ever producing a valid inner STARK.

Nor is proof forgery the only elliptic-curve failure mode. As shown in [`ethresear.ch/t/26329`](https://ethresear.ch/t/26329) (*"A quantum adversary shrinks Tornado Cash anonymity set by 7x"*), classic Tornado Cash's Baby Jubjub Pedersen commitments also suffer **~7x retroactive anonymity-set shrinkage** under discrete-log adversaries: because 248-bit `secret` and `nullifier` scalars fall ~2.6 bits short of Baby Jubjub's ~250.6-bit subgroup order, an attacker can compute linear group subtractions ($C - N$) and apply discrete-log lattice pruning to discard most decoy deposits. ZeroCurve is **100% immune (1x shrinkage / zero degradation)**: commitments use a non-linear 2-permutation Poseidon2-16 sponge (`IV_COMMIT`), nullifiers use an independent domain-separated Davies-Meyer compression (no additive group homomorphism), and secrets are rejection-sampled uniformly across the exact full canonical KoalaBear field $[0, p)^8$ with zero elliptic curves anywhere. Together with the December 6, 2026 EF BN254 advisory, this shows replacing only the SNARK verifier is insufficient—commitments, Merkle trees, nullifiers, and proofs must *all* be curve-free.

**ZeroCurve (`zerocurve` `v0.2`)** is a minimal open-source (MIT) fork of Tornado Cash Classic built as a direct engineering response to this threat. It preserves Tornado Cash's immutable fixed-denomination ETH pools (`0.01 / 0.1 / 1 / 10 / 100 ETH`), nullifier double-spend guard, relayer fee design, and `deposit -> .txt note -> withdraw` UX (**no token, no VC, no admin keys, no governance, no fee extraction**), while expanding root history to **`100`**, adding non-reverting gas-bounded pull-payment payouts (`OPUS-01`), removing 100% of its BN254 Groth16 / Pedersen curve stack, and verifying a **curve-free, hash-only 3-layer ZK-STARK natively on Ethereum L1 in pure Solidity + Yul (`StarkVerifier.sol`)** with **zero elliptic curves, zero pairings, zero `0x06`/`0x07`/`0x08` precompiles, and zero trusted setup**.

- **Repository (MIT):** `https://github.com/zerocurveeth/zerocurve`
- **Litepaper (2–3 min read):** `https://zerocurve.org/litepaper.html` (`docs/paper/ZEROCURVE_LITEPAPER.md`)
- **Whitepaper:** `https://zerocurve.org/paper.html` (`docs/paper/ZEROCURVE_PAPER.md`)
- **Website & Docs (0 JS, Tor Safest Mode):** `https://zerocurve.org` · `https://docs.zerocurve.org`
- **Static IPFS Alpha UI (Sepolia Only):** `https://app.zerocurve.org`
- **Live Zero-Log Sepolia Reference Relayer (`v0.2`):** `https://relay-sepolia.zerocurve.org` (`GET /status`, local `< 2 ms` WASM pre-check enabled)
- **Community & Matrix Chat:** `https://zerocurve.org/community.html` · `#zerocurve:matrix.org` (`https://matrix.to/#/#zerocurve:matrix.org`) · `https://github.com/zerocurveeth/zerocurve/discussions`
- **X:** `https://x.com/zer0curve`
- **PGP Warrant Canary:** `https://zerocurve.org/canary.txt` (`66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`)

> **Honest Scope Notice:** `v0.2` has **zero independent external human audits** and is **Ethereum Sepolia testnet only**. Do not deploy to Ethereum mainnet or deposit real ETH.

---

### Cryptographic Architecture (`v0.2` `Ext6` `5/7/33/20`)

1. **Field & Permutation (`OPUS-06`):** KoalaBear prime $p = 2^{31} - 2^{24} + 1 = \texttt{0x7f000001}$ with sextic cyclotomic extension $\mathbb{F}_{p^6} = \mathbb{F}_p[X]/(X^6 - X^3 + 1)$ ($|\mathbb{F}_{p^6}| \approx 2^{185.93}$, `6 × 32 = 192` bits packed into a single EVM `uint256` word with zero-mul reduction & Frobenius), and Plonky3-compatible width-16 `Poseidon2-KoalaBear16` ($R_F = 8, R_P = 20$).
2. **Hardened Hash Constructions (no raw permutation truncation):**
   - **Note commitment:** Domain-separated 2-permutation sponge with 240-bit fixed capacity `IV_COMMIT`.
   - **Depth-20 Merkle compression & domain-separated nullifier:** Davies-Meyer feed-forward $\operatorname{compress}(L, R)[i] = (P(L \mathbin{\|} R)[i] + L[i] + R[i]) \bmod p$, binding `(chainId, poolAddress)` inside `nullifierHash` (248-bit digests: `~2^124` classical / `~2^83` quantum BHT bounds).
   - **Nothing-up-my-sleeve `ZERO_VALUE`** empty leaves (rejecting `bytes32(0)` and `ZERO_VALUE` on deposit).
3. **27-Column AIR (`N = 1024`) & 3-Layer Perfect Zero-Knowledge (`OPUS-11`):**
   - **Layer 1 (Trace):** 288 CSPRNG blinding rows (`736..1023`) + 716 randomized unused `path_bit` rows. At $q = 33$, $4q + 12 = 144 < 288$ (exact $\mathbb{F}_p$ Gaussian-elimination surjectivity rank `144/144`).
   - **Layer 2 (Quotient):** 5 overlapping degree-`<1024` chunks (`stride = 896`, `overlap = 128`) blinded by 4 telescoping uniform polynomials $B_0 \dots B_3 \in \mathbb{F}_{p^6}[X]_{<128}$ ($2q + 1 = 67 < 128$, exact $\mathbb{F}_{p^6}$ rank `67/67`).
   - **Layer 3 (DEEP/FRI):** Dedicated uniform degree-`<1024` masking polynomial $M(X)$ committed inside `quotientRoot`, verified by an automated exact $\mathbb{F}_{p^6}$ joint full-rank Gaussian elimination proof (`197/197` + `Im(A_K) <= Im(A_M)`).
4. **Fiat-Shamir & PCS (`R2-03`, `R2-04`, `OPUS-07`):** Pure Keccak-256 transcript absorbing `DOMAIN_SEPARATOR = "STARK_ETH_POOL_KOALABEAR_EXT6_V0_2"`, **all 8 verifier config immutables**, and all 7 public inputs `(root, nullifierHash, recipient, relayer, fee, chainId, poolAddress)` before any challenge; pole-free DEEP-ALI `(1 + lambdaDeg * X) * D(X)`; strict `>= 100b` Johnson constructor floor; RFC-6962 Keccak-256 Merkle trees (full 32-byte digests); and zero-copy `calldataload` verification in Solidity.
5. **EIP-170 Bytecode:** `StarkVerifier.sol` is **`21,802 B`** runtime (`2,774 B` under EIP-170); `StarkPool.sol` is **`12,275 B`** runtime (`ROOT_HISTORY_SIZE = 100` + `100k`-gas pull-payment fallback).

---

### Real Live L1 Engineering Lesson: Ethereum's 128 KiB (`131,072 B`) DevP2P `txMaxSize` Cap & `v0.2` $\mathbb{F}_{p^6}$ Upgrade

Our initial `v0.1` `4/8/40/20` deployment (`140,516 B` proof) passed Foundry, Anvil, and Sepolia `eth_call`, then hit the universal DevP2P mempool cap (`oversized data: transaction size 140890, limit 131072`). Moving to `v0.1` `5/7/34/20` (`120,756 B`) cleared the DevP2P cap, but over $\mathbb{F}_{p^4}$ complete proven BCIKS20 soundness remained capped at `~69.5 bits`.

In **`v0.2`**, upgrading extension challenges to sextic cyclotomic **$\mathbb{F}_{p^6}$** at **`5/7/33/20`** (`logBlowup = 5` / $\rho = 1/32$, `7` FRI rounds, `finalPoly = 8`, `33` queries, `20`-bit PoW) exceeds **`100 bits` complete proven BCIKS20 soundness** while staying strictly beneath Ethereum's `131,072 B` DevP2P cap:

| Metric | Retired `v0.1` `4/8/40/20` (Rejected by P2P) | Superseded `v0.1` `Ext4` `5/7/34/20` | Live `v0.2` `Ext6` `5/7/33/20` (Sepolia) |
| --- | --- | --- | --- |
| Proof / ABI Calldata / RLP Tx | `140,516 B` / `140,772 B` / `140,890 B` | `120,756 B` / `120,996 B` / `~121.1 KiB` | **`124,124 B`** / **`124,356 B`** / **`~124,524 B`** (`+6,548 B` under cap) |
| Complete Proven BCIKS20 / Johnson / Conj | `73.0 b` / `100.0 b` / `111.6 b` | `69.5 b` / `105.0 b` / `111.6 b` | **`101.87 b` proven** / `102.50 b` Johnson / `173.55 b` conj. |
| Foundry `StarkVerifier.verifyProof()` Gas | `6,817,068` | `5,767,377` | **`9,022,390`** |
| `StarkPool.withdraw()` Gas | Blocked by P2P | `7.89M – 8.08M` Sepolia | **`11.18M`** Foundry exec / **`~13.19M`** Prague L1 tx (`+3.59M` under EIP-7825) |

---

### Internal Audit Transparency, Closed `v0.2` Gates & Remaining Mainnet Gates

We ran multiple internal red-team/blue-team and independent dual-model audit rounds and published every report verbatim under `docs/audits/` (`AUDITOR_HANDOFF_REDTEAM_DOSSIER.md`):

- **Closed in `v0.1` & `v0.2`:** Round 1 (`28/28`, incl. `C-01` Poseidon2 Davies-Meyer/sponge fix, `S-04` `extract_returndata` bomb fix, `PRIV-WEB-01..07`), Round 2 (`R2-01..07`, `B-01..15`, `UI-01..14`), Round 3 (`R3-01..08`), and dual-model re-audits (`OPUS-01..14`, `G4-01..09`, `OPUS2-01..09`). Specifically, **`v0.2`** closes: $\mathbb{F}_{p^6}$ **`101.87b`** complete proven BCIKS20 (`OPUS-06`/`C-02`), gas-bounded (`100k` gas) pull-payment `StarkPool` (`OPUS-01`), `ROOT_HISTORY_SIZE = 100` (`R3-06`/`B-06`), pole-free `(1 + lambdaDeg * X) * D(X)` (`R2-03`), 8-constant config transcript binding + `>= 100b` Johnson floor (`R2-04`/`OPUS-07`), local `< 2 ms` Node WASM `verify_proof_bytes` relayer pre-check (`R3-04`/`G4-01`), and automated Layer-3 joint ZK rank proof (`OPUS-11`).
- **Deep Fuzzing (`DEEP_FUZZ_REPORT.md`):** **42,500+** automated fuzz and stateful invariant executions (**30,000** Foundry stateless runs, **12,500** stateful `StarkPool` invariant calls, **2,317+** Rust wire mutations with `100%` rejection) with **0 bugs found**.

**Three hard gates remain explicitly open before any Mainnet deployment:**

1. **Independent external human audits & bug bounty:** Minimum two independent external human audits (ZK cryptography + Solidity/Yul + relayer/client) with all Critical/High/Medium findings closed, plus a funded bug bounty.
2. **Revert-protected private block-builder submission (`OPUS2-03`) & L1 gas reduction:** On Pectra/Prague EVM, early reverts (`NullifierAlreadySpent` / `UnknownMerkleRoot`) carrying a `124,124 B` proof still burn EIP-7623 calldata-floor gas (`~4.97M`), requiring code-enforced revert-protected private block-builder submission on Mainnet alongside `v0.2` pull-payment. In addition, `~13.19M` Prague L1 withdrawal gas makes small `0.01`/`0.1 ETH` pools unrelayable at higher L1 gwei (`R2-08`); LeanIMT deposit optimization and WHIR proof compression (`< 65–80 KiB` / `< 4M` gas) remain pre-`v1.0`/v2 work.
3. **Reproducible builds & decentralized relayer operations (`B-11`):** Pinned `rust-toolchain.toml` + deterministic Nix/Docker WASM/bytecode manifests, out-of-band PGP canary fingerprint anchoring, target-hardfork deploy-gas dry-runs (`B-06`), and multi-operator decentralized relayers.

---

### Live Ethereum Sepolia Contracts (`v0.2` `Ext6` `5/7/33/20`, 6/6 Sourcify `exact_match`)

Deployed on Ethereum Sepolia (`chainId = 11155111`, zero admin/owner/upgrade keys, `ROOT_HISTORY_SIZE = 100`, pull-payment `StarkPool`), sharing one immutable `v0.2` `StarkVerifier` (`fromBlock = 12289788`):

| Contract | Denomination | Sepolia Address | Block | Verification |
| --- | --- | --- | --- | --- |
| `StarkVerifier` (`v0.2` `Ext6` `5/7/33/20`, `124,124 B`) | Shared Verifier | `0x4fb874ad87106da26A9504bE0fF2408744357623` | `12289788` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x4fb874ad87106da26A9504bE0fF2408744357623) |
| `StarkPool` `0.01 ETH` (`v0.2`) | `10000000000000000` wei | `0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587` | `12289789` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587) |
| `StarkPool` `0.1 ETH` (`v0.2`) | `100000000000000000` wei | `0x7373FA9630f67d56C45663dA8db31cC9c008A6cb` | `12289792` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x7373FA9630f67d56C45663dA8db31cC9c008A6cb) |
| `StarkPool` `1 ETH` (`v0.2`) | `1000000000000000000` wei | `0x1C11793231E6B2d25F51087c07dBbd1c62b57663` | `12289793` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x1C11793231E6B2d25F51087c07dBbd1c62b57663) |
| `StarkPool` `10 ETH` (`v0.2`) | `10000000000000000000` wei | `0x73AdC5e46839A91EE8D28d64d3DE91D421e64475` | `12289794` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x73AdC5e46839A91EE8D28d64d3DE91D421e64475) |
| `StarkPool` `100 ETH` (`v0.2`) | `100000000000000000000` wei | `0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918` | `12289795` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918) |

- **Static Sepolia App (Browser WASM):** `https://app.zerocurve.org`
- **Live Zero-Log Sepolia Relayer (`v0.2`):** `https://relay-sepolia.zerocurve.org` (`GET /status`, `0xC92dCFE401CCD2888EEA5a8aC643B334524fbc14`, local `< 2 ms` WASM `verify_proof_bytes` enabled)
- **Full On-Chain Verification Ledger (incl. historical `v0.1` evidence):** `docs/audits/SEPOLIA_LIVE_VERIFICATION.md`

---

### Open Call: "Break the Verifier"

We invite cryptographers, FRI/STARK researchers, and EVM assembly auditors to try to break `StarkVerifier.sol`, `KoalaBearExt6.sol`, `Poseidon2Air.sol`, `StarkPool.sol`, `prover-zk`, or `relayer/` ahead of external human audits:

1. **Soundness / Forgery:** Produce a proof accepted by `0x4fb874ad87106da26A9504bE0fF2408744357623` for any witness without a valid depth-20 preimage, or bypass any AIR/DEEP/FRI/transcript check.
2. **Zero-Knowledge / Unlinkability:** Distinguish two proofs for different leaves or extract witness information from `124,124 B` proofs or on-chain traces.
3. **EVM / Yul / Relayer / Client Privacy:** Find any non-canonical limb acceptance, memory-safety bug, calldata OOB read, pull-payment/relayer griefing vector, or client RPC/IP leak.

Open an issue or discussion at `https://github.com/zerocurveeth/zerocurve` (or encrypt sensitive disclosures to `security@zerocurve.org` using PGP fingerprint `66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`). Feedback on our $\mathbb{F}_{p^6}$ BCIKS20 bound (`101.87b`), Poseidon2-KoalaBear16 round margin ($R_P = 20$ vs. $22\text{–}24$), and WHIR L1 gas reduction path is especially welcome.

---

## 2. X (`@zer0curve` / `https://x.com/zer0curve`) / Farcaster Thread Draft (7 Posts, All <= 280 X-Chars, Zero Emojis, Zero Hype)

> *Pre-publish check: publish the `ethresear.ch` post first and replace `<INSERT_ETHRESEARCH_URL>` before posting this thread. Every post is sized `<= 280` X characters (`t.co` URL = 23 chars) so it posts cleanly from a free, non-KYC X account.*

**1/7**
ZeroCurve v0.2 is live on Sepolia for open technical review.

An immutable, curve-free fork of Tornado Cash Classic verified directly on L1 by a pure Solidity ZK-STARK verifier.

No token, no VC, no admin keys, no governance. Testnet only.
`<INSERT_ETHRESEARCH_URL>`

**2/7**
Built in response to the Dec 6 EF BN254 warning and ethresear.ch/t/26329 (~7x Baby Jubjub Pedersen shrinkage).

Wrapping a STARK in BN254 keeps outer-curve risk. ZeroCurve removes every curve: KoalaBear Ext6, Poseidon2-16 (sponge + Davies-Meyer), Keccak FRI in 21.8 KB Solidity.

**3/7**
ZeroCurve v0.2 upgrades challenges to sextic F_{p^6} (5/7/33/20):
- 101.87-bit complete proven BCIKS20 soundness (173.55b conj)
- 124,124 B proof (~124.5 KiB RLP tx, +6.5 KiB under Ethereum's 128 KiB DevP2P cap)
- 100-root history + pull-payment StarkPool

**4/7**
What is NOT ready for mainnet yet:
- Zero independent external human audits.
- Mainnet relayers need revert-protected private builders for EIP-7623 early-revert floors (~4.97M gas).
- ~13.19M Prague L1 withdraw gas needs WHIR + LeanIMT before mainnet small pools.

**5/7**
Transparency over hype:
- All internal & dual-model audits (OPUS-01/06/07/11, R2-03/04, R3-04/06 closed in v0.2) published verbatim.
- Automated Layer-3 joint ZK rank proof (197/197) + 42,500+ fuzz/invariant runs (0 bugs).
- Local < 2 ms WASM proof pre-check in relayer.

**6/7**
Live on Sepolia (v0.2 Ext6 5/7/33/20, 6/6 Sourcify exact_match):
- 5 immutable pools: 0.01 / 0.1 / 1 / 10 / 100 ETH
- Static browser WASM app (~190 KB gzip): https://app.zerocurve.org
- Zero-log relayer: https://relay-sepolia.zerocurve.org/status
- Zero-JS site: https://zerocurve.org

**7/7**
We invite cryptographers, STARK researchers, and EVM auditors to try to break StarkVerifier.sol (0x4fb8...7623), Poseidon2Air.sol, prover-zk, or the relayer.

Repo & audits (MIT): https://github.com/zerocurveeth/zerocurve
Matrix: #zerocurve:matrix.org
Canary: https://zerocurve.org/canary.txt
