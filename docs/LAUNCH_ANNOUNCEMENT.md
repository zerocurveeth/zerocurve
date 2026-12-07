# ZeroCurve `v0.1.1-alpha` — Public Launch Announcement Drafts

> Ready-to-publish technical announcement drafts for **ethresear.ch** and **X / Farcaster**. Tone: strictly technical, zero hype, transparent about pre-audit Sepolia Alpha boundaries and open soundness gates.

---

## 1. Technical `ethresear.ch` Post Draft

**Title:** ZeroCurve (`v0.1.1-alpha`): An Emergency Curve-Free Fork of Tornado Cash Verified Directly on Ethereum L1 (Zero BN254, `< 128 KiB` P2P-Safe, 3-Layer ZK)

### Context: The December 2026 AI Cryptanalysis Threat, BN254 Advisory & the Wrapper-SNARK Trap

Following Justin Drake's December 3, 2026 "cryptographic war mode" warning on accelerating AI-assisted classical cryptanalysis against elliptic curves and the **December 6, 2026 Ethereum Foundation BN254 security advisory**, immutable Ethereum L1 privacy pools face an acute asymmetry: unlike rollups with upgradeable verifiers, an immutable pool like Tornado Cash Classic burned all governance keys by design and cannot swap out its BN254 verifier in place. If BN254 soundness falls—via AI-assisted classical algebraic attacks, TNFS advances, or quantum Shor's algorithm—an adversary can forge a withdrawal proof and drain 100% of locked ETH in a single block.

Wrapping a hash-based STARK inside a BN254 Groth16/PLONK verifier does not remove this exposure: the soundness of a wrapped verifier is bounded above by the outer curve. Breaking BN254 lets an attacker forge the outer proof without ever producing a valid inner STARK.

Nor is proof forgery the only elliptic-curve failure mode. As shown in [`ethresear.ch/t/26329`](https://ethresear.ch/t/26329) (*"A quantum adversary shrinks Tornado Cash anonymity set by 7x"*), classic Tornado Cash's Baby Jubjub Pedersen commitments also suffer **~7× retroactive anonymity-set shrinkage** under discrete-log adversaries: because 248-bit `secret` and `nullifier` scalars fall ~2.5 bits short of Baby Jubjub's ~250.6-bit subgroup order, an attacker can compute linear group subtractions ($C - N$) and apply discrete-log range filtering to discard most decoy deposits. ZeroCurve is **100% immune (1× shrinkage / zero degradation)**: commitments use a non-linear 2-permutation Poseidon2-16 sponge (`IV_COMMIT`), nullifiers use an independent domain-separated Davies-Meyer compression (no additive group homomorphism), and secrets are sampled uniformly across the exact full canonical KoalaBear field $[0, p)^8$ with zero elliptic curves anywhere. Together with the December 6, 2026 EF BN254 advisory (proof-forgery theft risk), this proves replacing only the SNARK verifier is insufficient—commitments, Merkle trees, nullifiers, and proofs must *all* be curve-free.

**ZeroCurve (`zerocurve-eth` `v0.1.1-alpha`)** is an **urgent open-source fork of Tornado Cash Classic** built as an emergency response to this threat. It preserves Tornado Cash's minimal, immutable fixed-denomination ETH pools, 30-root ring buffer, nullifier double-spend guard, relayer fee design, and `deposit -> .txt note -> withdraw` UX (zero admin keys, zero token, zero VC), while ripping out 100% of its vulnerable BN254 Groth16 / Pedersen curve stack and verifying a **curve-free, hash-only 3-layer ZK-STARK natively on Ethereum L1 in pure Solidity + Yul (`StarkVerifier.sol`)** with **zero elliptic curves, zero pairings, zero `0x06`/`0x07`/`0x08` precompiles, and zero trusted setup**.

- **Repository:** `https://github.com/zerocurve-eth/zerocurve-eth` (MIT)
- **One-Page Litepaper (2–3 min read):** `https://zerocurve.org/litepaper.html` (`docs/paper/ZEROCURVE_LITEPAPER.md`)
- **Full Technical Whitepaper:** `https://zerocurve.org/paper.html` (`docs/paper/ZEROCURVE_PAPER.md`)
- **Website & Docs (0 JS, Tor Safest Mode):** `https://zerocurve.org` · `https://docs.zerocurve.org`
- **Community & Matrix Chat:** `https://zerocurve.org/community.html` · `#zerocurve:matrix.org` (`https://matrix.to/#/#zerocurve:matrix.org`) · `https://github.com/zerocurve-eth/zerocurve-eth/discussions`
- **Static IPFS Alpha UI (Sepolia Only):** `https://alpha.zerocurve.cash`
- **PGP Warrant Canary:** `https://zerocurve.org/canary.txt` (`66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`)

> **Honest Scope Notice:** `v0.1.1-alpha` has **zero external human audits** and is **Sepolia testnet only**. Do not deploy to Ethereum mainnet or deposit real ETH.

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
   - **Layer 3 (DEEP/FRI):** Dedicated uniform degree-`<1024` masking polynomial $M(X)$ committed inside `quotientRoot`, batched into degree-tightened DEEP $D'(X) = X \cdot D(X)$.
4. **Fiat-Shamir & PCS:** Keccak-256 transcript absorbing all 7 public inputs `(root, nullifierHash, recipient, relayer, fee, chainId, poolAddress)` before any challenge, RFC-6962 Keccak-256 Merkle trees (`0x00`/`0x01`, full 32-byte digests), direct DEEP-to-FRI Round 0, and zero-copy `calldataload` verification in Solidity.
5. **EIP-170 Bytecode:** `StarkVerifier.sol` is **`18,670 B`** runtime (`5,906 B` under EIP-170); `StarkPool.sol` is **`11,866 B`** runtime.

---

### Real Live L1 Engineering Lesson: Ethereum's 128 KiB (`131,072 B`) DevP2P `txMaxSize` Cap

Our first Sepolia deployment used `4/8/40/20` (`logBlowup=4`, `8` FRI rounds, `40` queries, `20`-bit PoW), producing a `140,516 B` proof. Every contract deployed cleanly, verified `5/5 exact_match` on Sourcify, and verified real proofs via on-chain `eth_call` (`{ ok: true }`).

When we broadcast `withdraw(...)` via `eth_sendRawTransaction`, the public Sepolia P2P mempool immediately rejected it:

```text
oversized data: transaction size 140890, limit 131072
```

Local Anvil does not enforce the universal DevP2P `txMaxSize = 128 KiB (131,072 B)` cap enforced by Geth, Reth, Nethermind, and Besu. Because `StarkVerifier.sol` is parameterized at construction, switching to **`5/7/34/20`** (`logBlowup = 5` / $\rho = 1/32$, `7` FRI rounds, `finalPoly = 8`, `34` queries, `20`-bit PoW) required **zero Solidity code changes** and improved every L1 metric simultaneously:

| Metric | Old `4/8/40/20` (Rejected by L1 P2P) | Live `5/7/34/20` (Sepolia Verified) |
| --- | --- | --- |
| Proof / ABI Calldata / RLP Tx | `140,516 B` / `140,772 B` / `140,890 B` | **`120,756 B`** / **`120,996 B`** / **`~121,114 B`** (`~9.96 KiB` under cap) |
| Proven Johnson Q+PoW / Conj / Strict BCIKS20 | `100.0 b` / `111.6 b` / `73.0 b` | **`105.0 b`** / **`111.6 b`** / **`69.5 b`** |
| Foundry `StarkVerifier.verifyProof()` Gas | `6,817,068` | **`5,767,377`** (`-1.05M`) |
| Live Sepolia `StarkPool.withdraw()` Gas | Blocked by P2P | **`7.89M – 8.08M gas`** (`7.87M` Foundry) |

*(Important soundness caveat: over $\mathbb{F}_{p^4} \approx 2^{123.95}$, the conservative parameterized-curve BCIKS20 commit term caps strict proven soundness at `69.5 b` regardless of query count. Upgrading extension challenges to quintic $\mathbb{F}_{p^5}$ or sextic $\mathbb{F}_{p^6}$ to lift strict proven BCIKS20 soundness past `100–128 b` is an explicit pre-mainnet gate alongside external audits.)*

---

### Internal Audit Transparency & Deep Fuzz Verification

Before deploying to Sepolia, we ran four adversarial internal audits (`CRYPTO_AUDIT.md`, `SOLIDITY_AUDIT.md`, `PROVER_STRESS_REPORT.md`, `PRIVACY_PARITY_AUDIT.md`) and published every finding verbatim—including a **CRITICAL** raw truncated Poseidon2 inversion attack (`C-01`), incomplete quotient/FRI blinding (`C-03`), `solc --via-ir` `extract_returndata()` memory-bomb griefing (`S-04`), and browser per-note RPC nullifier leakage (`PRIV-WEB-01`). All **28 / 28** internal findings are closed and cross-referenced in `docs/audits/FINAL_REAUDIT_SIGNOFF.md`.

In addition, `docs/audits/DEEP_FUZZ_REPORT.md` records **42,500+ automated fuzz and invariant executions** with **0 bugs found**:
- **30,000** Foundry stateless crypto & verifier fuzz runs (`6 × 5,000` runs over field/Ext4/Poseidon2 axioms and real proof/public-input mutations),
- **12,500** Foundry stateful `StarkPool` invariant calls (`500` sequences × `25` calls, `fail-on-revert = true`) + 105-leaf 3.5× ring-buffer rollover soak,
- **2,317** systematic Rust wire-format mutations on real `5/7/34/20` proofs (`100.00%` rejected), **1,272** non-canonical limb rejections, and **16** independent same-witness ZK unlinkability proofs (`0` cross-proof query collisions, `0.412%` byte overlap).

We also ship a minimal, stateless, zero-IP-logging Node 22 + `viem` HTTP/`.onion` reference relayer (`relayer/`) that pre-simulates every withdrawal via `eth_call` so invalid or already-spent proofs spend `0` gas under EIP-7623.

---

### Live Ethereum Sepolia Contracts (`5/7/34/20`, 5/5 Sourcify `exact_match`)

Deployed at blocks `12285790`–`12285794` (`chainId = 11155111`, zero admin/owner/upgrade keys):

| Contract | Sepolia Address | Verification |
| --- | --- | --- |
| `StarkVerifier` (`5/7/34/20`, `120,756 B`) | `0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b) |
| `StarkPool` `0.01 ETH` | `0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x0B8D13DDC194Fdd5C176757860532d219Ba0A92a) |
| `StarkPool` `0.1 ETH` | `0xB9390846713517c6AEc49F22F744470E02178412` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0xB9390846713517c6AEc49F22F744470E02178412) |
| `StarkPool` `1 ETH` | `0x8275c14D54eaEa0Dd584e42E4f94c5D2De72b14E` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0x8275c14D54eaEa0Dd584e42E4f94c5D2De72b14E) |
| `StarkPool` `10 ETH` | `0xE25B21BA34BeFEd23Df965C80D291a861F9d3577` | [Sourcify (`exact_match`)](https://repo.sourcify.dev/11155111/0xE25B21BA34BeFEd23Df965C80D291a861F9d3577) |

Full transaction ledger (7/7 deposit root matches across EVM/CLI/WASM, 7/7 settled withdrawals including browser `prover-wasm` + relayed zero-ETH payouts, 6/6 live attack classes / 7 reverted transactions): `docs/audits/SEPOLIA_LIVE_VERIFICATION.md`.

---

### Open Call: "Break the Verifier"

We invite cryptographers, FRI/STARK researchers, and EVM assembly auditors to try to break `StarkVerifier.sol`, `Poseidon2Air.sol`, `StarkPool.sol`, or `prover-zk`:

1. **Soundness / Forgery:** Produce a proof accepted by `0x6C23E6510753DcFa91b56e2b2bA83DB443E4450b` for any witness without a valid depth-20 preimage, or bypass any AIR/DEEP/FRI/transcript check.
2. **Zero-Knowledge / Unlinkability:** Distinguish two proofs for different leaves or extract witness information from `120,756 B` proofs or on-chain traces.
3. **EVM / Yul / Client Privacy:** Find any non-canonical limb acceptance, memory-safety bug, calldata OOB read, relayer griefing vector, or client metadata leak.

Open an issue or PR at `https://github.com/zerocurve-eth/zerocurve-eth` (or encrypt sensitive reports to PGP fingerprint `66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`). Feedback on the $\mathbb{F}_{p^5}$ / $\mathbb{F}_{p^6}$ soundness upgrade and WHIR/STIR L1 gas reduction path is especially welcome.

---

## 2. X / Farcaster Thread Draft

**1/6**
ZeroCurve `v0.1.1-alpha` is live on Ethereum Sepolia.

An immutable fork of Tornado Cash Classic built as an emergency response to the Dec 6, 2026 AI-assisted classical elliptic-curve / BN254 threat — verified directly on L1 by a pure Solidity ZK-STARK verifier.

Zero BN254. Zero elliptic curves. Zero trusted setup. Zero admin keys. Zero token.

Pre-audit Sepolia testnet only — do not use on mainnet.

**2/6**
Why fork Tornado Cash without BN254 — and without a STARK-in-SNARK wrapper?

After Justin Drake's Dec 3 "cryptographic war mode" warning on AI-assisted cryptanalysis and the Dec 6 EF BN254 advisory, immutable legacy pools can't patch their verifiers in place. Wrapping a STARK inside a BN254 Groth16/PLONK verifier doesn't save you either: breaking the outer curve forges withdrawals without touching the inner STARK. And per ethresear.ch/t/26329, Tornado Cash's Baby Jubjub Pedersen commitments also suffer ~7× retroactive anonymity shrinkage under dlog adversaries (248-bit secrets vs ~250.6-bit subgroup via C - N range filtering)—proving verifier-only swaps aren't enough.

ZeroCurve keeps Tornado Cash's minimal ETH pool + `.txt` note UX, rips out 100% of its elliptic curves (1× / zero anonymity shrinkage via non-linear Poseidon2 sponge commitments, independent Davies-Meyer nullifiers, and uniform full KoalaBear [0, p)^8 sampling), and verifies the raw STARK directly in 18.6 KB of Solidity.

**3/6**
Stack:
- KoalaBear prime field + quartic ext F_{p^4}
- Width-16 Poseidon2 (Davies-Meyer Merkle/nullifier + 2-perm sponge commitments)
- Keccak-256 Fiat-Shamir + RFC-6962 Merkle commitments
- 3-layer ZK blinding (288 trace rows + 5 overlap quotient chunks + FRI mask)
- Browser WASM Web Worker prover + zero-log HTTP/.onion reference relayer

**4/6**
Real L1 lesson from live Sepolia testing:

Our first `4/8/40/20` proof (`140.5 KB`) passed Anvil & `eth_call` cleanly, then got rejected by Ethereum's universal 128 KiB (`131,072 B`) DevP2P `txMaxSize` mempool cap.

Switching constructor params to `5/7/34/20` (zero Solidity edits):
- Proof: `120,756 B` (`~121.1 KiB` RLP tx, strictly < 128 KiB)
- Live Sepolia withdraw gas: `7.89M–8.08M`
- Soundness: `105.0b` Johnson / `111.6b` conj (`69.5b` strict BCIKS20 — F_{p^5}/F_{p^6} upgrade required before mainnet)

**5/6**
Transparency over hype:
- 28/28 internal red-team findings (including a critical raw Poseidon2 inversion bug & client RPC leaks) disclosed verbatim & closed
- 42,500+ deep fuzz & stateful invariant runs: 0 bugs
- 5/5 Sepolia contracts Sourcify `exact_match`; 7/7 live withdrawals (incl. browser WASM + relayed) & 6/6 live attack classes blocked (7 reverts)
- Zero external human audits yet. Not mainnet ready.

**6/6**
Read the 2-minute Litepaper, try to break the verifier, inspect every contract & audit report, or verify the PGP warrant canary:

- One-Page Litepaper: https://zerocurve.org/litepaper.html
- Technical Whitepaper: https://zerocurve.org/paper.html
- Code: https://github.com/zerocurve-eth/zerocurve-eth
- Site & Docs (0 JS, Tor Safest): https://zerocurve.org · https://docs.zerocurve.org
- Community & Matrix: https://zerocurve.org/community.html · #zerocurve:matrix.org
- Alpha UI (Sepolia): https://alpha.zerocurve.cash
- Canary: https://zerocurve.org/canary.txt (`66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`)
