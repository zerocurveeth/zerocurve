#!/usr/bin/env python3
"""
ZeroCurve Documentation Portal Static Site Generator (Python stdlib only).

Compiles ZeroCurve Markdown documentation into a 100% pure static, zero-JavaScript,
Tor-Browser-Safest-compatible GitBook / GitDoc-style 3-column HTML+CSS portal.

Usage:
    python3 docs-site/build.py
"""

from __future__ import annotations

import html
import os
import posixpath
import re
import secrets
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Site & Navigation Configuration
# ---------------------------------------------------------------------------

SITE_NAME = "ZeroCurve Docs"
SITE_VERSION = "v0.2"
SITE_URL = "https://docs.zerocurve.org"
HOME_URL = "https://zerocurve.org"
APP_URL = "https://app.zerocurve.org"
GITHUB_URL = "https://github.com/zerocurveeth/zerocurve"
X_URL = "https://x.com/zer0curve"
CONTACT_EMAIL = "hello@zerocurve.org"

# Flip to True once the 1 ETH Mainnet Soundness Challenge pool is deployed & funded.
ENABLE_CHALLENGE = False

DOCS_SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = DOCS_SITE_DIR.parent
DIST_DIR = DOCS_SITE_DIR / "dist"


@dataclass(frozen=True)
class PageSpec:
    section: str
    nav_title: str
    out_path: str       # POSIX relative to dist/
    src_path: str       # POSIX relative to repo root (empty for generated pages)
    description: str
    inline_md: Optional[str] = None


COMMUNITY_MARKDOWN = r"""# Community, Research & Security Disclosure

ZeroCurve is an open-source, MIT-licensed research and engineering effort with no phone-number-bound chat walls and zero JavaScript trackers. All discussion takes place on open, federated, or permanently linkable public channels.

---

## Live Privacy Chat (Matrix)

- **Room:** [`#zerocurve:matrix.org`](https://matrix.to/#/#zerocurve:matrix.org) (`https://matrix.to/#/#zerocurve:matrix.org`)
- **Audience:** Ethereum/ZK engineers, cryptographers, relayer operators, and privacy researchers.
- **Privacy Posture:** Open, federated Matrix room—no phone number or centralized account required. Works over Tor via Element, Cinny, Fluffychat, or any self-hosted Matrix homeserver.

---

## Research, Proposals & Technical Forum

- **GitHub Discussions:** [`github.com/zerocurveeth/zerocurve/discussions`](https://github.com/zerocurveeth/zerocurve/discussions) — permanent, linkable public threads for cryptography critique, protocol improvement proposals ($\mathbb{F}_{p^6}$ soundness review, WHIR/STIR compression, LeanIMT), and audit reviews.
- **Ethereum Research (`ethresear.ch`):** [`ethresear.ch`](https://ethresear.ch) — peer review and long-form technical threads on curve-free L1 STARK verification, Poseidon2 AIR design, and post-BN254 Ethereum privacy pools.
- **Source, Issues & Pull Requests:** [`github.com/zerocurveeth/zerocurve`](https://github.com/zerocurveeth/zerocurve) — reproducible Foundry/Rust test vectors, bug reports, and pull requests under the MIT License.
- **Official X Account:** [X (`@zer0curve`)](https://x.com/zer0curve) (`https://x.com/zer0curve`) — official technical release notes, Sepolia updates, and open review pointers.
- **Email & Security Contact:** [`hello@zerocurve.org`](mailto:hello@zerocurve.org) — general inquiries, research coordination, and PGP-encrypted security disclosures.

---

## Governance & Immutability Principle

> **IMPORTANT — CORE ETH POOLS ARE IMMUTABLE FOREVER:** Every ZeroCurve `StarkPool` and `StarkVerifier` contract deploys from genesis with **zero `owner`, zero `admin`, zero `pause`, and zero proxy upgrade keys**. This structurally eliminates the **May 2023 Tornado Cash governance-takeover attack vector**: no DAO, multisig, token vote, or maintainer can ever alter verifier bytecode, freeze withdrawals, or confiscate deposited ETH.

Any future community signaling or coordination mechanism—such as off-chain Snapshot signaling, open research RFCs, or deploying *separate, strictly opt-in* next-generation pools (e.g., v0.2 $\mathbb{F}_{p^6}$ verifiers or v2 companion contracts)—will **never** hold custody, migration authority, or upgrade power over existing pool funds.

---

## Security Research & "Break the Verifier"

Cryptographers, FRI/STARK researchers, and EVM/Yul auditors are invited to attempt to break `StarkVerifier.sol` (Sepolia `v0.2` `0x4fb874ad87106da26A9504bE0fF2408744357623`), `KoalaBearExt6.sol`, `Poseidon2Air.sol`, `StarkPool.sol`, `prover-zk`, or client/relayer privacy guarantees:

1. **Soundness / Proof Forgery:** Produce an accepted proof without a valid depth-20 preimage or bypass any AIR, DEEP, FRI, or Fiat-Shamir transcript check.
2. **Zero-Knowledge / Unlinkability:** Distinguish two proofs for different leaves or extract witness bits from constant `124,124 B` v0.2 proofs or on-chain traces.
3. **EVM / Yul / Client Privacy:** Find any non-canonical limb acceptance, memory-safety bug, calldata OOB read, pull-payment/relayer griefing vector, or client RPC/metadata leak.

### Live Sepolia `v0.2` Contracts (`Ext6` `5/7/33/20`, 6/6 Sourcify `exact_match`)

| Contract | Sepolia Address (`chainId = 11155111`) | Block |
| --- | --- | --- |
| **`StarkVerifier`** (`v0.2` `Ext6` `5/7/33/20`, `124,124 B`) | `0x4fb874ad87106da26A9504bE0fF2408744357623` | `12289788` |
| **`StarkPool` `0.01 ETH`** (`v0.2`) | `0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587` | `12289789` |
| **`StarkPool` `0.1 ETH`** (`v0.2`) | `0x7373FA9630f67d56C45663dA8db31cC9c008A6cb` | `12289792` |
| **`StarkPool` `1 ETH`** (`v0.2`) | `0x1C11793231E6B2d25F51087c07dBbd1c62b57663` | `12289793` |
| **`StarkPool` `10 ETH`** (`v0.2`) | `0x73AdC5e46839A91EE8D28d64d3DE91D421e64475` | `12289794` |
| **`StarkPool` `100 ETH`** (`v0.2`) | `0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918` | `12289795` |
| **Live Zero-Log Sepolia Relayer (`v0.2`)** | `https://relay-sepolia.zerocurve.org` (`0xC92dCFE401CCD2888EEA5a8aC643B334524fbc14`, `< 2 ms` WASM pre-check) | — |

### Specifications, Audit Reports & Warrant Canary

| Resource | Description | Link |
| --- | --- | --- |
| **ZK-STARK Specification** | Exact wire format, KoalaBear constants, Poseidon2 AIR & soundness bounds | [SPEC-ZK.md](SPEC-ZK.md) |
| **Whitepaper** | Full math, 3-layer ZK proof sketch, BCIKS20 bounds & Sepolia benchmarks | [ZEROCURVE_PAPER.md](docs/paper/ZEROCURVE_PAPER.md) |
| **Privacy Research Dossier** | Tornado Cash, post-quantum ZK, deanonymization & late-2026 `ethresear.ch` frontier | [PRIVACY_RESEARCH_DOSSIER.md](docs/research/PRIVACY_RESEARCH_DOSSIER.md) |
| **Threat Model** | Adversary model, assumptions & mandatory pre-mainnet security gates | [THREAT_MODEL.md](docs/THREAT_MODEL.md) |
| **Audit Hub (zerocurve.org)** | Complete audit overview & verification matrix (unanimous 3/3 GO pre-mainnet + live Mainnet `0.01 ETH` verification) | [zerocurve.org/audits.html](https://zerocurve.org/audits.html) |
| **Live Ethereum Mainnet Verification (`v0.2` `f55e83b`)** | First live Mainnet (`chainId = 1`) real-ETH deployment & `0.01 ETH` Experimental Beta pool: canonical `StarkVerifier` `0xB0838abB6375157F1fbbB51283518779D2f340a3` (2/2 Sourcify `exact_match`), `124,124 B` withdrawal (`11,104,526 gas`, `124,471 B` RLP), and **14/14** live adversarial tests | [MAINNET_LIVE_VERIFICATION.md](docs/audits/MAINNET_LIVE_VERIFICATION.md) |
| **Pre-Mainnet Hostile Red-Team A (Gemini 4 Neon High)** | Exhaustive 1,024×27×186 AIR audit, 27,648-cell sensitivity map, 988 witness forgeries, 37 Yul blocks, 14,736 non-canonical calldata injections (**GO · 0 Crit/High/Med**) | [Pre-Mainnet Red-Team A](docs/audits/PRE_HONEYPOT_REDTEAM_GEMINI4.md) |
| **Pre-Mainnet Hostile Red-Team B (Opus)** | Independent Python $\mathbb{F}_{p^6}$ AIR model (134/134 checks), OOD differential, 26 Foundry PoCs, 9,300 bit-flips, 37 Yul blocks & `irOptimized` review (**GO · 0 Crit/High/Med**) | [Pre-Mainnet Red-Team B](docs/audits/PRE_HONEYPOT_REDTEAM_OPUS.md) |
| **Pre-Mainnet Outside-the-Box Chaos & Prague Audit** | Cyclic wraparound, `KoalaBearExt6` algebra, `R2-04` config binding, replay/MEV, pull-payment OOG/reentrancy/forced-ETH & live Mainnet Prague gas (**GO · 0 Crit/High/Med**) | [Pre-Mainnet Chaos & Prague](docs/audits/PRE_HONEYPOT_REDTEAM_OUTSIDE_BOX.md) |
| **Tornado Cash Audit Delta Map (Auditor Cost-Saver)** | GREEN (5–10% inherited), AMBER (15–20% modified), RED (70–80% novel $\mathbb{F}_{p^6}$/Poseidon2/AIR/FRI/Yul) audit-hour map, exact LoC scope & 10-day sprint guide | [TORNADO_CASH_AUDIT_DELTA.md](docs/audits/TORNADO_CASH_AUDIT_DELTA.md) |
| **v0.2 Independent Audit A (Gemini 4 High)** | Full-stack v0.2 (`Ext6` `5/7/33/20`) audit across contracts, Rust/WASM, relayer, web & static sites (`G4V2-01..G4V2-04`; 0 Crit/High, 1 Med patched) | [GEMINI4_V02_AUDIT.md](docs/audits/GEMINI4_V02_AUDIT.md) |
| **v0.2 Independent Audit B (Opus 5.5 High)** | Full-stack v0.2 (`Ext6` `5/7/33/20`) audit with Python $\mathbb{F}_{p^6}$/soundness checks, 4 PoCs & live Sepolia checks (`OPUSV2-01..OPUSV2-08`; 0 Crit/High/Med) | [OPUS_V02_AUDIT.md](docs/audits/OPUS_V02_AUDIT.md) |
| **Dual-Model Re-Audit A (Gemini 4 Neon)** | Independent post-Opus full-stack re-audit & Layer-3 joint ZK rank verification (`G4-01..G4-09`, 0 Crit/High) | [GEMINI4_NEON_REAUDIT.md](docs/audits/GEMINI4_NEON_REAUDIT.md) |
| **Dual-Model Re-Audit B (Opus Round 2)** | Independent Round 2 verification & executable PoC re-audit (`OPUS2-01..OPUS2-09`, 0 Crit/High) | [OPUS_ROUND2_REAUDIT.md](docs/audits/OPUS_ROUND2_REAUDIT.md) |
| **Independent Second-Model Audit** | Independent line-by-line review of Solidity/Yul, AIR, Rust/WASM, relayer & browser (`OPUS-01..OPUS-14`, 0 Crit/High) | [OPUS_INDEPENDENT_AUDIT.md](docs/audits/OPUS_INDEPENDENT_AUDIT.md) |
| **External Auditor Handoff Dossier** | Master unified finding registry across all rounds (`C/S/R2/B/UI/R3/OPUS`) & reproducible verification playbook | [AUDITOR_HANDOFF_REDTEAM_DOSSIER.md](docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md) |
| **Round 3 Adversarial & Privacy Audit** | Full-stack adversarial & Tornado Cash privacy-parity review (`100 ETH` pool, ring buffer, `R3-01..R3-07`) | [ROUND3_ADVERSARIAL_PRIVACY_AUDIT.md](docs/audits/ROUND3_ADVERSARIAL_PRIVACY_AUDIT.md) |
| **Round 2 Red-Team Audit** | Adversarial review of `5/7/34/20` contracts, prover, relayer & browser privacy (`R2-01..R2-10`) | [REDTEAM_ROUND2.md](docs/audits/REDTEAM_ROUND2.md) |
| **Blue-Team Defense Audit** | Defense-in-depth review across L1 gas resilience, relayer liveness, browser & OpSec (`B-01..B-17`) | [BLUETEAM_AUDIT.md](docs/audits/BLUETEAM_AUDIT.md) |
| **Browser UI/UX QA Audit** | Playwright E2E browser audit against Anvil, live relayer & WASM Web Worker (`UI-01..UI-14`) | [UI_UX_AUDIT.md](docs/audits/UI_UX_AUDIT.md) |
| **Live Sepolia Verification** | `v0.2` `Ext6` `5/7/33/20` deployment ledger (6/6 Sourcify `exact_match`, blocks `12289788`–`12289795`), live relayer + archived `v0.1` baseline | [SEPOLIA_LIVE_VERIFICATION.md](docs/audits/SEPOLIA_LIVE_VERIFICATION.md) |
| **Deep Fuzz & Invariants** | `42,500+` automated fuzz, wire-mutation & stateful invariant runs (`0` bugs) | [DEEP_FUZZ_REPORT.md](docs/audits/DEEP_FUZZ_REPORT.md) |
| **Final Re-Audit Sign-Off** | Wave 2B independent re-audit confirming all findings closed | [FINAL_REAUDIT_SIGNOFF.md](docs/audits/FINAL_REAUDIT_SIGNOFF.md) |
| **Remediation Summary** | Finding-to-fix verification matrix across contracts, Rust & CLI | [REMEDIATION_SUMMARY.md](docs/audits/REMEDIATION_SUMMARY.md) |
| **Cryptographic Audit** | Soundness, Poseidon2 Davies-Meyer (`C-01`), BCIKS20 (`C-02`), 3-layer ZK (`C-03`) | [CRYPTO_AUDIT.md](docs/audits/CRYPTO_AUDIT.md) |
| **Solidity & Yul Audit** | 35 assembly blocks, `--via-ir` returndata bomb (`S-04`), bounds checks (`S-01..S-09`) | [SOLIDITY_AUDIT.md](docs/audits/SOLIDITY_AUDIT.md) |
| **Privacy Parity Audit** | Constant proof/gas witness independence & 21-file browser review (`PRIV-WEB-01..07`) | [PRIVACY_PARITY_AUDIT.md](docs/audits/PRIVACY_PARITY_AUDIT.md) |
| **Prover Stress Report** | Multi-leaf Rust/Solidity differential proving & Anvil L1 soak (`CLI-01`) | [PROVER_STRESS_REPORT.md](docs/audits/PROVER_STRESS_REPORT.md) |
| **PGP-Signed Warrant Canary** | Monthly Ethereum-Mainnet-anchored Ed25519 clearsigned canary | [zerocurve.org/canary.html](https://zerocurve.org/canary.html) · [/canary.txt](https://zerocurve.org/canary.txt) |

### Contact & Encrypted Security Disclosure (PGP)

- **Contact & Disclosure Email:** [`hello@zerocurve.org`](mailto:hello@zerocurve.org)
- **Primary Key Fingerprint:** `6648 5DA3 363C D04C D8EC 4AB9 D44C 1E24 8EDC 5BCE` (`66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE`)
- **Public Key:** [https://zerocurve.org/pgp.txt](https://zerocurve.org/pgp.txt)
- **Warrant Canary:** [https://zerocurve.org/canary.html](https://zerocurve.org/canary.html) ([raw `/canary.txt`](https://zerocurve.org/canary.txt))

```bash
# Import key and verify the clearsigned warrant canary over Tor:
torsocks curl -s https://zerocurve.org/pgp.txt | gpg --import
torsocks curl -s https://zerocurve.org/canary.txt | gpg --verify
```
"""


@dataclass(frozen=True)
class SectionSpec:
    title: str
    badge: Optional[str] = None


SECTIONS: List[SectionSpec] = [
    SectionSpec("Getting Started"),
    SectionSpec("Cryptography & Protocol"),
    SectionSpec("Security Audits", badge="3/3 GO"),
]

PAGES: List[PageSpec] = [
    # Getting Started
    PageSpec(
        section="Getting Started",
        nav_title="Overview",
        out_path="index.html",
        src_path="README.md",
        description="ZeroCurve overview: minimal, immutable Tornado Cash Classic fork built without elliptic curves as an emergency response to the Dec 6, 2026 BN254 advisory.",
    ),
    PageSpec(
        section="Getting Started",
        nav_title="Litepaper",
        out_path="litepaper.html",
        src_path="docs/paper/ZEROCURVE_LITEPAPER.md",
        description="Plain-English 2-minute overview of ZeroCurve: a minimal, immutable Tornado Cash Classic fork built without elliptic curves in response to the Dec 6, 2026 BN254 advisory.",
    ),
    PageSpec(
        section="Getting Started",
        nav_title="Zero-Log Relayer Guide",
        out_path="relayer.html",
        src_path="relayer/README.md",
        description="Minimal, stateless, zero-IP-logging HTTP and Tor .onion reference relayer for ZeroCurve v0.2 with local < 2 ms Node WASM proof pre-check.",
    ),
    PageSpec(
        section="Getting Started",
        nav_title="Sepolia Testnet Deploy Plan",
        out_path="testnet-deploy.html",
        src_path="docs/TESTNET_DEPLOY_PLAN.md",
        description="ZeroCurve Ethereum Sepolia testnet deployment runbook, pool configuration, and verification checklist.",
    ),
    PageSpec(
        section="Getting Started",
        nav_title="Roadmap",
        out_path="roadmap.html",
        src_path="docs/ROADMAP.md",
        description="ZeroCurve development and launch roadmap from v0.1 Sepolia Alpha and v0.2 (Ext6 5/7/33/20, 101.87b classical proven BCIKS20 / ~51b QROM PQ) through v1.0 immutable L1 mainnet and v2.0 upgrades.",
    ),
    PageSpec(
        section="Getting Started",
        nav_title="Community",
        out_path="community.html",
        src_path="",
        description="ZeroCurve community channels (#zerocurve:matrix.org, X @zer0curve, GitHub Discussions, ethresear.ch), immutable core pool governance commitment, and Break-the-Verifier security disclosure.",
        inline_md=COMMUNITY_MARKDOWN,
    ),
    # Cryptography & Protocol
    PageSpec(
        section="Cryptography & Protocol",
        nav_title="Whitepaper",
        out_path="whitepaper.html",
        src_path="docs/paper/ZEROCURVE_PAPER.md",
        description="Technical whitepaper for ZeroCurve: a curve-free, post-quantum Ethereum L1 privacy pool with Tornado Cash privacy parity.",
    ),
    PageSpec(
        section="Cryptography & Protocol",
        nav_title="ZK-STARK Specification",
        out_path="spec.html",
        src_path="SPEC-ZK.md",
        description="Exact wire format (124,124 B), KoalaBear Ext6 field constants, Poseidon2 AIR layout, 3-layer zero-knowledge blinding, and 101.87b classical proven BCIKS20 (~51b QROM PQ) soundness bounds.",
    ),
    PageSpec(
        section="Cryptography & Protocol",
        nav_title="Threat Model",
        out_path="threat-model.html",
        src_path="docs/THREAT_MODEL.md",
        description="ZeroCurve threat model, cryptographic assumptions, adversary capabilities, and pre-mainnet security gates.",
    ),
    PageSpec(
        section="Cryptography & Protocol",
        nav_title="Privacy Research Dossier",
        out_path="research-dossier.html",
        src_path="docs/research/PRIVACY_RESEARCH_DOSSIER.md",
        description="Research dossier covering Tornado Cash, Ethereum privacy pools, post-quantum and AI-resistant ZK cryptography, deanonymization literature, and late-2026 ethresear.ch frontier.",
    ),
    # Security Audits
    PageSpec(
        section="Security Audits",
        nav_title="Live Mainnet Verification (v0.2)",
        out_path="audits/mainnet-live.html",
        src_path="docs/audits/MAINNET_LIVE_VERIFICATION.md",
        description="First live Ethereum Mainnet (chainId=1, commit f55e83b) real-ETH deployment and verification of ZeroCurve v0.2 (Ext6 5/7/33/20): canonical StarkVerifier 0xB0838abB6375157F1fbbB51283518779D2f340a3 (2/2 Sourcify exact_match), 124,124 B ZK-STARK withdrawal (11,104,526 gas, 124,471 B RLP), and 14/14 live adversarial tests.",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Pre-Mainnet Hostile Red-Team A (Gemini 4 · GO)",
        out_path="audits/pre-mainnet-redteam-gemini4.html",
        src_path="docs/audits/PRE_HONEYPOT_REDTEAM_GEMINI4.md",
        description="Pre-mainnet hostile black-hat forgery audit of ZeroCurve v0.2 (commit 759b91c) by Red-Teamer A (Gemini 4 Neon High): 1,024x27x186 AIR audit, 27,648-cell coverage, 988 witness forgeries, 37 Yul blocks, 14,736 non-canonical calldata injections. Verdict: GO (0 Critical / 0 High / 0 Medium).",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Pre-Mainnet Hostile Red-Team B (Opus · GO)",
        out_path="audits/pre-mainnet-redteam-opus.html",
        src_path="docs/audits/PRE_HONEYPOT_REDTEAM_OPUS.md",
        description="Pre-mainnet hostile red-team audit of ZeroCurve v0.2 (commit 759b91c) by Red-Teamer B (Opus): 134/134 Python F_p6 AIR checks, OOD differential, 26 Foundry PoCs, 9,300 single-bit flips, 37 Yul blocks, and irOptimized review. Verdict: GO (0 Critical / 0 High / 0 Medium).",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Pre-Mainnet Hostile Red-Team: Chaos & Prague (GO)",
        out_path="audits/pre-mainnet-redteam-outside-box.html",
        src_path="docs/audits/PRE_HONEYPOT_REDTEAM_OUTSIDE_BOX.md",
        description="Pre-mainnet outside-the-box chaos and live Mainnet Prague (chainId=1) adversarial verification of ZeroCurve v0.2 (commit 759b91c): cyclic wraparound, Ext6 algebra, R2-04 binding, replay/MEV, pull-payment OOG/reentrancy/forced-ETH, EIP-7623/7825 gas. Verdict: GO (0 Critical / 0 High / 0 Medium).",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Tornado Cash Audit Delta Map",
        out_path="audits/tornado-cash-audit-delta.html",
        src_path="docs/audits/TORNADO_CASH_AUDIT_DELTA.md",
        description="Tornado Cash Audit Coverage & Red-Team Delta Map (Auditor Cost-Saver): GREEN/AMBER/RED audit-budget allocation, exact LoC counts, historical Tornado audit delta, and 10-day 2-auditor sprint schedule for ZeroCurve v0.2.",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="v0.2 Audit A (Gemini 4 High)",
        out_path="audits/gemini4-v02-audit.html",
        src_path="docs/audits/GEMINI4_V02_AUDIT.md",
        description="Independent read-only full-stack audit of ZeroCurve v0.2 (Ext6 5/7/33/20, commit 7584862) covering F_p6 algebra, BCIKS20 soundness, Yul/Solidity, Rust/WASM, relayer, web UI, and static sites (G4V2-01..G4V2-04; 0 Crit/High).",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="v0.2 Audit B (Opus 5.5 High)",
        out_path="audits/opus-v02-audit.html",
        src_path="docs/audits/OPUS_V02_AUDIT.md",
        description="Independent second-model read-only audit of ZeroCurve v0.2 (Ext6 5/7/33/20, commit 7584862) with Python F_p6/soundness checks, 4 PoCs, and live Sepolia checks (OPUSV2-01..OPUSV2-08; 0 Crit/High/Med).",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Gemini 4 Neon Re-Audit",
        out_path="audits/gemini4-neon-reaudit.html",
        src_path="docs/audits/GEMINI4_NEON_REAUDIT.md",
        description="Independent post-Opus full-stack re-audit (Gemini 4 Neon) across contracts, Rust/WASM (exact Layer-3 joint ZK rank proof), relayer, browser, and static sites (G4-01..G4-09; 0 Crit/High).",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Opus Round 2 Re-Audit",
        out_path="audits/opus-round2-reaudit.html",
        src_path="docs/audits/OPUS_ROUND2_REAUDIT.md",
        description="Independent Round 2 verification and executable PoC re-audit (Opus) across relayer, browser config, and Prague Anvil EIP-7623 revert floor (OPUS2-01..OPUS2-09; 0 Crit/High).",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Independent Second-Model Audit",
        out_path="audits/opus-independent-audit.html",
        src_path="docs/audits/OPUS_INDEPENDENT_AUDIT.md",
        description="Independent second-model line-by-line security, cryptography, and privacy audit of ZeroCurve v0.1 (5/7/34/20): OPUS-01..OPUS-14, 0 Critical/High.",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Auditor Handoff Dossier",
        out_path="audits/auditor-handoff-dossier.html",
        src_path="docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md",
        description="Consolidated master red-team and external auditor handoff dossier: unified finding registry across all rounds, high-ROI audit guide, and reproducible verification playbook.",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Round 3 Adversarial & Privacy Audit",
        out_path="audits/round3-adversarial-privacy.html",
        src_path="docs/audits/ROUND3_ADVERSARIAL_PRIVACY_AUDIT.md",
        description="Round 3 deep adversarial security audit, 165-test full-stack verification, 100 ETH pool & ring-buffer tests, and Tornado Cash privacy-parity review (R3-01..R3-07).",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Round 2 Red-Team Audit",
        out_path="audits/redteam-round2.html",
        src_path="docs/audits/REDTEAM_ROUND2.md",
        description="Independent Round 2 red-team security audit of the hardened 5/7/34/20 ZeroCurve contracts, prover, relayer, and browser client.",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Blue-Team Defense Audit",
        out_path="audits/blueteam-audit.html",
        src_path="docs/audits/BLUETEAM_AUDIT.md",
        description="Independent blue-team defense-in-depth audit covering L1 gas resilience, relayer liveness, hostile RPC/relayer defenses, static renderers, and OpSec.",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Browser UI/UX QA Audit",
        out_path="audits/ui-ux-audit.html",
        src_path="docs/audits/UI_UX_AUDIT.md",
        description="End-to-end real-browser Playwright UI/UX and functional QA audit of the ZeroCurve web client against Anvil, relayer, and WASM proving.",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Live Sepolia Verification",
        out_path="audits/sepolia-live.html",
        src_path="docs/audits/SEPOLIA_LIVE_VERIFICATION.md",
        description="Live Ethereum Sepolia v0.2 (Ext6 5/7/33/20, 124,124 B) deployment ledger, 6/6 Sourcify exact_match (blocks 12289788-12289795), live zero-log relayer with < 2 ms WASM pre-check, plus archived historical v0.1 verification baseline.",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Deep Fuzz & Invariant Report",
        out_path="audits/deep-fuzz.html",
        src_path="docs/audits/DEEP_FUZZ_REPORT.md",
        description="42,500+ automated cryptographic fuzzing, wire-mutation, ZK unlinkability, and stateful StarkPool invariant runs with 0 bugs found.",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Final Re-Audit Sign-Off",
        out_path="audits/final-signoff.html",
        src_path="docs/audits/FINAL_REAUDIT_SIGNOFF.md",
        description="Wave 2B independent red-team re-audit and Sepolia alpha sign-off confirming all 28/28 findings closed.",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Remediation Summary",
        out_path="audits/remediation.html",
        src_path="docs/audits/REMEDIATION_SUMMARY.md",
        description="Audit remediation matrix across cryptographic, Solidity, prover, and privacy-parity findings.",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Cryptographic & Soundness Audit",
        out_path="audits/crypto.html",
        src_path="docs/audits/CRYPTO_AUDIT.md",
        description="Independent red-team cryptographic soundness, Poseidon2, DEEP-ALI, FRI/WHIR, and zero-knowledge audit.",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Solidity & EVM Assembly Audit",
        out_path="audits/solidity.html",
        src_path="docs/audits/SOLIDITY_AUDIT.md",
        description="Independent Solidity, EVM inline assembly, and smart-contract security audit of StarkPool and StarkVerifier.",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Tornado Cash Privacy-Parity Audit",
        out_path="audits/privacy-parity.html",
        src_path="docs/audits/PRIVACY_PARITY_AUDIT.md",
        description="Privacy-parity audit comparing ZeroCurve against Tornado Cash Classic across ZK, wire format, on-chain footprint, and client UI.",
    ),
    PageSpec(
        section="Security Audits",
        nav_title="Prover Stress & Live Anvil Report",
        out_path="audits/prover-stress.html",
        src_path="docs/audits/PROVER_STRESS_REPORT.md",
        description="Prover stress testing, cross-language Rust/Solidity differential verification, and live Anvil L1 soak report.",
    ),
]

SRC_TO_OUT: Dict[str, str] = {p.src_path: p.out_path for p in PAGES if p.src_path}


# ---------------------------------------------------------------------------
# Pure-Python Static LaTeX Math -> Semantic HTML/Unicode Renderer (Zero JS)
# ---------------------------------------------------------------------------

LATEX_SYMBOLS: Dict[str, str] = {
    # Greek lowercase
    "alpha": "α",
    "beta": "β",
    "gamma": "γ",
    "delta": "δ",
    "varepsilon": "ε",
    "epsilon": "ϵ",
    "zeta": "ζ",
    "eta": "η",
    "theta": "θ",
    "lambda": "λ",
    "mu": "μ",
    "nu": "ν",
    "xi": "ξ",
    "pi": "π",
    "rho": "ρ",
    "sigma": "σ",
    "tau": "τ",
    "phi": "φ",
    "varphi": "φ",
    "chi": "χ",
    "psi": "ψ",
    "omega": "ω",
    # Greek uppercase
    "Gamma": "Γ",
    "Delta": "Δ",
    "Theta": "Θ",
    "Lambda": "Λ",
    "Xi": "Ξ",
    "Pi": "Π",
    "Sigma": "Σ",
    "Phi": "Φ",
    "Psi": "Ψ",
    "Omega": "Ω",
    # Operators & relations
    "approx": " ≈ ",
    "sim": " ∼ ",
    "equiv": " ≡ ",
    "cong": " ≅ ",
    "neq": " ≠ ",
    "ne": " ≠ ",
    "le": " ≤ ",
    "leq": " ≤ ",
    "ge": " ≥ ",
    "geq": " ≥ ",
    "ll": " ≪ ",
    "gg": " ≫ ",
    "in": " ∈ ",
    "notin": " ∉ ",
    "subset": " ⊂ ",
    "subseteq": " ⊆ ",
    "supseteq": " ⊇ ",
    "cup": " ∪ ",
    "cap": " ∩ ",
    "setminus": " ∖ ",
    "emptyset": "∅",
    "forall": "∀",
    "exists": "∃",
    "infty": "∞",
    "cdot": "·",
    "times": " × ",
    "pm": " ± ",
    "oplus": " ⊕ ",
    "bigoplus": "⨁",
    "otimes": " ⊗ ",
    "sum": "∑",
    "prod": "∏",
    "dots": "…",
    "ldots": "…",
    "cdots": "⋯",
    "to": " → ",
    "rightarrow": " → ",
    "leftarrow": " ← ",
    "mapsto": " ↦ ",
    "longmapsto": " ⟼ ",
    "implies": " ⟹ ",
    "iff": " ⟺ ",
    "ell": "ℓ",
    "mid": " ∣ ",
    "langle": "⟨",
    "rangle": "⟩",
    "lceil": "⌈",
    "rceil": "⌉",
    "lfloor": "⌊",
    "rfloor": "⌋",
    "square": "□",
    "not": "¬",
    # Named functions
    "Pr": '<span class="math-op">Pr</span>',
    "deg": '<span class="math-op">deg</span>',
    "det": '<span class="math-op">det</span>',
    "gcd": '<span class="math-op">gcd</span>',
    "log": '<span class="math-op">log</span>',
    "max": '<span class="math-op">max</span>',
    "min": '<span class="math-op">min</span>',
    "bmod": ' <span class="math-op">mod</span> ',
    # Spacing
    "quad": '<span class="math-quad"></span>',
    "qquad": '<span class="math-qquad"></span>',
}

BLACKBOARD_BOLD: Dict[str, str] = {
    "F": "𝔽",
    "N": "ℕ",
    "Z": "ℤ",
    "Q": "ℚ",
    "R": "ℝ",
    "C": "ℂ",
    "P": "ℙ",
    "E": "𝔼",
}

CALLIGRAPHIC: Dict[str, str] = {
    "L": "ℒ",
    "O": "𝒪",
    "A": "𝒜",
    "B": "ℬ",
    "C": "𝒞",
    "D": "𝒟",
    "E": "ℰ",
    "F": "ℱ",
    "G": "𝒢",
    "H": "ℋ",
    "M": "ℳ",
    "N": "𝒩",
    "P": "𝒫",
    "R": "ℛ",
    "S": "𝒮",
    "V": "𝒱",
}

SIZE_COMMANDS = {
    "left", "right", "bigl", "bigr", "Bigl", "Bigr",
    "biggl", "biggr", "Biggl", "Biggr", "big", "Big",
}


class LatexParser:
    """Recursive-descent LaTeX-to-HTML math renderer (pure stdlib, zero JS)."""

    def __init__(self, src: str):
        self.src = src
        self.n = len(src)
        self.pos = 0

    def peek(self) -> str:
        return self.src[self.pos] if self.pos < self.n else ""

    def skip_ws(self) -> None:
        while self.pos < self.n and self.src[self.pos] in " \t\n\r":
            self.pos += 1

    def read_command(self) -> str:
        # Assumes self.src[self.pos] == '\\'
        self.pos += 1
        if self.pos >= self.n:
            return ""
        ch = self.src[self.pos]
        if ch.isalpha():
            start = self.pos
            while self.pos < self.n and self.src[self.pos].isalpha():
                self.pos += 1
            return self.src[start:self.pos]
        self.pos += 1
        return ch

    def read_group_raw(self) -> str:
        """Read a {...} group or a single token (command or char) as raw text."""
        self.skip_ws()
        if self.pos >= self.n:
            return ""
        if self.src[self.pos] == "{":
            depth = 0
            start = self.pos + 1
            while self.pos < self.n:
                c = self.src[self.pos]
                if c == "\\" and self.pos + 1 < self.n:
                    self.pos += 2
                    continue
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        content = self.src[start:self.pos]
                        self.pos += 1
                        return content
                self.pos += 1
            return self.src[start:]
        if self.src[self.pos] == "\\":
            start = self.pos
            self.read_command()
            return self.src[start:self.pos]
        c = self.src[self.pos]
        self.pos += 1
        return c

    def render_plain_text(self, raw: str) -> str:
        """Render \\text{...} / \\texttt{...} preserving escaped chars and nested math."""
        out: List[str] = []
        i = 0
        m = len(raw)
        while i < m:
            if raw[i] == "\\" and i + 1 < m:
                nxt = raw[i + 1]
                if nxt in "_$%&{}#":
                    out.append(html.escape(nxt))
                    i += 2
                    continue
                if nxt == " ":
                    out.append("&nbsp;")
                    i += 2
                    continue
            out.append(html.escape(raw[i]))
            i += 1
        return "".join(out)

    def parse_until(self, stop_tokens: Tuple[str, ...] = ()) -> str:
        tokens: List[str] = []
        while self.pos < self.n:
            # Check stop tokens
            matched_stop = False
            for st in stop_tokens:
                if self.src.startswith(st, self.pos):
                    matched_stop = True
                    break
            if matched_stop:
                break

            atom = self.parse_atom()
            if atom is None:
                continue

            # Attach any following subscripts/superscripts to this atom
            sub_html: Optional[str] = None
            sup_html: Optional[str] = None
            while True:
                saved = self.pos
                self.skip_ws()
                if self.pos < self.n and self.src[self.pos] == "_" and sub_html is None:
                    self.pos += 1
                    raw_sub = self.read_group_raw()
                    sub_html = LatexParser(raw_sub).parse_until()
                elif self.pos < self.n and self.src[self.pos] == "^" and sup_html is None:
                    self.pos += 1
                    raw_sup = self.read_group_raw()
                    sup_html = LatexParser(raw_sup).parse_until()
                else:
                    self.pos = saved
                    break

            if sub_html is not None or sup_html is not None:
                is_big_op = atom in ("∑", "∏", "⨁")
                if is_big_op:
                    parts = [f'<span class="math-bigop"><span class="math-bigop-sym">{atom}</span>']
                    if sup_html is not None:
                        parts.append(f'<sup class="math-bigop-sup">{sup_html}</sup>')
                    if sub_html is not None:
                        parts.append(f'<sub class="math-bigop-sub">{sub_html}</sub>')
                    parts.append("</span>")
                    tokens.append("".join(parts))
                elif sub_html is not None and sup_html is not None:
                    tokens.append(
                        f'{atom}<span class="math-subsup"><sup>{sup_html}</sup><sub>{sub_html}</sub></span>'
                    )
                elif sub_html is not None:
                    tokens.append(f"{atom}<sub>{sub_html}</sub>")
                else:
                    tokens.append(f"{atom}<sup>{sup_html}</sup>")
            else:
                tokens.append(atom)

        return "".join(tokens)

    def parse_atom(self) -> Optional[str]:
        ch = self.src[self.pos]

        if ch in " \t\n\r":
            self.pos += 1
            return None

        if ch == "{":
            raw = self.read_group_raw()
            # Handle numeric thousands separator {,} cleanly
            if raw == ",":
                return ","
            return LatexParser(raw).parse_until()

        if ch == "}":
            self.pos += 1
            return ""

        if ch == "\\":
            cmd = self.read_command()
            return self.handle_command(cmd)

        # Plain punctuation / operators / letters
        self.pos += 1
        if ch == "-":
            # Distinguish unary minus (start of expr or after operator/delimiter) from binary minus
            j = self.pos - 2
            while j >= 0 and self.src[j] in " \t\n\r":
                j -= 1
            if j < 0 or self.src[j] in "([={,+*<>^_":
                return "−"
            return " − "
        if ch == "'":
            return "′"
        if ch in "+=<>":
            return f" {html.escape(ch)} "
        if ch == ",":
            return ", "
        if ch == ";":
            return "; "
        if ch == ":":
            return " : "
        if ch.isalpha():
            return f'<var class="math-var">{ch}</var>'
        return html.escape(ch)

    def handle_command(self, cmd: str) -> str:
        # Escaped punctuation / spacing
        if cmd in ("{", "}", "$", "%", "&", "_"):
            return html.escape(cmd)
        if cmd == "|":
            return "‖"
        if cmd == ",":
            return '<span class="math-thin"></span>'
        if cmd == ";":
            return '<span class="math-med"></span>'
        if cmd == " ":
            return "&nbsp;"
        if cmd == "\\":
            return "<br>"

        # Sizing prefix commands (\left, \right, \bigl, \Bigr, etc.)
        if cmd in SIZE_COMMANDS:
            self.skip_ws()
            if self.pos < self.n:
                nxt = self.src[self.pos]
                if nxt == ".":
                    self.pos += 1
                    return ""
                if nxt == "\\":
                    subcmd = self.read_command()
                    if subcmd in ("{", "}"):
                        return subcmd
                    if subcmd == "|":
                        return "‖"
                    return LATEX_SYMBOLS.get(subcmd, html.escape(subcmd))
                self.pos += 1
                return html.escape(nxt)
            return ""

        # Environments: \begin{cases} ... \end{cases}
        if cmd == "begin":
            env = self.read_group_raw().strip()
            end_marker = f"\\end{{{env}}}"
            end_idx = self.src.find(end_marker, self.pos)
            if end_idx == -1:
                body = self.src[self.pos:]
                self.pos = self.n
            else:
                body = self.src[self.pos:end_idx]
                self.pos = end_idx + len(end_marker)
            if env == "cases":
                rows = re.split(r"\\\\", body)
                row_html: List[str] = []
                for row in rows:
                    row = row.strip()
                    if not row:
                        continue
                    cols = row.split("&")
                    cells = "".join(
                        f'<span class="math-case-cell">{LatexParser(c.strip()).parse_until()}</span>'
                        for c in cols
                    )
                    row_html.append(f'<span class="math-case-row">{cells}</span>')
                return f'<span class="math-cases"><span class="math-cases-brace">{{</span><span class="math-cases-rows">{"".join(row_html)}</span></span>'
            return LatexParser(body).parse_until()

        # Fractions
        if cmd in ("frac", "tfrac", "dfrac"):
            num = LatexParser(self.read_group_raw()).parse_until()
            den = LatexParser(self.read_group_raw()).parse_until()
            return (
                f'<span class="math-frac">'
                f'<span class="math-num">{num}</span>'
                f'<span class="math-den">{den}</span>'
                f"</span>"
            )

        # Square root
        if cmd == "sqrt":
            inner = LatexParser(self.read_group_raw()).parse_until()
            return f'√<span class="math-sqrt">{inner}</span>'

        # Underbrace
        if cmd == "underbrace":
            body = LatexParser(self.read_group_raw()).parse_until()
            label = ""
            saved = self.pos
            self.skip_ws()
            if self.pos < self.n and self.src[self.pos] == "_":
                self.pos += 1
                label = LatexParser(self.read_group_raw()).parse_until()
            else:
                self.pos = saved
            return (
                f'<span class="math-underbrace">'
                f'<span class="math-ub-body">{body}</span>'
                f'<span class="math-ub-label">{label}</span>'
                f"</span>"
            )

        # Labeled arrows: \xleftarrow{\$}, \xrightarrow{...}
        if cmd in ("xleftarrow", "xrightarrow"):
            lbl = LatexParser(self.read_group_raw()).parse_until()
            arrow = "←" if cmd == "xleftarrow" else "→"
            return (
                f'<span class="math-xarrow">'
                f'<span class="math-xarrow-lbl">{lbl}</span>'
                f'<span class="math-xarrow-sym">{arrow}</span>'
                f"</span>"
            )

        # Text / font commands
        if cmd in ("text", "mathrm", "operatorname"):
            raw = self.read_group_raw()
            cls = "math-op" if cmd == "operatorname" else "math-text"
            return f'<span class="{cls}">{self.render_plain_text(raw)}</span>'

        if cmd == "texttt":
            raw = self.read_group_raw()
            return f'<code class="math-tt">{self.render_plain_text(raw)}</code>'

        if cmd == "mathbf":
            raw = self.read_group_raw()
            return f'<strong class="math-bf">{LatexParser(raw).parse_until()}</strong>'

        if cmd == "mathbb":
            raw = self.read_group_raw().strip()
            mapped = "".join(BLACKBOARD_BOLD.get(c, html.escape(c)) for c in raw)
            return f'<span class="math-bb">{mapped}</span>'

        if cmd == "mathcal":
            raw = self.read_group_raw().strip()
            mapped = "".join(CALLIGRAPHIC.get(c, html.escape(c)) for c in raw)
            return f'<span class="math-cal">{mapped}</span>'

        if cmd == "tilde":
            raw = self.read_group_raw().strip()
            inner = LatexParser(raw).parse_until()
            return f'<span class="math-tilde">{inner}</span>'

        if cmd == "pmod":
            raw = self.read_group_raw()
            inner = LatexParser(raw).parse_until()
            return f' <span class="math-text">(mod {inner})</span>'

        if cmd == "mathbin":
            raw = self.read_group_raw()
            inner = LatexParser(raw).parse_until()
            return f" {inner} "

        # Symbol table
        if cmd in LATEX_SYMBOLS:
            return LATEX_SYMBOLS[cmd]

        # Graceful fallback
        return html.escape(cmd)


def render_math(expr: str, display: bool = False) -> str:
    rendered = LatexParser(expr.strip()).parse_until()
    if display:
        return f'<div class="math-display" role="math" aria-label="Equation">{rendered}</div>'
    return f'<span class="math-inline">{rendered}</span>'


# ---------------------------------------------------------------------------
# Pure-Python GFM Markdown -> HTML Renderer (Zero external deps)
# ---------------------------------------------------------------------------

def slugify(text: str) -> str:
    # Strip markdown formatting & inline code backticks (GFM-compatible heading slug)
    plain = re.sub(r"`([^`]+)`", r"\1", text)
    plain = re.sub(r"\$\$?([^$]+)\$\$?", r"\1", plain)
    plain = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", plain)
    plain = re.sub(r"[*_~]", "", plain)
    plain = plain.lower().strip()
    out: List[str] = []
    for ch in plain:
        if ch == " ":
            out.append("-")
        elif ch == "-" or ch.isalnum():
            out.append(ch)
    slug = "".join(out).strip("-")
    return slug or "section"


def strip_md_to_plain(text: str) -> str:
    """Convert heading markdown to clean readable text for TOC and <title>."""
    t = re.sub(r"`([^`]+)`", r"\1", text)
    t = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"\1", t)
    t = re.sub(r"\*([^*]+)\*", r"\1", t)
    t = re.sub(r"~~([^~]+)~~", r"\1", t)
    # Render simple inline math to plain unicode where possible
    def _math_plain(m: re.Match) -> str:
        inner = render_math(m.group(1), display=False)
        return re.sub(r"<[^>]+>", "", inner)
    t = re.sub(r"(?<!\\)\$(?!\$)((?:\\\$|[^$\n])+)(?<!\\)\$(?!\$)", _math_plain, t)
    return html.unescape(t).strip()


def split_table_row(line: str) -> List[str]:
    """Split a GFM pipe table row into cells without breaking on backticks, math, or \\|."""
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith("\\|"):
        s = s[:-1]

    cells: List[str] = []
    buf: List[str] = []
    in_code = False
    in_math = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "`":
            in_code = not in_code
            buf.append(ch)
            i += 1
            continue
        if not in_code and ch == "$" and (i == 0 or s[i - 1] != "\\"):
            in_math = not in_math
            buf.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n and s[i + 1] == "|":
            if in_math:
                buf.append("\\|")
            else:
                buf.append("|")
            i += 2
            continue
        if ch == "|" and not in_code and not in_math:
            cells.append("".join(buf).strip())
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    cells.append("".join(buf).strip())
    return cells


def is_table_separator(line: str) -> Optional[List[str]]:
    """Return list of alignments if line is a valid GFM table separator row."""
    s = line.strip()
    if "|" not in s:
        return None
    cells = split_table_row(s)
    if not cells:
        return None
    aligns: List[str] = []
    for c in cells:
        c = c.strip()
        if not re.match(r"^:?-{3,}:?$", c):
            return None
        if c.startswith(":") and c.endswith(":"):
            aligns.append("center")
        elif c.endswith(":"):
            aligns.append("right")
        else:
            aligns.append("left")
    return aligns


class MarkdownRenderer:
    """GFM-compatible Markdown renderer with TOC extraction and relative link rewriting."""

    def __init__(self, page: PageSpec):
        self.page = page
        self.toc: List[Tuple[int, str, str]] = []  # (level, slug, plain_title)
        self._slug_counts: Dict[str, int] = {}

    def unique_slug(self, raw_heading: str) -> str:
        base = slugify(raw_heading)
        count = self._slug_counts.get(base, 0)
        self._slug_counts[base] = count + 1
        return base if count == 0 else f"{base}-{count + 1}"

    def resolve_href(self, href: str) -> Tuple[str, bool]:
        """Resolve a markdown link href -> (final_href, is_external)."""
        href = href.strip()
        if href.startswith("#"):
            return href, False

        # Explicit URL scheme allowlist (reject javascript:, vbscript:, data:, etc.)
        m_scheme = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", href)
        if m_scheme:
            scheme = m_scheme.group(1).lower()
            if scheme in ("http", "https"):
                return href, True
            if scheme == "mailto":
                return href, False
            return "#", False

        # Split fragment
        if "#" in href:
            path_part, frag = href.split("#", 1)
            frag_suffix = "#" + frag
        else:
            path_part, frag_suffix = href, ""

        # Resolve path relative to source markdown's directory in repo
        src_dir = posixpath.dirname(self.page.src_path)
        repo_rel = posixpath.normpath(posixpath.join(src_dir, path_part))
        if repo_rel.startswith("./"):
            repo_rel = repo_rel[2:]
        if repo_rel == ".." or repo_rel.startswith("../"):
            return "#", False

        if repo_rel in SRC_TO_OUT:
            target_out = SRC_TO_OUT[repo_rel]
            cur_dir = posixpath.dirname(self.page.out_path) or "."
            rel_href = posixpath.relpath(target_out, cur_dir)
            return rel_href + frag_suffix, False

        if repo_rel == "docs/assets/zerocurve-vs-tornado-security.png":
            cur_dir = posixpath.dirname(self.page.out_path) or "."
            rel_href = posixpath.relpath("zerocurve-vs-tornado-security.png", cur_dir)
            return rel_href + frag_suffix, False

        # Non-doc repository file (e.g. LICENSE, web/README.md, contracts/...) -> GitHub blob URL
        return f"{GITHUB_URL}/blob/main/{repo_rel}{frag_suffix}", True

    def render_inline(self, text: str) -> str:
        placeholders: Dict[str, str] = {}
        token_prefix = f"\x00ZC{secrets.token_hex(6)}_"

        def stash(val: str) -> str:
            key = f"{token_prefix}{len(placeholders)}\x00"
            placeholders[key] = val
            return key

        # 1. Inline code spans (supports double-backtick and single-backtick)
        def repl_code(m: re.Match) -> str:
            code_text = m.group(2)
            # Strip single leading/trailing space if both exist per CommonMark
            if len(code_text) >= 2 and code_text.startswith(" ") and code_text.endswith(" ") and code_text.strip():
                code_text = code_text[1:-1]
            return stash(f"<code>{html.escape(code_text)}</code>")

        text = re.sub(r"(`+)(.+?)\1", repl_code, text)

        # 2. Inline math ($...$, respecting escaped \$)
        def repl_math(m: re.Match) -> str:
            return stash(render_math(m.group(1), display=False))

        text = re.sub(r"(?<!\\)(?<!\$)\$(?!\$)((?:\\\$|[^$\n])+)(?<!\\)\$(?!\$)", repl_math, text)

        # 3. Markdown links [label](href) (handles nested placeholders & balanced parens)
        def repl_link(m: re.Match) -> str:
            label_raw = m.group(1)
            href_raw = m.group(2)
            resolved, is_ext = self.resolve_href(href_raw)
            label_html = self._format_text_runs(label_raw, placeholders)
            attrs = ' target="_blank" rel="noopener noreferrer"' if is_ext else ""
            return stash(f'<a href="{html.escape(resolved, quote=True)}"{attrs}>{label_html}</a>')

        text = re.sub(r"\[((?:[^\[\]]|\[[^\]]*\])+)\]\(([^)\s]+(?:\([^)]*\)[^)\s]*)*)\)", repl_link, text)

        # 4. Format remaining text runs (escaping + emphasis/strong/strike)
        out = self._format_text_runs(text, placeholders)

        # 5. Restore placeholders (multi-pass for nested links containing code/math)
        for _ in range(3):
            if token_prefix not in out:
                break
            for k, v in placeholders.items():
                if k in out:
                    out = out.replace(k, v)
        return out

    def _format_text_runs(self, text: str, placeholders: Dict[str, str]) -> str:
        # Escape raw HTML characters (<KoalaBear>, <CID>, <u8>, &, etc.)
        s = html.escape(text, quote=False)

        # Unescape common markdown backslash escapes outside code/math
        s = re.sub(r"\\([\\`*_{}\[\]()#+\-.!|])", r"\1", s)

        # Bold + italic (***...***)
        s = re.sub(r"\*\*\*([^\s*](?:.*?[^\s*])?)\*\*\*", r"<strong><em>\1</em></strong>", s)
        # Bold (**...**)
        s = re.sub(r"\*\*([^\s*](?:.*?[^\s*])?)\*\*", r"<strong>\1</strong>", s)
        # Strikethrough (~~...~~)
        s = re.sub(r"~~([^\s~](?:.*?[^\s~])?)~~", r"<del>\1</del>", s)
        # Italic (*...*)
        s = re.sub(r"(?<!\*)\*([^\s*](?:[^*]*?[^\s*])?)\*(?!\*)", r"<em>\1</em>", s)
        # Italic (_..._) strictly on word boundaries so snake_case_identifiers stay intact
        s = re.sub(r"(?<![A-Za-z0-9_])_([^\s_](?:[^_]*?[^\s_])?)_(?![A-Za-z0-9_])", r"<em>\1</em>", s)

        # Restore any nested placeholders if present inside link labels
        for k, v in placeholders.items():
            if k in s:
                s = s.replace(k, v)
        return s

    def render(self, md_text: str) -> str:
        md_text = md_text.replace("\r\n", "\n").replace("\r", "\n")
        lines = md_text.split("\n")
        return self._render_blocks(lines, record_toc=True)

    def _is_block_starter(self, lines: List[str], i: int) -> bool:
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            return True
        if re.match(r"^#{1,6}\s+", line):
            return True
        if re.match(r"^```", stripped):
            return True
        if re.match(r"^(?:---+|\*\*\*+|___+)\s*$", stripped):
            return True
        if stripped.startswith(">"):
            return True
        if stripped.startswith("$$") and stripped.endswith("$$") and len(stripped) > 4:
            return True
        if re.match(r"^\s*(?:[-*+]|\d+\.)\s+", line):
            return True
        if "|" in line and i + 1 < len(lines) and is_table_separator(lines[i + 1]) is not None:
            return True
        return False

    def _render_blocks(self, lines: List[str], record_toc: bool = True) -> str:
        out: List[str] = []
        i = 0
        n = len(lines)

        while i < n:
            line = lines[i]
            stripped = line.strip()

            # Blank line
            if not stripped:
                i += 1
                continue

            # Fenced code block
            m_fence = re.match(r"^(\s*)```([A-Za-z0-9_+-]*)\s*$", line)
            if m_fence:
                indent = len(m_fence.group(1))
                lang = m_fence.group(2).strip().lower()
                i += 1
                code_lines: List[str] = []
                while i < n and not re.match(r"^\s*```\s*$", lines[i]):
                    cl = lines[i]
                    if indent and cl.startswith(" " * indent):
                        cl = cl[indent:]
                    code_lines.append(cl)
                    i += 1
                if i < n:
                    i += 1  # consume closing fence
                out.append(self._render_code_block("\n".join(code_lines), lang))
                continue

            # Display math block ($$...$$)
            if stripped.startswith("$$"):
                if stripped.endswith("$$") and len(stripped) > 4:
                    expr = stripped[2:-2]
                    i += 1
                else:
                    math_lines = [stripped[2:]]
                    i += 1
                    while i < n and not lines[i].strip().endswith("$$"):
                        math_lines.append(lines[i])
                        i += 1
                    if i < n:
                        math_lines.append(lines[i].strip()[:-2])
                        i += 1
                    expr = "\n".join(math_lines)
                out.append(render_math(expr, display=True))
                continue

            # ATX Heading
            m_head = re.match(r"^(#{1,6})\s+(.*?)(?:\s+#+\s*)?$", line)
            if m_head:
                level = len(m_head.group(1))
                raw_title = m_head.group(2).strip()
                slug = self.unique_slug(raw_title)
                plain_title = strip_md_to_plain(raw_title)
                if record_toc and level in (2, 3):
                    self.toc.append((level, slug, plain_title))
                inner = self.render_inline(raw_title)
                anchor = f'<a class="heading-anchor" href="#{slug}" aria-label="Link to {html.escape(plain_title, quote=True)}">#</a>' if level >= 2 else ""
                out.append(f'<h{level} id="{slug}">{inner}{anchor}</h{level}>')
                i += 1
                continue

            # Horizontal rule
            if re.match(r"^(?:---+|\*\*\*+|___+)\s*$", stripped):
                out.append("<hr>")
                i += 1
                continue

            # Blockquote / Callout
            if stripped.startswith(">"):
                bq_lines: List[str] = []
                while i < n and lines[i].strip().startswith(">"):
                    inner_line = re.sub(r"^\s*>\s?", "", lines[i])
                    bq_lines.append(inner_line)
                    i += 1
                bq_text = "\n".join(bq_lines)
                bq_html = self._render_blocks(bq_lines, record_toc=False)
                first_upper = bq_text.lstrip("*_ `[!").upper()
                cls = "callout"
                if first_upper.startswith(("WARNING", "CAUTION", "CRITICAL", "DANGER")):
                    cls = "callout callout-warn"
                elif first_upper.startswith(("NOTE", "IMPORTANT", "STATUS", "VERDICT", "TIP")):
                    cls = "callout callout-info"
                out.append(f'<blockquote class="{cls}">{bq_html}</blockquote>')
                continue

            # GFM Table
            if "|" in line and i + 1 < n:
                aligns = is_table_separator(lines[i + 1])
                if aligns is not None:
                    headers = split_table_row(line)
                    i += 2
                    body_rows: List[List[str]] = []
                    while i < n and lines[i].strip() and "|" in lines[i]:
                        # Stop if a heading or fence starts
                        if re.match(r"^\s*(?:#{1,6}\s|```)", lines[i]):
                            break
                        body_rows.append(split_table_row(lines[i]))
                        i += 1
                    out.append(self._render_table(headers, aligns, body_rows))
                    continue

            # Unordered or Ordered List
            m_list = re.match(r"^(\s*)(?:([-*+])|(\d+)\.)\s+(.*)$", line)
            if m_list:
                list_html, i = self._parse_list(lines, i)
                out.append(list_html)
                continue

            # Paragraph
            para_lines: List[str] = [stripped]
            i += 1
            while i < n and not self._is_block_starter(lines, i):
                para_lines.append(lines[i].strip())
                i += 1
            out.append(f'<p>{self.render_inline(" ".join(para_lines))}</p>')

        return "\n".join(out)

    def _parse_list(self, lines: List[str], start: int) -> Tuple[str, int]:
        """Parse a possibly nested ordered/unordered list with multi-line items, sublists, code blocks, and math."""
        n = len(lines)
        m0 = re.match(r"^(\s*)(?:([-*+])|(\d+)\.)\s+(.*)$", lines[start])
        assert m0 is not None
        base_indent = len(m0.group(1))
        ordered = m0.group(3) is not None
        tag = "ol" if ordered else "ul"
        start_num = int(m0.group(3)) if ordered and m0.group(3) != "1" else None

        items_html: List[str] = []
        i = start
        is_task_list = False

        while i < n:
            line = lines[i]
            if not line.strip():
                # Look ahead to see if list continues at same indent & type
                j = i + 1
                while j < n and not lines[j].strip():
                    j += 1
                if j >= n:
                    i = j
                    break
                m_next = re.match(r"^(\s*)(?:([-*+])|(\d+)\.)\s+(.*)$", lines[j])
                if m_next and len(m_next.group(1)) == base_indent and ((m_next.group(3) is not None) == ordered):
                    i = j
                    continue
                break

            m_item = re.match(r"^(\s*)(?:([-*+])|(\d+)\.)\s+(.*)$", line)
            if not m_item or len(m_item.group(1)) != base_indent or ((m_item.group(3) is not None) != ordered):
                break

            first_text = m_item.group(4)
            i += 1

            # Collect continuation lines belonging to this list item
            cont_lines: List[str] = []
            in_fence = False
            while i < n:
                cur = lines[i]
                if in_fence:
                    cont_lines.append(cur)
                    if re.match(r"^\s*```\s*$", cur):
                        in_fence = False
                    i += 1
                    continue

                if not cur.strip():
                    # Check if the next non-blank line is still indented deeper than base_indent
                    j = i + 1
                    while j < n and not lines[j].strip():
                        j += 1
                    if j < n:
                        nxt_indent = len(lines[j]) - len(lines[j].lstrip(" "))
                        if nxt_indent > base_indent:
                            cont_lines.append("")
                            i += 1
                            continue
                    break

                cur_indent = len(cur) - len(cur.lstrip(" "))
                # Sibling item or less-indented block ends this item
                if cur_indent <= base_indent:
                    break

                if re.match(r"^\s*```", cur):
                    in_fence = True
                cont_lines.append(cur)
                i += 1

            # Check for task list prefix ([x] / [ ])
            task_prefix = ""
            m_task = re.match(r"^\[([ xX])\]\s+(.*)$", first_text)
            if m_task and not ordered:
                is_task_list = True
                checked = m_task.group(1).lower() == "x"
                first_text = m_task.group(2)
                mark = "✓" if checked else ""
                cls = "task-box task-checked" if checked else "task-box"
                task_prefix = f'<span class="{cls}" aria-hidden="true">{mark}</span>'

            # Dedent continuation lines relative to content indent
            if cont_lines:
                non_empty_indents = [
                    len(l) - len(l.lstrip(" ")) for l in cont_lines if l.strip()
                ]
                dedent = min(non_empty_indents) if non_empty_indents else base_indent + 2
                dedented = [l[dedent:] if len(l) >= dedent else l.lstrip(" ") for l in cont_lines]

                # Separate inline paragraph continuation from nested blocks
                first_para_parts = [first_text]
                k = 0
                while k < len(dedented) and dedented[k].strip() and not self._is_block_starter(dedented, k):
                    first_para_parts.append(dedented[k].strip())
                    k += 1

                head_html = task_prefix + self.render_inline(" ".join(first_para_parts))
                rest_lines = dedented[k:]
                if any(l.strip() for l in rest_lines):
                    rest_html = self._render_blocks(rest_lines, record_toc=False)
                    item_inner = f"<p>{head_html}</p>\n{rest_html}"
                else:
                    item_inner = head_html
            else:
                item_inner = task_prefix + self.render_inline(first_text)

            li_cls = ' class="task-item"' if task_prefix else ""
            items_html.append(f"<li{li_cls}>{item_inner}</li>")

        attrs: List[str] = []
        if is_task_list:
            attrs.append('class="task-list"')
        if start_num is not None:
            attrs.append(f'start="{start_num}"')
        attr_str = (" " + " ".join(attrs)) if attrs else ""
        return f"<{tag}{attr_str}>\n" + "\n".join(items_html) + f"\n</{tag}>", i

    def _render_code_block(self, code: str, lang: str) -> str:
        lang_label = lang if lang else "text"
        header = (
            f'<div class="code-header">'
            f'<span class="code-lang">{html.escape(lang_label)}</span>'
            f"</div>"
        )
        cls = f' class="language-{html.escape(lang)}"' if lang else ""
        return f'<div class="code-block">{header}<pre><code{cls}>{html.escape(code)}</code></pre></div>'

    def _render_table(self, headers: List[str], aligns: List[str], rows: List[List[str]]) -> str:
        col_count = max(len(headers), len(aligns))
        while len(aligns) < col_count:
            aligns.append("left")

        def align_attr(idx: int) -> str:
            a = aligns[idx] if idx < len(aligns) else "left"
            if a == "center":
                return ' class="ta-center"'
            if a == "right":
                return ' class="ta-right"'
            return ""

        th_cells = "".join(
            f"<th{align_attr(idx)}>{self.render_inline(headers[idx] if idx < len(headers) else '')}</th>"
            for idx in range(col_count)
        )
        body_trs: List[str] = []
        for row in rows:
            tds = "".join(
                f"<td{align_attr(idx)}>{self.render_inline(row[idx] if idx < len(row) else '')}</td>"
                for idx in range(col_count)
            )
            body_trs.append(f"<tr>{tds}</tr>")
        return (
            '<div class="table-wrap">\n'
            "<table>\n"
            f"<thead><tr>{th_cells}</tr></thead>\n"
            f"<tbody>\n{''.join(body_trs)}\n</tbody>\n"
            "</table>\n"
            "</div>"
        )


# ---------------------------------------------------------------------------
# HTML Layout, Sidebar, TOC, Prev/Next Cards, CSS & SVG Assets
# ---------------------------------------------------------------------------

FAVICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="none">
  <rect width="32" height="32" rx="4" fill="#0b0c0e"/>
  <rect x="1" y="1" width="30" height="30" rx="3" stroke="#242830" stroke-width="1.5"/>
  <path d="M9 9.5H23L10 22.5H23" stroke="#f7931a" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="23" cy="9.5" r="2.1" fill="#f0f2f5"/>
  <circle cx="9" cy="22.5" r="2.1" fill="#f7931a"/>
</svg>
"""

LOGO_MARK_SVG = """<svg class="brand-mark" width="22" height="22" viewBox="0 0 32 32" fill="none" aria-hidden="true">
  <rect x="1" y="1" width="30" height="30" rx="4" fill="#0b0c0e" stroke="#242830" stroke-width="1.5"/>
  <path d="M9 10H23L10 22H23" stroke="#f7931a" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="23" cy="10" r="2.1" fill="#f0f2f5"/>
  <circle cx="9" cy="22" r="2.1" fill="#f7931a"/>
</svg>"""

THEME_TOGGLE_SVG = (
    '<svg class="icon-sun" width="18" height="18" viewBox="0 0 24 24" fill="none" '
    'stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" '
    'aria-hidden="true" focusable="false">'
    '<circle cx="12" cy="12" r="4"/>'
    '<path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41'
    'M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>'
    "</svg>"
    '<svg class="icon-moon" width="18" height="18" viewBox="0 0 24 24" fill="none" '
    'stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" '
    'aria-hidden="true" focusable="false">'
    '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>'
    "</svg>"
)

CANARY_SVG = (
    '<svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" focusable="false">'
    '<path fill="currentColor" fill-rule="evenodd" d="M12.2 6.6C13.4 3.6 17.8 3.6 19 6l3 .9-3 1.4'
    'c-.6 1.1.2 4.7-2.6 6.9-1.8 1.3-4.4 1.4-6.6.9L2.2 19.2l1.2-2.4-1.4.1 5.4-4.3c2-2.4 3.6-4.4 '
    '4.8-6Zm4.3-1.2a0.75 0.75 0 1 0 0 1.5a0.75 0.75 0 1 0 0-1.5Z"/>'
    '<path fill="none" stroke="currentColor" stroke-width="1.25" stroke-linecap="square" '
    'd="M12.4 16l-1 4.1M14.6 15.8l.6 4.3M9.2 20.2h8.4"/>'
    "</svg>"
)

STYLESHEET = """/* ZeroCurve Docs — Pure Static, Zero-JS, Tor-Browser-Safest Technical Manual */
:root,
.zc-page {
  color-scheme: dark;
  --bg: #0b0c0e;
  --bg-elev: #121417;
  --bg-subtle: #181b20;
  --border: #242830;
  --border-subtle: #1c2027;
  --border-strong: #323844;
  --fg: #f0f2f5;
  --fg-secondary: #cfd5de;
  --fg-muted: #9098a3;
  --fg-faint: #68707c;
  --accent: #f7931a;
  --accent-hover: #ffaa33;
  --accent-fg: #0b0c0e;
  --accent-soft: rgba(247, 147, 26, 0.12);
  --accent-soft-hover: rgba(247, 147, 26, 0.20);
  --accent-border: rgba(247, 147, 26, 0.44);
  --accent-border-soft: rgba(247, 147, 26, 0.24);
  --bg-hover: rgba(255, 255, 255, 0.04);
  --table-stripe: rgba(255, 255, 255, 0.014);
  --table-hover: rgba(255, 255, 255, 0.036);
  --topbar-bg: rgba(11, 12, 14, 0.94);
  --selection-bg: rgba(247, 147, 26, 0.26);
  --warn: #e5a93c;
  --warn-soft: rgba(229, 169, 60, 0.09);
  --warn-border: rgba(229, 169, 60, 0.28);
  --topbar-h: 56px;
  --sidebar-w: 272px;
  --toc-w: 244px;
  --radius: 4px;
  --font-sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Noto Sans", "Liberation Sans", sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", "DejaVu Sans Mono", monospace;
  --font-math: Cambria, "STIX Two Math", "Latin Modern Math", "DejaVu Serif", Georgia, serif;
}

:root:has(#zc-theme-toggle:checked),
#zc-theme-toggle:checked ~ .zc-page {
  color-scheme: light;
  --bg: #faf9f6;
  --bg-elev: #ffffff;
  --bg-subtle: #f2f0eb;
  --border: #e2dfd8;
  --border-subtle: #eceae4;
  --border-strong: #ccc7bc;
  --fg: #141517;
  --fg-secondary: #2b2e35;
  --fg-muted: #555961;
  --fg-faint: #7a7f88;
  --accent: #d9730d;
  --accent-hover: #b85d06;
  --accent-fg: #141517;
  --accent-soft: rgba(217, 115, 13, 0.10);
  --accent-soft-hover: rgba(217, 115, 13, 0.18);
  --accent-border: rgba(217, 115, 13, 0.42);
  --accent-border-soft: rgba(217, 115, 13, 0.22);
  --bg-hover: rgba(20, 21, 23, 0.045);
  --table-stripe: rgba(20, 21, 23, 0.018);
  --table-hover: rgba(20, 21, 23, 0.042);
  --topbar-bg: rgba(250, 249, 246, 0.94);
  --selection-bg: rgba(217, 115, 13, 0.20);
  --warn: #b45309;
  --warn-soft: rgba(180, 83, 9, 0.08);
  --warn-border: rgba(180, 83, 9, 0.28);
}

@media (prefers-color-scheme: light) {
  :root,
  .zc-page {
    color-scheme: light;
    --bg: #faf9f6;
    --bg-elev: #ffffff;
    --bg-subtle: #f2f0eb;
    --border: #e2dfd8;
    --border-subtle: #eceae4;
    --border-strong: #ccc7bc;
    --fg: #141517;
    --fg-secondary: #2b2e35;
    --fg-muted: #555961;
    --fg-faint: #7a7f88;
    --accent: #d9730d;
    --accent-hover: #b85d06;
    --accent-fg: #141517;
    --accent-soft: rgba(217, 115, 13, 0.10);
    --accent-soft-hover: rgba(217, 115, 13, 0.18);
    --accent-border: rgba(217, 115, 13, 0.42);
    --accent-border-soft: rgba(217, 115, 13, 0.22);
    --bg-hover: rgba(20, 21, 23, 0.045);
    --table-stripe: rgba(20, 21, 23, 0.018);
    --table-hover: rgba(20, 21, 23, 0.042);
    --topbar-bg: rgba(250, 249, 246, 0.94);
    --selection-bg: rgba(217, 115, 13, 0.20);
    --warn: #b45309;
    --warn-soft: rgba(180, 83, 9, 0.08);
    --warn-border: rgba(180, 83, 9, 0.28);
  }

  :root:has(#zc-theme-toggle:checked),
  #zc-theme-toggle:checked ~ .zc-page {
    color-scheme: dark;
    --bg: #0b0c0e;
    --bg-elev: #121417;
    --bg-subtle: #181b20;
    --border: #242830;
    --border-subtle: #1c2027;
    --border-strong: #323844;
    --fg: #f0f2f5;
    --fg-secondary: #cfd5de;
    --fg-muted: #9098a3;
    --fg-faint: #68707c;
    --accent: #f7931a;
    --accent-hover: #ffaa33;
    --accent-fg: #0b0c0e;
    --accent-soft: rgba(247, 147, 26, 0.12);
    --accent-soft-hover: rgba(247, 147, 26, 0.20);
    --accent-border: rgba(247, 147, 26, 0.44);
    --accent-border-soft: rgba(247, 147, 26, 0.24);
    --bg-hover: rgba(255, 255, 255, 0.04);
    --table-stripe: rgba(255, 255, 255, 0.014);
    --table-hover: rgba(255, 255, 255, 0.036);
    --topbar-bg: rgba(11, 12, 14, 0.94);
    --selection-bg: rgba(247, 147, 26, 0.26);
    --warn: #e5a93c;
    --warn-soft: rgba(229, 169, 60, 0.09);
    --warn-border: rgba(229, 169, 60, 0.28);
  }
}

*, *::before, *::after {
  box-sizing: border-box;
}

html {
  background: var(--bg);
  color: var(--fg);
  font-family: var(--font-sans);
  font-size: 15px;
  line-height: 1.68;
  -webkit-text-size-adjust: 100%;
  scroll-behavior: smooth;
}

body {
  margin: 0;
  background: var(--bg);
  color: var(--fg);
  min-height: 100vh;
}

/* Zero-JS theme toggle input + page shell */
.zc-theme-input {
  position: fixed;
  top: 0;
  left: 0;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}

.zc-page {
  min-height: 100vh;
  background: var(--bg);
  color: var(--fg);
}

::selection {
  background: var(--selection-bg);
  color: var(--fg);
}

a {
  color: var(--accent);
  text-decoration: none;
}

a:hover {
  color: var(--accent-hover);
  text-decoration: underline;
  text-underline-offset: 3px;
  text-decoration-thickness: 1px;
}

:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}

/* Skip link for keyboard & screen-reader accessibility */
.skip-link {
  position: absolute;
  left: -9999px;
  top: 0;
  background: var(--accent);
  color: var(--accent-fg);
  font-weight: 600;
  padding: 8px 14px;
  z-index: 200;
}
.skip-link:focus {
  left: 12px;
  top: 10px;
  border-radius: var(--radius);
}

/* ---------------- Top Bar ---------------- */
.topbar {
  position: sticky;
  top: 0;
  z-index: 100;
  height: var(--topbar-h);
  background: var(--topbar-bg);
  backdrop-filter: blur(8px);
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 20px;
  gap: 16px;
}

.topbar-left {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.brand-link {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  color: var(--fg);
  font-family: var(--font-mono);
  font-weight: 700;
  font-size: 0.93rem;
  letter-spacing: -0.025em;
  white-space: nowrap;
}
.brand-link:hover {
  color: var(--fg);
  text-decoration: none;
}

.brand-mark {
  flex-shrink: 0;
  display: block;
}

.topbar-right {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-shrink: 0;
}

.topbar-nav {
  display: flex;
  align-items: center;
  gap: 4px;
  flex-shrink: 0;
}

.topbar-link {
  color: var(--fg-muted);
  font-family: var(--font-mono);
  font-size: 0.81rem;
  font-weight: 500;
  padding: 6px 10px;
  border-radius: var(--radius);
  white-space: nowrap;
  transition: color 0.14s ease, background 0.14s ease;
}
.topbar-link:hover {
  color: var(--fg);
  background: var(--bg-hover);
  text-decoration: none;
}

.topbar-cta {
  color: var(--accent-fg);
  background: var(--accent);
  border: 1px solid var(--accent);
  font-family: var(--font-mono);
  font-size: 0.79rem;
  font-weight: 600;
  padding: 5px 11px;
  border-radius: var(--radius);
  white-space: nowrap;
  margin-left: 4px;
  transition: background 0.14s ease, border-color 0.14s ease, color 0.14s ease;
}
.topbar-cta:hover {
  color: var(--accent-fg);
  background: var(--accent-hover);
  border-color: var(--accent-hover);
  text-decoration: none;
}

.topbar-utils {
  display: flex;
  align-items: center;
  gap: 4px;
  padding-left: 10px;
  border-left: 1px solid var(--border);
  flex-shrink: 0;
}

.zc-icon-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 32px;
  height: 32px;
  border-radius: var(--radius);
  border: 1px solid transparent;
  background: transparent;
  color: var(--fg-muted);
  cursor: pointer;
  text-decoration: none;
  user-select: none;
  flex-shrink: 0;
  transition: color 0.16s ease, background 0.16s ease, border-color 0.16s ease, transform 0.16s ease;
}
.zc-icon-btn svg {
  display: block;
  width: 18px;
  height: 18px;
}
.zc-icon-btn:hover,
.zc-icon-btn:focus-visible {
  color: var(--fg);
  background: var(--bg-subtle);
  border-color: var(--border);
  text-decoration: none;
}

/* Pure-CSS Sun/Moon icon state switching */
.zc-theme-btn:hover {
  color: var(--accent);
}
.zc-theme-btn .icon-sun {
  display: block;
}
.zc-theme-btn .icon-moon {
  display: none;
}
#zc-theme-toggle:checked ~ .zc-page .zc-theme-btn .icon-sun {
  display: none;
}
#zc-theme-toggle:checked ~ .zc-page .zc-theme-btn .icon-moon {
  display: block;
}
#zc-theme-toggle:focus-visible ~ .zc-page .zc-theme-btn {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}

@media (prefers-color-scheme: light) {
  .zc-theme-btn .icon-sun {
    display: none;
  }
  .zc-theme-btn .icon-moon {
    display: block;
  }
  #zc-theme-toggle:checked ~ .zc-page .zc-theme-btn .icon-sun {
    display: block;
  }
  #zc-theme-toggle:checked ~ .zc-page .zc-theme-btn .icon-moon {
    display: none;
  }
}

/* Top-Right Warrant Canary Easter Egg */
.zc-canary-btn {
  color: var(--fg-faint);
}
.zc-canary-btn:hover,
.zc-canary-btn:focus-visible {
  color: #f7931a;
  background: var(--accent-soft);
  border-color: var(--accent-border-soft);
  transform: translateY(-1px);
  text-decoration: none;
}

/* ---------------- Mobile CSS-Only Nav (<details>) ---------------- */
.mobile-nav-bar {
  display: none;
  border-bottom: 1px solid var(--border);
  background: var(--bg-elev);
}

.mobile-nav-details > summary {
  list-style: none;
  cursor: pointer;
  padding: 11px 18px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  font-size: 0.86rem;
  font-weight: 600;
  color: var(--fg);
  user-select: none;
}
.mobile-nav-details > summary::-webkit-details-marker {
  display: none;
}

.mobile-nav-left {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
}
.mobile-nav-crumb {
  color: var(--fg-muted);
  font-weight: 500;
}
.mobile-nav-current {
  color: var(--accent);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.mobile-nav-chevron {
  color: var(--fg-muted);
  font-family: var(--font-mono);
  font-size: 0.78rem;
  transition: transform 0.15s ease;
}
.mobile-nav-details[open] .mobile-nav-chevron {
  transform: rotate(90deg);
}

.mobile-nav-panel {
  border-top: 1px solid var(--border);
  padding: 12px 16px 18px;
  background: var(--bg);
}

/* ---------------- 3-Column Technical Manual Shell ---------------- */
.doc-shell {
  display: grid;
  grid-template-columns: var(--sidebar-w) minmax(0, 1fr) var(--toc-w);
  max-width: 1520px;
  margin: 0 auto;
  min-height: calc(100vh - var(--topbar-h));
}

/* ---------------- Left Persistent Sidebar ---------------- */
.sidebar {
  position: sticky;
  top: var(--topbar-h);
  height: calc(100vh - var(--topbar-h));
  overflow-y: auto;
  border-right: 1px solid var(--border-subtle);
  padding: 22px 14px 28px;
  background: var(--bg);
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  scrollbar-width: thin;
  scrollbar-color: var(--border-strong) transparent;
}

.nav-group {
  margin-bottom: 22px;
}

.nav-group-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  padding: 0 10px 7px;
}

.nav-group-title {
  font-family: var(--font-mono);
  font-size: 0.7rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--fg-faint);
}

.nav-group-badge {
  font-family: var(--font-mono);
  font-size: 0.65rem;
  font-weight: 600;
  color: var(--accent);
  background: var(--accent-soft);
  border: 1px solid var(--accent-border-soft);
  padding: 1px 6px;
  border-radius: var(--radius);
  white-space: nowrap;
}

.nav-list {
  list-style: none;
  margin: 0;
  padding: 0;
}

.nav-list li {
  margin: 2px 0;
}

.nav-link {
  display: block;
  padding: 6px 11px;
  border-radius: var(--radius);
  border-left: 2px solid transparent;
  font-size: 0.87rem;
  font-weight: 450;
  color: var(--fg-muted);
  line-height: 1.38;
  transition: background 0.12s ease, color 0.12s ease, border-color 0.12s ease;
}

.nav-link:hover {
  background: var(--bg-hover);
  color: var(--fg);
  text-decoration: none;
}

.nav-link.active {
  background: var(--accent-soft);
  border-left-color: var(--accent);
  color: var(--accent);
  font-weight: 600;
}

.sidebar-footer {
  margin-top: 20px;
  padding: 12px 10px 4px;
  border-top: 1px solid var(--border-subtle);
  font-family: var(--font-mono);
  font-size: 0.72rem;
  color: var(--fg-faint);
  line-height: 1.55;
}

/* ---------------- Center Content Pane ---------------- */
.content-wrap {
  min-width: 0;
  padding: 30px 46px 56px;
}

.content-inner {
  max-width: 820px;
  margin: 0 auto;
}

.page-meta-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 14px;
  margin-bottom: 20px;
  padding-bottom: 12px;
  border-bottom: 1px solid var(--border-subtle);
  font-size: 0.8rem;
}

.breadcrumb {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-family: var(--font-mono);
  font-size: 0.75rem;
  color: var(--fg-muted);
}
.breadcrumb-section {
  color: var(--fg);
  font-weight: 600;
}
.breadcrumb-sep {
  color: var(--fg-faint);
}

.source-chip {
  font-family: var(--font-mono);
  font-size: 0.73rem;
  color: var(--fg-muted);
  background: var(--bg-elev);
  border: 1px solid var(--border);
  padding: 2px 8px;
  border-radius: var(--radius);
  transition: color 0.12s ease, border-color 0.12s ease;
}
.source-chip:hover {
  color: var(--accent);
  border-color: var(--accent-border);
  text-decoration: none;
}

/* Mobile inline TOC (shown when right sidebar hides) */
.mobile-toc {
  display: none;
  margin: 0 0 22px;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: var(--radius);
}
.mobile-toc > summary {
  list-style: none;
  cursor: pointer;
  padding: 10px 14px;
  font-family: var(--font-mono);
  font-size: 0.75rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--fg-muted);
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.mobile-toc > summary::-webkit-details-marker {
  display: none;
}
.mobile-toc-body {
  border-top: 1px solid var(--border-subtle);
  padding: 10px 14px 12px;
}

/* ---------------- Article Typography ---------------- */
.doc-article h1,
.doc-article h2,
.doc-article h3,
.doc-article h4,
.doc-article h5,
.doc-article h6 {
  color: var(--fg);
  font-weight: 650;
  line-height: 1.26;
  letter-spacing: -0.025em;
  scroll-margin-top: calc(var(--topbar-h) + 20px);
}

.doc-article h1 {
  font-size: 1.9rem;
  font-weight: 700;
  margin: 0 0 20px;
  padding-bottom: 14px;
  border-bottom: 1px solid var(--border);
}

.doc-article h2 {
  font-size: 1.34rem;
  margin: 40px 0 14px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--border-subtle);
}

.doc-article h3 {
  font-size: 1.08rem;
  margin: 28px 0 10px;
  color: var(--fg);
}

.doc-article h4 {
  font-size: 0.95rem;
  margin: 20px 0 8px;
  color: var(--fg-secondary);
}

.heading-anchor {
  margin-left: 8px;
  color: var(--fg-faint);
  font-weight: 500;
  opacity: 0;
  transition: opacity 0.12s ease, color 0.12s ease;
  text-decoration: none;
}
.doc-article h2:hover .heading-anchor,
.doc-article h3:hover .heading-anchor,
.doc-article h4:hover .heading-anchor,
.heading-anchor:focus {
  opacity: 1;
  color: var(--accent);
  text-decoration: none;
}

.doc-article p {
  margin: 0 0 15px;
  color: var(--fg-secondary);
  line-height: 1.68;
}

.doc-article strong {
  color: var(--fg);
  font-weight: 650;
}

.doc-article hr {
  border: 0;
  border-top: 1px solid var(--border-subtle);
  margin: 30px 0;
}

/* Lists */
.doc-article ul,
.doc-article ol {
  margin: 0 0 16px;
  padding-left: 24px;
}

.doc-article li {
  margin: 5px 0;
  color: var(--fg-secondary);
  line-height: 1.68;
}

.doc-article li > p {
  margin: 0 0 8px;
}
.doc-article li > p:last-child {
  margin-bottom: 0;
}

.doc-article ul ul,
.doc-article ul ol,
.doc-article ol ul,
.doc-article ol ol {
  margin-top: 6px;
  margin-bottom: 6px;
}

.doc-article ul.task-list {
  list-style: none;
  padding-left: 4px;
}

.task-item {
  position: relative;
  padding-left: 24px;
}

.task-box {
  position: absolute;
  left: 0;
  top: 4px;
  width: 16px;
  height: 16px;
  border-radius: 3px;
  border: 1.5px solid var(--border-strong);
  background: var(--bg-elev);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 0.72rem;
  font-weight: 700;
  line-height: 1;
}

.task-box.task-checked {
  border-color: var(--accent);
  background: var(--accent-soft);
  color: var(--accent);
}

/* Callouts & Blockquotes */
.callout {
  margin: 20px 0;
  padding: 14px 18px;
  border: 1px solid var(--border);
  border-left: 2px solid var(--border-strong);
  background: var(--bg-elev);
  border-radius: 0 var(--radius) var(--radius) 0;
  color: var(--fg-secondary);
}
.callout p:last-child {
  margin-bottom: 0;
}
.callout-warn {
  border-color: var(--warn-border);
  border-left-color: var(--warn);
  background: var(--warn-soft);
}
.callout-info {
  border-color: var(--accent-border-soft);
  border-left-color: var(--accent);
  background: var(--accent-soft);
}

/* Inline Code & Fenced Code Blocks */
.doc-article code {
  font-family: var(--font-mono);
  font-size: 0.85em;
  background: var(--bg-subtle);
  border: 1px solid var(--border-subtle);
  color: var(--fg);
  padding: 1.5px 5.5px;
  border-radius: 3px;
  word-break: break-word;
}

.doc-article h1 code,
.doc-article h2 code,
.doc-article h3 code {
  font-size: 0.84em;
  color: var(--fg);
}

.code-block {
  margin: 18px 0 22px;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  overflow: hidden;
}

.code-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 6px 14px;
  background: var(--bg-subtle);
  border-bottom: 1px solid var(--border-subtle);
}

.code-lang {
  font-family: var(--font-mono);
  font-size: 0.69rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--fg-muted);
}

.code-block pre {
  margin: 0;
  padding: 14px 16px;
  overflow-x: auto;
  font-family: var(--font-mono);
  font-size: 0.83rem;
  line-height: 1.58;
  color: var(--fg);
  scrollbar-width: thin;
  scrollbar-color: var(--border-strong) transparent;
}

.code-block pre code {
  background: transparent;
  border: 0;
  padding: 0;
  color: inherit;
  font-size: inherit;
  word-break: normal;
  white-space: pre;
}

/* Tables */
.table-wrap {
  margin: 18px 0 22px;
  overflow-x: auto;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--bg-elev);
  scrollbar-width: thin;
  scrollbar-color: var(--border-strong) transparent;
}

.doc-article table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.86rem;
  line-height: 1.52;
  font-variant-numeric: tabular-nums;
}

.doc-article thead th {
  background: var(--bg-subtle);
  color: var(--fg);
  font-weight: 650;
  text-align: left;
  padding: 10px 13px;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}

.doc-article tbody td {
  padding: 9px 13px;
  border-bottom: 1px solid var(--border-subtle);
  vertical-align: top;
  color: var(--fg-secondary);
}

.doc-article tbody tr:last-child td {
  border-bottom: 0;
}

.doc-article tbody tr:nth-child(even) {
  background: var(--table-stripe);
}

.doc-article tbody tr:hover {
  background: var(--table-hover);
}

.ta-center {
  text-align: center !important;
}

.ta-right {
  text-align: right !important;
}

/* ---------------- Security Infographic Card ---------------- */
.infographic-card {
  margin: 20px 0 26px;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  overflow: hidden;
}
.infographic-link {
  display: block;
  padding: 12px;
  background: var(--bg-subtle);
  border-bottom: 1px solid var(--border-subtle);
  text-align: center;
}
.infographic-link:hover {
  background: var(--bg-elev);
  text-decoration: none;
}
.infographic-img {
  display: block;
  width: 100%;
  max-width: 720px;
  height: auto;
  margin: 0 auto;
  border-radius: 2px;
  border: 1px solid var(--border);
}
.infographic-caption {
  padding: 12px 16px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px 16px;
}
.infographic-caption-text {
  margin: 0;
  font-size: 0.85rem;
  line-height: 1.55;
  color: var(--fg-muted);
  flex: 1 1 300px;
}
.infographic-caption-text strong {
  color: var(--fg);
}
.infographic-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-family: var(--font-mono);
  font-size: 0.78rem;
  font-weight: 600;
  padding: 6px 12px;
  border-radius: var(--radius);
  border: 1px solid var(--accent);
  background: var(--accent);
  color: var(--accent-fg);
  white-space: nowrap;
  transition: background 0.14s ease, border-color 0.14s ease;
}
.infographic-btn:hover {
  background: var(--accent-hover);
  border-color: var(--accent-hover);
  color: var(--accent-fg);
  text-decoration: none;
}

/* ---------------- Pure-CSS Static Math Typography ---------------- */
.math-inline {
  font-family: var(--font-math);
  font-size: 1.02em;
  color: var(--fg);
  white-space: normal;
}

.math-display {
  margin: 18px 0 22px;
  padding: 15px 18px;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-left: 2px solid var(--accent);
  border-radius: 0 var(--radius) var(--radius) 0;
  font-family: var(--font-math);
  font-size: 1.04rem;
  line-height: 1.85;
  color: var(--fg);
  overflow-x: auto;
  text-align: center;
}

.math-var {
  font-style: italic;
}

.math-op, .math-text {
  font-style: normal;
  font-family: var(--font-sans);
  font-size: 0.92em;
}

.math-tt {
  font-family: var(--font-mono) !important;
  font-size: 0.84em !important;
  padding: 1px 4px !important;
}

.math-bf {
  font-weight: 700;
  font-style: normal;
}

.math-bb, .math-cal {
  font-style: normal;
  color: var(--fg);
}

.math-tilde {
  position: relative;
  display: inline-block;
}
.math-tilde::before {
  content: "~";
  position: absolute;
  top: -0.58em;
  left: 0;
  right: 0;
  text-align: center;
  font-size: 0.78em;
  line-height: 1;
}

.math-thin {
  display: inline-block;
  width: 0.18em;
}
.math-med {
  display: inline-block;
  width: 0.32em;
}
.math-quad {
  display: inline-block;
  width: 1.1em;
}
.math-qquad {
  display: inline-block;
  width: 2.1em;
}

.math-subsup {
  display: inline-flex;
  flex-direction: column;
  vertical-align: middle;
  line-height: 1;
  font-size: 0.72em;
  margin-left: 1px;
}
.math-subsup sup,
.math-subsup sub {
  position: static;
  font-size: 1em;
  line-height: 1.08;
}

.math-frac {
  display: inline-flex;
  flex-direction: column;
  align-items: center;
  vertical-align: middle;
  margin: 0 3px;
  font-size: 0.88em;
  line-height: 1.25;
}
.math-num {
  padding: 0 4px 2px;
  border-bottom: 1px solid var(--fg-muted);
}
.math-den {
  padding: 2px 4px 0;
}

.math-sqrt {
  border-top: 1px solid var(--fg-muted);
  padding: 0 2px;
}

.math-bigop {
  display: inline-flex;
  align-items: baseline;
  margin: 0 2px;
}
.math-bigop-sym {
  font-size: 1.25em;
  line-height: 1;
  margin-right: 1px;
}

.math-underbrace {
  display: inline-flex;
  flex-direction: column;
  align-items: center;
  vertical-align: top;
  margin: 0 4px;
}
.math-ub-body {
  padding-bottom: 3px;
  border-bottom: 1.5px solid var(--border-strong);
}
.math-ub-label {
  font-size: 0.74em;
  color: var(--fg-muted);
  padding-top: 3px;
  line-height: 1.25;
}

.math-xarrow {
  display: inline-flex;
  flex-direction: column;
  align-items: center;
  vertical-align: middle;
  line-height: 0.9;
  margin: 0 5px;
}
.math-xarrow-lbl {
  font-size: 0.72em;
  color: var(--fg-muted);
}
.math-xarrow-sym {
  font-size: 1.08em;
}

.math-cases {
  display: inline-flex;
  align-items: center;
  vertical-align: middle;
  text-align: left;
}
.math-cases-brace {
  font-size: 2.3em;
  font-weight: 300;
  line-height: 1;
  margin-right: 6px;
  color: var(--fg-muted);
}
.math-cases-rows {
  display: inline-flex;
  flex-direction: column;
  gap: 4px;
}
.math-case-row {
  display: flex;
  gap: 18px;
}

/* ---------------- Previous / Next Cards ---------------- */
.pager {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
  margin-top: 44px;
  padding-top: 24px;
  border-top: 1px solid var(--border-subtle);
}

.pager-card {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 14px 16px;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  text-decoration: none;
  transition: border-color 0.14s ease, background 0.14s ease;
}
.pager-card:hover {
  border-color: var(--accent);
  background: var(--bg-subtle);
  text-decoration: none;
}

.pager-next {
  text-align: right;
  grid-column: 2;
}
.pager-prev {
  text-align: left;
  grid-column: 1;
}

.pager-dir {
  font-family: var(--font-mono);
  font-size: 0.71rem;
  font-weight: 600;
  color: var(--fg-muted);
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
.pager-section {
  font-size: 0.75rem;
  color: var(--fg-faint);
}
.pager-title {
  font-size: 0.94rem;
  font-weight: 650;
  color: var(--fg);
}
.pager-card:hover .pager-title {
  color: var(--accent);
}

/* ---------------- Footer ---------------- */
.doc-footer {
  margin-top: 34px;
  padding-top: 18px;
  padding-bottom: 12px;
  border-top: 1px solid var(--border-subtle);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px 16px;
  font-family: var(--font-mono);
  font-size: 0.74rem;
  color: var(--fg-faint);
}
.doc-footer a {
  color: var(--fg-muted);
}
.doc-footer a:hover {
  color: var(--accent);
}

/* ---------------- Right Sidebar ("On this page") ---------------- */
.toc-sidebar {
  position: sticky;
  top: var(--topbar-h);
  height: calc(100vh - var(--topbar-h));
  overflow-y: auto;
  border-left: 1px solid var(--border-subtle);
  padding: 24px 16px 44px;
  scrollbar-width: thin;
  scrollbar-color: var(--border-strong) transparent;
}

.toc-heading {
  font-family: var(--font-mono);
  font-size: 0.7rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--fg-faint);
  margin: 0 0 12px;
}

.toc-list {
  list-style: none;
  margin: 0;
  padding: 0;
  border-left: 1px solid var(--border-subtle);
}

.toc-list li {
  margin: 0;
}

.toc-link {
  display: block;
  padding: 4px 0 4px 12px;
  margin-left: -1px;
  border-left: 2px solid transparent;
  font-size: 0.81rem;
  line-height: 1.4;
  color: var(--fg-muted);
  overflow-wrap: anywhere;
  transition: color 0.12s ease, border-color 0.12s ease;
}
.toc-link:hover {
  color: var(--accent);
  border-left-color: var(--accent);
  text-decoration: none;
}

.toc-link.toc-l3 {
  padding-left: 22px;
  font-size: 0.77rem;
  color: var(--fg-faint);
}
.toc-link.toc-l3:hover {
  color: var(--accent);
}

.toc-empty {
  font-size: 0.8rem;
  color: var(--fg-faint);
  margin: 0;
}

/* ---------------- Responsive Breakpoints ---------------- */
@media (max-width: 1279px) {
  .doc-shell {
    grid-template-columns: var(--sidebar-w) minmax(0, 1fr);
  }
  .toc-sidebar {
    display: none;
  }
  .mobile-toc {
    display: block;
  }
  .content-wrap {
    padding: 26px 32px 52px;
  }
}

@media (max-width: 1023px) {
  .doc-shell {
    grid-template-columns: minmax(0, 1fr);
  }
  .sidebar {
    display: none;
  }
  .mobile-nav-bar {
    display: block;
  }
  .content-wrap {
    padding: 22px 20px 52px;
  }
  .topbar {
    padding: 0 14px;
  }
  .topbar-link-hide-sm {
    display: none;
  }
}

@media (max-width: 640px) {
  .topbar {
    gap: 8px;
  }
  .topbar-right {
    gap: 6px;
  }
  .topbar-utils {
    padding-left: 6px;
    gap: 2px;
  }
  .topbar-cta {
    padding: 5px 9px;
    font-size: 0.75rem;
    margin-left: 0;
  }
  .zc-icon-btn {
    width: 30px;
    height: 30px;
  }
  .doc-article h1 {
    font-size: 1.5rem;
  }
  .doc-article h2 {
    font-size: 1.2rem;
  }
  .pager {
    grid-template-columns: 1fr;
  }
  .pager-next {
    grid-column: 1;
    text-align: left;
  }
  .doc-footer {
    padding-bottom: 24px;
  }
}

@media (max-width: 520px) {
  .topbar-link {
    display: none;
  }
}
"""


def rel_url(from_page_out: str, target_out: str) -> str:
    cur_dir = posixpath.dirname(from_page_out) or "."
    return posixpath.relpath(target_out, cur_dir)


def build_nav_html(current_page: PageSpec) -> str:
    groups: List[str] = []
    for sec in SECTIONS:
        sec_pages = [p for p in PAGES if p.section == sec.title]
        badge_html = f'<span class="nav-group-badge">{html.escape(sec.badge)}</span>' if sec.badge else ""
        items: List[str] = []
        for p in sec_pages:
            href = rel_url(current_page.out_path, p.out_path)
            is_active = p.out_path == current_page.out_path
            cls = "nav-link active" if is_active else "nav-link"
            aria = ' aria-current="page"' if is_active else ""
            items.append(
                f'<li><a class="{cls}" href="{html.escape(href, quote=True)}"{aria}>{html.escape(p.nav_title)}</a></li>'
            )
        groups.append(
            f'<div class="nav-group">'
            f'<div class="nav-group-header">'
            f'<span class="nav-group-title">{html.escape(sec.title)}</span>'
            f"{badge_html}"
            f"</div>"
            f'<ul class="nav-list">{"".join(items)}</ul>'
            f"</div>"
        )
    return "\n".join(groups)


def build_toc_list_html(toc: List[Tuple[int, str, str]]) -> str:
    if not toc:
        return '<p class="toc-empty">No subsections on this page.</p>'
    items: List[str] = []
    for level, slug, title in toc:
        cls = "toc-link toc-l3" if level == 3 else "toc-link toc-l2"
        items.append(
            f'<li><a class="{cls}" href="#{html.escape(slug, quote=True)}">{html.escape(title)}</a></li>'
        )
    return f'<ul class="toc-list">{"".join(items)}</ul>'


def build_pager_html(idx: int) -> str:
    cur = PAGES[idx]
    prev_page = PAGES[idx - 1] if idx > 0 else None
    next_page = PAGES[idx + 1] if idx + 1 < len(PAGES) else None

    cards: List[str] = []
    if prev_page:
        href = rel_url(cur.out_path, prev_page.out_path)
        cards.append(
            f'<a class="pager-card pager-prev" href="{html.escape(href, quote=True)}">'
            f'<span class="pager-dir">&larr; Previous</span>'
            f'<span class="pager-section">{html.escape(prev_page.section)}</span>'
            f'<span class="pager-title">{html.escape(prev_page.nav_title)}</span>'
            f"</a>"
        )
    if next_page:
        href = rel_url(cur.out_path, next_page.out_path)
        cards.append(
            f'<a class="pager-card pager-next" href="{html.escape(href, quote=True)}">'
            f'<span class="pager-dir">Next &rarr;</span>'
            f'<span class="pager-section">{html.escape(next_page.section)}</span>'
            f'<span class="pager-title">{html.escape(next_page.nav_title)}</span>'
            f"</a>"
        )
    return f'<nav class="pager" aria-label="Page navigation">{"".join(cards)}</nav>'


def render_page_html(idx: int, body_html: str, toc: List[Tuple[int, str, str]]) -> str:
    page = PAGES[idx]
    css_href = rel_url(page.out_path, "assets/style.css")
    favicon_href = rel_url(page.out_path, "assets/favicon.svg")
    home_doc_href = rel_url(page.out_path, "index.html")
    canonical_path = "" if page.out_path == "index.html" else page.out_path
    canonical_url = f"{SITE_URL}/{canonical_path}"
    if page.src_path:
        source_chip_href = f"{GITHUB_URL}/blob/main/{page.src_path}"
        source_chip_label = page.src_path
    else:
        source_chip_href = f"{HOME_URL}/{page.out_path}"
        source_chip_label = f"zerocurve.org/{page.out_path}"
    community_doc_href = rel_url(page.out_path, "community.html")

    title_str = (
        f"{SITE_NAME} — Curve-Free Post-Quantum Ethereum L1 Privacy Pool"
        if page.out_path == "index.html"
        else f"{page.nav_title} — {SITE_NAME}"
    )

    nav_html = build_nav_html(page)
    toc_list_html = build_toc_list_html(toc)
    pager_html = build_pager_html(idx)

    mobile_toc_block = (
        f'<details class="mobile-toc">'
        f'<summary><span>On this page ({len(toc)})</span><span class="mobile-nav-chevron">&rsaquo;</span></summary>'
        f'<div class="mobile-toc-body">{toc_list_html}</div>'
        f"</details>"
        if toc
        else ""
    )
    challenge_topbar_link = (
        f'\n          <a class="topbar-link topbar-link-hide-sm" href="{HOME_URL}/challenge.html" target="_blank" rel="noopener noreferrer">1 ETH Challenge</a>'
        if ENABLE_CHALLENGE
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <meta name="color-scheme" content="dark light">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none';">
  <meta name="description" content="{html.escape(page.description, quote=True)}">
  <title>{html.escape(title_str)}</title>
  <link rel="canonical" href="{html.escape(canonical_url, quote=True)}">
  <link rel="icon" type="image/svg+xml" href="{html.escape(favicon_href, quote=True)}">
  <link rel="stylesheet" href="{html.escape(css_href, quote=True)}">
</head>
<body>
  <input type="checkbox" id="zc-theme-toggle" class="zc-theme-input" aria-label="Toggle light or dark theme">
  <div class="zc-page">
    <a class="skip-link" href="#main-content">Skip to documentation</a>

    <header class="topbar">
      <div class="topbar-left">
        <a class="brand-link" href="{html.escape(home_doc_href, quote=True)}">
          {LOGO_MARK_SVG}
          <span>{html.escape(SITE_NAME)}</span>
        </a>
      </div>
      <div class="topbar-right">
        <nav class="topbar-nav" aria-label="External links">
          <a class="topbar-link topbar-link-hide-sm" href="{HOME_URL}" target="_blank" rel="noopener noreferrer">Home</a>{challenge_topbar_link}
          <a class="topbar-link" href="{GITHUB_URL}" target="_blank" rel="noopener noreferrer">GitHub</a>
          <a class="topbar-cta" href="{APP_URL}" target="_blank" rel="noopener noreferrer">Launch App &rarr;</a>
        </nav>
        <div class="topbar-utils">
          <label for="zc-theme-toggle" class="zc-icon-btn zc-theme-btn" title="Switch light / dark mode" aria-label="Switch light or dark mode">{THEME_TOGGLE_SVG}</label>
          <a class="zc-icon-btn zc-canary-btn" href="{HOME_URL}/canary.html" target="_blank" rel="noopener noreferrer" title="Warrant Canary" aria-label="Warrant Canary">{CANARY_SVG}</a>
        </div>
      </div>
    </header>

    <div class="mobile-nav-bar">
      <details class="mobile-nav-details">
        <summary>
          <span class="mobile-nav-left">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true">
              <line x1="3" y1="6" x2="21" y2="6"></line>
              <line x1="3" y1="12" x2="21" y2="12"></line>
              <line x1="3" y1="18" x2="21" y2="18"></line>
            </svg>
            <span class="mobile-nav-crumb">{html.escape(page.section)} /</span>
            <span class="mobile-nav-current">{html.escape(page.nav_title)}</span>
          </span>
          <span class="mobile-nav-chevron">&rsaquo;</span>
        </summary>
        <nav class="mobile-nav-panel" aria-label="Documentation menu">
          {nav_html}
        </nav>
      </details>
    </div>

    <div class="doc-shell">
      <aside class="sidebar" aria-label="Documentation sidebar">
        <nav aria-label="Documentation sections">
          {nav_html}
        </nav>
        <div class="sidebar-footer">
          <div>Static HTML &middot; Zero JS</div>
          <div>Tor Safest Mode Ready</div>
        </div>
      </aside>

      <main id="main-content" class="content-wrap">
        <div class="content-inner">
          <div class="page-meta-bar">
            <div class="breadcrumb" aria-label="Breadcrumb">
              <span class="breadcrumb-section">{html.escape(page.section)}</span>
              <span class="breadcrumb-sep" aria-hidden="true">/</span>
              <span>{html.escape(page.nav_title)}</span>
            </div>
            <a class="source-chip" href="{html.escape(source_chip_href, quote=True)}" target="_blank" rel="noopener noreferrer">{html.escape(source_chip_label)}</a>
          </div>

          {mobile_toc_block}

          <article class="doc-article">
            {body_html}
          </article>

          {pager_html}

          <footer class="doc-footer">
            <span>ZeroCurve {html.escape(SITE_VERSION)} &middot; Curve-Free Tornado Cash Fork for Ethereum L1</span>
            <span>
              <a href="{HOME_URL}" target="_blank" rel="noopener noreferrer">zerocurve.org</a> &middot;
              <a href="{html.escape(community_doc_href, quote=True)}">Community</a> &middot;
              <a href="{APP_URL}" target="_blank" rel="noopener noreferrer">app.zerocurve.org</a> &middot;
              <a href="{X_URL}" target="_blank" rel="noopener noreferrer">X (@zer0curve)</a> &middot;
              <a href="mailto:{CONTACT_EMAIL}">{CONTACT_EMAIL}</a> &middot;
              <a href="{GITHUB_URL}" target="_blank" rel="noopener noreferrer">GitHub (MIT)</a>
            </span>
          </footer>
        </div>
      </main>

      <aside class="toc-sidebar" aria-label="On this page">
        <h2 class="toc-heading">On this page</h2>
        <nav aria-label="Table of contents">
          {toc_list_html}
        </nav>
      </aside>
    </div>
  </div>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Build Entrypoint
# ---------------------------------------------------------------------------

def build() -> None:
    if DIST_DIR.exists():
        shutil.rmtree(DIST_DIR)
    (DIST_DIR / "assets").mkdir(parents=True, exist_ok=True)
    (DIST_DIR / "audits").mkdir(parents=True, exist_ok=True)

    # Write static CSS, SVG favicon, and security infographic PNG
    (DIST_DIR / "assets" / "style.css").write_text(STYLESHEET, encoding="utf-8")
    (DIST_DIR / "assets" / "favicon.svg").write_text(FAVICON_SVG, encoding="utf-8")
    shutil.copy2(
        REPO_ROOT / "docs/assets/zerocurve-vs-tornado-security.png",
        DIST_DIR / "zerocurve-vs-tornado-security.png",
    )

    for idx, page in enumerate(PAGES):
        if page.inline_md is not None:
            md_text = page.inline_md
        else:
            src_file = REPO_ROOT / page.src_path
            if not src_file.is_file():
                raise FileNotFoundError(f"Missing source documentation file: {src_file}")
            md_text = src_file.read_text(encoding="utf-8")

        renderer = MarkdownRenderer(page)
        body_html = renderer.render(md_text)
        if page.src_path == "docs/audits/TORNADO_CASH_AUDIT_DELTA.md":
            img_href = rel_url(page.out_path, "zerocurve-vs-tornado-security.png")
            infographic_html = (
                '<figure class="infographic-card">'
                f'<a class="infographic-link" href="{html.escape(img_href, quote=True)}" target="_blank" rel="noopener noreferrer">'
                f'<img class="infographic-img" src="{html.escape(img_href, quote=True)}" '
                'alt="ZeroCurve v0.2 vs. Classic Tornado Cash security architecture comparison and GREEN/AMBER/RED external audit delta map" '
                'width="3200" height="3916" loading="lazy">'
                "</a>"
                '<figcaption class="infographic-caption">'
                '<p class="infographic-caption-text">'
                "<strong>ZeroCurve v0.2 vs. Tornado Cash Classic — Security &amp; Audit-Delta Infographic.</strong> "
                "Click the preview to open the full-resolution PNG (3200&times;3916)."
                "</p>"
                f'<a class="infographic-btn" href="{html.escape(img_href, quote=True)}" target="_blank" rel="noopener noreferrer">Open Full-Res PNG &nearr;</a>'
                "</figcaption>"
                "</figure>"
            )
            body_html, replaced = re.subn(
                r"(</h1>\s*)",
                lambda m: m.group(1) + infographic_html + "\n",
                body_html,
                count=1,
            )
            if replaced == 0:
                body_html = infographic_html + "\n" + body_html
        full_html = render_page_html(idx, body_html, renderer.toc)

        out_file = DIST_DIR / page.out_path
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(full_html, encoding="utf-8")

    print(f"Built {len(PAGES)} documentation pages into {DIST_DIR.relative_to(REPO_ROOT)}/")


if __name__ == "__main__":
    build()
