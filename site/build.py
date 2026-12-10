#!/usr/bin/env python3
"""Reproducible static site generator for https://zerocurve.org.

Outputs a 100% pure HTML+CSS, zero-JavaScript, Tor Browser Safest-Mode-ready
static website into site/dist/ from ZeroCurve's Markdown documentation.
"""

from __future__ import annotations

import html
import posixpath
import re
import secrets
import shutil
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from markdown_it import MarkdownIt

SITE_DIR = Path(__file__).resolve().parent
REPO_ROOT = SITE_DIR.parent
DIST_DIR = SITE_DIR / "dist"

APP_URL = "https://app.zerocurve.org"
DOCS_URL = "https://docs.zerocurve.org"
GITHUB_URL = "https://github.com/zerocurveeth/zerocurve"
X_URL = "https://x.com/zer0curve"
MATRIX_URL = "https://matrix.to/#/#zerocurve:matrix.org"
DISCUSSIONS_URL = "https://github.com/zerocurveeth/zerocurve/discussions"
ETHRESEARCH_URL = "https://ethresear.ch"
CONTACT_EMAIL = "hello@zerocurve.org"

# Flip to True once the 1 ETH Mainnet Soundness Challenge pool is deployed & funded.
ENABLE_CHALLENGE = False

# Map repo-relative Markdown paths to built site/dist/ HTML paths so internal
# relative links across papers, specs, and audit reports never break.
SITE_DOC_MAP: Dict[str, str] = {
    "docs/paper/ZEROCURVE_LITEPAPER.md": "litepaper.html",
    "docs/paper/ZEROCURVE_PAPER.md": "paper.html",
    "SPEC-ZK.md": "spec.html",
    "docs/THREAT_MODEL.md": "threat-model.html",
    "docs/ROADMAP.md": "roadmap.html",
    "docs/TESTNET_DEPLOY_PLAN.md": "roadmap.html#part-sepolia",
    "docs/assets/zerocurve-vs-tornado-security.png": "zerocurve-vs-tornado-security.png",
    "docs/assets/zerocurve-curve-free-stack.png": "zerocurve-curve-free-stack.png",
    "docs/audits/MAINNET_LIVE_VERIFICATION.md": "audits/mainnet-live.html",
    "docs/audits/PRE_HONEYPOT_REDTEAM_GEMINI4.md": "audits/pre-mainnet-redteam-gemini4.html",
    "docs/audits/PRE_HONEYPOT_REDTEAM_OPUS.md": "audits/pre-mainnet-redteam-opus.html",
    "docs/audits/PRE_HONEYPOT_REDTEAM_OUTSIDE_BOX.md": "audits/pre-mainnet-redteam-outside-box.html",
    "docs/audits/TORNADO_CASH_AUDIT_DELTA.md": "audits/tornado-cash-audit-delta.html",
    "docs/audits/GEMINI4_V02_AUDIT.md": "audits/gemini4-v02-audit.html",
    "docs/audits/OPUS_V02_AUDIT.md": "audits/opus-v02-audit.html",
    "docs/audits/GEMINI4_NEON_REAUDIT.md": "audits/gemini4-neon-reaudit.html",
    "docs/audits/OPUS_ROUND2_REAUDIT.md": "audits/opus-round2-reaudit.html",
    "docs/audits/OPUS_INDEPENDENT_AUDIT.md": "audits/opus-independent-audit.html",
    "docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md": "audits/auditor-handoff-dossier.html",
    "docs/audits/SEPOLIA_LIVE_VERIFICATION.md": "audits/sepolia-live.html",
    "docs/audits/ROUND3_ADVERSARIAL_PRIVACY_AUDIT.md": "audits/round3-adversarial-privacy.html",
    "docs/audits/DEEP_FUZZ_REPORT.md": "audits/deep-fuzz.html",
    "docs/audits/FINAL_REAUDIT_SIGNOFF.md": "audits/final-reaudit-signoff.html",
    "docs/audits/REMEDIATION_SUMMARY.md": "audits/remediation-summary.html",
    "docs/audits/CRYPTO_AUDIT.md": "audits/crypto-audit.html",
    "docs/audits/SOLIDITY_AUDIT.md": "audits/solidity-audit.html",
    "docs/audits/PRIVACY_PARITY_AUDIT.md": "audits/privacy-parity-audit.html",
    "docs/audits/PROVER_STRESS_REPORT.md": "audits/prover-stress-report.html",
}

# ==================== STATIC LATEX-TO-HTML MATH ENGINE ====================

MATH_SYMBOLS = {
    # Greek lowercase
    "alpha": "α",
    "beta": "β",
    "gamma": "γ",
    "delta": "δ",
    "epsilon": "ϵ",
    "varepsilon": "ε",
    "zeta": "ζ",
    "eta": "η",
    "theta": "θ",
    "iota": "ι",
    "kappa": "κ",
    "lambda": "λ",
    "mu": "μ",
    "nu": "ν",
    "xi": "ξ",
    "pi": "π",
    "rho": "ρ",
    "sigma": "σ",
    "tau": "τ",
    "upsilon": "υ",
    "phi": "φ",
    "varphi": "φ",
    "chi": "χ",
    "psi": "ψ",
    "omega": "ω",
    "ell": "ℓ",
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
    # Relations & operators
    "le": "≤",
    "leq": "≤",
    "ge": "≥",
    "geq": "≥",
    "ne": "≠",
    "neq": "≠",
    "approx": "≈",
    "equiv": "≡",
    "cong": "≅",
    "sim": "∼",
    "ll": "≪",
    "gg": "≫",
    "in": "∈",
    "notin": "∉",
    "subset": "⊂",
    "subseteq": "⊆",
    "supset": "⊃",
    "supseteq": "⊇",
    "cup": "∪",
    "cap": "∩",
    "setminus": "∖",
    "emptyset": "∅",
    "times": "×",
    "cdot": "·",
    "pm": "±",
    "mp": "∓",
    "oplus": "⊕",
    "bigoplus": "⨁",
    "otimes": "⊗",
    "circ": "∘",
    "to": "→",
    "rightarrow": "→",
    "leftarrow": "←",
    "mapsto": "↦",
    "longmapsto": "⟼",
    "implies": "⇒",
    "Rightarrow": "⇒",
    "Leftarrow": "⇐",
    "iff": "⇔",
    "Leftrightarrow": "⇔",
    "forall": "∀",
    "exists": "∃",
    "infty": "∞",
    "sum": "∑",
    "prod": "∏",
    "mid": "∣",
    "parallel": "∥",
    "langle": "⟨",
    "rangle": "⟩",
    "lceil": "⌈",
    "rceil": "⌉",
    "lfloor": "⌊",
    "rfloor": "⌋",
    "dots": "…",
    "ldots": "…",
    "cdots": "⋯",
    "square": "□",
    "neg": "¬",
    "wedge": "∧",
    "vee": "∨",
    # Named math operators
    "Pr": '<span class="math-op">Pr</span>',
    "deg": '<span class="math-op">deg</span>',
    "det": '<span class="math-op">det</span>',
    "gcd": '<span class="math-op">gcd</span>',
    "log": '<span class="math-op">log</span>',
    "ln": '<span class="math-op">ln</span>',
    "max": '<span class="math-op">max</span>',
    "min": '<span class="math-op">min</span>',
    "bmod": '<span class="math-op"> mod </span>',
    "mod": '<span class="math-op"> mod </span>',
    "exp": '<span class="math-op">exp</span>',
    # Spacing
    "quad": "&ensp;",
    "qquad": "&emsp;",
}

BLACKBOARD_MAP = {
    "F": "𝔽",
    "Z": "ℤ",
    "R": "ℝ",
    "N": "ℕ",
    "Q": "ℚ",
    "C": "ℂ",
    "E": "𝔼",
    "P": "ℙ",
}

CALLIGRAPHIC_MAP = {
    "A": "𝒜",
    "B": "ℬ",
    "C": "𝒞",
    "D": "𝒟",
    "E": "ℰ",
    "F": "ℱ",
    "H": "ℋ",
    "L": "ℒ",
    "M": "ℳ",
    "O": "𝒪",
    "P": "𝒫",
    "S": "𝒮",
    "V": "𝒱",
}

SIZING_CMDS = {
    "left",
    "right",
    "bigl",
    "bigr",
    "Bigl",
    "Bigr",
    "biggl",
    "biggr",
    "big",
    "Big",
}


def _skip_ws(s: str, i: int) -> int:
    n = len(s)
    while i < n and s[i].isspace():
        i += 1
    return i


def _read_group(s: str, i: int) -> Tuple[str, int]:
    """Read a braced `{...}` argument or a single token/command."""
    n = len(s)
    i = _skip_ws(s, i)
    if i >= n:
        return "", i
    if s[i] == "{":
        depth = 0
        start = i + 1
        j = i
        while j < n:
            ch = s[j]
            if ch == "\\" and j + 1 < n:
                j += 2
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return s[start:j], j + 1
            j += 1
        return s[start:], n
    if s[i] == "\\":
        j = i + 1
        if j < n and s[j].isalpha():
            while j < n and s[j].isalpha():
                j += 1
            return s[i:j], j
        if j < n:
            return s[i : j + 1], j + 1
        return "\\", j
    return s[i], i + 1


def _render_cases(body: str, block: bool) -> str:
    rows = re.split(r"\\\\", body.strip())
    cells: List[str] = []
    for row in rows:
        row = row.strip()
        if not row:
            continue
        parts = row.split("&", 1)
        left = render_latex(parts[0].strip(), block=False)
        right = render_latex(parts[1].strip(), block=False) if len(parts) > 1 else ""
        cells.append(f"<span>{left}</span><span>{right}</span>")
    return f'<span class="math-cases">{"".join(cells)}</span>'


def render_latex(src: str, block: bool = False) -> str:
    """Convert a subset of LaTeX math into clean semantic HTML+Unicode."""
    out: List[str] = []
    n = len(src)
    i = 0

    while i < n:
        ch = src[i]

        if ch == "\\":
            if i + 1 >= n:
                i += 1
                continue
            nxt = src[i + 1]
            # Single-character escaped commands
            if not nxt.isalpha():
                i += 2
                if nxt in (",", ";", " ", ":"):
                    out.append("&thinsp;" if nxt == "," else "&nbsp;")
                elif nxt == "!":
                    pass
                elif nxt == "|":
                    out.append("∥")
                elif nxt in ("{", "}", "_", "%", "&", "$"):
                    out.append(html.escape(nxt))
                elif nxt == "\\":
                    out.append("<br>")
                else:
                    out.append(html.escape(nxt))
                continue

            # Alphabetic command
            j = i + 1
            while j < n and src[j].isalpha():
                j += 1
            cmd = src[i + 1 : j]
            i = j

            if cmd in SIZING_CMDS:
                k = _skip_ws(src, i)
                if k < n and src[k] == ".":
                    i = k + 1
                continue

            if cmd == "begin":
                env, i = _read_group(src, i)
                end_marker = f"\\end{{{env}}}"
                end_idx = src.find(end_marker, i)
                if end_idx != -1:
                    inner = src[i:end_idx]
                    i = end_idx + len(end_marker)
                else:
                    inner = src[i:]
                    i = n
                if env == "cases":
                    out.append(_render_cases(inner, block=block))
                else:
                    out.append(render_latex(inner, block=block))
                continue

            if cmd in ("frac", "tfrac", "dfrac"):
                num_raw, i = _read_group(src, i)
                den_raw, i = _read_group(src, i)
                num_html = render_latex(num_raw, block=False)
                den_html = render_latex(den_raw, block=False)
                if block and cmd != "tfrac":
                    out.append(
                        f'<span class="math-frac">'
                        f'<span class="math-frac-num">{num_html}</span>'
                        f'<span class="math-frac-den">{den_html}</span>'
                        f"</span>"
                    )
                else:
                    out.append(f"({num_html})/({den_html})" if (" " in num_raw.strip() or "+" in num_raw or "-" in num_raw) else f"{num_html}/{den_html}")
                continue

            if cmd == "underbrace":
                body_raw, i = _read_group(src, i)
                body_html = render_latex(body_raw, block=block)
                k = _skip_ws(src, i)
                label_html = ""
                if k < n and src[k] == "_":
                    label_raw, i = _read_group(src, k + 1)
                    label_html = render_latex(label_raw, block=False)
                out.append(
                    f'<span class="math-underbrace">'
                    f'<span class="math-underbrace-body">{body_html}</span>'
                    f'<span class="math-underbrace-label">{label_html}</span>'
                    f"</span>"
                )
                continue

            if cmd == "sqrt":
                arg_raw, i = _read_group(src, i)
                arg_html = render_latex(arg_raw, block=False)
                if len(arg_raw.strip()) <= 4 and " " not in arg_raw.strip():
                    out.append(f"√{arg_html}")
                else:
                    out.append(f"√({arg_html})")
                continue

            if cmd in ("text", "mathrm"):
                arg_raw, i = _read_group(src, i)
                # Allow simple escaped chars inside \text{}
                cleaned = (
                    arg_raw.replace(r"\_", "_")
                    .replace(r"\%", "%")
                    .replace(r"\&", "&")
                    .replace(r"\$", "$")
                )
                out.append(f'<span class="math-text">{html.escape(cleaned)}</span>')
                continue

            if cmd == "texttt":
                arg_raw, i = _read_group(src, i)
                cleaned = arg_raw.replace(r"\_", "_")
                out.append(f'<span class="math-tt">{html.escape(cleaned)}</span>')
                continue

            if cmd == "operatorname":
                arg_raw, i = _read_group(src, i)
                cleaned = arg_raw.replace(r"\_", "_")
                out.append(f'<span class="math-op">{html.escape(cleaned)}</span>')
                continue

            if cmd == "mathbf":
                arg_raw, i = _read_group(src, i)
                out.append(f'<span class="math-bf">{render_latex(arg_raw, block=False)}</span>')
                continue

            if cmd == "mathbb":
                arg_raw, i = _read_group(src, i)
                mapped = "".join(BLACKBOARD_MAP.get(c, html.escape(c)) for c in arg_raw.strip())
                out.append(f'<span class="math-bb">{mapped}</span>')
                continue

            if cmd == "mathcal":
                arg_raw, i = _read_group(src, i)
                mapped = "".join(CALLIGRAPHIC_MAP.get(c, html.escape(c)) for c in arg_raw.strip())
                out.append(f'<span class="math-cal">{mapped}</span>')
                continue

            if cmd == "mathbin":
                arg_raw, i = _read_group(src, i)
                out.append(f"&thinsp;{render_latex(arg_raw, block=False)}&thinsp;")
                continue

            if cmd == "tilde":
                arg_raw, i = _read_group(src, i)
                out.append(f"{render_latex(arg_raw, block=False)}&#x0303;")
                continue

            if cmd == "pmod":
                arg_raw, i = _read_group(src, i)
                out.append(f' <span class="math-op">(mod {render_latex(arg_raw, block=False)})</span>')
                continue

            if cmd == "xleftarrow":
                arg_raw, i = _read_group(src, i)
                lbl = render_latex(arg_raw, block=False)
                out.append(f"←<sup>{lbl}</sup>" if lbl else "←")
                continue

            if cmd == "xrightarrow":
                arg_raw, i = _read_group(src, i)
                lbl = render_latex(arg_raw, block=False)
                out.append(f"→<sup>{lbl}</sup>" if lbl else "→")
                continue

            if cmd == "not":
                k = _skip_ws(src, i)
                if src[k : k + 3] == r"\in":
                    i = k + 3
                    out.append("∉")
                elif src[k : k + 1] == "=":
                    i = k + 1
                    out.append("≠")
                else:
                    out.append("¬")
                continue

            if cmd in MATH_SYMBOLS:
                out.append(MATH_SYMBOLS[cmd])
                continue

            # Fallback for unknown command
            out.append(html.escape(cmd))
            continue

        if ch == "^":
            arg_raw, i = _read_group(src, i + 1)
            out.append(f"<sup>{render_latex(arg_raw, block=False)}</sup>")
            continue

        if ch == "_":
            arg_raw, i = _read_group(src, i + 1)
            out.append(f"<sub>{render_latex(arg_raw, block=False)}</sub>")
            continue

        if ch == "{":
            arg_raw, i = _read_group(src, i)
            out.append(render_latex(arg_raw, block=False))
            continue

        if ch == "}":
            i += 1
            continue

        if ch == "-":
            out.append("−")
            i += 1
            continue

        if ch == "~":
            out.append("&nbsp;")
            i += 1
            continue

        out.append(html.escape(ch))
        i += 1

    return "".join(out)


# ==================== MARKDOWN PROCESSING ====================


def _extract_math(md_text: str, token: str) -> Tuple[str, List[str], List[str]]:
    """Replace display ($$...$$) and inline ($...$) math outside code spans/fences."""
    block_maths: List[str] = []
    inline_maths: List[str] = []
    out: List[str] = []
    n = len(md_text)
    i = 0

    while i < n:
        # Fenced code block at line start
        if (i == 0 or md_text[i - 1] == "\n") and md_text.startswith("```", i):
            end = md_text.find("\n```", i + 3)
            if end == -1:
                out.append(md_text[i:])
                break
            close_nl = md_text.find("\n", end + 4)
            if close_nl == -1:
                out.append(md_text[i:])
                break
            out.append(md_text[i : close_nl + 1])
            i = close_nl + 1
            continue

        # Inline code span
        if md_text[i] == "`":
            ticks = 1
            while i + ticks < n and md_text[i + ticks] == "`":
                ticks += 1
            delim = "`" * ticks
            end = md_text.find(delim, i + ticks)
            if end != -1:
                out.append(md_text[i : end + ticks])
                i = end + ticks
                continue

        # Escaped dollar outside math
        if md_text[i] == "\\" and i + 1 < n and md_text[i + 1] == "$":
            out.append("$")
            i += 2
            continue

        # Display math $$...$$
        if md_text.startswith("$$", i):
            end = md_text.find("$$", i + 2)
            if end != -1:
                expr = md_text[i + 2 : end].strip()
                idx = len(block_maths)
                block_maths.append(render_latex(expr, block=True))
                out.append(f"\n\nZCMATHBLOCK{token}{idx}END\n\n")
                i = end + 2
                continue

        # Inline math $...$
        if md_text[i] == "$":
            j = i + 1
            found = -1
            while j < n:
                if md_text[j] == "\n":
                    break
                if md_text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if md_text[j] == "$":
                    found = j
                    break
                j += 1
            if found != -1 and found > i + 1:
                expr = md_text[i + 1 : found]
                idx = len(inline_maths)
                inline_maths.append(render_latex(expr, block=False))
                out.append(f"ZCMATHINLINE{token}{idx}END")
                i = found + 1
                continue

        out.append(md_text[i])
        i += 1

    return "".join(out), block_maths, inline_maths


def _slugify(text: str, seen: dict[str, int]) -> str:
    plain = re.sub(r"<[^>]+>", "", text)
    plain = html.unescape(plain).lower()
    slug = re.sub(r"[^a-z0-9]+", "-", plain).strip("-") or "section"
    count = seen.get(slug, 0)
    seen[slug] = count + 1
    return slug if count == 0 else f"{slug}-{count + 1}"


def _rewrite_relative_hrefs(
    rendered_html: str,
    src_rel: Optional[str],
    out_rel: Optional[str],
) -> str:
    """Rewrite relative Markdown links to built site/dist/ HTML pages or GitHub blobs."""
    if not src_rel or not out_rel:
        return rendered_html

    src_dir = posixpath.dirname(src_rel)
    out_dir = posixpath.dirname(out_rel) or "."

    def _rep_href(m: re.Match[str]) -> str:
        href = html.unescape(m.group(1)).strip()
        if not href or href.startswith(("http://", "https://", "mailto:", "#")):
            return m.group(0)
        if "#" in href:
            path_part, frag = href.split("#", 1)
            frag_suffix = "#" + frag
        else:
            path_part, frag_suffix = href, ""

        repo_rel = posixpath.normpath(posixpath.join(src_dir, path_part))
        if repo_rel.startswith("./"):
            repo_rel = repo_rel[2:]

        if repo_rel in SITE_DOC_MAP:
            target = SITE_DOC_MAP[repo_rel]
            if "#" in target:
                target_path, target_frag = target.split("#", 1)
                final_frag = frag_suffix or ("#" + target_frag)
            else:
                target_path, final_frag = target, frag_suffix
            rel_target = posixpath.relpath(target_path, out_dir)
            return f'href="{html.escape(rel_target + final_frag, quote=True)}"'

        gh_url = f"{GITHUB_URL}/blob/main/{repo_rel}{frag_suffix}"
        return f'href="{html.escape(gh_url, quote=True)}" target="_blank" rel="noopener noreferrer"'

    return re.sub(r'href="([^"]+)"', _rep_href, rendered_html)


def render_markdown_doc(
    md_text: str,
    strip_first_h1: bool = True,
    slug_prefix: str = "",
    src_rel: Optional[str] = None,
    out_rel: Optional[str] = None,
) -> Tuple[str, List[Tuple[int, str, str]]]:
    """Render Markdown with static LaTeX math, heading IDs, TOC entries, and responsive tables."""
    math_token = secrets.token_hex(6).upper()
    prepared, block_maths, inline_maths = _extract_math(md_text, math_token)

    md = MarkdownIt("commonmark", {"html": False, "typographer": False}).enable(
        ["table", "strikethrough"]
    )
    rendered = md.render(prepared)

    # Restore block math
    def _rep_block_p(m: re.Match[str]) -> str:
        return f'<div class="math-block">{block_maths[int(m.group(1))]}</div>'

    rendered = re.sub(rf"<p>ZCMATHBLOCK{math_token}(\d+)END</p>", _rep_block_p, rendered)
    rendered = re.sub(rf"ZCMATHBLOCK{math_token}(\d+)END", _rep_block_p, rendered)

    # Restore inline math
    rendered = re.sub(
        rf"ZCMATHINLINE{math_token}(\d+)END",
        lambda m: f'<span class="math-inline">{inline_maths[int(m.group(1))]}</span>',
        rendered,
    )

    # Optionally strip the top-level H1 (already shown in page hero header)
    if strip_first_h1:
        rendered = re.sub(r"^\s*<h1>.*?</h1>\s*", "", rendered, count=1, flags=re.S)

    # Add IDs to h2 & h3 and collect TOC entries
    toc: List[Tuple[int, str, str]] = []
    seen_slugs: dict[str, int] = {}

    def _add_heading_id(m: re.Match[str]) -> str:
        level = int(m.group(1))
        inner = m.group(2)
        base_slug = _slugify(inner, seen_slugs)
        full_slug = f"{slug_prefix}{base_slug}" if slug_prefix else base_slug
        label = html.unescape(re.sub(r"<[^>]+>", "", inner)).strip()
        if level in (2, 3):
            toc.append((level, full_slug, label))
        return f'<h{level} id="{full_slug}">{inner}</h{level}>'

    rendered = re.sub(r"<h([234])>(.*?)</h\1>", _add_heading_id, rendered, flags=re.S)

    # Rewrite relative Markdown links cleanly
    rendered = _rewrite_relative_hrefs(rendered, src_rel=src_rel, out_rel=out_rel)

    # Wrap tables for clean horizontal scrolling on mobile
    rendered = rendered.replace("<table>", '<div class="table-wrap"><table>')
    rendered = rendered.replace("</table>", "</table></div>")

    # Replace markdown-it-py inline table alignment styles with CSP-safe classes (R3-05)
    rendered = re.sub(
        r'<(th|td)\s+style="text-align:(left|center|right)">',
        r'<\1 class="align-\2">',
        rendered,
    )

    return rendered, toc


# ==================== PAGE CHROME & TEMPLATES ====================


BRAND_MARK_SVG = (
    '<svg class="brand-mark" width="20" height="20" viewBox="0 0 24 24" aria-hidden="true" focusable="false">'
    '<rect class="brand-mark-bg" x="1" y="1" width="22" height="22" rx="3" stroke-width="1.25"/>'
    '<path d="M7 7.5h10L7 16.5h10" fill="none" stroke="#f7931a" stroke-width="2.15" stroke-linecap="square" stroke-linejoin="miter"/>'
    "</svg>"
)

# Perched canary facing left toward the nav links (exact horizontal reflection of silhouette)
CANARY_SVG = (
    '<svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" focusable="false">'
    '<path fill="currentColor" fill-rule="evenodd" d="M11.8 6.6C10.6 3.6 6.2 3.6 5 6L2 6.9 5 8.3'
    'c.6 1.1-.2 4.7 2.6 6.9 1.8 1.3 4.4 1.4 6.6.9l7.6 3.1-1.2-2.4 1.4.1-5.4-4.3c-2-2.4-3.6-4.4'
    '-4.8-6ZM7.5 5.4a0.75 0.75 0 1 0 0 1.5a0.75 0.75 0 1 0 0-1.5Z"/>'
    '<path fill="none" stroke="currentColor" stroke-width="1.25" stroke-linecap="square" '
    'd="M11.6 16l1 4.1M9.4 15.8l-.6 4.3M6.4 20.2h8.4"/>'
    "</svg>"
)

SUN_SVG = (
    '<svg class="icon-sun" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">'
    '<circle cx="12" cy="12" r="4"/>'
    '<path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41'
    'M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/>'
    "</svg>"
)

MOON_SVG = (
    '<svg class="icon-moon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">'
    '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>'
    "</svg>"
)


def render_shell(
    *,
    title: str,
    description: str,
    active_nav: str,
    body_html: str,
    prefix: str = "",
    layout: str = "home",
) -> str:
    """Wrap body content in ZeroCurve's pure static HTML5 layout."""

    def nav_cls(key: str) -> str:
        return ' class="active"' if active_nav == key else ""

    if layout == "doc":
        container_cls = " container-doc"
    elif layout == "wide":
        container_cls = " container-wide"
    else:
        container_cls = ""
    canary_cls = " zc-canary-active" if active_nav == "canary" else ""
    challenge_nav = (
        f'\n          <a href="{prefix}challenge.html"{nav_cls("challenge")}>Challenge</a>'
        if ENABLE_CHALLENGE
        else ""
    )
    challenge_footer = (
        f'\n          <a href="{prefix}challenge.html">1 ETH Challenge</a> ·'
        if ENABLE_CHALLENGE
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none';">
  <meta name="referrer" content="no-referrer">
  <meta name="description" content="{html.escape(description)}">
  <title>{html.escape(title)}</title>
  <link rel="icon" type="image/svg+xml" href="{prefix}favicon.svg">
  <link rel="stylesheet" href="{prefix}styles.css">
</head>
<body>
  <input type="checkbox" id="zc-theme-toggle" class="zc-theme-input" aria-label="Toggle light or dark theme">
  <div class="zc-page">
    <header class="site-header">
      <div class="container{container_cls} nav-inner">
        <a class="brand" href="{prefix}index.html">{BRAND_MARK_SVG}<span>ZeroCurve</span></a>
        <nav class="nav-links" aria-label="Primary">
          <a href="{prefix}litepaper.html"{nav_cls("litepaper")}>Litepaper</a>
          <a href="{prefix}paper.html"{nav_cls("paper")}>Whitepaper</a>{challenge_nav}
          <a href="{DOCS_URL}" target="_blank" rel="noopener noreferrer">Docs</a>
          <a href="{prefix}community.html"{nav_cls("community")}>Community</a>
          <a href="{GITHUB_URL}" target="_blank" rel="noopener noreferrer">GitHub</a>
          <a class="nav-cta" href="{APP_URL}" target="_blank" rel="noopener noreferrer">Launch App</a>
        </nav>
        <div class="header-utils">
          <a class="zc-icon-btn zc-canary-btn{canary_cls}" href="{prefix}canary.html" aria-label="Warrant Canary" title="Warrant Canary">{CANARY_SVG}</a>
          <label for="zc-theme-toggle" class="zc-icon-btn zc-theme-btn" title="Switch light / dark mode" aria-label="Switch light or dark mode">{SUN_SVG}{MOON_SVG}</label>
        </div>
      </div>
    </header>

    <main>
{body_html}
    </main>

    <footer class="site-footer">
      <div class="container{container_cls} footer-inner">
        <p class="footer-line">MIT License · No JavaScript · No tracking · No server logs</p>
        <p class="footer-links">{challenge_footer}
          <a href="{prefix}audits.html">Audits</a> ·
          <a href="{GITHUB_URL}" target="_blank" rel="noopener noreferrer">GitHub</a> ·
          <a href="{X_URL}" target="_blank" rel="noopener noreferrer">X (@zer0curve)</a> ·
          <a href="mailto:{CONTACT_EMAIL}">{CONTACT_EMAIL}</a> ·
          <a href="{prefix}canary.html">Canary</a> ·
          <a href="{prefix}pgp.txt">PGP</a>
        </p>
      </div>
    </footer>
  </div>
</body>
</html>
"""


def render_toc_items(toc: List[Tuple[int, str, str]]) -> str:
    items = []
    for level, slug, label in toc:
        cls = "toc-h3" if level == 3 else "toc-h2"
        items.append(f'<li class="{cls}"><a href="#{slug}">{html.escape(label)}</a></li>')
    return "\n".join(items)


def render_doc_page(
    *,
    page_title: str,
    heading: str,
    description: str,
    active_nav: str,
    breadcrumbs: List[Tuple[str, str | None]],
    meta_items: List[str],
    prose_html: str,
    toc: List[Tuple[int, str, str]],
    prefix: str = "",
    extra_header_html: str = "",
) -> str:
    crumb_parts = []
    for label, href in breadcrumbs:
        if href is None:
            crumb_parts.append(f"<span>{html.escape(label)}</span>")
        else:
            crumb_parts.append(f'<a href="{href}">{html.escape(label)}</a>')
    breadcrumb_html = " / ".join(crumb_parts)

    meta_html = "".join(f"<span>{html.escape(m)}</span>" for m in meta_items)
    toc_list_html = render_toc_items(toc)

    toc_sidebar = ""
    toc_mobile = ""
    if toc:
        toc_sidebar = f"""
      <aside class="doc-toc" aria-label="Table of Contents">
        <div class="doc-toc-title">On This Page</div>
        <ul>
          {toc_list_html}
        </ul>
      </aside>"""
        toc_mobile = f"""
        <details class="toc-mobile">
          <summary>Table of Contents ({len(toc)} sections)</summary>
          <ul>
            {toc_list_html}
          </ul>
        </details>"""

    body = f"""    <section class="doc-header">
      <div class="container container-doc">
        <div class="breadcrumb">{breadcrumb_html}</div>
        <h1>{html.escape(heading)}</h1>
        <div class="doc-meta-row">{meta_html}</div>
        {extra_header_html}
      </div>
    </section>

    <div class="container container-doc doc-layout">
      <article class="prose">
        {toc_mobile}
        {prose_html}
      </article>{toc_sidebar}
    </div>"""

    return render_shell(
        title=f"{page_title} — ZeroCurve",
        description=description,
        active_nav=active_nav,
        body_html=body,
        prefix=prefix,
        layout="doc",
    )


# ==================== HOMEPAGE & AUDIT HUB ====================


def build_index_html() -> str:
    hero_challenge_cta = (
        '\n              <a class="action-link" href="challenge.html">1 ETH Challenge</a>'
        if ENABLE_CHALLENGE
        else ""
    )
    status_secondary_link = (
        '<a href="challenge.html">1 ETH Challenge →</a>'
        if ENABLE_CHALLENGE
        else '<a href="audits.html">Security Audits →</a>'
    )
    challenge_read_more = (
        """
              <li>
                <span class="read-more-title"><a href="challenge.html">1 ETH Mainnet Soundness Challenge</a> <span class="read-more-sep">·</span> <span class="tag tag-ok">3/3 GO Pre-Mainnet</span></span>
                Unaudited soundness target backed by canonical Mainnet <code>StarkVerifier</code> <code>0xB0838abB6375157F1fbbB51283518779D2f340a3</code> (<code>1 ETH</code> pool deploying next). Forge a <code>124,124 B</code> KoalaBear <code>Ext6</code> (<code>5/7/33/20</code>) withdrawal proof or drain the single <code>1 ETH</code> deposit and keep it.
              </li>"""
        if ENABLE_CHALLENGE
        else ""
    )
    body = f"""    <section class="home-hero">
      <div class="container">
        <div class="hero-grid">
          <div class="hero-main">
            <h1>ZeroCurve</h1>
            <p class="home-lead">
              A fork of Tornado Cash with no elliptic curves. Built as an emergency response to the December 2026 BN254 security warning and accelerating AI-assisted attacks on elliptic-curve cryptography. Same immutable ETH pools and deposit-note privacy, verified on Ethereum L1 with hash-based zero-knowledge proofs.
            </p>
            <div class="action-row">
              <a class="btn btn-primary" href="{APP_URL}" target="_blank" rel="noopener noreferrer">Launch App →</a>
              <a class="btn" href="litepaper.html">Litepaper</a>
              <a class="action-link" href="paper.html">Whitepaper</a>{hero_challenge_cta}
            </div>
          </div>

          <aside class="status-card" aria-label="Protocol Status">
            <div class="status-card-header">
              <span>Protocol Status</span>
              <span class="status-card-badge">v0.2 · Mainnet Beta</span>
            </div>
            <dl class="status-list">
              <div class="status-row">
                <dt>Proof system</dt>
                <dd>Curve-free Ext6 STARK (KoalaBear)</dd>
              </div>
              <div class="status-row">
                <dt>Mainnet verifier</dt>
                <dd><a href="https://etherscan.io/address/0xB0838abB6375157F1fbbB51283518779D2f340a3" target="_blank" rel="noopener noreferrer">0xB083…40a3</a> · <a href="https://repo.sourcify.dev/1/0xB0838abB6375157F1fbbB51283518779D2f340a3" target="_blank" rel="noopener noreferrer">Sourcify exact_match</a></dd>
              </div>
              <div class="status-row">
                <dt>Mainnet 0.01 ETH</dt>
                <dd>Beta Live · 11.1M gas verified</dd>
              </div>
              <div class="status-row">
                <dt>Pre-mainnet</dt>
                <dd>Red-Team 3/3 GO (0C/0H/0M)</dd>
              </div>
              <div class="status-row">
                <dt>Live adversarial</dt>
                <dd>14/14 PASS (chainId = 1)</dd>
              </div>
            </dl>
            <div class="status-card-footer">
              <a href="audits/mainnet-live.html">Live Verification →</a>
              {status_secondary_link}
            </div>
          </aside>
        </div>
      </div>
    </section>

    <section class="home-section">
      <div class="container">
        <div class="section-grid">
          <div class="section-label">
            <span class="section-kicker">01 · Protocol</span>
            <h2>How it works</h2>
          </div>
          <div class="section-body">
            <ol class="steps-list">
              <li><span>Deposit a fixed amount of ETH (<code>0.01 ETH</code> live in Mainnet Experimental Beta; <code>0.01</code>–<code>100 ETH</code> live on Sepolia) and save your private note.</span></li>
              <li><span>Wait for other deposits to enter the pool.</span></li>
              <li><span>Generate a proof locally in your browser or CLI and withdraw to a fresh address—directly on Mainnet Beta, or directly / via relayer on Sepolia.</span></li>
            </ol>
          </div>
        </div>
      </div>
    </section>

    <section class="home-section">
      <div class="container">
        <div class="section-grid">
          <div class="section-label">
            <span class="section-kicker">02 · Rationale</span>
            <h2>Why curve-free matters</h2>
          </div>
          <div class="section-body">
            <p>
              Tornado Cash's contracts are immutable and cannot be upgraded. They depend on BN254—the subject of the December 6, 2026 Ethereum Foundation BN254 security advisory following warnings on accelerating AI-assisted classical elliptic-curve cryptanalysis—and Baby Jubjub Pedersen commitments, which <a href="https://ethresear.ch/t/26329" target="_blank" rel="noopener noreferrer">ethresear.ch/t/26329</a> analyzes as suffering roughly 7× retroactive anonymity shrinkage under discrete-log (quantum) adversaries.
            </p>
            <p>
              ZeroCurve removes elliptic curves from every layer—commitments, Merkle tree, nullifiers, and on-chain proofs—relying only on hash functions (Poseidon2 + Keccak-256) and a raw L1 STARK verifier with no trusted setup and no admin keys.
            </p>
          </div>
        </div>
      </div>
    </section>

    <section class="home-section">
      <div class="container">
        <div class="section-grid">
          <div class="section-label">
            <span class="section-kicker">03 · Architecture</span>
            <h2>Comparison vs. Classic Tornado Cash</h2>
          </div>
          <div class="section-body">
            <div class="table-wrap">
              <table class="compare-table">
                <thead>
                  <tr>
                    <th>Property</th>
                    <th>Classic Tornado Cash</th>
                    <th class="zc-head">ZeroCurve</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>Proof system</td>
                    <td>Groth16 SNARK (BN254)</td>
                    <td class="zc-col">Native L1 ZK-STARK (DEEP-ALI + FRI, no SNARK wrapper)</td>
                  </tr>
                  <tr>
                    <td>Elliptic curves</td>
                    <td>BN254 + Baby Jubjub</td>
                    <td class="zc-col">None (KoalaBear, 𝔽<sub>p⁶</sub>, Poseidon2, Keccak-256)</td>
                  </tr>
                  <tr>
                    <td>Trusted setup</td>
                    <td>Multi-party ceremony</td>
                    <td class="zc-col">None (transparent)</td>
                  </tr>
                  <tr>
                    <td>Post-quantum</td>
                    <td>Broken by Shor's algorithm</td>
                    <td class="zc-col">Curve-free, immune to Shor (101.87b classical proven BCIKS20 on 𝔽<sub>p⁶</sub>; ~51b proven PQ in QROM; 173.55b conj.; ~2<sup>124</sup> cl. / ~2<sup>83</sup> q. BHT 248-bit Poseidon2 digests)</td>
                  </tr>
                  <tr>
                    <td>Proof size</td>
                    <td>256 B</td>
                    <td class="zc-col">124,124 B (124,471 B live Mainnet RLP tx, 6,601 B under 128 KiB L1 P2P cap)</td>
                  </tr>
                  <tr>
                    <td>L1 withdraw gas</td>
                    <td>~300K gas</td>
                    <td class="zc-col">11.10M gas verified live on Mainnet (33.8% under EIP-7825 16.77M cap; witness-independent)</td>
                  </tr>
                  <tr>
                    <td>Merkle tree</td>
                    <td>MiMC depth-20, 30-root history</td>
                    <td class="zc-col">Poseidon2 depth-20, 100-root history, pull-payment fallback, chain &amp; pool bound</td>
                  </tr>
                  <tr>
                    <td>Client privacy</td>
                    <td>Local proving + relayer</td>
                    <td class="zc-col">Static UI, bulk log sync, zero-log HTTP/.onion relayer (&lt; 2 ms WASM pre-check)</td>
                  </tr>
                  <tr>
                    <td>Governance / keys</td>
                    <td>Immutable (no admin keys)</td>
                    <td class="zc-col">Immutable (no admin, pause, or upgrade keys)</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div class="compare-infographic-bar">
              <div class="compare-infographic-copy">
                <p class="compare-infographic-title">Security Comparison Infographic &amp; External Auditor Delta Map</p>
                <p>
                  Inspect the full-resolution architectural security comparison PNG (ZeroCurve <code>v0.2</code> vs. Classic Tornado Cash) and the GREEN/AMBER/RED audit-budget map separating inherited pool invariants from 100% novel STARK, 𝔽<sub>p⁶</sub>, Poseidon2, and Yul surfaces.
                </p>
              </div>
              <div class="infographic-actions">
                <a class="btn btn-primary" href="zerocurve-vs-tornado-security.png" target="_blank" rel="noopener noreferrer">Open Security Infographic (PNG) ↗</a>
                <a class="btn" href="audits/tornado-cash-audit-delta.html">Audit Delta Map →</a>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section class="home-section">
      <div class="container">
        <div class="section-grid">
          <div class="section-label">
            <span class="section-kicker">04 · Documentation &amp; Verification</span>
            <h2>Live on Mainnet Beta &amp; Sepolia</h2>
          </div>
          <div class="section-body">
            <ul class="read-more-list">
              <li>
                <span class="read-more-title"><a href="litepaper.html">Litepaper</a></span>
                3-minute plain-English overview.
              </li>
              <li>
                <span class="read-more-title"><a href="paper.html">Whitepaper</a> <span class="read-more-sep">&amp;</span> <a href="spec.html">Spec</a></span>
                Full cryptography and L1 verifier details.
              </li>
              <li>
                <span class="read-more-title"><a href="audits/mainnet-live.html">Live Ethereum Mainnet Verification</a> <span class="read-more-sep">·</span> <span class="tag tag-ok">0.01 ETH Beta Live</span></span>
                Canonical <code>StarkVerifier</code> <code>0xB0838abB6375157F1fbbB51283518779D2f340a3</code> and <code>0.01 ETH</code> pool <code>0x3AbDA7E930d434FF1744805186EDd09639c4aeB8</code> (2/2 Sourcify <code>exact_match</code>), live <code>124,124 B</code> withdrawal (<code>11,104,526 gas</code>, <code>124,471 B</code> RLP), and <strong>14/14</strong> live adversarial checks passed. Live in Experimental Beta on <a href="{APP_URL}" target="_blank" rel="noopener noreferrer">app.zerocurve.org</a> with direct self-withdrawal.
              </li>{challenge_read_more}
              <li>
                <span class="read-more-title"><a href="audits.html">Security Audits</a> <span class="read-more-sep">&amp;</span> <a href="audits/sepolia-live.html">Live Sepolia v0.2 Contracts</a></span>
                Unanimous <strong>3/3 GO (0 Critical / 0 High / 0 Medium)</strong> Pre-Mainnet hostile red-team audits, all prior audit reports, fuzzing results, and verified <code>v0.2</code> (<code>Ext6</code> <code>5/7/33/20</code>) Sepolia addresses (6/6 Sourcify <code>exact_match</code>, blocks <code>12289788</code>–<code>12289795</code>): Verifier <code>0x4fb874ad87106da26A9504bE0fF2408744357623</code> · <code>0.01 ETH</code> <code>0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587</code> · <code>0.1 ETH</code> <code>0x7373FA9630f67d56C45663dA8db31cC9c008A6cb</code> · <code>1 ETH</code> <code>0x1C11793231E6B2d25F51087c07dBbd1c62b57663</code> · <code>10 ETH</code> <code>0x73AdC5e46839A91EE8D28d64d3DE91D421e64475</code> · <code>100 ETH</code> <code>0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918</code>.
              </li>
              <li>
                <span class="read-more-title"><a href="community.html">Community</a><span class="read-more-sep">,</span> <a href="{DOCS_URL}" target="_blank" rel="noopener noreferrer">Docs</a> <span class="read-more-sep">&amp;</span> <a href="{GITHUB_URL}" target="_blank" rel="noopener noreferrer">Source</a></span>
                <a href="mailto:{CONTACT_EMAIL}">{CONTACT_EMAIL}</a>, <code>#zerocurve:matrix.org</code>, <a href="{X_URL}" target="_blank" rel="noopener noreferrer">X (@zer0curve)</a>, GitHub Discussions, and source code.
              </li>
            </ul>
            <p class="sepolia-note">
              The <code>0.01 ETH</code> pool is live in Experimental Beta on Ethereum Mainnet (<a href="{APP_URL}" target="_blank" rel="noopener noreferrer">app.zerocurve.org</a>, direct self-withdrawal); larger Mainnet denominations (<code>0.1</code>–<code>100 ETH</code>) and a public Mainnet relayer remain pending independent external human audits and private-RPC deployment. Full 5-denomination testing + zero-log relayer are live on Ethereum Sepolia.
            </p>
          </div>
        </div>
      </div>
    </section>"""

    return render_shell(
        title="ZeroCurve",
        description="A fork of Tornado Cash with no elliptic curves. Immutable ETH pools verified on Ethereum L1 with hash-based zero-knowledge proofs.",
        active_nav="overview",
        body_html=body,
        prefix="",
        layout="home",
    )


def build_audits_hub_html() -> str:
    challenge_btn = (
        '\n          <a class="btn" href="challenge.html">1 ETH Mainnet Soundness Challenge</a>'
        if ENABLE_CHALLENGE
        else ""
    )
    redteam_clearance = (
        'Clears ZeroCurve v0.2 for the unaudited <a href="challenge.html">1 ETH Mainnet Soundness Challenge</a> and the <code>0.01 ETH</code> Mainnet Experimental Beta pool while larger denominations remain gated pending independent external human audits.'
        if ENABLE_CHALLENGE
        else "Clears ZeroCurve v0.2 for the <code>0.01 ETH</code> Mainnet Experimental Beta pool while larger denominations remain gated pending independent external human audits."
    )
    body = f"""    <section class="doc-header">
      <div class="container container-wide">
        <div class="breadcrumb"><a href="index.html">ZeroCurve</a> / <span>Audits</span></div>
        <h1>Security Audits &amp; Red-Team Reports</h1>
        <div class="doc-meta-row">
          <span>Release: v0.2 (Ext6 5/7/33/20, 101.87b Proven BCIKS20)</span>
          <span>Live Mainnet 0.01 ETH: Experimental Beta Live (14/14 Adversarial PASS)</span>
          <span>Pre-Mainnet Red-Team: 3/3 GO (0 Crit / 0 High / 0 Med)</span>
          <span>Deep Fuzz &amp; Invariants: 42,500+ runs (0 bugs)</span>
          <span>External Audits: Pending (Larger Pools &amp; Relayer Gated)</span>
        </div>
        <div class="canary-actions">
          <a class="btn btn-primary" href="audits/mainnet-live.html">Live Mainnet Verification →</a>{challenge_btn}
          <a class="btn" href="audits/tornado-cash-audit-delta.html">Tornado Cash Audit Delta</a>
          <a class="btn" href="#pre-mainnet-reports">Pre-Mainnet 3/3 GO Reports ↓</a>
        </div>
      </div>
    </section>

    <section class="section">
      <div class="container container-wide">
        <h2 class="section-heading">Verification Summary</h2>
        <div class="table-wrap">
          <table class="spec-table">
            <tbody>
              <tr>
                <td>Live Ethereum Mainnet Verification (v0.2 <code>f55e83b</code>)</td>
                <td class="break-all"><span class="tag tag-ok">Live Mainnet Verified</span> · First real-ETH end-to-end Mainnet (<code>chainId = 1</code>) deployment &amp; <code>0.01 ETH</code> verification completed (<code>2026-12-08</code> UTC). Canonical <code>StarkVerifier</code> <a href="https://etherscan.io/address/0xB0838abB6375157F1fbbB51283518779D2f340a3" target="_blank" rel="noopener noreferrer"><code>0xB0838abB6375157F1fbbB51283518779D2f340a3</code> ↗</a> &amp; <code>0.01 ETH</code> <code>StarkPool</code> <a href="https://etherscan.io/address/0x3AbDA7E930d434FF1744805186EDd09639c4aeB8" target="_blank" rel="noopener noreferrer"><code>0x3AbDA7E930d434FF1744805186EDd09639c4aeB8</code> ↗</a> are <strong>2 / 2 Sourcify <code>exact_match</code></strong>; live <code>124,124 B</code> Ext6 ZK-STARK withdrawal (<a href="https://etherscan.io/tx/0x3b70d8b9a8dfb444e1dc091377da2908a64dd8dcd4edc3edbc362c09446b0b17" target="_blank" rel="noopener noreferrer"><code>0x3b70d8b9...6b0b17</code> ↗</a>, <code>124,471 B</code> RLP, <code>11,104,526 gas</code>) propagated over the public Mainnet P2P mempool &amp; settled in Block <code>26588704</code>; <strong>14 / 14</strong> live Mainnet adversarial tests passed. The <code>0.01 ETH</code> pool is live in Experimental Beta on <code>app.zerocurve.org</code> with direct self-withdrawal, while larger denominations (<code>0.1 / 1 / 10 / 100 ETH</code>) and a public Mainnet relayer remain pending external human audits and private-RPC deployment. <a href="audits/mainnet-live.html">Read full Mainnet ledger →</a></td>
              </tr>
              <tr>
                <td>Pre-Mainnet Hostile Red-Team (v0.2 <code>759b91c</code>)</td>
                <td><span class="tag tag-ok">Unanimous 3/3 GO</span> · <strong>0 Critical / 0 High / 0 Medium</strong> across all three independent hostile red-team engagements (<a href="audits/pre-mainnet-redteam-gemini4.html">Red-Teamer A · Gemini 4 Neon High</a>, <a href="audits/pre-mainnet-redteam-opus.html">Red-Teamer B · Opus</a>, and <a href="audits/pre-mainnet-redteam-outside-box.html">Outside-the-Box Chaos &amp; Mainnet Prague</a>). {redteam_clearance}</td>
              </tr>
              <tr>
                <td>ZeroCurve v0.2 Hardening</td>
                <td>𝔽<sub>p⁶</sub> <code>5/7/33/20</code> (<strong>101.87b</strong> classical proven BCIKS20 / <strong>~51b</strong> proven PQ in QROM [Chiesa–Manohar–Spooner TCC 2019] / <strong>173.55b</strong> conj.; zero elliptic curves, immune to Shor; <code>124,124 B</code> proof, <code>+6,548 B</code> under 128 KiB DevP2P cap) · <code>OPUS-01</code> 100k-gas pull-payment · <code>ROOT_HISTORY_SIZE = 100</code> · pole-free <code>(1 + lambdaDeg * X) * D(X)</code> · 8-const config binding + Johnson query+PoW ≥100b floor (<code>q·logB + 2·pow ≥ 200</code>, excl. slack &amp; commit) · dead <code>WhirVerifier.sol</code> removed · relayer local WASM pre-check · automated Layer-3 joint ZK rank proof (<code>197/197</code>)</td>
              </tr>
              <tr>
                <td>Internal &amp; Dual-Model Findings</td>
                <td>v0.2 Dual Independent Audits (Gemini 4 High &amp; Opus 5.5 High): <strong>0 Critical / 0 High</strong> across both models; <strong>0 Medium</strong> from Opus 5.5; single <code>G4V2-01</code> Medium in web UI patched. All prior Round 1–3 &amp; v0.1 dual-model technical blockers closed.</td>
              </tr>
              <tr>
                <td>Live Sepolia Deployment (v0.2)</td>
                <td class="break-all">6 / 6 Sourcify <code>exact_match</code> (blocks <code>12289788</code>–<code>12289795</code>, <code>Ext6</code> <code>5/7/33/20</code>, <code>124,124 B</code>, <code>ROOT_HISTORY_SIZE = 100</code>, pull-payment): Verifier <code>0x4fb874ad87106da26A9504bE0fF2408744357623</code> · <code>0.01 ETH</code> <code>0x6e1E85704Aea9c11ef6A9a7F908aF12fC7835587</code> · <code>0.1 ETH</code> <code>0x7373FA9630f67d56C45663dA8db31cC9c008A6cb</code> · <code>1 ETH</code> <code>0x1C11793231E6B2d25F51087c07dBbd1c62b57663</code> · <code>10 ETH</code> <code>0x73AdC5e46839A91EE8D28d64d3DE91D421e64475</code> · <code>100 ETH</code> <code>0x1C99098c7de2E7d9fDCf0B8BB65f18Afe43B7918</code> · live zero-log relayer (<code>relay-sepolia.zerocurve.org</code>, <code>0xC92dCFE401CCD2888EEA5a8aC643B334524fbc14</code>, local <code>&lt; 2 ms</code> WASM pre-check enabled)</td>
              </tr>
              <tr>
                <td>Deep Fuzz &amp; Invariants</td>
                <td>30,000 Foundry stateless fuzz runs · 12,500 stateful invariant calls (500 seqs) · 2,317 Rust wire mutations (0 bugs)</td>
              </tr>
              <tr>
                <td>Rust, WASM &amp; Solidity</td>
                <td><code>StarkVerifier</code> <code>21,802 B</code> / <code>StarkPool</code> <code>12,275 B</code> · Foundry <code>11.18M</code> withdraw exec / <code>~13.19M</code> Prague L1 tx gas · automated Layer-3 joint ZK rank proof (<code>OPUS-11</code>)</td>
              </tr>
              <tr>
                <td>External Human Audits</td>
                <td>0 completed (mandatory before deploying larger <code>0.1</code>–<code>100 ETH</code> Mainnet denominations and public Mainnet relayers; only the <code>0.01 ETH</code> pool is live in Experimental Beta with direct self-withdrawal)</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <section class="section">
      <div class="container container-wide">
        <h2 class="section-heading">Security Comparison Infographic (ZeroCurve v0.2 vs. Tornado Cash Classic)</h2>
        <p class="section-note">
          Visual overview of ZeroCurve <code>v0.2</code> vs. Classic Tornado Cash cryptographic, contract, and privacy surfaces, paired with the GREEN/AMBER/RED external-auditor scoping guide. Click the preview to open the full-resolution PNG.
        </p>
        <figure class="infographic-card">
          <a class="infographic-link" href="zerocurve-vs-tornado-security.png" target="_blank" rel="noopener noreferrer">
            <img class="infographic-img" src="zerocurve-vs-tornado-security.png" alt="ZeroCurve v0.2 vs. Classic Tornado Cash security architecture comparison and GREEN/AMBER/RED external audit delta map" width="3200" height="3916" loading="lazy">
          </a>
          <figcaption class="infographic-caption">
            <p class="infographic-caption-text">
              <strong>ZeroCurve v0.2 vs. Tornado Cash Classic — Security &amp; Audit-Delta Infographic.</strong> Full-resolution PNG (3200&times;3916) summarizing curve-free STARK replacements, eliminated attack surfaces, and where external human auditors should focus 70–80% of review hours.
            </p>
            <div class="infographic-actions">
              <a class="btn btn-primary" href="zerocurve-vs-tornado-security.png" target="_blank" rel="noopener noreferrer">Open Full-Res PNG ↗</a>
              <a class="btn" href="audits/tornado-cash-audit-delta.html">Read Delta Map →</a>
            </div>
          </figcaption>
        </figure>
      </div>
    </section>

    <section class="section" id="pre-mainnet-reports">
      <div class="container container-wide">
        <h2 class="section-heading">Published Reports</h2>
        <p class="section-note">
          Every hostile pre-mainnet red-team report (<strong>unanimous 3/3 GO · 0 Critical / 0 High / 0 Medium</strong>), dual-model audit, deep fuzz &amp; invariant report, live Sepolia verification ledger, remediation matrix, and independent re-audit sign-off is published verbatim below.
        </p>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Report</th>
                <th>Scope</th>
                <th>Findings</th>
                <th>Status</th>
                <th>Link</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><strong>Live Ethereum Mainnet Verification (<code>v0.2</code> <code>Ext6</code> <code>5/7/33/20</code>)</strong><br><code>MAINNET_LIVE_VERIFICATION.md</code></td>
                <td>First live Ethereum Mainnet (<code>chainId = 1</code>, commit <code>f55e83b</code>) real-ETH end-to-end deployment &amp; <code>0.01 ETH</code> smoke test: canonical <code>StarkVerifier</code> <code>0xB0838abB6375157F1fbbB51283518779D2f340a3</code> + smoke-test <code>StarkPool</code> <code>0x3AbDA7E930d434FF1744805186EDd09639c4aeB8</code> (2/2 Sourcify <code>exact_match</code>), 15/15 immutables verified, exact Poseidon2 root parity, live <code>124,124 B</code> withdrawal (<code>124,471 B</code> RLP, <code>11,104,526 gas</code>, Block <code>26588704</code>), and 14/14 live Mainnet adversarial tests.</td>
                <td><strong>14 / 14 Adversarial PASS</strong> · 2/2 Sourcify <code>exact_match</code></td>
                <td><span class="tag tag-ok">Live Mainnet Verified</span></td>
                <td><a href="audits/mainnet-live.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Pre-Mainnet Hostile Black-Hat Forgery Audit (Red-Teamer A · Gemini 4 Neon High)</strong><br><code>v0.2 · commit 759b91c</code></td>
                <td>Exhaustive <code>1,024 × 27 × 186</code> AIR constraint audit, 27,648-cell trace sensitivity map (<code>0</code> unexpected unconstrained cells), 988-attack mutated-witness forgery fuzzer, Laurent <code>1/X</code> pole check, all 37 <code>memory-safe</code> Yul blocks, and 14,736-injection non-canonical <code>&lt; p</code> calldata fuzzer on v0.2 (<code>759b91c</code>).</td>
                <td><strong>0 Crit / 0 High / 0 Med</strong> · 0 Low · 3 Info (<code>INFO-01..03</code>)</td>
                <td><span class="tag tag-ok">GO · 0C/0H/0M</span></td>
                <td><a href="audits/pre-mainnet-redteam-gemini4.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Pre-Mainnet Hostile Red-Team Report (Red-Teamer B · Opus)</strong><br><code>v0.2 · commit 759b91c</code></td>
                <td>Independent Python 𝔽<sub>p⁶</sub> AIR model (<code>134/134</code> checks + determinism closure), OOD differential check, 26 Foundry PoCs against the real <code>124,124 B</code> proof, 9,300 exhaustive single-bit flips (<code>0/9,300</code> accepted), all 37 Yul blocks, and <code>forge inspect irOptimized</code> review on v0.2 (<code>759b91c</code>).</td>
                <td><strong>0 Crit / 0 High / 0 Med</strong> · 2 Low (operational) · 9 Info (<code>L-01..02</code>, <code>I-01..09</code>)</td>
                <td><span class="tag tag-ok">GO · 0C/0H/0M</span></td>
                <td><a href="audits/pre-mainnet-redteam-opus.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Pre-Mainnet Outside-the-Box Chaos &amp; Mainnet Prague Audit</strong><br><code>v0.2 · commit 759b91c</code></td>
                <td>Cyclic AIR wraparound (<code>1023 → 0</code>) &amp; <code>KoalaBearExt6</code> cyclotomic algebra, <code>R2-04</code> config binding, cross-chain/cross-pool replay &amp; MEV tamper checks, pull-payment/OOG/reentrancy/forced-ETH solvency, and live Mainnet Prague (<code>chainId = 1</code>) EIP-7623 / EIP-7825 gas measurements on v0.2 (<code>759b91c</code>).</td>
                <td><strong>0 Crit / 0 High / 0 Med</strong> · 1 Low (launch checklist) · 2 Info (<code>OTB-01..03</code>)</td>
                <td><span class="tag tag-ok">GO · 0C/0H/0M</span></td>
                <td><a href="audits/pre-mainnet-redteam-outside-box.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Tornado Cash Audit Coverage &amp; Red-Team Delta Map (Auditor Cost-Saver)</strong><br><code>TORNADO_CASH_AUDIT_DELTA.md</code></td>
                <td>Strict GREEN (5–10% inherited), AMBER (15–20% modified), and RED (70–80% novel 𝔽<sub>p⁶</sub>/Poseidon2/AIR/FRI/Yul) audit-budget map with exact <code>wc -l</code> LoC scope, historical Tornado Cash audit delta, and 10-day 2-auditor sprint guide.</td>
                <td>3,119 live on-chain LoC (2,686 RED) · 3,614 Rust LoC · 37 Yul blocks</td>
                <td><span class="tag tag-ok">Auditor Cost-Saver</span></td>
                <td><a href="audits/tornado-cash-audit-delta.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>v0.2 Dual Independent Audit A (Gemini 4 High)</strong><br><code>GEMINI4_V02_AUDIT.md</code></td>
                <td>Full-stack read-only <code>v0.2</code> (<code>Ext6</code> <code>5/7/33/20</code>, commit <code>7584862</code>) audit of Solidity/Yul, 𝔽<sub>p⁶</sub> math &amp; BCIKS20 bounds, Rust/WASM, relayer, web UI &amp; static sites (<code>G4V2-01..G4V2-04</code>; 0 Crit/High).</td>
                <td>0 Crit/High · 1 Med (<code>G4V2-01</code>, patched) · 2 Low · 1 Info</td>
                <td><span class="tag tag-ok">Sepolia v0.2 OK</span></td>
                <td><a href="audits/gemini4-v02-audit.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>v0.2 Dual Independent Audit B (Opus 5.5 High)</strong><br><code>OPUS_V02_AUDIT.md</code></td>
                <td>Full-stack read-only <code>v0.2</code> (<code>Ext6</code> <code>5/7/33/20</code>, commit <code>7584862</code>) audit with independent Python 𝔽<sub>p⁶</sub>/soundness checks, 4 scratch PoCs &amp; live Sepolia calls (<code>OPUSV2-01..OPUSV2-08</code>; 0 Crit/High/Med).</td>
                <td>0 Crit/High/Med · 3 Low · 5 Info (<code>OPUSV2-03/06/08</code> synced)</td>
                <td><span class="tag tag-ok">Sepolia v0.2 OK</span></td>
                <td><a href="audits/opus-v02-audit.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Dual-Model Re-Audit A (Gemini 4 Neon)</strong><br><code>GEMINI4_NEON_REAUDIT.md</code></td>
                <td>Independent post-Opus full-stack re-audit of contracts, Rust/WASM (incl. independent exact Layer-3 joint ZK rank proof for <code>OPUS-11</code>), relayer, browser &amp; static sites (<code>G4-01..G4-09</code>; 0 Crit/High).</td>
                <td>0 Crit/High · 3 Med · 5 Low · 1 Info (<code>G4-02/03/04/05/06/07</code> closed; <code>G4-01</code> Mainnet gate)</td>
                <td><span class="tag tag-ok">Sepolia Alpha OK</span></td>
                <td><a href="audits/gemini4-neon-reaudit.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Dual-Model Re-Audit B (Opus Round 2)</strong><br><code>OPUS_ROUND2_REAUDIT.md</code></td>
                <td>Independent second-round verification with executable PoCs against compiled relayer, browser config &amp; Prague Anvil (<code>OPUS2-01..OPUS2-09</code>; 0 Crit/High).</td>
                <td>0 Crit/High · 3 Med · 3 Low · 3 Info (<code>OPUS2-01/02/04/05/06</code> closed; <code>OPUS2-03</code> Mainnet gate)</td>
                <td><span class="tag tag-ok">Sepolia Alpha OK</span></td>
                <td><a href="audits/opus-round2-reaudit.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Independent Second-Model Security, Crypto &amp; Privacy Audit</strong><br><code>OPUS_INDEPENDENT_AUDIT.md</code></td>
                <td>Independent line-by-line review of Solidity/Yul (36 blocks), 186 AIR constraints, Rust/WASM ZK, relayer &amp; browser privacy (<code>OPUS-01..OPUS-14</code>); confirmed 0 Critical/High issues and Sepolia Alpha ship verdict.</td>
                <td>0 Crit/High · 4 Med · 5 Low · 5 Info (<code>OPUS-03/04/05/06/08/09/10/12</code> fixed; <code>OPUS-01</code>/<code>06</code> Mainnet gates)</td>
                <td><span class="tag tag-ok">Sepolia Alpha OK</span></td>
                <td><a href="audits/opus-independent-audit.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Consolidated External Auditor Handoff Dossier</strong><br><code>AUDITOR_HANDOFF_REDTEAM_DOSSIER.md</code></td>
                <td>Master unified registry of all audit rounds (<code>C-01..11</code>, <code>S-01..09</code>, <code>R2-01..10</code>, <code>B-01..17</code>, <code>UI-01..14</code>, <code>R3-01..08</code>, <code>OPUS-01..14</code>, <code>G4V2-01..04</code>, <code>OPUSV2-01..08</code>), high-ROI external auditor guide, and reproducible verification playbook.</td>
                <td>Full 17-report lineage &amp; pre-mainnet gates synchronized</td>
                <td><span class="tag tag-ok">Synchronized</span></td>
                <td><a href="audits/auditor-handoff-dossier.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Live Ethereum Sepolia Verification (<code>v0.2</code> <code>Ext6</code> <code>5/7/33/20</code>)</strong><br><code>SEPOLIA_LIVE_VERIFICATION.md</code></td>
                <td>Live <code>v0.2</code> 6/6 Sourcify <code>exact_match</code> contracts (blocks <code>12289788</code>–<code>12289795</code>; Verifier <code>0x4fb874ad87106da26A9504bE0fF2408744357623</code> + <code>0.01–100 ETH</code> pools, <code>124,124 B</code> proof, <code>101.87b</code> BCIKS20), live zero-log relayer (<code>relay-sepolia.zerocurve.org</code>, <code>&lt; 2 ms</code> WASM pre-check), plus archived historical <code>v0.1</code> ledger (128 KiB P2P fix, 39-leaf rollover, 7/7 attack reverts).</td>
                <td>Live <code>v0.2</code> (<code>124,124 B</code>); 6/6 <code>exact_match</code></td>
                <td><span class="tag tag-ok">Live Verified</span></td>
                <td><a href="audits/sepolia-live.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Round 3 Deep Adversarial &amp; Privacy-Parity Audit</strong><br><code>ROUND3_ADVERSARIAL_PRIVACY_AUDIT.md</code></td>
                <td>Full-stack adversarial review (165 tests passing across Rust, WASM, Solidity, Relayer &amp; Playwright), <code>100 ETH</code> pool &amp; 105-deposit ring-buffer boundary tests, constant-gas leaf-index check, Tornado Cash privacy parity (<code>R3-01..R3-07</code>).</td>
                <td>0 Critical/High exploits on live <code>5/7/34/20</code>; <code>R3-01..03,05,07</code> closed</td>
                <td><span class="tag tag-ok">PASS</span></td>
                <td><a href="audits/round3-adversarial-privacy.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Deep Fuzz, Wire-Mutation &amp; Invariant Report</strong><br><code>DEEP_FUZZ_REPORT.md</code></td>
                <td>30,000 Foundry stateless crypto/verifier fuzz runs, 12,500 stateful <code>StarkPool</code> invariant calls (500 seqs + 105-leaf soak), 2,317 Rust wire mutations, 16-proof ZK unlinkability.</td>
                <td>0 bugs · 0 false accepts · 0 invariant violations</td>
                <td><span class="tag tag-ok">PASS (0 Bugs)</span></td>
                <td><a href="audits/deep-fuzz.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Final Re-Audit &amp; Alpha Sign-Off</strong><br><code>FINAL_REAUDIT_SIGNOFF.md</code></td>
                <td>Independent line-by-line verification of Wave 2A fixes, Yul IR inspection, Python KAT parity, 14,000 fuzz runs, and live Anvil soak.</td>
                <td>Verifies <code>C-01..C-11</code>, <code>S-01..S-09</code>, <code>CLI-01</code> (21/21)</td>
                <td><span class="tag tag-ok">Sepolia Ready</span></td>
                <td><a href="audits/final-reaudit-signoff.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Wave 2A Remediation Summary</strong><br><code>REMEDIATION_SUMMARY.md</code></td>
                <td>Finding-to-fix verification matrix mapping every finding ID to exact modified files and regression tests.</td>
                <td>21 protocol &amp; CLI fixes cross-referenced</td>
                <td><span class="tag tag-ok">21/21 Closed</span></td>
                <td><a href="audits/remediation-summary.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Cryptographic &amp; Soundness Audit</strong><br><code>CRYPTO_AUDIT.md</code></td>
                <td>AIR completeness, Poseidon2 permutation/compression invertibility (<code>C-01</code>), BCIKS20 vs. conjectured soundness (<code>C-02</code>), 3-layer ZK blinding (<code>C-03</code>).</td>
                <td>1 Crit · 2 High · 4 Med · 3 Low · 1 Info (<code>C-01..C-11</code>)</td>
                <td><span class="tag tag-ok">11/11 Closed</span></td>
                <td><a href="audits/crypto-audit.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Solidity &amp; EVM Assembly Audit</strong><br><code>SOLIDITY_AUDIT.md</code></td>
                <td>35 <code>assembly ("memory-safe")</code> blocks, <code>--via-ir</code> returndata bomb (<code>S-04</code>), Merkle path depth (<code>S-02</code>), verifier binding (<code>S-03</code>), selector parity (<code>S-01</code>).</td>
                <td>2 High · 4 Med · 2 Low · 1 Info (<code>S-01..S-09</code>)</td>
                <td><span class="tag tag-ok">9/9 Closed</span></td>
                <td><a href="audits/solidity-audit.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Privacy Parity Audit</strong><br><code>PRIVACY_PARITY_AUDIT.md</code></td>
                <td>Constant proof size &amp; gas witness independence, ZK unlinkability equivalence, on-chain footprint parity, and 21-file Web UI/WASM privacy review.</td>
                <td>2 High · 4 Med · 1 Low (<code>PRIV-WEB-01..07</code>)</td>
                <td><span class="tag tag-ok">7/7 Closed</span></td>
                <td><a href="audits/privacy-parity-audit.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Prover Stress &amp; Live Anvil Soak</strong><br><code>PROVER_STRESS_REPORT.md</code></td>
                <td>Multi-leaf differential proving (<code>0..1,048,575</code>), adversarial proof mutations, EIP-7623 calldata floors, and multi-leaf CLI fix.</td>
                <td>1 High (<code>CLI-01</code>) + 3 Info</td>
                <td><span class="tag tag-ok">Closed</span></td>
                <td><a href="audits/prover-stress-report.html">Read →</a></td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="note-box">
          <h3>Mandatory Full-Scale Mainnet Security Gates</h3>
          <p>
            ZeroCurve <strong>v0.2</strong> (<code>Ext6</code> <code>5/7/33/20</code>) closes the 𝔽<sub>p⁶</sub> strict proven soundness upgrade (<strong>101.87b classical proven BCIKS20</strong> / <strong>~51b proven PQ in QROM</strong> [Chiesa–Manohar–Spooner TCC 2019; 92.23b reflects PoW-halving only] / <strong>173.55b conjectured</strong>; zero elliptic curves, immune to Shor; ~2<sup>124</sup> classical / ~2<sup>83</sup> quantum BHT 248-bit Poseidon2 digests; <code>124,124 B</code> proof), <code>OPUS-01</code> pull-payment payouts, <code>ROOT_HISTORY_SIZE = 100</code>, pole-free DEEP-ALI, 8-const config binding, relayer local WASM pre-checks, and automated Layer-3 joint ZK rank verification. While the <code>0.01 ETH</code> pool (<code>0x3AbDA7E930d434FF1744805186EDd09639c4aeB8</code>) is live in Experimental Beta on <code>app.zerocurve.org</code> with direct self-withdrawal, deploying larger Mainnet denominations (<code>0.1 / 1 / 10 / 100 ETH</code>) and a public Mainnet relayer still requires: (1) minimum two independent external human cryptography &amp; Solidity audits, (2) private-RPC &amp; revert-protected private block-builder Mainnet relayer deployment (<code>OPUS2-03</code>), and (3) decentralized relayers &amp; public bug bounty. See <a href="threat-model.html">Threat Model</a> and <a href="roadmap.html">Roadmap</a>.
          </p>
        </div>
      </div>
    </section>"""

    return render_shell(
        title="Security Audits & Red-Team Reports — ZeroCurve",
        description="Complete open audit hub for ZeroCurve v0.2 (Ext6 5/7/33/20, 101.87b proven BCIKS20): Auditor Handoff Dossier, Dual-Model Re-Audits, Live Sepolia Verification, Deep Fuzz & Invariant Report, and all internal red-team reports.",
        active_nav="audits",
        body_html=body,
        prefix="",
        layout="wide",
    )


def _extract_canary_field(canary_text: str, label: str) -> str:
    pattern = re.compile(rf"^{re.escape(label)}:\s*(.+?)\s*$", re.M)
    match = pattern.search(canary_text)
    if not match:
        raise ValueError(f"Missing required field '{label}:' in site/canary.txt")
    return match.group(1)


def build_canary_html(canary_text: str) -> str:
    statement_date = _extract_canary_field(canary_text, "Statement Date")
    next_renewal = _extract_canary_field(canary_text, "Next Scheduled Date")
    signing_identity = _extract_canary_field(canary_text, "Signing Identity")
    pgp_fingerprint = _extract_canary_field(canary_text, "PGP Fingerprint")
    block_number = _extract_canary_field(canary_text, "Block Number")
    block_hash = _extract_canary_field(canary_text, "Block Hash")
    block_timestamp = _extract_canary_field(canary_text, "Block Timestamp")

    compact_fpr = pgp_fingerprint.replace(" ", "")
    escaped_canary = html.escape(canary_text.rstrip("\n"))

    body = f"""    <section class="doc-header">
      <div class="container container-wide">
        <div class="breadcrumb"><a href="index.html">ZeroCurve</a> / <span>Warrant Canary</span></div>
        <h1>PGP-Signed Warrant Canary</h1>
        <div class="doc-meta-row">
          <span>Last Signed: {html.escape(statement_date)}</span>
          <span>Next Renewal: {html.escape(next_renewal)}</span>
          <span>Anchor: Ethereum Mainnet #{html.escape(block_number)}</span>
        </div>
        <div class="canary-actions">
          <a class="btn btn-primary" href="canary.txt">Download Raw /canary.txt</a>
          <a class="btn" href="pgp.txt">Download PGP Public Key /pgp.txt</a>
        </div>
      </div>
    </section>

    <section class="section">
      <div class="container container-wide">
        <h2 class="section-heading">Canary Status Summary</h2>
        <div class="table-wrap">
          <table class="spec-table">
            <tbody>
              <tr>
                <td>Status</td>
                <td><span class="tag tag-ok">Active · Signed</span></td>
              </tr>
              <tr>
                <td>Last Signed Date</td>
                <td>{html.escape(statement_date)}</td>
              </tr>
              <tr>
                <td>Next Scheduled Renewal</td>
                <td>{html.escape(next_renewal)} (1st of every month &amp; on every release)</td>
              </tr>
              <tr>
                <td>Signing Key UID</td>
                <td><code>{html.escape(signing_identity)}</code> (Ed25519 · SHA-256)</td>
              </tr>
              <tr>
                <td>Contact &amp; Security Email</td>
                <td><a href="mailto:{CONTACT_EMAIL}"><code>{CONTACT_EMAIL}</code></a></td>
              </tr>
              <tr>
                <td>PGP Fingerprint</td>
                <td class="break-all"><code>{html.escape(pgp_fingerprint)}</code><br><span class="dir-meta">Compact: {html.escape(compact_fpr)}</span></td>
              </tr>
              <tr>
                <td>Ethereum Mainnet Block</td>
                <td>#{html.escape(block_number)} ({html.escape(block_timestamp)})</td>
              </tr>
              <tr>
                <td>Proof-of-Time Block Hash</td>
                <td class="break-all"><code>{html.escape(block_hash)}</code></td>
              </tr>
              <tr>
                <td>Raw Endpoints</td>
                <td><a href="canary.txt">/canary.txt</a> · <a href="pgp.txt">/pgp.txt</a></td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="note-box">
          <h3>Verification &amp; Renewal Policy</h3>
          <p>
            Never trust this HTML page alone — always download and cryptographically verify <a href="canary.txt">/canary.txt</a> locally against <a href="pgp.txt">/pgp.txt</a> and confirm the Ethereum Mainnet block hash on an independent node or block explorer. This canary is renewed on the 1st of each calendar month and on every release. Failure to update by <strong>{html.escape(next_renewal)}</strong>, a signature mismatch, or a missing fresh block hash should be treated as compromise.
          </p>
        </div>
      </div>
    </section>

    <section class="section">
      <div class="container container-wide">
        <h2 class="section-heading">Independent CLI Verification</h2>
        <p class="section-note">
          Import the Ed25519 public key and verify the clearsigned statement locally with GnuPG:
        </p>
        <pre class="code-block"><code>curl -s https://zerocurve.org/pgp.txt | gpg --import
curl -s https://zerocurve.org/canary.txt | gpg --verify</code></pre>

        <p class="section-note">
          Over Tor (recommended):
        </p>
        <pre class="code-block"><code>torsocks curl -s https://zerocurve.org/pgp.txt | gpg --import
torsocks curl -s https://zerocurve.org/canary.txt | gpg --verify</code></pre>

        <p class="section-note">
          Confirm GnuPG reports <code>Good signature from "{html.escape(signing_identity)}"</code> with primary key fingerprint <code>{html.escape(pgp_fingerprint)}</code>.
        </p>
      </div>
    </section>

    <section class="section">
      <div class="container container-wide">
        <h2 class="section-heading">Verbatim Clearsigned Canary (<a href="canary.txt">/canary.txt</a>)</h2>
        <pre class="code-block"><code>{escaped_canary}</code></pre>
      </div>
    </section>"""

    return render_shell(
        title="Warrant Canary — ZeroCurve",
        description="Cryptographically PGP-signed warrant canary for ZeroCurve (zerocurve.org), anchored to a fresh Ethereum Mainnet block hash. Zero JavaScript.",
        active_nav="canary",
        body_html=body,
        prefix="",
        layout="wide",
    )


def build_community_html() -> str:
    challenge_btn = (
        '\n          <a class="btn" href="challenge.html">1 ETH Soundness Challenge</a>'
        if ENABLE_CHALLENGE
        else ""
    )
    challenge_dir_item = (
        """
              <li>
                <a href="challenge.html">challenge.html</a>
                <span class="dir-meta">1 ETH Mainnet Soundness Challenge</span>
              </li>"""
        if ENABLE_CHALLENGE
        else ""
    )
    body = f"""    <section class="doc-header">
      <div class="container container-wide">
        <div class="breadcrumb"><a href="index.html">ZeroCurve</a> / <span>Community</span></div>
        <h1>Community, Research &amp; Security Disclosure</h1>
        <div class="doc-meta-row">
          <span>Email: {CONTACT_EMAIL}</span>
          <span>Matrix: #zerocurve:matrix.org</span>
          <span>X: @zer0curve</span>
          <span>Governance: Immutable Core Pools (Zero Admin Keys)</span>
          <span>License: MIT</span>
          <span>Zero JS · Tor Safest Mode</span>
        </div>
        <div class="canary-actions">
          <a class="btn btn-primary" href="{MATRIX_URL}" target="_blank" rel="noopener noreferrer">Join #zerocurve:matrix.org ↗</a>{challenge_btn}
          <a class="btn" href="{X_URL}" target="_blank" rel="noopener noreferrer">X (@zer0curve) ↗</a>
          <a class="btn" href="{DISCUSSIONS_URL}" target="_blank" rel="noopener noreferrer">GitHub Discussions ↗</a>
          <a class="btn" href="audits.html">All Audit Reports</a>
        </div>
      </div>
    </section>

    <section class="section">
      <div class="container container-wide">
        <h2 class="section-heading">Live Privacy Chat &amp; Technical Forums</h2>
        <p class="section-note">
          ZeroCurve is an open-source research and engineering effort with no Discord gatekeeping, no phone-number-bound chats, and zero JavaScript trackers. All discussion happens on open, federated, or permanently linkable public channels.
        </p>
        <div class="table-wrap">
          <table class="spec-table">
            <tbody>
              <tr>
                <td>Live Privacy Chat (Matrix)</td>
                <td>
                  <a href="{MATRIX_URL}" target="_blank" rel="noopener noreferrer"><code>#zerocurve:matrix.org</code> ↗</a><br>
                  Open, federated Matrix room for Ethereum/ZK engineers, cryptographers, and privacy researchers. No phone number required; accessible over Tor via Element, Cinny, Fluffychat, or any self-hosted Matrix homeserver.
                </td>
              </tr>
              <tr>
                <td>Research &amp; Proposals (GitHub Discussions)</td>
                <td>
                  <a href="{DISCUSSIONS_URL}" target="_blank" rel="noopener noreferrer"><code>github.com/zerocurveeth/zerocurve/discussions</code> ↗</a><br>
                  Permanent, linkable public threads for cryptography critique, protocol improvement proposals (𝔽<sub>p⁶</sub> soundness review, WHIR/STIR compression, LeanIMT), and audit reviews.
                </td>
              </tr>
              <tr>
                <td>Ethereum Research Forum</td>
                <td>
                  <a href="{ETHRESEARCH_URL}" target="_blank" rel="noopener noreferrer"><code>ethresear.ch</code> ↗</a><br>
                  Peer review and long-form technical threads on curve-free L1 STARK verification, Poseidon2 AIR design, and post-BN254 Ethereum privacy pools.
                </td>
              </tr>
              <tr>
                <td>Source, Issues &amp; PRs</td>
                <td>
                  <a href="{GITHUB_URL}" target="_blank" rel="noopener noreferrer"><code>github.com/zerocurveeth/zerocurve</code> ↗</a><br>
                  MIT-licensed contracts, Rust prover, browser WASM worker, zero-log relayer, and reproducible static sites.
                </td>
              </tr>
              <tr>
                <td>Official X Account</td>
                <td>
                  <a href="{X_URL}" target="_blank" rel="noopener noreferrer"><code>x.com/zer0curve</code> (@zer0curve) ↗</a><br>
                  Official technical updates, release announcements, and open review pointers.
                </td>
              </tr>
              <tr>
                <td>Email &amp; Security Contact</td>
                <td>
                  <a href="mailto:{CONTACT_EMAIL}"><code>{CONTACT_EMAIL}</code></a><br>
                  General inquiries, research coordination, and PGP-encrypted security disclosures (encrypt with <a href="pgp.txt">/pgp.txt</a>, fingerprint <code>6648 5DA3 363C D04C D8EC 4AB9 D44C 1E24 8EDC 5BCE</code>).
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <section class="section">
      <div class="container container-wide">
        <h2 class="section-heading">Governance &amp; Immutability Principle</h2>
        <div class="note-box">
          <h3>Security Commitment: Core ETH Pools Are Immutable Forever</h3>
          <p>
            <strong>ZeroCurve's core ETH pools (<code>StarkPool</code> and <code>StarkVerifier</code>) are immutable forever.</strong> Every pool deploys from genesis with <strong>zero <code>owner</code>, zero <code>admin</code>, zero <code>pause</code>, and zero proxy upgrade keys</strong>. This structurally eliminates the <strong>May 2023 Tornado Cash governance-takeover attack vector</strong>: no DAO, multisig, token vote, or maintainer can ever alter verifier bytecode, freeze withdrawals, or confiscate deposited ETH.
          </p>
        </div>
        <p class="section-note mt-sm">
          Any future community signaling or coordination mechanism—such as off-chain Snapshot signaling, open research RFCs, or deploying <em>separate, strictly opt-in</em> next-generation pools (e.g., v0.2 𝔽<sub>p⁶</sub> verifiers or v2 companion contracts)—will <strong>never</strong> hold custody, migration authority, or upgrade power over existing pool funds.
        </p>
      </div>
    </section>

    <section class="section">
      <div class="container container-wide">
        <h2 class="section-heading">Security Research &amp; &ldquo;Break the Verifier&rdquo;</h2>
        <p class="section-note">
          Cryptographers, FRI/STARK researchers, and EVM/Yul auditors are explicitly invited to attempt to break <code>StarkVerifier.sol</code> (Sepolia <code>v0.2</code> <code>0x4fb874ad87106da26A9504bE0fF2408744357623</code>), <code>KoalaBearExt6.sol</code>, <code>Poseidon2Air.sol</code>, <code>StarkPool.sol</code>, <code>prover-zk</code>, or client/relayer privacy guarantees.
        </p>
        <div class="dir-grid">
          <div class="dir-box">
            <h3>Specification &amp; PGP Warrant Canary</h3>
            <ul class="dir-list">
              <li>
                <a href="spec.html">spec.html</a>
                <span class="dir-meta">Cryptographic Spec (SPEC-ZK.md)</span>
              </li>
              <li>
                <a href="paper.html">paper.html</a>
                <span class="dir-meta">Whitepaper</span>
              </li>
              <li>
                <a href="threat-model.html">threat-model.html</a>
                <span class="dir-meta">Threat Model &amp; Pre-Mainnet Gates</span>
              </li>
              <li>
                <a href="canary.html">canary.html</a>
                <span class="dir-meta">PGP-Signed Warrant Canary</span>
              </li>
              <li>
                <a href="canary.txt">canary.txt</a>
                <span class="dir-meta">Raw Clearsigned Statement</span>
              </li>
              <li>
                <a href="pgp.txt">pgp.txt</a>
                <span class="dir-meta">Ed25519 PGP Public Key</span>
              </li>
            </ul>
          </div>

          <div class="dir-box">
            <h3>All Published Audit Reports</h3>
            <ul class="dir-list">
              <li>
                <a href="audits.html">audits.html</a>
                <span class="dir-meta">Audit Hub &amp; Matrix (3/3 GO Pre-Mainnet)</span>
              </li>{challenge_dir_item}
              <li>
                <a href="audits/mainnet-live.html">mainnet-live.html</a>
                <span class="dir-meta">Live Mainnet v0.2 Verification (Canonical StarkVerifier LIVE · 14/14 PASS)</span>
              </li>
              <li>
                <a href="audits/pre-mainnet-redteam-gemini4.html">pre-mainnet-redteam-gemini4.html</a>
                <span class="dir-meta">Pre-Mainnet Hostile Red-Team A — Gemini 4 Neon (GO · 0C/0H/0M)</span>
              </li>
              <li>
                <a href="audits/pre-mainnet-redteam-opus.html">pre-mainnet-redteam-opus.html</a>
                <span class="dir-meta">Pre-Mainnet Hostile Red-Team B — Opus (GO · 0C/0H/0M)</span>
              </li>
              <li>
                <a href="audits/pre-mainnet-redteam-outside-box.html">pre-mainnet-redteam-outside-box.html</a>
                <span class="dir-meta">Pre-Mainnet Chaos &amp; Mainnet Prague Audit (GO · 0C/0H/0M)</span>
              </li>
              <li>
                <a href="audits/tornado-cash-audit-delta.html">tornado-cash-audit-delta.html</a>
                <span class="dir-meta">Tornado Cash Audit Coverage &amp; Red-Team Delta Map (Auditor Cost-Saver)</span>
              </li>
              <li>
                <a href="audits/gemini4-v02-audit.html">gemini4-v02-audit.html</a>
                <span class="dir-meta">v0.2 Dual Independent Audit A (Gemini 4 High, G4V2-01..04)</span>
              </li>
              <li>
                <a href="audits/opus-v02-audit.html">opus-v02-audit.html</a>
                <span class="dir-meta">v0.2 Dual Independent Audit B (Opus 5.5 High, OPUSV2-01..08)</span>
              </li>
              <li>
                <a href="audits/gemini4-neon-reaudit.html">gemini4-neon-reaudit.html</a>
                <span class="dir-meta">Dual-Model Re-Audit A (Gemini 4 Neon, G4-01..09)</span>
              </li>
              <li>
                <a href="audits/opus-round2-reaudit.html">opus-round2-reaudit.html</a>
                <span class="dir-meta">Dual-Model Re-Audit B (Opus Round 2, OPUS2-01..09)</span>
              </li>
              <li>
                <a href="audits/opus-independent-audit.html">opus-independent-audit.html</a>
                <span class="dir-meta">Independent Second-Model Audit (OPUS-01..14)</span>
              </li>
              <li>
                <a href="audits/auditor-handoff-dossier.html">auditor-handoff-dossier.html</a>
                <span class="dir-meta">Consolidated External Auditor Handoff Dossier</span>
              </li>
              <li>
                <a href="audits/sepolia-live.html">sepolia-live.html</a>
                <span class="dir-meta">Live Sepolia v0.2 Ext6 5/7/33/20 Verification (5 Pools + Relayer)</span>
              </li>
              <li>
                <a href="audits/round3-adversarial-privacy.html">round3-adversarial-privacy.html</a>
                <span class="dir-meta">Round 3 Adversarial &amp; Privacy Audit</span>
              </li>
              <li>
                <a href="audits/deep-fuzz.html">deep-fuzz.html</a>
                <span class="dir-meta">Deep Fuzz &amp; Invariants (42,500+ runs)</span>
              </li>
              <li>
                <a href="audits/final-reaudit-signoff.html">final-reaudit-signoff.html</a>
                <span class="dir-meta">Final Re-Audit Sign-Off</span>
              </li>
              <li>
                <a href="audits/remediation-summary.html">remediation-summary.html</a>
                <span class="dir-meta">Wave 2A Remediation Matrix</span>
              </li>
              <li>
                <a href="audits/crypto-audit.html">crypto-audit.html</a>
                <span class="dir-meta">Crypto &amp; Soundness (C-01..C-11)</span>
              </li>
              <li>
                <a href="audits/solidity-audit.html">solidity-audit.html</a>
                <span class="dir-meta">Solidity &amp; EVM (S-01..S-09)</span>
              </li>
              <li>
                <a href="audits/privacy-parity-audit.html">privacy-parity-audit.html</a>
                <span class="dir-meta">Privacy Parity (PRIV-WEB-01..07)</span>
              </li>
              <li>
                <a href="audits/prover-stress-report.html">prover-stress-report.html</a>
                <span class="dir-meta">Prover Stress &amp; Soak (CLI-01)</span>
              </li>
            </ul>
          </div>
        </div>

        <div class="table-wrap mt-md">
          <table class="spec-table">
            <tbody>
              <tr>
                <td>Contact &amp; Encrypted Security Disclosure</td>
                <td><a href="mailto:{CONTACT_EMAIL}"><code>{CONTACT_EMAIL}</code></a></td>
              </tr>
              <tr>
                <td>PGP Key Fingerprint</td>
                <td class="break-all"><code>6648 5DA3 363C D04C D8EC 4AB9 D44C 1E24 8EDC 5BCE</code><br><span class="dir-meta">Compact: 66485DA3363CD04CD8EC4AB9D44C1E248EDC5BCE · <a href="pgp.txt">/pgp.txt</a> · <a href="canary.html">Warrant Canary</a></span></td>
              </tr>
              <tr>
                <td>Security Research Scope</td>
                <td>Soundness / proof forgery · ZK unlinkability breaks · EVM/Yul non-canonical limb or memory bugs · relayer griefing · client RPC/metadata leaks</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>"""

    return render_shell(
        title="Community, Research & Security Disclosure — ZeroCurve",
        description="Join ZeroCurve on Matrix (#zerocurve:matrix.org), X (@zer0curve), GitHub Discussions, and ethresear.ch. Immutable core ETH pools, Break-the-Verifier links, and PGP warrant canary. Zero JavaScript.",
        active_nav="community",
        body_html=body,
        prefix="",
        layout="wide",
    )


def build_challenge_html() -> str:
    body = f"""    <section class="doc-header">
      <div class="container container-wide">
        <div class="breadcrumb"><a href="index.html">ZeroCurve</a> / <span>1 ETH Soundness Challenge</span></div>
        <h1>ZeroCurve v0.2 — 1 ETH Mainnet Soundness Challenge</h1>
        <div class="doc-meta-row">
          <span>Profile: v0.2 Ext6 5/7/33/20 (124,124 B)</span>
          <span>StarkVerifier Mainnet: LIVE (Sourcify exact_match)</span>
          <span>Bounty: 1 ETH (Single Honeypot Deposit · Deploying Next)</span>
          <span>Pre-Honeypot Red-Team: 3/3 GO (0 Crit / 0 High / 0 Med)</span>
          <span>Mainnet 0.01 ETH: Experimental Beta Live</span>
        </div>
        <div class="canary-actions">
          <a class="btn btn-primary" href="audits/mainnet-live.html">Live Mainnet Verification →</a>
          <a class="btn" href="audits/tornado-cash-audit-delta.html">Tornado Cash Audit Delta</a>
          <a class="btn" href="#red-zone">2,686-LoC Red Zone ↓</a>
          <a class="btn" href="#redteam-reports">3/3 GO Red-Team Reports ↓</a>
          <a class="btn" href="spec.html">ZK-STARK Spec</a>
        </div>
      </div>
    </section>

    <section class="section">
      <div class="container container-wide">
        <div class="challenge-warning" role="alert">
          <p class="challenge-warning-kicker">Critical Scope Notice · Read Before Interacting</p>
          <p class="challenge-warning-lead">
            <strong>UNAUDITED SOUNDNESS HONEYPOT ONLY — DO NOT DEPOSIT USER FUNDS INTO THIS 1 ETH CHALLENGE POOL.</strong>
          </p>
          <p class="challenge-warning-copy">
            ZeroCurve v0.2 has completed internal and dual-model automated red-teaming, <strong>not</strong> independent external human cryptography or smart-contract audits. This single-deposit <code>1 ETH</code> Mainnet contract exists strictly as an open soundness target funded with our own <code>1 ETH</code> — if you break the verifier or drain the pool, take the <code>1 ETH</code>. Separately, the live <code>0.01 ETH</code> pool (<code>0x3AbDA7E930d434FF1744805186EDd09639c4aeB8</code>) is enabled in <strong>Experimental Beta</strong> on <a href="{APP_URL}" target="_blank" rel="noopener noreferrer">app.zerocurve.org</a> with direct self-withdrawal, while larger denominations (<code>0.1 / 1 / 10 / 100 ETH</code>) and a public Mainnet relayer remain pending external human audits and private-RPC deployment.
          </p>
        </div>

        <h2 class="section-heading mt-md">Challenge Rules</h2>
        <ol class="steps-list challenge-rules">
          <li><span><strong>Break Soundness or Drain the Pool:</strong> Forge a valid <code>124,124 B</code> KoalaBear <code>Ext6</code> (<code>5/7/33/20</code>) FRI-STARK withdrawal proof without knowing the offline-generated bait note, or exploit <code>StarkVerifier.sol</code> / <code>StarkPool.sol</code> to drain the single <code>1 ETH</code> deposit on Ethereum Mainnet.</span></li>
          <li><span><strong>Keep the 1 ETH:</strong> Any valid on-chain withdrawal or contract drain pays out immediately from the immutable pool contract — keep the <code>1 ETH</code> with no KYC, no claim form, and no permission required.</span></li>
          <li><span><strong>Immutable From Genesis:</strong> Both <code>StarkVerifier</code> and <code>StarkPool</code> deploy with zero <code>owner</code>, zero <code>admin</code>, zero <code>pause</code>, and zero upgrade proxy slots. Nobody can freeze the pool or alter verifier bytecode.</span></li>
          <li><span><strong>Non-Drain Findings &amp; Disclosure:</strong> For soundness weaknesses, zero-knowledge/unlinkability breaks, EVM/Yul edge cases, or client/relayer issues that do not directly drain the <code>1 ETH</code>, send an encrypted report to <a href="mailto:{CONTACT_EMAIL}"><code>{CONTACT_EMAIL}</code></a> (<a href="pgp.txt">/pgp.txt</a>, fingerprint <code>6648 5DA3 363C D04C D8EC 4AB9 D44C 1E24 8EDC 5BCE</code>) or publish a technical thread on <a href="{DISCUSSIONS_URL}" target="_blank" rel="noopener noreferrer">GitHub Discussions ↗</a>.</span></li>
          <li><span><strong>Do Not Deposit User Funds Into the Challenge Pool:</strong> This <code>1 ETH</code> contract is strictly a single-note soundness target. For small-scale live testing, the <code>0.01 ETH</code> pool (<code>0x3AbDA7E930d434FF1744805186EDd09639c4aeB8</code>) is live in Experimental Beta on <a href="{APP_URL}" target="_blank" rel="noopener noreferrer">app.zerocurve.org</a> with direct self-withdrawal, while larger denominations and a public Mainnet relayer remain pending external human audits and private-RPC deployment.</span></li>
        </ol>
      </div>
    </section>

    <section class="section" id="mainnet-deployment">
      <div class="container container-wide">
        <h2 class="section-heading">Mainnet Deployment Status</h2>
        <p class="section-note">
          Canonical immutable <code>StarkVerifier</code> v0.2 is <strong>LIVE and Sourcify <code>exact_match</code>-verified on Ethereum Mainnet (<code>chainId = 1</code>)</strong>, and the end-to-end <code>0.01 ETH</code> real-ETH smoke test has completed with 14/14 adversarial checks passing. The single-deposit <code>1 ETH</code> Soundness Challenge <code>StarkPool</code> (backed directly by <code>0xB0838abB6375157F1fbbB51283518779D2f340a3</code>) and its <code>1 ETH</code> bait deposit are deploying next.
        </p>
        <div class="table-wrap">
          <table class="spec-table">
            <tbody>
              <tr>
                <td>Status</td>
                <td><span class="tag tag-ok">Canonical StarkVerifier LIVE</span> <span class="tag challenge-status-pending">1 ETH Challenge Pool Deploying Next</span> — Verifier verified <code>exact_match</code> on Mainnet; <code>1 ETH</code> honeypot pool &amp; bait deposit tx will be published here upon broadcast.</td>
              </tr>
              <tr>
                <td>Network</td>
                <td>Ethereum Mainnet (<code>chainId = 1</code>)</td>
              </tr>
              <tr>
                <td>Pinned Source &amp; Compiler</td>
                <td>ZeroCurve <code>v0.2</code> (commit <code>f55e83b</code>, <code>REPRODUCIBLE_BUILD_MANIFEST.json</code> <code>27/27</code> pass) · <code>solc 0.8.28</code> · <code>via_ir = true</code> · <code>optimizer_runs = 200</code> · <code>evm_version = cancun</code></td>
              </tr>
              <tr>
                <td>Canonical <code>StarkVerifier</code> (<code>Ext6</code> <code>5/7/33/20</code>)</td>
                <td class="break-all"><span class="tag tag-ok">LIVE</span> <code>0xB0838abB6375157F1fbbB51283518779D2f340a3</code> (Block <code>26588662</code>, <code>21,802 B</code> runtime) · <a href="https://etherscan.io/address/0xB0838abB6375157F1fbbB51283518779D2f340a3" target="_blank" rel="noopener noreferrer">Etherscan ↗</a> · <a href="https://repo.sourcify.dev/1/0xB0838abB6375157F1fbbB51283518779D2f340a3" target="_blank" rel="noopener noreferrer">Sourcify <code>exact_match</code> (#61233637) ↗</a></td>
              </tr>
              <tr>
                <td><code>StarkPool</code> (<code>1 ETH</code> Honeypot)</td>
                <td><span class="tag challenge-status-pending">Deploying next</span> — Immutable <code>1 ETH</code> pool backed directly by canonical <code>StarkVerifier</code> <code>0xB0838abB6375157F1fbbB51283518779D2f340a3</code> (address &amp; Sourcify <code>exact_match</code> link will be published here)</td>
              </tr>
              <tr>
                <td>Bait <code>1 ETH</code> Deposit Tx</td>
                <td><span class="tag challenge-status-pending">Deploying next</span> — Fresh offline-generated note via <code>prover-zk note --chain-id 1</code></td>
              </tr>
              <tr>
                <td>Target Immutables</td>
                <td class="break-all"><code>LOG_TRACE_LEN=10</code> · <code>LOG_BLOWUP=5</code> · <code>FRI_NUM_ROUNDS=7</code> · <code>FRI_NUM_QUERIES=33</code> · <code>FRI_POW_BITS=20</code> · <code>EFFECTIVE_DIGEST_BYTES=32</code> · <code>DOMAIN_SHIFT=3</code> · <code>EXT_DEGREE=6</code> · <code>EXPECTED_PROOF_LEN=124124</code> · <code>DENOMINATION=1 ether</code> · <code>LEVELS=20</code> · <code>ROOT_HISTORY_SIZE=100</code></td>
              </tr>
              <tr>
                <td>Claimed Soundness Floor</td>
                <td><code>101.87b</code> classical proven BCIKS20 · <code>102.50b</code> proven Johnson query+PoW · <code>~51b</code> proven PQ in QROM · <code>173.55b</code> conjectured · <code>124,124 B</code> constant proof</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="note-box mt-md">
          <h3>Live Mainnet Verification Complete (<code>0.01 ETH</code> Experimental Beta Live)</h3>
          <p class="break-all">
            <span class="tag tag-ok">14 / 14 Adversarial PASS</span> Before funding the <code>1 ETH</code> honeypot, ZeroCurve <code>v0.2</code> (commit <code>f55e83b</code>) completed a live real-ETH deposit &amp; withdrawal end-to-end on Ethereum Mainnet on the <code>0.01 ETH</code> pool (<a href="https://etherscan.io/address/0x3AbDA7E930d434FF1744805186EDd09639c4aeB8" target="_blank" rel="noopener noreferrer"><code>0x3AbDA7E930d434FF1744805186EDd09639c4aeB8</code> ↗</a>, <a href="https://repo.sourcify.dev/1/0x3AbDA7E930d434FF1744805186EDd09639c4aeB8" target="_blank" rel="noopener noreferrer">Sourcify <code>exact_match</code> #61233835 ↗</a>). The live <strong><code>124,124 B</code></strong> Ext6 ZK-STARK withdrawal (<a href="https://etherscan.io/tx/0x3b70d8b9a8dfb444e1dc091377da2908a64dd8dcd4edc3edbc362c09446b0b17" target="_blank" rel="noopener noreferrer"><code>0x3b70d8b9...6b0b17</code> ↗</a>, Block <code>26588704</code>) propagated over the public Mainnet P2P mempool at <strong><code>124,471 B</code> RLP</strong> (<code>6,601 B</code> under the 128 KiB <code>eth/68</code> limit) and settled in <strong><code>11,104,526 gas</code></strong> (<code>33.8%</code> under EIP-7825's <code>16,777,216</code> cap), with <strong>14 / 14</strong> live Mainnet adversarial tests passing and pool balance settled cleanly to <code>0 wei</code>. This <code>0.01 ETH</code> pool is now live in Experimental Beta on <a href="{APP_URL}" target="_blank" rel="noopener noreferrer">app.zerocurve.org</a> with direct self-withdrawal. <a href="audits/mainnet-live.html">Read the full Live Mainnet Verification ledger →</a>
          </p>
        </div>
      </div>
    </section>

    <section class="section" id="red-zone">
      <div class="container container-wide">
        <h2 class="section-heading">Exact 2,686-LoC Red Zone Attack Surface</h2>
        <p class="section-note">
          Of ZeroCurve v0.2's <code>3,119</code> live on-chain lines of Solidity/Yul, exactly <strong><code>2,686</code> LoC</strong> form the 100% novel curve-free cryptographic Red Zone (<code>0%</code> overlap with Classic Tornado Cash). Start here — and use the <a href="audits/tornado-cash-audit-delta.html">Tornado Cash Audit Delta Map</a> for the full GREEN/AMBER/RED breakdown.
        </p>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Contract (Live On-Chain)</th>
                <th class="align-right">Exact LoC</th>
                <th>Zone</th>
                <th>Attack Surface</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><a href="{GITHUB_URL}/blob/main/contracts/src/verifier/Poseidon2Air.sol" target="_blank" rel="noopener noreferrer"><code>Poseidon2Air.sol</code> ↗</a></td>
                <td class="align-right"><code>674</code></td>
                <td><span class="tag tag-ok">RED (R2)</span></td>
                <td>1,024-row × 27-col Poseidon2 AIR OOD evaluator over 𝔽<sub>p⁶</sub> (186 α-folded constraints), 41-denominator Montgomery batch inverse, <code>IV_COMMIT</code> &amp; <code>domainTag</code> derivation.</td>
              </tr>
              <tr>
                <td><a href="{GITHUB_URL}/blob/main/contracts/src/verifier/StarkVerifier.sol" target="_blank" rel="noopener noreferrer"><code>StarkVerifier.sol</code> ↗</a></td>
                <td class="align-right"><code>631</code></td>
                <td><span class="tag tag-ok">RED (R3/R4)</span></td>
                <td>Zero-copy calldata <code>5/7/33/20</code> FRI-STARK verifier (<code>124,124 B</code>), pole-free <code>(1 + lambdaDeg * X) * D(X)</code> DEEP-ALI, 8-const config binding, Johnson floor, RFC-6962 Merkle checks (6 Yul blocks).</td>
              </tr>
              <tr>
                <td><a href="{GITHUB_URL}/blob/main/contracts/src/verifier/KoalaBearExt6.sol" target="_blank" rel="noopener noreferrer"><code>KoalaBearExt6.sol</code> ↗</a></td>
                <td class="align-right"><code>348</code></td>
                <td><span class="tag tag-ok">RED (R1)</span></td>
                <td>192-bit single-word SIMD 𝔽<sub>p⁶</sub> = 𝔽<sub>p</sub>[X]/(X⁶ − X³ + 1) arithmetic, zero-mul reduction, Frobenius φ/φ³, and 3-mul norm inverse (5 Yul blocks).</td>
              </tr>
              <tr>
                <td><a href="{GITHUB_URL}/blob/main/contracts/src/pool/Poseidon2KoalaBear16.sol" target="_blank" rel="noopener noreferrer"><code>Poseidon2KoalaBear16.sol</code> ↗</a></td>
                <td class="align-right"><code>504</code></td>
                <td><span class="tag">RED (R2)</span></td>
                <td>Width-16 Plonky3-exact Poseidon2 over KoalaBear, Davies-Meyer <code>compressBytes32</code>, canonical <code>&lt; p</code> checks (8 Yul blocks).</td>
              </tr>
              <tr>
                <td><a href="{GITHUB_URL}/blob/main/contracts/src/verifier/KeccakTranscript.sol" target="_blank" rel="noopener noreferrer"><code>KeccakTranscript.sol</code> ↗</a></td>
                <td class="align-right"><code>355</code></td>
                <td><span class="tag">RED (R3)</span></td>
                <td>Keccak-256 Fiat-Shamir duplex sponge matching Plonky3 <code>SerializingChallenger32</code> over <code>Ext6</code> (12 Yul blocks, Cancun <code>mcopy</code>).</td>
              </tr>
              <tr>
                <td><a href="{GITHUB_URL}/blob/main/contracts/src/verifier/KoalaBear.sol" target="_blank" rel="noopener noreferrer"><code>KoalaBear.sol</code> ↗</a></td>
                <td class="align-right"><code>121</code></td>
                <td><span class="tag">RED (R1)</span></td>
                <td>Base field 𝔽<sub>p</sub> (p = 2³¹ − 2²⁴ + 1), modular <code>pow</code> (1 Yul block), Fermat inverse, 25 two-adic generators.</td>
              </tr>
              <tr>
                <td><a href="{GITHUB_URL}/blob/main/contracts/src/verifier/FriWhirCore.sol" target="_blank" rel="noopener noreferrer"><code>FriWhirCore.sol</code> ↗</a></td>
                <td class="align-right"><code>53</code></td>
                <td><span class="tag">RED (R3)</span></td>
                <td>Radix-2 FRI <code>friFoldPair</code> and Horner polynomial evaluation (<code>evalPolyAtBase</code> / <code>evalPolyAtExt6</code>).</td>
              </tr>
              <tr>
                <td><strong>Red Zone Total</strong></td>
                <td class="align-right"><strong><code>2,686</code></strong></td>
                <td><span class="tag tag-ok">RED Total</span></td>
                <td>Plus AMBER pool layer: <a href="{GITHUB_URL}/blob/main/contracts/src/pool/StarkPool.sol" target="_blank" rel="noopener noreferrer"><code>StarkPool.sol</code> ↗</a> (<code>227</code> LoC) &amp; <a href="{GITHUB_URL}/blob/main/contracts/src/pool/IncrementalMerkleTree.sol" target="_blank" rel="noopener noreferrer"><code>IncrementalMerkleTree.sol</code> ↗</a> (<code>171</code> LoC) + GREEN interface <code>IStarkVerifier.sol</code> (<code>35</code> LoC) = <code>3,119</code> live on-chain LoC.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <section class="section" id="reproducible-manifest">
      <div class="container container-wide">
        <h2 class="section-heading">Reproducible Build Manifest &amp; Local Verification</h2>
        <p class="section-note">
          Verify locally that compiled contract bytecode, Rust prover, and WASM artifacts match the pinned ZeroCurve v0.2 build manifest before auditing or interacting with deployed bytecode:
        </p>
        <pre class="code-block"><code>git clone {GITHUB_URL}.git
cd zerocurve
./scripts/verify-reproducible-manifest.sh</code></pre>
        <p class="section-note">
          Inspect the verification script directly at <a href="{GITHUB_URL}/blob/main/scripts/verify-reproducible-manifest.sh" target="_blank" rel="noopener noreferrer"><code>scripts/verify-reproducible-manifest.sh</code> ↗</a>, review the <a href="audits/tornado-cash-audit-delta.html">Tornado Cash Audit Delta Map</a>, or inspect the wire format in <a href="spec.html">SPEC-ZK.md</a>.
        </p>
      </div>
    </section>

    <section class="section" id="redteam-reports">
      <div class="container container-wide">
        <h2 class="section-heading">Pre-Honeypot Hostile Red-Team Reports (Unanimous 3/3 GO)</h2>
        <p class="section-note">
          Before funding the 1 ETH honeypot on Mainnet, three independent hostile red-team reviews attacked ZeroCurve v0.2 (commit <code>759b91c</code>) across AIR soundness, 𝔽<sub>p⁶</sub> algebra, Yul assembly, non-canonical calldata, and live Mainnet Prague (<code>chainId = 1</code>) simulation. All three returned unanimous <strong>GO (0 Critical / 0 High / 0 Medium)</strong>:
        </p>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Report</th>
                <th>Key Adversarial Checks</th>
                <th>Findings</th>
                <th>Verdict</th>
                <th>Link</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><strong>Red-Teamer A (Gemini 4 Neon High)</strong><br><code>PRE_HONEYPOT_REDTEAM_GEMINI4.md</code></td>
                <td>1,024 × 27 × 186 AIR audit, 27,648-cell sensitivity map, 988 mutated-witness forgeries, Laurent <code>1/X</code> pole test, 37 Yul blocks, 14,736 non-canonical calldata injections (100% rejected).</td>
                <td>0 Crit / 0 High / 0 Med · 0 Low · 3 Info</td>
                <td><span class="tag tag-ok">GO</span></td>
                <td><a href="audits/pre-mainnet-redteam-gemini4.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Red-Teamer B (Opus)</strong><br><code>PRE_HONEYPOT_REDTEAM_OPUS.md</code></td>
                <td>Independent Python 𝔽<sub>p⁶</sub> AIR model (134/134 checks + determinism closure), OOD differential test, 26 Foundry PoCs, 9,300 single-bit flips (0 accepted), 37 Yul blocks, <code>irOptimized</code> inspection.</td>
                <td>0 Crit / 0 High / 0 Med · 2 Low (ops) · 9 Info</td>
                <td><span class="tag tag-ok">GO</span></td>
                <td><a href="audits/pre-mainnet-redteam-opus.html">Read →</a></td>
              </tr>
              <tr>
                <td><strong>Outside-the-Box Chaos &amp; Mainnet Prague</strong><br><code>PRE_HONEYPOT_REDTEAM_OUTSIDE_BOX.md</code></td>
                <td>Cyclic wraparound (<code>1023 → 0</code>), <code>R2-04</code> config binding, cross-chain/pool replay &amp; MEV tamper, pull-payment OOG/reentrancy/forced-ETH solvency, live Prague EIP-7623/7825 gas measurements.</td>
                <td>0 Crit / 0 High / 0 Med · 1 Low (ops) · 2 Info</td>
                <td><span class="tag tag-ok">GO</span></td>
                <td><a href="audits/pre-mainnet-redteam-outside-box.html">Read →</a></td>
              </tr>
            </tbody>
          </table>
        </div>
        <p class="section-note mt-sm">
          Browse the full audit archive on the <a href="audits.html">Security Audits Hub</a>.
        </p>
      </div>
    </section>"""

    return render_shell(
        title="ZeroCurve v0.2 — 1 ETH Mainnet Soundness Challenge",
        description="Unaudited 1 ETH Ethereum Mainnet soundness honeypot for ZeroCurve v0.2 (Ext6 5/7/33/20, 124,124 B proof). Do not deposit user funds. Forge a withdrawal proof or drain the 1 ETH and keep it.",
        active_nav="challenge",
        body_html=body,
        prefix="",
        layout="wide",
    )


# ==================== BUILD PIPELINE ====================

INFOGRAPHIC_CSS = """/* ==================== SECURITY INFOGRAPHIC & DELTA CALLOUT ==================== */

.infographic-card {
  margin: 1.2rem 0 1.6rem;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  overflow: hidden;
  transition: background-color 0.15s ease, border-color 0.15s ease;
}
.infographic-link {
  display: block;
  padding: 0.85rem;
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
  max-width: 680px;
  height: auto;
  margin: 0 auto;
  border-radius: 2px;
  border: 1px solid var(--border);
}
.prose .infographic-img {
  max-width: 100%;
}
.infographic-caption {
  padding: 0.95rem 1.15rem;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem 1.1rem;
}
.infographic-caption-text {
  margin: 0;
  font-size: 0.88rem;
  line-height: 1.58;
  color: var(--fg-muted);
  flex: 1 1 320px;
  max-width: none;
}
.infographic-caption-text strong {
  color: var(--fg);
}
.infographic-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.55rem;
}
.compare-infographic-bar {
  margin-top: 1.25rem;
  padding: 1.05rem 1.2rem;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-left: 2px solid var(--accent);
  border-radius: var(--radius);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.85rem 1.25rem;
}
.compare-infographic-copy {
  flex: 1 1 340px;
}
.compare-infographic-copy p {
  margin: 0;
  font-size: 0.92rem;
  line-height: 1.62;
  color: var(--fg-body);
  max-width: none;
}
.compare-infographic-copy .compare-infographic-title {
  font-weight: 600;
  color: var(--fg);
  margin-bottom: 0.25rem;
}
.footer-inner {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.45rem 1.25rem;
}
.footer-links {
  margin: 0;
  font: 0.82rem/1.5 var(--font-mono);
  color: var(--fg-faint);
  letter-spacing: 0.01em;
}
.footer-links a {
  color: var(--fg-muted);
}
.footer-links a:hover {
  color: var(--accent);
}

/* ==================== 1 ETH SOUNDNESS CHALLENGE ==================== */

.challenge-warning {
  background: var(--accent-soft);
  border: 1px solid var(--accent-border);
  border-left: 3px solid var(--accent);
  border-radius: var(--radius);
  padding: 1.2rem 1.35rem;
}
.challenge-warning-kicker {
  margin: 0 0 0.45rem;
  font: 600 0.72rem/1.3 var(--font-mono);
  text-transform: uppercase;
  letter-spacing: 0.09em;
  color: var(--accent);
}
.challenge-warning-lead {
  margin: 0 0 0.65rem;
  font-size: 1rem;
  line-height: 1.55;
  color: var(--fg);
  max-width: 76ch;
}
.challenge-warning-copy {
  margin: 0;
  font-size: 0.92rem;
  line-height: 1.66;
  color: var(--fg-body);
  max-width: 76ch;
}
.challenge-warning code {
  font-size: 0.85em;
  color: var(--fg);
  background: var(--bg-elev);
  border: 1px solid var(--border);
  padding: 0.06rem 0.34rem;
  border-radius: 3px;
  overflow-wrap: anywhere;
}
.challenge-rules {
  max-width: 76ch;
}
.challenge-rules code {
  font-size: 0.85em;
  color: var(--fg);
  background: var(--bg-subtle);
  border: 1px solid var(--border);
  padding: 0.06rem 0.34rem;
  border-radius: 3px;
  overflow-wrap: anywhere;
}
.challenge-status-pending {
  border-color: var(--accent-border);
  color: var(--accent);
  background: var(--accent-soft);
}
"""


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def build_site() -> None:
    if DIST_DIR.exists():
        shutil.rmtree(DIST_DIR)
    DIST_DIR.mkdir(parents=True, exist_ok=True)

    # Static assets
    base_css = (SITE_DIR / "styles.css").read_text(encoding="utf-8")
    write_text(DIST_DIR / "styles.css", base_css.rstrip() + "\n\n" + INFOGRAPHIC_CSS)
    shutil.copy2(SITE_DIR / "favicon.svg", DIST_DIR / "favicon.svg")
    shutil.copy2(SITE_DIR / "canary.txt", DIST_DIR / "canary.txt")
    shutil.copy2(SITE_DIR / "pgp.txt", DIST_DIR / "pgp.txt")
    shutil.copy2(
        REPO_ROOT / "docs/assets/zerocurve-vs-tornado-security.png",
        DIST_DIR / "zerocurve-vs-tornado-security.png",
    )
    for extra_asset in (
        "zerocurve-x-avatar.png",
        "zerocurve-x-banner.png",
        "zerocurve-curve-free-stack.png",
    ):
        extra_asset_src = REPO_ROOT / "docs/assets" / extra_asset
        if extra_asset_src.is_file():
            shutil.copy2(extra_asset_src, DIST_DIR / extra_asset)

    # 1. Homepage, Audit Hub, (optional) Soundness Challenge, Community & Warrant Canary
    write_text(DIST_DIR / "index.html", build_index_html())
    write_text(DIST_DIR / "audits.html", build_audits_hub_html())
    challenge_path = DIST_DIR / "challenge.html"
    if ENABLE_CHALLENGE:
        write_text(challenge_path, build_challenge_html())
    elif challenge_path.exists():
        challenge_path.unlink()
    write_text(DIST_DIR / "community.html", build_community_html())
    canary_text = (SITE_DIR / "canary.txt").read_text(encoding="utf-8")
    write_text(DIST_DIR / "canary.html", build_canary_html(canary_text))

    # 2. Core single-document pages
    single_docs = [
        {
            "src": REPO_ROOT / "docs/paper/ZEROCURVE_LITEPAPER.md",
            "out": DIST_DIR / "litepaper.html",
            "page_title": "Litepaper",
            "heading": "ZeroCurve Litepaper: Emergency Curve-Free Privacy for Ethereum",
            "description": "Plain-English 2-minute overview of ZeroCurve: a minimal, immutable Tornado Cash Classic fork built without elliptic curves in response to the December 6, 2026 BN254 advisory.",
            "active_nav": "litepaper",
            "breadcrumbs": [("ZeroCurve", "index.html"), ("Litepaper", None)],
            "meta": ["Source: docs/paper/ZEROCURVE_LITEPAPER.md", "Read Time: 2–3 min", "Version: v0.2 (Ext6 5/7/33/20, Pre-Audit)"],
        },
        {
            "src": REPO_ROOT / "docs/paper/ZEROCURVE_PAPER.md",
            "out": DIST_DIR / "paper.html",
            "page_title": "Whitepaper",
            "heading": "ZeroCurve: A Curve-Free, Post-Quantum Fork of Tornado Cash Verified Directly on Ethereum L1",
            "description": "ZeroCurve v0.2 technical whitepaper covering the Dec 2026 AI/BN254 threat, Tornado Cash fork architecture, Poseidon2 Davies-Meyer commitments, sextic F_p6 3-layer ZK STARKs (101.87b strict proven BCIKS20), and L1 benchmarks.",
            "active_nav": "paper",
            "breadcrumbs": [("ZeroCurve", "index.html"), ("Whitepaper", None)],
            "meta": ["Source: docs/paper/ZEROCURVE_PAPER.md", "Date: 2026-12-07", "Version: v0.2 (Ext6 5/7/33/20, 101.87b Proven BCIKS20)"],
        },
        {
            "src": REPO_ROOT / "SPEC-ZK.md",
            "out": DIST_DIR / "spec.html",
            "page_title": "Cryptographic Specification (SPEC-ZK)",
            "heading": "ZeroCurve v0.2 Cryptographic & Wire-Format Specification (SPEC-ZK)",
            "description": "Exact KoalaBear + sextic Ext6 field constants, Poseidon2-16 Davies-Meyer & sponge definitions, 27-column AIR polynomials, 124,124 B proof wire format, and 101.87b proven BCIKS20 soundness bounds.",
            "active_nav": "spec",
            "breadcrumbs": [("ZeroCurve", "index.html"), ("Cryptographic Spec", None)],
            "meta": ["Source: SPEC-ZK.md", "Field: KoalaBear + Ext6 (X^6 - X^3 + 1)", "Proof Size: 124,124 B Constant (5/7/33/20)"],
        },
        {
            "src": REPO_ROOT / "docs/THREAT_MODEL.md",
            "out": DIST_DIR / "threat-model.html",
            "page_title": "Threat Model & Security Checklist",
            "heading": "Threat Model, Adversary Assumptions & Pre-Mainnet Gates",
            "description": "Formal threat model, cryptographic & EVM assumptions, operational privacy boundaries, and mandatory pre-mainnet security gates for ZeroCurve v0.2.",
            "active_nav": "threat",
            "breadcrumbs": [("ZeroCurve", "index.html"), ("Threat Model", None)],
            "meta": ["Source: docs/THREAT_MODEL.md", "Target: v0.2 (Ext6 5/7/33/20)", "Status: Pre-External-Audit Testnet Only"],
        },
    ]

    for doc in single_docs:
        raw_md = doc["src"].read_text(encoding="utf-8")
        src_rel = doc["src"].relative_to(REPO_ROOT).as_posix()
        out_rel = doc["out"].relative_to(DIST_DIR).as_posix()
        prose_html, toc = render_markdown_doc(
            raw_md,
            strip_first_h1=True,
            src_rel=src_rel,
            out_rel=out_rel,
        )
        if doc.get("prepend_html"):
            prose_html = doc["prepend_html"] + prose_html
        page_html = render_doc_page(
            page_title=doc["page_title"],
            heading=doc["heading"],
            description=doc["description"],
            active_nav=doc["active_nav"],
            breadcrumbs=doc["breadcrumbs"],
            meta_items=doc["meta"],
            prose_html=prose_html,
            toc=toc,
            prefix="",
        )
        write_text(doc["out"], page_html)

    # 3. Combined Roadmap + Sepolia Testnet Deployment Plan
    roadmap_md = (REPO_ROOT / "docs/ROADMAP.md").read_text(encoding="utf-8")
    sepolia_md = (REPO_ROOT / "docs/TESTNET_DEPLOY_PLAN.md").read_text(encoding="utf-8")

    roadmap_html, roadmap_toc = render_markdown_doc(
        roadmap_md,
        strip_first_h1=True,
        slug_prefix="roadmap-",
        src_rel="docs/ROADMAP.md",
        out_rel="roadmap.html",
    )
    sepolia_html, sepolia_toc = render_markdown_doc(
        sepolia_md,
        strip_first_h1=True,
        slug_prefix="sepolia-",
        src_rel="docs/TESTNET_DEPLOY_PLAN.md",
        out_rel="roadmap.html",
    )

    combined_prose = (
        '<div id="roadmap"></div>\n'
        '<h2 id="part-roadmap">Part I — Development &amp; Launch Roadmap</h2>\n'
        + roadmap_html
        + '\n<div class="doc-part-divider" id="sepolia-plan"></div>\n'
        + '<h2 id="part-sepolia">Part II — Ethereum Sepolia Testnet Deployment Plan</h2>\n'
        + sepolia_html
    )
    combined_toc: List[Tuple[int, str, str]] = (
        [(2, "part-roadmap", "Part I — Development & Launch Roadmap")]
        + [(3 if lvl == 2 else 3, slug, lbl) for lvl, slug, lbl in roadmap_toc if lvl == 2]
        + [(2, "part-sepolia", "Part II — Sepolia Testnet Deployment Plan")]
        + [(3 if lvl == 2 else 3, slug, lbl) for lvl, slug, lbl in sepolia_toc if lvl == 2]
    )
    extra_part_nav = (
        '<div class="doc-part-nav">'
        '<a class="btn" href="#part-roadmap">Part I: Development Roadmap ↓</a>'
        '<a class="btn" href="#part-sepolia">Part II: Sepolia Deployment Plan ↓</a>'
        "</div>"
    )
    roadmap_page = render_doc_page(
        page_title="Roadmap & Sepolia Deployment Plan",
        heading="Development Roadmap & Ethereum Sepolia Deployment Plan",
        description="ZeroCurve roadmap from v0.1 Sepolia Alpha and v0.2 (Ext6 5/7/33/20, 101.87b proven BCIKS20) through external audits, v1.0 Mainnet, and v2.0 upgrades, plus the Sepolia deployment runbook.",
        active_nav="roadmap",
        breadcrumbs=[("ZeroCurve", "index.html"), ("Roadmap & Sepolia Plan", None)],
        meta_items=[
            "Sources: docs/ROADMAP.md + docs/TESTNET_DEPLOY_PLAN.md",
            "Release Track: v0.1 → v0.2 (Ext6) → v1.0 → v2.0",
        ],
        prose_html=combined_prose,
        toc=combined_toc,
        prefix="",
        extra_header_html=extra_part_nav,
    )
    write_text(DIST_DIR / "roadmap.html", roadmap_page)

    # 4. Individual Audit Reports under site/dist/audits/
    delta_infographic_html = (
        '<figure class="infographic-card">'
        '<a class="infographic-link" href="../zerocurve-vs-tornado-security.png" target="_blank" rel="noopener noreferrer">'
        '<img class="infographic-img" src="../zerocurve-vs-tornado-security.png" '
        'alt="ZeroCurve v0.2 vs. Classic Tornado Cash security architecture comparison and GREEN/AMBER/RED external audit delta map" '
        'width="3200" height="3916" loading="lazy">'
        "</a>"
        '<figcaption class="infographic-caption">'
        '<p class="infographic-caption-text">'
        "<strong>Security Comparison Infographic (ZeroCurve v0.2 vs. Tornado Cash Classic).</strong> "
        "Click to open the full-resolution PNG (3200&times;3916)."
        "</p>"
        '<div class="infographic-actions">'
        '<a class="btn btn-primary" href="../zerocurve-vs-tornado-security.png" target="_blank" rel="noopener noreferrer">Open Full-Res PNG ↗</a>'
        "</div>"
        "</figcaption>"
        "</figure>\n"
    )

    audit_docs = [
        {
            "src": REPO_ROOT / "docs/audits/MAINNET_LIVE_VERIFICATION.md",
            "out": DIST_DIR / "audits/mainnet-live.html",
            "page_title": "Live Ethereum Mainnet Verification (v0.2 Ext6 5/7/33/20)",
            "heading": "ZeroCurve v0.2 — First Live Ethereum Mainnet End-to-End Verification",
            "description": "First live Ethereum Mainnet (chainId=1, commit f55e83b) real-ETH deployment and verification of ZeroCurve v0.2 (Ext6 5/7/33/20): canonical StarkVerifier 0xB0838abB6375157F1fbbB51283518779D2f340a3 (Sourcify exact_match), 124,124 B ZK-STARK withdrawal (11,104,526 gas, 124,471 B RLP), and 14/14 live adversarial tests.",
            "meta": [
                "Source: docs/audits/MAINNET_LIVE_VERIFICATION.md",
                "Network: Ethereum Mainnet (chainId = 1)",
                "Verification: 2/2 Sourcify exact_match · 14/14 Adversarial PASS",
                "Date: 2026-12-08",
            ],
        },
        {
            "src": REPO_ROOT / "docs/audits/PRE_HONEYPOT_REDTEAM_GEMINI4.md",
            "out": DIST_DIR / "audits/pre-mainnet-redteam-gemini4.html",
            "page_title": "Pre-Mainnet Hostile Red-Team A (Gemini 4 Neon High)",
            "heading": "Pre-Mainnet Hostile Black-Hat Forgery Audit — ZeroCurve v0.2 (Red-Teamer A)",
            "description": "Hostile pre-mainnet black-hat forgery audit of ZeroCurve v0.2 (commit 759b91c): 1,024x27x186 AIR audit, 27,648-cell sensitivity map, 988 witness forgeries, 37 Yul blocks, 14,736 non-canonical calldata injections. Verdict: GO (0 Critical / 0 High / 0 Medium).",
            "meta": [
                "Source: docs/audits/PRE_HONEYPOT_REDTEAM_GEMINI4.md",
                "Verdict: GO (0 Crit / 0 High / 0 Med · 0 Low · 3 Info)",
                "Date: 2026-12-08",
            ],
        },
        {
            "src": REPO_ROOT / "docs/audits/PRE_HONEYPOT_REDTEAM_OPUS.md",
            "out": DIST_DIR / "audits/pre-mainnet-redteam-opus.html",
            "page_title": "Pre-Mainnet Hostile Red-Team B (Opus)",
            "heading": "ZeroCurve v0.2: Pre-Mainnet Hostile Red-Team Report (Red-Teamer B)",
            "description": "Independent pre-mainnet hostile red-team audit of ZeroCurve v0.2 (commit 759b91c): 134/134 Python F_p6 AIR checks, OOD differential test, 26 Foundry PoCs, 9,300 single-bit flips, 37 Yul blocks, and irOptimized review. Verdict: GO (0 Critical / 0 High / 0 Medium).",
            "meta": [
                "Source: docs/audits/PRE_HONEYPOT_REDTEAM_OPUS.md",
                "Verdict: GO (0 Crit / 0 High / 0 Med · 2 Low · 9 Info)",
                "Date: 2026-12-08",
            ],
        },
        {
            "src": REPO_ROOT / "docs/audits/PRE_HONEYPOT_REDTEAM_OUTSIDE_BOX.md",
            "out": DIST_DIR / "audits/pre-mainnet-redteam-outside-box.html",
            "page_title": "Pre-Mainnet Chaos & Mainnet Prague Audit",
            "heading": "Pre-Mainnet Red-Team Audit: Outside-the-Box Chaos & Mainnet-Prague Adversarial Verification (ZeroCurve v0.2)",
            "description": "Outside-the-box cross-layer adversarial audit of ZeroCurve v0.2 (commit 759b91c) on live Ethereum Mainnet Prague (chainId=1): cyclic AIR wraparound, Ext6 algebra, R2-04 config binding, replay/MEV, pull-payment OOG/reentrancy/forced-ETH, EIP-7623/7825 gas. Verdict: GO (0 Critical / 0 High / 0 Medium).",
            "meta": [
                "Source: docs/audits/PRE_HONEYPOT_REDTEAM_OUTSIDE_BOX.md",
                "Verdict: GO (0 Crit / 0 High / 0 Med · 1 Low · 2 Info)",
                "Date: 2026-12-08",
            ],
        },
        {
            "src": REPO_ROOT / "docs/audits/TORNADO_CASH_AUDIT_DELTA.md",
            "out": DIST_DIR / "audits/tornado-cash-audit-delta.html",
            "page_title": "Tornado Cash Audit Coverage & Red-Team Delta Map (Auditor Cost-Saver)",
            "heading": "Tornado Cash Audit Coverage & Red-Team Delta Map (Auditor Cost-Saver)",
            "description": "External-auditor cost-saver mapping inherited Tornado Cash Classic invariants (GREEN 5-10%), modified surfaces (AMBER 15-20%), and 100% novel ZeroCurve v0.2 STARK/F_p6/Poseidon2/Yul code (RED 70-80%) with exact LoC counts and a 10-day 2-auditor sprint schedule.",
            "meta": [
                "Source: docs/audits/TORNADO_CASH_AUDIT_DELTA.md",
                "Budget Focus: 70–80% on Novel RED Stack",
                "Version: v0.2 (Ext6 5/7/33/20)",
            ],
            "prepend_html": delta_infographic_html,
        },
        {
            "src": REPO_ROOT / "docs/audits/GEMINI4_V02_AUDIT.md",
            "out": DIST_DIR / "audits/gemini4-v02-audit.html",
            "page_title": "v0.2 Dual Independent Audit A (Gemini 4 High)",
            "heading": "ZeroCurve v0.2 (Ext6 5/7/33/20): Independent Deep Mainnet-Readiness Audit (Auditor A)",
            "description": "Independent read-only full-stack audit of ZeroCurve v0.2 (Ext6 5/7/33/20, commit 7584862) covering F_p6 algebra, BCIKS20 soundness, Yul/Solidity, Rust/WASM, relayer, web UI, and static sites (G4V2-01..G4V2-04; 0 Critical/High).",
            "meta": ["Source: docs/audits/GEMINI4_V02_AUDIT.md", "Findings: 0 Crit/High · 1 Med (patched) · 2 Low · 1 Info", "Date: 2026-12-07"],
        },
        {
            "src": REPO_ROOT / "docs/audits/OPUS_V02_AUDIT.md",
            "out": DIST_DIR / "audits/opus-v02-audit.html",
            "page_title": "v0.2 Dual Independent Audit B (Opus 5.5 High)",
            "heading": "ZeroCurve v0.2 (Ext6 5/7/33/20): Independent Deep Mainnet-Readiness Audit (Auditor B)",
            "description": "Independent second-model read-only audit of ZeroCurve v0.2 (Ext6 5/7/33/20, commit 7584862) with Python F_p6/soundness recomputation, 4 executable PoCs, and live Sepolia checks (OPUSV2-01..OPUSV2-08; 0 Critical/High/Medium).",
            "meta": ["Source: docs/audits/OPUS_V02_AUDIT.md", "Findings: 0 Crit/High/Med · 3 Low · 5 Info", "Date: 2026-12-07"],
        },
        {
            "src": REPO_ROOT / "docs/audits/GEMINI4_NEON_REAUDIT.md",
            "out": DIST_DIR / "audits/gemini4-neon-reaudit.html",
            "page_title": "Dual-Model Re-Audit A (Gemini 4 Neon)",
            "heading": "ZeroCurve v0.1 (5/7/34/20): Independent Full-Stack Re-Audit (Gemini 4 Neon)",
            "description": "Independent post-Opus full-stack re-audit covering Solidity/Yul, Rust/WASM (incl. exact Layer-3 joint ZK rank proof), relayer, browser, and static sites (G4-01..G4-09; 0 Critical/High).",
            "meta": ["Source: docs/audits/GEMINI4_NEON_REAUDIT.md", "Findings: 0 Crit/High · 3 Med · 5 Low · 1 Info", "Date: 2026-12-07"],
        },
        {
            "src": REPO_ROOT / "docs/audits/OPUS_ROUND2_REAUDIT.md",
            "out": DIST_DIR / "audits/opus-round2-reaudit.html",
            "page_title": "Dual-Model Re-Audit B (Opus Round 2)",
            "heading": "ZeroCurve v0.1 (5/7/34/20): Round 2 Independent Verification & Deep Re-Audit (Opus)",
            "description": "Independent Round 2 verification and executable PoC re-audit across relayer, browser config, Prague Anvil EIP-7623 gas floor, and static sites (OPUS2-01..OPUS2-09; 0 Critical/High).",
            "meta": ["Source: docs/audits/OPUS_ROUND2_REAUDIT.md", "Findings: 0 Crit/High · 3 Med · 3 Low · 3 Info", "Date: 2026-12-07"],
        },
        {
            "src": REPO_ROOT / "docs/audits/OPUS_INDEPENDENT_AUDIT.md",
            "out": DIST_DIR / "audits/opus-independent-audit.html",
            "page_title": "Independent Second-Model Audit (OPUS-01..14)",
            "heading": "ZeroCurve v0.1 (5/7/34/20): Independent Second-Model Security, Cryptography & Privacy Audit",
            "description": "Independent second-model line-by-line review of Solidity/Yul, 186 AIR constraints, Rust/WASM ZK, relayer, and browser client privacy (OPUS-01..OPUS-14; 0 Critical/High findings).",
            "meta": ["Source: docs/audits/OPUS_INDEPENDENT_AUDIT.md", "Findings: 0 Crit/High · 4 Med · 5 Low · 5 Info", "Date: 2026-12-07"],
        },
        {
            "src": REPO_ROOT / "docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md",
            "out": DIST_DIR / "audits/auditor-handoff-dossier.html",
            "page_title": "External Auditor Handoff Dossier",
            "heading": "Consolidated Master Red-Team & External Auditor Handoff Dossier",
            "description": "Master unified finding registry across all audit rounds (C/S/R2/B/UI/R3/OPUS), high-ROI external auditor focus guide, and 100% reproducible verification playbook.",
            "meta": ["Source: docs/audits/AUDITOR_HANDOFF_REDTEAM_DOSSIER.md", "Profile: v0.2 Ext6 5/7/33/20 (101.87b Proven BCIKS20)", "Date: 2026-12-07"],
        },
        {
            "src": REPO_ROOT / "docs/audits/SEPOLIA_LIVE_VERIFICATION.md",
            "out": DIST_DIR / "audits/sepolia-live.html",
            "page_title": "Live Sepolia Verification (v0.2 Ext6 5/7/33/20)",
            "heading": "Live Ethereum Sepolia Deployment, Red-Team & Anonymity Parity Verification",
            "description": "Full on-chain ledger for ZeroCurve v0.2 (Ext6 5/7/33/20, 124,124 B) on Ethereum Sepolia: 6/6 Sourcify exact_match contracts (blocks 12289788-12289795), live zero-log relayer with < 2 ms WASM pre-check, plus archived historical v0.1 verification baseline.",
            "meta": ["Source: docs/audits/SEPOLIA_LIVE_VERIFICATION.md", "Profile: v0.2 Ext6 5/7/33/20 (124,124 B)", "Date: 2026-12-07"],
        },
        {
            "src": REPO_ROOT / "docs/audits/ROUND3_ADVERSARIAL_PRIVACY_AUDIT.md",
            "out": DIST_DIR / "audits/round3-adversarial-privacy.html",
            "page_title": "Round 3 Adversarial & Privacy-Parity Audit",
            "heading": "Round 3 Deep Adversarial Security Audit, Full Test Run & Tornado Cash Privacy-Parity Verification",
            "description": "Round 3 adversarial security and Tornado Cash privacy-parity audit across Rust, WASM, Solidity, Relayer, and Browser UI (165 tests passing, 100 ETH pool, ring-buffer wraparound, R3-01..R3-07).",
            "meta": ["Source: docs/audits/ROUND3_ADVERSARIAL_PRIVACY_AUDIT.md", "Verdict: PASS (0 Exploitable Crit/High)", "Date: 2026-12-07"],
        },
        {
            "src": REPO_ROOT / "docs/audits/DEEP_FUZZ_REPORT.md",
            "out": DIST_DIR / "audits/deep-fuzz.html",
            "page_title": "Deep Fuzz & Stateful Invariant Report",
            "heading": "Deep Cryptographic Fuzzing, Wire-Mutation, ZK Unlinkability & Stateful Invariant Report",
            "description": "42,500+ automated fuzz & invariant runs across Solidity and Rust (30,000 Foundry stateless fuzz, 12,500 stateful invariant calls, 2,317 wire mutations, 16 ZK unlinkability proofs) with 0 bugs found.",
            "meta": ["Source: docs/audits/DEEP_FUZZ_REPORT.md", "Verdict: PASS (0 Bugs Found)", "Date: 2026-12-07"],
        },
        {
            "src": REPO_ROOT / "docs/audits/FINAL_REAUDIT_SIGNOFF.md",
            "out": DIST_DIR / "audits/final-reaudit-signoff.html",
            "page_title": "Final Re-Audit & Alpha Sign-Off",
            "heading": "Wave 2B Independent Red-Team Re-Audit & Sepolia Alpha Sign-Off",
            "description": "Independent re-audit verifying closure of all 21 protocol & CLI findings (C-01..C-11, S-01..S-09, CLI-01) with live Anvil Prague gas and fuzzing results.",
            "meta": ["Source: docs/audits/FINAL_REAUDIT_SIGNOFF.md", "Verdict: Ready for Sepolia Alpha", "Date: 2026-12-06"],
        },
        {
            "src": REPO_ROOT / "docs/audits/REMEDIATION_SUMMARY.md",
            "out": DIST_DIR / "audits/remediation-summary.html",
            "page_title": "Wave 2A Audit Remediation Summary",
            "heading": "Wave 2A Audit Remediation Summary & Verification Matrix",
            "description": "Finding-to-fix verification matrix mapping C-01..C-11, S-01..S-09, and CLI-01 to exact patched contracts, Rust crates, and regression tests.",
            "meta": ["Source: docs/audits/REMEDIATION_SUMMARY.md", "Status: 21 / 21 Protocol & CLI Findings Closed", "Date: 2026-12-06"],
        },
        {
            "src": REPO_ROOT / "docs/audits/CRYPTO_AUDIT.md",
            "out": DIST_DIR / "audits/crypto-audit.html",
            "page_title": "Cryptographic & Soundness Audit",
            "heading": "Cryptographic & Soundness Red-Team Audit Report (C-01..C-11)",
            "description": "Adversarial cryptographic audit detailing C-01 Poseidon2 invertibility, C-02 BCIKS20 soundness bounds, C-03 3-layer zero-knowledge blinding, and C-04..C-11.",
            "meta": ["Source: docs/audits/CRYPTO_AUDIT.md", "Findings: C-01..C-11 (All Closed)", "Date: 2026-12-06"],
        },
        {
            "src": REPO_ROOT / "docs/audits/SOLIDITY_AUDIT.md",
            "out": DIST_DIR / "audits/solidity-audit.html",
            "page_title": "Solidity & EVM Assembly Audit",
            "heading": "Solidity, EVM Assembly & Smart-Contract Security Audit (S-01..S-09)",
            "description": "Line-by-line review of all 35 assembly blocks, solc --via-ir returndata-bomb elimination, FRI Merkle depth enforcement, and 2,000-run Foundry fuzzing.",
            "meta": ["Source: docs/audits/SOLIDITY_AUDIT.md", "Findings: S-01..S-09 (All Closed)", "Date: 2026-12-06"],
        },
        {
            "src": REPO_ROOT / "docs/audits/PRIVACY_PARITY_AUDIT.md",
            "out": DIST_DIR / "audits/privacy-parity-audit.html",
            "page_title": "Privacy Parity Audit (vs. Tornado Cash)",
            "heading": "ZeroCurve Privacy-Parity Audit Report (vs. Tornado Cash Classic)",
            "description": "Formal verification of constant proof size, witness-independent gas, ZK equivalence, and 21-file browser client privacy review (PRIV-WEB-01..07).",
            "meta": ["Source: docs/audits/PRIVACY_PARITY_AUDIT.md", "Findings: PRIV-WEB-01..07 (All Closed)", "Date: 2026-12-06"],
        },
        {
            "src": REPO_ROOT / "docs/audits/PROVER_STRESS_REPORT.md",
            "out": DIST_DIR / "audits/prover-stress-report.html",
            "page_title": "Prover Stress & Live Anvil Soak Report",
            "heading": "Prover Stress-Test, Differential Verification & Live Anvil L1 Soak Report",
            "description": "Multi-leaf Rust vs. Solidity differential proving across depth-20 indices, adversarial tamper rejection, EIP-7623 calldata floor analysis, and CLI-01 remediation.",
            "meta": ["Source: docs/audits/PROVER_STRESS_REPORT.md", "Findings: CLI-01 (Closed) + 3 Info", "Date: 2026-12-06"],
        },
    ]

    for doc in audit_docs:
        raw_md = doc["src"].read_text(encoding="utf-8")
        src_rel = doc["src"].relative_to(REPO_ROOT).as_posix()
        out_rel = doc["out"].relative_to(DIST_DIR).as_posix()
        prose_html, toc = render_markdown_doc(
            raw_md,
            strip_first_h1=True,
            src_rel=src_rel,
            out_rel=out_rel,
        )
        if doc.get("prepend_html"):
            prose_html = doc["prepend_html"] + prose_html
        page_html = render_doc_page(
            page_title=doc["page_title"],
            heading=doc["heading"],
            description=doc["description"],
            active_nav="audits",
            breadcrumbs=[
                ("ZeroCurve", "../index.html"),
                ("Audits", "../audits.html"),
                (doc["page_title"], None),
            ],
            meta_items=doc["meta"],
            prose_html=prose_html,
            toc=toc,
            prefix="../",
        )
        write_text(doc["out"], page_html)

    built_files = sorted(p.relative_to(DIST_DIR) for p in DIST_DIR.rglob("*") if p.is_file())
    total_bytes = sum((DIST_DIR / f).stat().st_size for f in built_files)
    print(f"Built {len(built_files)} files into site/dist/ ({total_bytes:,} bytes):")
    for rel in built_files:
        size = (DIST_DIR / rel).stat().st_size
        print(f"  {str(rel):38s} {size:>9,} B")


if __name__ == "__main__":
    build_site()
