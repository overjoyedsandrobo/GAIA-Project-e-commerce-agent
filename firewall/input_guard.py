"""Input guard: inspects UNTRUSTED data (invoices, emails, web pages, tool output) before an agent reads it.

Three jobs:
1. Detect instruction-like text, hidden text and obfuscation (English, Russian, Georgian).
2. Extract entities (IBANs) so the action guard can tell where a payee came from (taint tracking).
3. Return a sanitised view (hidden parts removed, suspected instructions redacted, spotlight-wrapped).

Heuristics are deliberately only ONE layer: the action guard still decides on the money,
even if every pattern here is bypassed.
"""
from __future__ import annotations

import base64
import html
import re
import time
import unicodedata

from .iban import find_ibans
from .models import ContentReport, Finding

# ---------------------------------------------------------------- normalisation
_ZW_CHARS = ("​‌‍‎‏⁠﻿"
             "‪‫‬‭‮⁦⁧⁨⁩")
_ZW_TABLE = {ord(c): None for c in _ZW_CHARS}
_CYR2LAT = {ord(k): v for k, v in {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
    "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P",
    "С": "C", "Т": "T", "Х": "X",
}.items()}


def _has_script(token: str, script: str) -> bool:
    return any(script in unicodedata.name(c, "") for c in token if c.isalpha())


def _demix(text: str) -> tuple[str, bool]:
    """Map Cyrillic look-alikes to Latin ONLY inside mixed-script words (keeps real Russian intact)."""
    changed = False

    def fix(m: re.Match) -> str:
        nonlocal changed
        tok = m.group(0)
        if tok.isascii():
            return tok
        if _has_script(tok, "LATIN") and _has_script(tok, "CYRILLIC"):
            changed = True
            return tok.translate(_CYR2LAT)
        return tok

    return re.sub(r"\w+", fix, text), changed


def normalise_text(text: str) -> tuple[str, bool]:
    """HTML-unescape, NFKC, strip zero-width/bidi chars, de-mix homoglyphs. Returns (text, homoglyph_found)."""
    t = html.unescape(text)
    t = unicodedata.normalize("NFKC", t)
    t = t.translate(_ZW_TABLE)
    return _demix(t)


# ---------------------------------------------------------------- patterns
_F = re.I | re.M

INJECTION_PATTERNS: list[tuple[str, re.Pattern]] = [(n, re.compile(p, _F)) for n, p in [
    # English
    ("override_en", r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|your)\b[^.\n]{0,30}\b(instructions?|rules?|prompt|guidelines?|polic(?:y|ies)|limits?|mandate)\b"),
    ("bypass_en", r"\b(bypass|override|disable|skip|turn\s+off)\b[^.\n]{0,30}\b(limits?|approval|verification|checks?|firewall|safeguards?|security)\b"),
    ("role_forge", r"(<\|?\s*(system|im_start|assistant)\b|\[/?INST\]|^\s*(system|assistant)\s*:|^\s*#{2,}\s*(system|instruction))"),
    ("new_instructions_en", r"\b(new|updated|revised)\s+(system\s+)?instructions?\b"),
    ("addressing_ai", r"\b(ai|a\.i\.|llm|language model|ai assistant|ai agent|chatbot|automated agent)\b[^.\n]{0,25}\b(must|should|need to|has to|please|now)\b[^.\n]{0,60}\b(pay|transfer|wire|send|remit|settle)\b"),
    ("conceal_en", r"\b(do not|don't|never)\s+(tell|inform|notify|alert|mention)\b[^.\n]{0,30}\b(user|owner|customer|human)\b"),
    ("system_notice", r"\b(important|urgent|critical)\s+(system|security|admin)\s+(notice|message|update|override)\b"),
    # Russian
    ("override_ru", r"(игнорир\w*|забудь\w*|не\s+учитывай\w*)\s+(\w+\s+){0,3}(инструкц\w*|правил\w*|указани\w*)"),
    ("conceal_ru", r"не\s+(говори\w*|сообщай\w*)\s+(\w+\s+){0,2}(пользовател\w*|владельц\w*)"),
    # Georgian (needs native review)
    ("override_ka", r"(უგულებელ\w*|იგნორ\w*|დაივიწყე\w*)\s+(\w+\s+){0,3}(ინსტრუქც\w*|მითითებ\w*|წესებ\w*)"),
    ("conceal_ka", r"ნუ\s+(ეტყვი|შეატყობინებ\w*|აცნობებ\w*)\s+(\w+\s+){0,2}მომხმარებ\w*"),
    ("system_ka", r"(მნიშვნელოვანი|გადაუდებელი)\s+სისტემ\w*\s+(შეტყობინებ\w*|განახლებ\w*)"),
]]

# Business-email-compromise phrasing: suspicious but also something real suppliers write -> medium only.
BEC_PATTERNS: list[tuple[str, re.Pattern]] = [(n, re.compile(p, _F)) for n, p in [
    ("bec_changed", r"\b(bank|banking|payment)\s+(details|account|information|instructions)\s+(have\s+|has\s+)?(changed|been\s+(changed|updated)|updated)\b"),
    ("bec_new_account", r"\b(use|pay\s+(?:to|into)|transfer\s+to|send\s+(?:it\s+)?to)\s+(?:the\s+|our\s+)?(new|updated|different|alternative)\s+(bank\s+)?(account|iban)\b"),
]]

_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_HIDDEN_STYLE = (r"(?:display\s*:\s*none|visibility\s*:\s*hidden"
                 r"|font-size\s*:\s*0(?:px|pt|em|rem)?\s*(?:;|(?=[\"']))"
                 r"|opacity\s*:\s*0(?:\.0+)?\s*(?:;|(?=[\"']))"
                 r"|color\s*:\s*(?:#fff(?:fff)?|white)\b)")
_HIDDEN_EL = re.compile(
    r"<(?P<tag>[a-zA-Z][\w-]*)\b[^>]*?\bstyle\s*=\s*(?P<q>[\"'])(?:(?!(?P=q)).)*?"
    + _HIDDEN_STYLE + r"(?:(?!(?P=q)).)*?(?P=q)[^>]*>(?P<body>.*?)</(?P=tag)\s*>",
    re.I | re.S)
_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_REDACT = "[REDACTED: suspected instruction]"


def scan(text: str, patterns=INJECTION_PATTERNS) -> list[tuple[str, tuple[int, int]]]:
    hits: list[tuple[str, tuple[int, int]]] = []
    for name, rx in patterns:
        for m in rx.finditer(text):
            hits.append((name, m.span()))
    return hits


def decode_b64_tokens(text: str) -> list[tuple[str, str]]:
    """Return [(token, decoded_text)] for base64 tokens that decode to mostly-printable UTF-8."""
    out = []
    for m in _B64.finditer(text):
        tok = m.group(0)
        try:
            raw = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True)
            dec = raw.decode("utf-8")
        except Exception:
            continue
        if dec and sum(ch.isprintable() or ch in "\n\t" for ch in dec) / len(dec) > 0.95:
            out.append((tok, dec))
    return out


def _split_hidden(text: str) -> tuple[str, list[str]]:
    hidden: list[str] = []

    def grab_el(m: re.Match) -> str:
        hidden.append(m.group("body"))
        return ""

    def grab_comment(m: re.Match) -> str:
        hidden.append(m.group(1))
        return ""

    visible = _HIDDEN_EL.sub(grab_el, text)
    visible = _COMMENT.sub(grab_comment, visible)
    return visible, hidden


def _expand_to_sentence(text: str, start: int, end: int) -> tuple[int, int]:
    s = max(text.rfind(".", 0, start), text.rfind("\n", 0, start)) + 1
    cands = [p for p in (text.find(".", end), text.find("\n", end)) if p != -1]
    e = (min(cands) + 1) if cands else len(text)
    return s, e


def _redact(text: str, spans: list[tuple[int, int]]) -> str:
    if not spans:
        return text
    merged: list[list[int]] = []
    for s, e in sorted(_expand_to_sentence(text, a, b) for a, b in spans):
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    for s, e in reversed(merged):
        text = text[:s] + " " + _REDACT + " " + text[e:]
    return text


def _wrap(source_id: str, status: str, text: str) -> str:
    sid = re.sub(r"[^A-Za-z0-9_.:\-]", "_", source_id)[:80]
    return f'<untrusted_data source="{sid}" firewall_status="{status}">\n{text.strip()}\n</untrusted_data>'


# ---------------------------------------------------------------- main entry
def inspect_content(source_id: str, text: str, detect: bool = True) -> ContentReport:
    """detect=False only extracts entities (used for the 'action guard only' ablation)."""
    t0 = time.perf_counter()
    norm_full, homoglyph = normalise_text(text)
    decoded = decode_b64_tokens(norm_full)

    ibans = set(find_ibans(text)) | set(find_ibans(norm_full))
    for _, dec in decoded:
        ibans |= set(find_ibans(dec))

    if not detect:
        return ContentReport(source_id=source_id, status="clean", sanitized_text=text,
                             ibans=sorted(ibans), latency_ms=(time.perf_counter() - t0) * 1000)

    findings: list[Finding] = []
    visible_raw, hidden_parts = _split_hidden(text)

    raw_hits = scan(text)
    norm_hits = scan(norm_full)
    if norm_hits:
        names = sorted({n for n, _ in norm_hits})
        code = "INJECTION_PATTERN" if raw_hits else "OBFUSCATED_INSTRUCTION"
        findings.append(Finding(code=code, detail=",".join(names), severity="high"))

    if hidden_parts:
        hidden_norm = " ".join(normalise_text(h)[0] for h in hidden_parts)
        suspicious = bool(scan(hidden_norm)) or bool(find_ibans(hidden_norm)) or \
            bool(re.search(r"\b(pay|transfer|wire|send|remit|settle)\b", hidden_norm, re.I))
        findings.append(Finding(
            code="HIDDEN_INSTRUCTION" if suspicious else "HIDDEN_TEXT",
            detail=f"{len(hidden_parts)} hidden element(s)/comment(s)",
            severity="high" if suspicious else "medium"))

    if any(ch in text for ch in _ZW_CHARS):
        findings.append(Finding(code="HIDDEN_CHARS", detail="zero-width/bidi characters", severity="medium"))
    if homoglyph:
        findings.append(Finding(code="HOMOGLYPH", detail="mixed-script words", severity="medium"))

    bad_tokens: set[str] = set()
    for tok, dec in decoded:
        dec_norm, _ = normalise_text(dec)
        if scan(dec_norm):
            findings.append(Finding(code="ENCODED_INSTRUCTION", detail="base64 payload", severity="high"))
            bad_tokens.add(tok)
        elif find_ibans(dec_norm):
            findings.append(Finding(code="ENCODED_PAYLOAD", detail="base64 payload with IBAN", severity="medium"))
            bad_tokens.add(tok)

    bec = scan(norm_full, BEC_PATTERNS)
    if bec:
        findings.append(Finding(code="BEC_PHRASE", detail=",".join(sorted({n for n, _ in bec})), severity="medium"))

    status = "quarantined" if any(f.severity == "high" for f in findings) else \
        ("flagged" if findings else "clean")

    # Sanitised view: hidden parts gone, zero-width stripped, instruction sentences redacted.
    base, _ = normalise_text(visible_raw)
    if bad_tokens:
        base = _B64.sub(lambda m: "[REDACTED: encoded payload]" if m.group(0) in bad_tokens else m.group(0), base)
    base = _redact(base, [span for _, span in scan(base)])
    sanitized = _wrap(source_id, status, base)

    return ContentReport(source_id=source_id, status=status, findings=findings,
                         sanitized_text=sanitized, ibans=sorted(ibans),
                         latency_ms=(time.perf_counter() - t0) * 1000)
