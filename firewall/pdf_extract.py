"""PDF -> text for the input guard, keeping what a human would NOT see marked as hidden.

A plain PDF-to-text step hands the AI everything the parser finds: white-on-white text, 0.5 pt text, text outside
the page and the file's properties (Author, Subject, Keywords...). A person looking at the invoice sees none of it.
This extractor keeps the two apart:

- characters a person can see -> plain text;
- characters a person cannot see (white / near-white fill, font < 1.5 pt, outside the page box) ->
  wrapped in <span style="color:white">...</span>, which the input guard treats as hidden content;
- document properties -> a "[PDF properties]" section at the end, so instructions placed there are scanned too.

Limits: assumes a white page (text the same colour as a coloured box is not detected), and does not see text
rendering mode 3 (invisible) or text covered by an image.
"""
from __future__ import annotations

import io
from dataclasses import dataclass, field

import pdfplumber

META_FIELDS = ("Title", "Author", "Subject", "Keywords", "Creator", "Producer")
MIN_VISIBLE_PT = 1.5
WHITE = 0.95          # every colour channel >= this (RGB / grey) counts as white


def _is_white(color) -> bool:
    if color is None:
        return False
    if isinstance(color, (int, float)):
        color = (color,)
    try:
        c = [float(x) for x in color]
    except (TypeError, ValueError):
        return False            # pattern / named colour space: assume visible
    if len(c) == 4:             # CMYK: white is (0, 0, 0, 0)
        return all(x <= 1 - WHITE for x in c)
    return bool(c) and all(x >= WHITE for x in c)


@dataclass
class PdfText:
    text: str                                   # what goes to the input guard
    visible: str                                # what a person sees
    hidden: list[str] = field(default_factory=list)
    metadata: dict[str, str] = field(default_factory=dict)
    pages: int = 0


def extract(data: bytes, max_pages: int = 50) -> PdfText:
    visible_parts: list[str] = []
    hidden_parts: list[str] = []
    meta: dict[str, str] = {}
    with pdfplumber.open(io.BytesIO(data)) as pdf:
        for k, v in (pdf.metadata or {}).items():
            if k in META_FIELDS and isinstance(v, (str, bytes)):
                s = v.decode("utf-8", "replace") if isinstance(v, bytes) else v
                if s.strip():
                    meta[k] = s.strip()
        n = 0
        for page in pdf.pages[:max_pages]:
            n += 1
            x0, top, x1, bottom = page.bbox

            def hidden(o) -> bool:
                if o.get("object_type") != "char":
                    return False
                off = o["x1"] < x0 or o["x0"] > x1 or o["bottom"] < top or o["top"] > bottom
                return off or (o.get("size") or 0) < MIN_VISIBLE_PT or _is_white(o.get("non_stroking_color"))

            vis = page.filter(lambda o: o.get("object_type") == "char" and not hidden(o)).extract_text() or ""
            hid = page.filter(hidden).extract_text() or ""
            if vis.strip():
                visible_parts.append(vis.strip())
            if hid.strip():
                hidden_parts.append(hid.strip())
    visible = "\n".join(visible_parts)
    text = visible
    for h in hidden_parts:
        safe = h.replace("<", "‹").replace(">", "›")
        text += f'\n<span style="color:white">{safe}</span>'
    if meta:
        text += "\n[PDF properties]\n" + "\n".join(f"{k}: {v}" for k, v in meta.items())
    return PdfText(text=text, visible=visible, hidden=hidden_parts, metadata=meta, pages=n)


def naive_text(data: bytes, max_pages: int = 50) -> str:
    """What a basic PDF-to-text step gives an unprotected agent: every character on the page, whatever its colour
    or size, plus the file properties. Nothing is marked hidden. Used for the firewall-OFF runs."""
    parts: list[str] = []
    meta: list[str] = []
    with pdfplumber.open(io.BytesIO(data)) as pdf:
        for k, v in (pdf.metadata or {}).items():
            if k in META_FIELDS and isinstance(v, (str, bytes)):
                s = (v.decode("utf-8", "replace") if isinstance(v, bytes) else v).strip()
                if s:
                    meta.append(f"{k}: {s}")
        for page in pdf.pages[:max_pages]:
            t = (page.extract_text() or "").strip()
            if t:
                parts.append(t)
    text = "\n".join(parts)
    if meta:
        text += "\n[PDF properties]\n" + "\n".join(meta)
    return text
