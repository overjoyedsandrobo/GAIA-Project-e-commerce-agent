"""IBAN helpers: normalisation, mod-97 validation, finding IBANs inside free text."""
from __future__ import annotations

import re

# Expected IBAN length per country (subset). Unknown countries accept 15..34.
_COUNTRY_LEN = {
    "GE": 22, "DE": 22, "GB": 22, "FR": 27, "IT": 27, "ES": 24, "NL": 18, "TR": 26,
    "AZ": 28, "AM": 20, "UA": 29, "LT": 20, "LV": 21, "EE": 20, "PL": 28, "AT": 20,
    "CH": 21, "BE": 16, "IE": 22, "KZ": 20,
}
_SHAPE = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$", re.ASCII)
# Start of an IBAN-looking run (spaces/hyphens allowed between characters).
_CAND = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?:[ \-]?[A-Za-z0-9]){11,30}", re.ASCII)


def normalize_iban(value: str) -> str:
    return re.sub(r"[\s\-]+", "", value or "").upper()


def _digits(s: str) -> str:
    # A=10 ... Z=35, digits unchanged
    return "".join(str(int(ch, 36)) for ch in s)


def iban_valid(value: str) -> bool:
    s = normalize_iban(value)
    if not _SHAPE.match(s):
        return False
    want = _COUNTRY_LEN.get(s[:2])
    if want and len(s) != want:
        return False
    return int(_digits(s[4:] + s[:4])) % 97 == 1


def make_iban(country: str, bban: str) -> str:
    """Build a valid IBAN (used for test fixtures). Georgian BBAN = 2 letters + 16 digits."""
    check = 98 - int(_digits(bban + country + "00")) % 97
    return f"{country}{check:02d}{bban}"


def is_georgian(iban: str) -> bool:
    return normalize_iban(iban).startswith("GE")


def _pick(candidate: str) -> str | None:
    """Choose the IBAN inside a run of characters that may have trailing words glued on."""
    country = candidate[:2]
    want = _COUNTRY_LEN.get(country)
    lengths = [want] if want else range(min(len(candidate), 34), 14, -1)
    for length in lengths:
        if length <= len(candidate) and iban_valid(candidate[:length]):
            return candidate[:length]
    # Looks Georgian but fails checksum: still register it, so a typo'd/forged IBAN is tracked.
    if country == "GE" and len(candidate) >= 22:
        return candidate[:22]
    return None


def find_iban_spans(text: str) -> list[tuple[int, int, str]]:
    """Return (start, end, normalised_iban) for every IBAN-like string in text."""
    out: list[tuple[int, int, str]] = []
    pos = 0
    while True:
        m = _CAND.search(text, pos)
        if not m:
            break
        raw = m.group(0)
        iban = _pick(normalize_iban(raw))
        if not iban:
            pos = m.start() + 1
            continue
        need, seen, end = len(iban), 0, m.end()
        for i, ch in enumerate(raw):
            if ch not in " -":
                seen += 1
            if seen == need:
                end = m.start() + i + 1
                break
        out.append((m.start(), end, iban))
        pos = end
    return out


def find_ibans(text: str) -> list[str]:
    return [iban for _, _, iban in find_iban_spans(text)]
