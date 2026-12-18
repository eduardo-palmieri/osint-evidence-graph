"""
Material-value extraction and negation detection for the normalisation
compatibility guard (paper Section 4.4, Algorithm 1).

Two claim texts may be merged on embedding similarity alone only if they carry
the same set of material values V(x) and the same polarity nu(x).  Both are
extracted with fixed patterns, so the guard is deterministic and needs no model.
"""
from __future__ import annotations

import re

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PHONE = re.compile(
    r"(?<![\w.])(?:\+\d[\d\s().\-]{6,}\d|\(?\d{2,4}\)?[\s.\-]\d{3,4}[\s.\-]\d{3,4})(?![\w])"
)
_DOMAIN = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b")
_MONTH = re.compile(
    r"\b(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|"
    r"aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\b\.?",
    re.IGNORECASE,
)
_NUMBER = re.compile(
    r"(\d+(?:[.,]\d+)*)\s*(%|percent|thousand|million|billion|trillion|bn|k|m)?\b",
    re.IGNORECASE,
)
_NEGATION = re.compile(
    r"\b(?:not|no|never|none|neither|nor|without|cannot|nobody|nothing)\b|n't\b|\bno longer\b",
    re.IGNORECASE,
)

_MONTH_KEY = {
    "jan": "january", "feb": "february", "mar": "march", "apr": "april", "may": "may",
    "jun": "june", "jul": "july", "aug": "august", "sep": "september", "oct": "october",
    "nov": "november", "dec": "december",
}
_UNIT_KEY = {"percent": "%", "bn": "billion", "k": "thousand", "m": "million"}


def _blank(text: str, span: tuple[int, int]) -> str:
    """Replace a matched span by spaces so later patterns do not re-match it."""
    return text[: span[0]] + " " * (span[1] - span[0]) + text[span[1]:]


def extract_values(text: str) -> frozenset[str]:
    """Return the set V(x) of material values stated in *text*.

    Covers e-mail addresses, CVE identifiers, IP addresses, telephone numbers,
    domain names, month names and numbers (including four-digit years and
    amounts with a magnitude word or percent sign).  Each value is normalised
    so that equal values compare equal regardless of case or thousands marks.
    """
    values: set[str] = set()
    work = text

    for pattern, kind, norm in (
        (_EMAIL, "email", str.lower),
        (_CVE, "cve", str.upper),
        (_IPV4, "ip", lambda s: s),
    ):
        for m in list(pattern.finditer(work)):
            values.add(f"{kind}:{norm(m.group(0))}")
            work = _blank(work, m.span())

    for m in list(_PHONE.finditer(work)):
        digits = re.sub(r"\D", "", m.group(0))
        if len(digits) >= 8:
            values.add(f"tel:{digits}")
            work = _blank(work, m.span())

    for m in list(_DOMAIN.finditer(work)):
        token = m.group(0)
        if token.replace(".", "").isdigit():
            continue
        values.add(f"domain:{token.lower()}")
        work = _blank(work, m.span())

    for m in _MONTH.finditer(work):
        values.add(f"month:{_MONTH_KEY[m.group(1).lower()[:3]]}")

    for m in _NUMBER.finditer(work):
        number = m.group(1).replace(",", "")
        unit = (m.group(2) or "").lower()
        values.add(f"num:{number}{_UNIT_KEY.get(unit, unit)}")

    return frozenset(values)


def has_negation(text: str) -> bool:
    """Return the negation indicator nu(x): True if *text* contains a negation word."""
    return bool(_NEGATION.search(text))


def compatible(text_a: str, text_b: str) -> bool:
    """True iff the two texts may be merged: equal value sets and equal polarity."""
    return extract_values(text_a) == extract_values(text_b) and has_negation(text_a) == has_negation(text_b)
