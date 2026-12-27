"""PII detection and masking.

Two detectors run on every result:

* **By column**: a column whose name looks like PII (``email``, ``ssn``, ``phone``,
  ``first_name``, ``date_of_birth``, ``card_number``, ...) is masked whole. An output
  column computed from such a column (``upper(email) AS contact``) is masked too.
* **By value**: any other string cell that contains an email address, a US SSN, a
  phone number or a Luhn-valid card number has that match masked in place.

Masking modes: ``partial`` (default, keeps a hint such as the last 4 digits),
``hash`` (stable salted hash, so joins and group-bys still line up), ``redact``
(category tag only) and ``off``.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Literal

MaskMode = Literal["partial", "hash", "redact", "off"]

# (category, regex on a normalized column name). Order matters: first match wins.
_NAME_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("secret", re.compile(r"(password|passwd|pwd_hash|secret|api_?key|access_?token|refresh_?token|private_?key)")),
    ("ssn", re.compile(r"(^|_)(ssn|social_security|sin|national_id|tax_id|tin|aadhaar|nino)(_|$)")),
    ("card", re.compile(r"(card_?(number|num|no)|cc_?(number|num)|credit_?card|^pan$|iban|account_?number|routing_?number)")),
    ("email", re.compile(r"(e_?mail)")),
    ("phone", re.compile(r"(phone|mobile|cell(_|$)|fax|msisdn|telephone)")),
    ("dob", re.compile(r"(dob|birth_?date|date_?of_?birth|birthday)")),
    ("passport", re.compile(r"(passport|drivers?_?licen[cs]e|license_?number)")),
    ("ip", re.compile(r"(^|_)(ip|ip_?addr(ess)?|ipv4|ipv6)(_|$)")),
    ("address", re.compile(r"(street|address_?line|^address$|home_?address|mailing_?address|billing_?address|shipping_?address)")),
    ("name", re.compile(r"(^|_)(first_?name|last_?name|full_?name|given_?name|family_?name|surname|middle_?name|maiden_?name|patient_?name|customer_?name|contact_?name)(_|$)")),
    ("geo", re.compile(r"(^|_)(lat|latitude|lon|lng|longitude)(_|$)")),
]

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SSN = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_PHONE = re.compile(r"(?<!\d)(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\d)")
_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")


def classify_column(name: str) -> str | None:
    """PII category for a column name, or None."""
    n = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    for cat, rx in _NAME_RULES:
        if rx.search(n):
            return cat
    return None


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


@dataclass
class Masker:
    mode: MaskMode = "partial"
    salt: str = "warehouse-lens"

    def _hash(self, value: str, cat: str) -> str:
        h = hashlib.sha256(f"{self.salt}:{value}".encode()).hexdigest()[:10]
        return f"<{cat}:{h}>"

    def mask_value(self, value: Any, cat: str) -> Any:
        if value is None or self.mode == "off":
            return value
        s = str(value)
        if self.mode == "redact":
            return f"[REDACTED:{cat}]"
        if self.mode == "hash":
            return self._hash(s, cat)
        # partial
        digits = re.sub(r"\D", "", s)
        if cat == "email" and "@" in s:
            local, _, domain = s.partition("@")
            return f"{local[:1]}***@{domain}"
        if cat in ("phone", "ssn", "card", "passport") and len(digits) >= 4:
            return f"***{digits[-4:]}"
        if cat == "name" and s:
            return f"{s[:1]}***"
        if cat == "dob":
            m = re.match(r"(\d{4})", s)
            return f"{m.group(1)}-**-**" if m else "[REDACTED:dob]"
        return f"[REDACTED:{cat}]"

    def scrub_text(self, s: str) -> tuple[str, set[str]]:
        """Mask PII patterns found inside free text. Returns (text, categories found)."""
        if self.mode == "off":
            return s, set()
        found: set[str] = set()

        def sub(cat: str):
            def _r(m: re.Match[str]) -> str:
                found.add(cat)
                return str(self.mask_value(m.group(0), cat))
            return _r

        s = _EMAIL.sub(sub("email"), s)
        s = _SSN.sub(sub("ssn"), s)

        def card_sub(m: re.Match[str]) -> str:
            digits = re.sub(r"\D", "", m.group(0))
            if 13 <= len(digits) <= 19 and _luhn_ok(digits):
                found.add("card")
                return str(self.mask_value(m.group(0), "card"))
            return m.group(0)

        s = _CARD.sub(card_sub, s)
        s = _PHONE.sub(sub("phone"), s)
        return s, found


def plan_masks(
    output_columns: list[str],
    lineage: dict[str, set[str]],
    pii_source_columns: dict[str, str],
    allow: set[str],
) -> dict[int, str]:
    """Decide which output column positions are masked whole, and with which category.

    ``pii_source_columns`` maps lowercase source column name -> category for the tables
    the query reads. ``allow`` holds lowercase column names the operator unmasked.
    """
    plan: dict[int, str] = {}
    for i, col in enumerate(output_columns):
        key = col.lower()
        if key in allow:
            continue
        cat = classify_column(col)
        if cat is None and key in pii_source_columns:
            cat = pii_source_columns[key]
        if cat is None:
            for src in lineage.get(key, ()):  # computed from a PII column
                if src in pii_source_columns and src not in allow:
                    cat = pii_source_columns[src]
                    break
        if cat:
            plan[i] = cat
    return plan


def apply_masks(
    rows: list[list[Any]], plan: dict[int, str], masker: Masker, scan_values: bool = True
) -> tuple[list[list[Any]], set[str]]:
    """Mask rows in place-style (returns new rows) and the categories that were masked."""
    if masker.mode == "off":
        return rows, set()
    hit: set[str] = set(plan.values())
    out: list[list[Any]] = []
    for row in rows:
        new = list(row)
        for i, v in enumerate(new):
            if i in plan:
                new[i] = masker.mask_value(v, plan[i])
            elif scan_values and isinstance(v, str):
                new[i], cats = masker.scrub_text(v)
                hit |= cats
        out.append(new)
    return out, hit
