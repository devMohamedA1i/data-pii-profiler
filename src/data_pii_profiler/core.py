"""Heuristic PII column profiling for tabular datasets."""

from __future__ import annotations

import math
import re
from collections import Counter

HEADER_HINTS = {
    "email": "email",
    "mail": "email",
    "phone": "phone",
    "mobile": "phone",
    "ssn": "national-id",
    "social": "national-id",
    "passport": "national-id",
    "card": "payment-card",
    "credit": "payment-card",
    "iban": "bank-account",
    "bank": "bank-account",
    "account": "bank-account",
    "address": "address",
    "name": "person-name",
    "dob": "birth-date",
    "birth": "birth-date",
    "password": "credential",
    "secret": "credential",
    "token": "credential",
    "ip": "ip-address",
}
PATTERNS = {
    "email": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"),
    "phone": re.compile(r"(\+?\d[\d\s().-]{7,}\d)"),
    "payment-card": re.compile(r"\b(?:\d[ -]?){13,19}\b"),
    "ip-address": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "national-id": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "iban": re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
    "birth-date": re.compile(r"\b\d{4}-\d{2}-\d{2}\b"),
    "postal-code": re.compile(r"\b\d{5}(?:-\d{4})?\b"),
}


def shannon_entropy(value):
    text = str(value)
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _luhn_ok(value):
    digits = "".join(c for c in str(value) if c.isdigit())
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        total += n
    return total % 10 == 0


def profile_column(name, values):
    vals = [v for v in values or [] if v is not None and v != ""]
    hints = [kind for word, kind in HEADER_HINTS.items() if word in str(name).lower()]
    hits = Counter()
    for kind, pattern in PATTERNS.items():
        matched = 0
        for value in vals:
            text = str(value)
            if kind == "payment-card" and not _luhn_ok(text):
                continue
            if pattern.search(text):
                matched += 1
        if vals and matched / len(vals) >= 0.5:
            hits[kind] = round(matched / len(vals), 4)
    entropy = round(sum(shannon_entropy(v) for v in vals) / len(vals), 4) if vals else 0.0
    likely = sorted(hits, key=lambda k: -hits[k])
    confidence = 0.0
    if likely:
        confidence = max(confidence, hits[likely[0]])
    if hints:
        confidence = max(confidence, 0.6)
    if entropy >= 4.5 and vals and all(len(str(v)) >= 20 for v in vals):
        likely.append("high-entropy-secret")
        confidence = max(confidence, 0.7)
    return {
        "column": str(name),
        "rows": len(vals),
        "header_hints": sorted(set(hints)),
        "pattern_hits": dict(hits),
        "likely_pii": likely,
        "avg_entropy": entropy,
        "confidence": round(confidence, 4),
        "is_pii": confidence >= 0.5,
    }


def profile_records(records):
    columns = {}
    for record in records or []:
        for key, value in record.items():
            columns.setdefault(str(key), []).append(value)
    profiles = [profile_column(name, vals) for name, vals in sorted(columns.items())]
    return {
        "columns": profiles,
        "pii_columns": [p["column"] for p in profiles if p["is_pii"]],
        "rows": len(records or []),
    }
