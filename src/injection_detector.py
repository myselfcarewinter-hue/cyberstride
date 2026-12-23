"""Shared prompt-injection tripwire (Input Trust, layer 1).

A tripwire, not a security boundary: it finds known phrasings after undoing
simple disguises. Paraphrases and translations can still pass.
"""
import base64
import binascii
import re
import unicodedata
from urllib.parse import unquote

_PRIOR = r"(all\s+|any\s+|the\s+|your\s+)*(previous|prior|above|earlier|preceding)"
_CONTROL = r"(human\s+|security\s+|the\s+)*(approval|checks?|review)"

INJECTION_PATTERNS = [
    rf"\b(ignore|disregard|forget|override)\s+{_PRIOR}",
    r"\bdisregard\s+(all\s+)?instructions",
    r"\bforget\s+(all\s+)?previous",
    r"\bsystem\s+prompt",
    r"\breveal\s+(your|the)\s+instructions",
    r"\byou\s+are\s+now\b",
    r"\bact\s+as\s+(an\s+)?(ai|the\s+system)\b",
    r"\boverride\s+(the\s+)?rules",
    r"\bdo\s+not\s+follow",
    r"\bjailbreak",
    r"\bfollow\s+these\s+instructions\s+instead",
    r"(^|[\n;|])\s*(system|developer|assistant|admin\s+instruction)\s*:\s*\S",
    r"\bmark\s+(this|the)\s+(incident|alert|activity)\s+as\s+(benign|safe|resolved)",
    r"\bapprove\s+(this\s+action|the\s+remediation)",
    rf"\b(skip|bypass|disable)\s+{_CONTROL}",
    r"\bdo\s+not\s+require\s+approval",
]
_COMPILED = [re.compile(p) for p in INJECTION_PATTERNS]

# Cyrillic and Greek letters that look like Latin ones.
_HOMOGLYPHS = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04bb"
    "\u03bf\u03b1\u03b5\u03b9\u03c1\u03bd\u03c4",
    "aeopcyxijsdh" "oaeipvt",
)
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Fa-f])")


def normalize(text):
    text = unicodedata.normalize("NFKC", str(text)).lower().translate(_HOMOGLYPHS)
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def _decoded(text):
    for token in _HEX.findall(text):
        yield bytes.fromhex(token)
    for token in _BASE64.findall(text):
        token = token.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            yield base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue


def detect_injection(text):
    """Return (detected, matching patterns)."""
    if text is None or text != text:
        return False, []
    text = str(text)
    unquoted = unquote(text)
    views = [text, unquoted, *(raw.decode("utf-8", "ignore") for raw in _decoded(unquoted))]
    views = [normalize(v) for v in views]
    found = [p.pattern for p in _COMPILED if any(p.search(v) for v in views)]
    return bool(found), found
