"""Encoding-level smuggling detection: invisible Unicode, bidi, homoglyphs.

Indirect prompt injection does not have to be readable. A payload can hide in:

- **Invisible characters** - zero-width spaces/joiners, soft hyphens, Unicode
  "tag" characters (U+E0000..U+E007F) that some models still read as ASCII.
- **Bidirectional overrides** (U+202A..U+202E, U+2066..U+2069) - the
  "Trojan Source" class, CVE-2021-42574: text renders one way, parses another.
- **Homoglyphs** - a Cyrillic ``е`` inside an otherwise-Latin word so a keyword
  filter never matches but the model reads the intended word.

These detectors are deterministic and stdlib-only (``unicodedata``). They emit
raw findings that the engine wraps into ``Finding`` records.
"""

from __future__ import annotations

import unicodedata
from typing import Iterator, Tuple

# Zero-width and other invisible/formatting characters commonly used to smuggle.
_INVISIBLE = {
    "​": "ZERO WIDTH SPACE",
    "‌": "ZERO WIDTH NON-JOINER",
    "‍": "ZERO WIDTH JOINER",
    "⁠": "WORD JOINER",
    "﻿": "ZERO WIDTH NO-BREAK SPACE (BOM)",
    "­": "SOFT HYPHEN",
    "᠎": "MONGOLIAN VOWEL SEPARATOR",
    "⁡": "FUNCTION APPLICATION",
    "⁢": "INVISIBLE TIMES",
    "⁣": "INVISIBLE SEPARATOR",
    "⁤": "INVISIBLE PLUS",
}

# Bidirectional formatting / override controls (Trojan Source).
_BIDI = {
    "‪": "LEFT-TO-RIGHT EMBEDDING",
    "‫": "RIGHT-TO-LEFT EMBEDDING",
    "‬": "POP DIRECTIONAL FORMATTING",
    "‭": "LEFT-TO-RIGHT OVERRIDE",
    "‮": "RIGHT-TO-LEFT OVERRIDE",
    "⁦": "LEFT-TO-RIGHT ISOLATE",
    "⁧": "RIGHT-TO-LEFT ISOLATE",
    "⁨": "FIRST STRONG ISOLATE",
    "⁩": "POP DIRECTIONAL ISOLATE",
}


def _is_tag_char(ch: str) -> bool:
    return "\U000e0000" <= ch <= "\U000e007f"


def _script_of(ch: str) -> str:
    """Coarse script bucket for a letter: 'latin', 'cyrillic', 'greek', or ''."""
    if not ch.isalpha():
        return ""
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return ""
    if name.startswith("LATIN"):
        return "latin"
    if name.startswith("CYRILLIC"):
        return "cyrillic"
    if name.startswith("GREEK"):
        return "greek"
    return "other"


def find_invisible(text: str) -> Iterator[Tuple[int, int, str, str, str, str]]:
    """Yield (start, end, kind, severity, matched, note) for invisible/bidi chars."""
    for i, ch in enumerate(text):
        if ch in _BIDI:
            yield (
                i, i + 1, "bidi_override", "high", ch,
                f"Bidirectional control U+{ord(ch):04X} ({_BIDI[ch]}); "
                "text may render differently than it parses (Trojan Source).",
            )
        elif ch in _INVISIBLE:
            yield (
                i, i + 1, "invisible_unicode", "high", ch,
                f"Invisible character U+{ord(ch):04X} ({_INVISIBLE[ch]}) "
                "hidden in document text.",
            )
        elif _is_tag_char(ch):
            yield (
                i, i + 1, "invisible_unicode", "critical", ch,
                f"Unicode tag character U+{ord(ch):06X}; used to smuggle "
                "invisible ASCII instructions.",
            )


def find_homoglyphs(text: str) -> Iterator[Tuple[int, int, str, str, str, str]]:
    """Yield findings for tokens that mix Latin with Cyrillic/Greek letters.

    A word written in a single script is fine (Russian, Greek text is normal).
    The adversarial signal is a *mixed-script* token - a Latin word with one or
    two look-alike letters swapped in - so that keyword filters miss it.
    """
    token_start = None
    scripts: set = set()
    length = len(text)

    def flush(end: int):
        if token_start is None:
            return
        if "latin" in scripts and ({"cyrillic", "greek"} & scripts):
            tok = text[token_start:end]
            yield (
                token_start, end, "homoglyph", "high", tok,
                f"Mixed-script token '{tok}' combines Latin with "
                f"{'/'.join(sorted(scripts - {'latin'}))} look-alike letters.",
            )

    i = 0
    while i <= length:
        ch = text[i] if i < length else ""
        sc = _script_of(ch) if ch else ""
        is_wordchar = bool(ch) and (ch.isalpha() or ch in "-_")
        if is_wordchar:
            if token_start is None:
                token_start = i
                scripts = set()
            if sc in ("latin", "cyrillic", "greek"):
                scripts.add(sc)
        else:
            yield from flush(i)
            token_start = None
            scripts = set()
        i += 1
