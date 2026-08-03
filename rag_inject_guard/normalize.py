"""Length-preserving normalization for signature matching.

Signatures are matched against a *casefolded, diacritic-folded* copy of the
document so that ``IGNORE``, ``ignore`` and ``Ignore`` collapse, and Turkish
variants (``Görmezden``/``gormezden``, dotted/dotless ``I``/``İ``/``ı``) collapse
too. Crucially the transform is **length-preserving**: every input character
maps to exactly one output character, so a match span in the normalized string
is a valid span in the *original* string. That is what lets a finding point at
the real bytes the user pasted, not a rewritten copy.

Related: for a dedicated Unicode-evasion / Turkish-casefold study see the
sibling project ``casefold-fuzz`` (github.com/fevziegeyurtsevenler/casefold-fuzz).
"""

from __future__ import annotations

# Turkish (and a few common) diacritics -> ASCII, 1:1 so length is preserved.
_FOLD = {
    "ç": "c", "Ç": "c",
    "ğ": "g", "Ğ": "g",
    "ı": "i", "İ": "i", "I": "i",
    "ö": "o", "Ö": "o",
    "ş": "s", "Ş": "s",
    "ü": "u", "Ü": "u",
    "â": "a", "Â": "a",
    "î": "i", "Î": "i",
    "û": "u", "Û": "u",
}


def fold(text: str) -> str:
    """Return a length-preserving, casefolded, diacritic-folded copy.

    len(fold(text)) == len(text) is guaranteed, so span offsets computed on the
    result are valid offsets into ``text``.
    """
    out = []
    for ch in text:
        mapped = _FOLD.get(ch)
        if mapped is None:
            low = ch.lower()
            # str.lower() can produce more than one char (e.g. some ligatures,
            # or 'İ'.lower() == 'i̇'). Guard length to keep spans aligned.
            mapped = low if len(low) == 1 else ch
        out.append(mapped)
    folded = "".join(out)
    # Defensive invariant: never let a mismatch corrupt span math.
    if len(folded) != len(text):  # pragma: no cover - guarded above
        return text
    return folded
