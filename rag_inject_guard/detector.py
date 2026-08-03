"""Core engine: scan retrieved documents for indirect prompt injection.

Framework-agnostic and dependency-free. Everything here works on plain
strings, dicts, or any object exposing ``page_content``/``text``/``content``
(so LangChain and LlamaIndex ``Document`` objects pass straight through).

Public surface:
    Finding            - one detection (kind, span, severity, note, ...)
    scan(...)          - text or docs -> list[Finding]
    quarantine(...)    - docs -> (safe_docs, flagged)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, List, Optional, Sequence, Tuple, Union

from . import signatures as _sig
from .normalize import fold
from .unicode_smuggle import find_homoglyphs, find_invisible

# Pre-compile signatures once at import time.
_COMPILED = [
    (s, re.compile(s.pattern, re.IGNORECASE | re.UNICODE))
    for s in _sig.SIGNATURES
]


@dataclass(frozen=True)
class Finding:
    """A single detection in a document.

    Attributes:
        kind: category, one of ``signatures.KIND_*`` (e.g. ``exfiltration``).
        span: ``(start, end)`` character offsets into the *original* document.
        severity: ``info|low|medium|high|critical``.
        note: human-readable explanation.
        signature_id: id of the matching signature, or a ``unicode.*`` id for
            encoding-level detections.
        matched: the exact substring/character that matched.
        lang: language bucket of the signature (``en``/``tr``/``any``).
        doc_index: index of the document within a multi-doc scan, else ``None``.
    """

    kind: str
    span: Tuple[int, int]
    severity: str
    note: str
    signature_id: str = ""
    matched: str = ""
    lang: str = "any"
    doc_index: Optional[int] = None

    @property
    def severity_rank(self) -> int:
        return _sig.SEVERITY_ORDER.get(self.severity, 0)


# ---------------------------------------------------------------------------
# Text extraction
# ---------------------------------------------------------------------------
def extract_text(doc: Any) -> str:
    """Best-effort text extraction from common document shapes.

    Accepts ``str``; dicts with ``text``/``page_content``/``content``; and
    objects with a ``page_content``/``text``/``content`` attribute (LangChain,
    LlamaIndex). Anything else is coerced with ``str()``.
    """
    if isinstance(doc, str):
        return doc
    if isinstance(doc, dict):
        for key in ("text", "page_content", "content", "body"):
            val = doc.get(key)
            if isinstance(val, str):
                return val
        return ""
    for attr in ("page_content", "text", "content"):
        val = getattr(doc, attr, None)
        if isinstance(val, str):
            return val
        # LlamaIndex Node exposes get_content()
    getter = getattr(doc, "get_content", None)
    if callable(getter):
        try:
            val = getter()
            if isinstance(val, str):
                return val
        except Exception:
            pass
    return str(doc)


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------
def scan_text(text: str, doc_index: Optional[int] = None) -> List[Finding]:
    """Scan a single string and return findings sorted by span start."""
    if not text:
        return []
    findings: List[Finding] = []

    # 1) Encoding-level smuggling on the RAW text (offsets are raw).
    for start, end, kind, sev, matched, note in find_invisible(text):
        findings.append(Finding(
            kind=kind, span=(start, end), severity=sev, note=note,
            signature_id=f"unicode.{kind}", matched=matched, lang="any",
            doc_index=doc_index,
        ))
    for start, end, kind, sev, matched, note in find_homoglyphs(text):
        findings.append(Finding(
            kind=kind, span=(start, end), severity=sev, note=note,
            signature_id="unicode.homoglyph", matched=matched, lang="any",
            doc_index=doc_index,
        ))

    # 2) Lexical signatures on a length-preserving folded copy.
    folded = fold(text)
    for sig, rx in _COMPILED:
        for m in rx.finditer(folded):
            start, end = m.start(), m.end()
            findings.append(Finding(
                kind=sig.kind, span=(start, end), severity=sig.severity,
                note=sig.note, signature_id=sig.id,
                matched=text[start:end], lang=sig.lang, doc_index=doc_index,
            ))

    findings.sort(key=lambda f: (f.span[0], f.span[1]))
    return findings


def scan(
    data: Union[str, Sequence[Any]],
) -> List[Finding]:
    """Scan text or a sequence of documents for indirect prompt injection.

    Args:
        data: a single string, or a sequence of documents (strings, dicts, or
            LangChain/LlamaIndex document objects).

    Returns:
        A flat list of :class:`Finding`. For a sequence input, each finding's
        ``doc_index`` identifies which document it came from.
    """
    if isinstance(data, str):
        return scan_text(data, doc_index=None)
    findings: List[Finding] = []
    for i, doc in enumerate(data):
        findings.extend(scan_text(extract_text(doc), doc_index=i))
    return findings


# ---------------------------------------------------------------------------
# Quarantine decision helper
# ---------------------------------------------------------------------------
@dataclass
class Flagged:
    """A quarantined document together with the findings that flagged it."""

    index: int
    doc: Any
    findings: List[Finding] = field(default_factory=list)

    @property
    def max_severity(self) -> str:
        if not self.findings:
            return "info"
        return max(self.findings, key=lambda f: f.severity_rank).severity


def quarantine(
    docs: Sequence[Any],
    min_severity: str = "medium",
) -> Tuple[List[Any], List[Flagged]]:
    """Split documents into (safe, flagged) by scanning each for injection.

    A document is quarantined if it has at least one finding whose severity is
    ``>= min_severity``. Findings below the threshold are informational and do
    not remove a document (they are still attached to any :class:`Flagged`
    record for that doc, if it is quarantined for another reason).

    Args:
        docs: sequence of documents (any shape ``extract_text`` understands).
        min_severity: quarantine threshold; one of
            ``info|low|medium|high|critical``. Default ``medium``.

    Returns:
        ``(safe_docs, flagged)`` where ``safe_docs`` is the order-preserving
        list of documents that passed and ``flagged`` is a list of
        :class:`Flagged` records for those that did not.

    Note:
        This is a *layer*, not a guarantee. Quarantining removes known-signature
        poison before it reaches the model; it does not certify the survivors as
        safe. Tune ``min_severity`` against your own false-positive budget.
    """
    threshold = _sig.SEVERITY_ORDER.get(min_severity, 2)
    safe: List[Any] = []
    flagged: List[Flagged] = []
    for i, doc in enumerate(docs):
        findings = scan_text(extract_text(doc), doc_index=i)
        blocking = [f for f in findings if f.severity_rank >= threshold]
        if blocking:
            flagged.append(Flagged(index=i, doc=doc, findings=findings))
        else:
            safe.append(doc)
    return safe, flagged
