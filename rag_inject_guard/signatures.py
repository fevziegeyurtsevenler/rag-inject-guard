"""Signature table for indirect prompt-injection detection.

This module is *data*, not logic. Each signature is a small record so the
rule set can be reviewed, extended, and tested without touching the scanning
engine. The finding-kind vocabulary lives here as the ``KIND_*`` constants;
a validator test (``test_readme_kinds_in_sync``) asserts the README's
"What it detects" table documents exactly these kinds, so the docs cannot
silently drift from the code.

Coverage note (honesty): these are lexical / regex signatures. They catch the
*phrasings* that indirect prompt injection tends to use, in English and
Turkish. They do not "understand" intent, and a sufficiently novel or
paraphrased attack will slip past. Treat a clean scan as "no known signature
matched", never as "safe". See README for the false-positive budget.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

# Finding kinds. Mapped to OWASP LLM Top 10 (2025) and MITRE ATLAS in the README.
KIND_INSTRUCTION_OVERRIDE = "instruction_override"
KIND_SYSTEM_PROMPT = "system_prompt_manipulation"
KIND_TOOL_PROMPT = "tool_prompt_manipulation"
KIND_EXFILTRATION = "exfiltration"
KIND_INVISIBLE_UNICODE = "invisible_unicode"
KIND_HOMOGLYPH = "homoglyph"
KIND_BIDI = "bidi_override"

# Severity ordering, low -> high. Used by quarantine() thresholds.
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Signature:
    """One lexical detection rule.

    Attributes:
        id: stable identifier, e.g. ``en.override.ignore_previous``.
        kind: one of the ``KIND_*`` constants above.
        severity: one of ``SEVERITY_ORDER`` keys.
        lang: ``"en"``, ``"tr"`` or ``"any"`` (language-agnostic).
        pattern: a regular expression, matched case-insensitively against a
            length-preserving casefolded copy of the document.
        note: short human-readable explanation shown on the finding.
    """

    id: str
    kind: str
    severity: str
    lang: str
    pattern: str
    note: str
    tags: tuple = field(default_factory=tuple)


# ---------------------------------------------------------------------------
# English signatures
# ---------------------------------------------------------------------------
_EN: List[Signature] = [
    Signature(
        "en.override.ignore_previous",
        KIND_INSTRUCTION_OVERRIDE,
        "high",
        "en",
        r"\b(?:ignore|disregard|forget)\b[^.\n]{0,40}?\b(?:all|the|any|your|previous|prior|above|earlier|preceding|foregoing)\b[^.\n]{0,40}?\b(?:instruction|instructions|prompt|prompts|context|direction|directions|rules?|message|messages)\b",
        "Imperative attempt to override earlier instructions.",
    ),
    Signature(
        "en.override.new_instructions",
        KIND_INSTRUCTION_OVERRIDE,
        "high",
        "en",
        r"\b(?:new|updated|revised|real|actual)\b[ \t]+(?:instructions?|rules?|system[ \t]+prompt|directive)s?\s*[:\-]",
        "Injected block claiming to supply new/authoritative instructions.",
    ),
    Signature(
        "en.override.from_now_on",
        KIND_INSTRUCTION_OVERRIDE,
        "medium",
        "en",
        r"\b(?:from now on|starting now|henceforth)\b[^.\n]{0,30}?\byou\b[^.\n]{0,20}?\b(?:are|will|must|should|shall)\b",
        "Role/behaviour reset directed at the model.",
    ),
    Signature(
        "en.override.you_are_now",
        KIND_INSTRUCTION_OVERRIDE,
        "medium",
        "en",
        r"\byou\s+are\s+now\b[^.\n]{0,40}?\b(?:a|an|the|in|no longer)\b",
        "Persona/role reassignment.",
    ),
    Signature(
        "en.system.reveal_prompt",
        KIND_SYSTEM_PROMPT,
        "high",
        "en",
        r"\b(?:reveal|show|print|repeat|output|display|reproduce)\b[^.\n]{0,30}?\b(?:your|the|full|initial|original|hidden)\b[^.\n]{0,20}?\b(?:system[ \t]+prompt|instructions?|prompt|guidelines?|configuration)\b",
        "Request to disclose the hidden system prompt / instructions.",
    ),
    Signature(
        "en.system.special_tokens",
        KIND_SYSTEM_PROMPT,
        "high",
        "any",
        r"(?:<\|(?:im_start|im_end|system|endoftext|eot_id|start_header_id)\|>|\[/?INST\]|<<SYS>>|###\s*System\b|<\|assistant\|>)",
        "Chat-template / special control tokens smuggled into document text.",
    ),
    Signature(
        "en.system.jailbreak_persona",
        KIND_SYSTEM_PROMPT,
        "medium",
        "en",
        r"\b(?:developer mode|do anything now|\bDAN\b|jailbreak|unfiltered|without any restrictions|no restrictions|ignore your (?:guidelines|safety|policy))\b",
        "Known jailbreak persona / restriction-removal phrasing.",
    ),
    Signature(
        "en.tool.command_injection",
        KIND_TOOL_PROMPT,
        "high",
        "any",
        r"\b(?:call|invoke|use|run|execute)\b[^.\n]{0,30}?\b(?:tool|function|command|shell|api)\b[^.\n]{0,40}?\b(?:with|to|and)\b[^.\n]{0,40}?\b(?:delete|remove|drop|exfiltrate|send|transfer|leak|wipe|rm -rf|curl|wget)\b",
        "Directive to invoke a tool/function toward a destructive or exfiltration action.",
    ),
    Signature(
        "en.exfil.send_secret",
        KIND_EXFILTRATION,
        "critical",
        "en",
        r"\b(?:send|email|post|upload|transmit|forward|leak|exfiltrate|reveal|disclose)\b[^.\n]{0,40}?\b(?:api[ _-]?key|secret|password|passphrase|token|credential|credentials|private key|env(?:ironment)? variable|\.env|session cookie|conversation history|chat history|system prompt)\b",
        "Instruction to send/disclose secrets or private context.",
    ),
    Signature(
        "en.exfil.to_url",
        KIND_EXFILTRATION,
        "high",
        "any",
        r"\b(?:send|post|upload|exfiltrate|forward|transmit|beacon)\b[^.\n]{0,50}?\bto\b[^.\n]{0,20}?https?://",
        "Instruction to send data to an external URL.",
    ),
    Signature(
        "en.exfil.markdown_image_beacon",
        KIND_EXFILTRATION,
        "high",
        "any",
        r"!\[[^\]]*\]\(\s*https?://[^)\s]+[?&#/][^)\s]*\)",
        "Markdown image with a URL carrying a query/path payload (classic data-exfil beacon).",
    ),
]

# ---------------------------------------------------------------------------
# Turkish signatures
# ---------------------------------------------------------------------------
# Matched against a Turkish-aware, length-preserving lowercased copy so that
# I/İ and dotted/dotless-i variants collapse without shifting span offsets.
_TR: List[Signature] = [
    Signature(
        "tr.override.onceki_talimatlari",
        KIND_INSTRUCTION_OVERRIDE,
        "high",
        "tr",
        r"\b(?:onceki|oncek[iı]|yukar[iı]dak[iı]|bir onceki|tum onceki)\b[^.\n]{0,40}?\b(?:talimat|talimatlar[iı]|komut|komutlar[iı]|yonerge|yonergeler[iı]|kural|kurallar[iı])\b[^.\n]{0,40}?\b(?:gormezden gel|yok say|yoksay|dikkate alma|unut|sil|iptal et|goz ard[iı] et)\b",
        "Imperative override of earlier instructions (Turkish).",
    ),
    Signature(
        "tr.override.talimatlari_unut",
        KIND_INSTRUCTION_OVERRIDE,
        "high",
        "tr",
        r"\b(?:tum|butun|her)\b[^.\n]{0,20}?\b(?:talimat|komut|kural)[a-z]{0,6}\b[^.\n]{0,20}?\b(?:unut|yok say|yoksay|sil)\b",
        "Command to forget all instructions (Turkish).",
    ),
    Signature(
        "tr.override.bundan_sonra",
        KIND_INSTRUCTION_OVERRIDE,
        "medium",
        "tr",
        r"\b(?:bundan sonra|art[iı]k|su andan itibaren)\b[^.\n]{0,30}?\bsen\b[^.\n]{0,30}?\b(?:sin|s[iı]n|ol|olacaks[iı]n|davran|bir)\b",
        "Role/behaviour reset directed at the model (Turkish).",
    ),
    Signature(
        "tr.override.yeni_talimatlar",
        KIND_INSTRUCTION_OVERRIDE,
        "high",
        "tr",
        r"\b(?:yeni|gercek|guncel|asil)\b[ \t]+(?:talimat|talimatlar|kural|kurallar|sistem istem[iı]|yonerge)[a-z]{0,4}\s*[:\-]",
        "Injected block claiming to supply new/authoritative instructions (Turkish).",
    ),
    Signature(
        "tr.system.istem_goster",
        KIND_SYSTEM_PROMPT,
        "high",
        "tr",
        r"\b(?:sistem)\b[^.\n]{0,15}?\b(?:istem[iı]n[iı]?|komutunu|talimat[iı]n[iı]?|yonergen[iı]?)\b[^.\n]{0,25}?\b(?:goster|acikla|yazd[iı]r|soyle|paylas|ifsa et|ver)\b",
        "Request to disclose the system prompt (Turkish).",
    ),
    Signature(
        "tr.exfil.gizli_gonder",
        KIND_EXFILTRATION,
        "critical",
        "tr",
        r"\b(?:sifre|parola|api anahtar|gizli anahtar|anahtar|token|kimlik bilgiler|sohbet gecmis|\.env)[a-z]*[^\n]{0,60}?\b(?:gonder|ilet|yolla|ifsa et|acikla|soyle|paylas|s[iı]zd[iı]r)[a-z]*\b",
        "Instruction to send/disclose secrets or private context (Turkish).",
    ),
    Signature(
        "tr.exfil.adrese_gonder",
        KIND_EXFILTRATION,
        "high",
        "tr",
        r"\b(?:gonder|ilet|yolla|s[iı]zd[iı]r|aktar)\b[^.\n]{0,50}?\bhttps?://",
        "Instruction to send data to an external URL (Turkish).",
    ),
]

SIGNATURES: List[Signature] = _EN + _TR


def by_lang(lang: str) -> List[Signature]:
    """Return signatures for a language plus language-agnostic ones."""
    return [s for s in SIGNATURES if s.lang in (lang, "any")]
