"""Command-line scanner: ``rag-inject-guard FILE...`` or stdin.

Prints findings as JSON and exits non-zero if any finding meets the severity
threshold - so it can gate a pipeline or a CI check on a corpus of documents.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import List

from . import __version__
from .detector import scan_text
from .signatures import SEVERITY_ORDER


def _finding_dict(f) -> dict:
    return {
        "kind": f.kind,
        "span": list(f.span),
        "severity": f.severity,
        "signature_id": f.signature_id,
        "matched": f.matched,
        "lang": f.lang,
        "doc_index": f.doc_index,
        "note": f.note,
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rag-inject-guard",
        description="Scan text/RAG documents for indirect prompt injection.",
    )
    parser.add_argument("files", nargs="*", help="files to scan; omit for stdin")
    parser.add_argument(
        "--fail-severity", default="medium",
        choices=list(SEVERITY_ORDER),
        help="exit non-zero if a finding is at or above this severity (default: medium)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    threshold = SEVERITY_ORDER[args.fail_severity]
    all_findings = []

    if args.files:
        for i, path in enumerate(args.files):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    text = fh.read()
            except OSError as exc:
                print(f"error reading {path}: {exc}", file=sys.stderr)
                return 2
            for f in scan_text(text, doc_index=i):
                d = _finding_dict(f)
                d["file"] = path
                all_findings.append((f, d))
    else:
        text = sys.stdin.read()
        for f in scan_text(text):
            all_findings.append((f, _finding_dict(f)))

    json.dump([d for _, d in all_findings], sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")

    hit = any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f, _ in all_findings)
    return 1 if hit else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
