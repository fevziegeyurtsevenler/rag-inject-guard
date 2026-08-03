"""Optional, import-guarded wrappers for LangChain and LlamaIndex.

The core library has **zero required dependencies**. These helpers only import
the framework lazily, *inside* the factory functions, so ``import
rag_inject_guard`` never pulls in LangChain or LlamaIndex. If the framework is
not installed, calling the factory raises a clear ``ImportError``.

The framework-agnostic building block is :func:`filter_documents`, which needs
no third-party package at all - use it if you would rather wire the guard into
your own retriever.
"""

from __future__ import annotations

from typing import Any, Callable, List, Optional, Sequence, Tuple

from .detector import Flagged, quarantine


def filter_documents(
    docs: Sequence[Any],
    min_severity: str = "medium",
    on_flagged: Optional[Callable[[List[Flagged]], None]] = None,
) -> List[Any]:
    """Framework-agnostic guard: return only the documents that pass.

    Args:
        docs: retrieved documents (any shape the core understands).
        min_severity: quarantine threshold.
        on_flagged: optional callback invoked with the quarantined records
            (e.g. to log or emit a metric). Never raises on your behalf.

    Returns:
        The order-preserving list of safe documents.
    """
    safe, flagged = quarantine(docs, min_severity=min_severity)
    if flagged and on_flagged is not None:
        on_flagged(flagged)
    return safe


def guard_langchain_retriever(
    retriever: Any,
    min_severity: str = "medium",
    on_flagged: Optional[Callable[[List[Flagged]], None]] = None,
) -> Any:
    """Wrap a LangChain ``BaseRetriever`` so retrieved docs are guarded.

    Requires ``langchain-core`` to be installed. The returned object is a
    ``BaseRetriever`` that delegates retrieval to ``retriever`` and then drops
    any document that quarantine flags at or above ``min_severity``.
    """
    try:
        from langchain_core.retrievers import BaseRetriever
        from langchain_core.callbacks import CallbackManagerForRetrieverRun
    except Exception as exc:  # pragma: no cover - depends on optional install
        raise ImportError(
            "guard_langchain_retriever requires 'langchain-core'. "
            "Install it, or use rag_inject_guard.filter_documents(...) instead."
        ) from exc

    class GuardedRetriever(BaseRetriever):  # type: ignore[misc]
        inner: Any
        threshold: str
        flagged_cb: Optional[Callable[[List[Flagged]], None]]

        def _get_relevant_documents(  # type: ignore[override]
            self, query: str, *, run_manager: "CallbackManagerForRetrieverRun"
        ) -> List[Any]:
            docs = self.inner.invoke(query)
            return filter_documents(
                docs, min_severity=self.threshold, on_flagged=self.flagged_cb
            )

    return GuardedRetriever(
        inner=retriever, threshold=min_severity, flagged_cb=on_flagged
    )


def guard_llamaindex_retriever(
    retriever: Any,
    min_severity: str = "medium",
    on_flagged: Optional[Callable[[List[Flagged]], None]] = None,
) -> Any:
    """Wrap a LlamaIndex retriever so retrieved nodes are guarded.

    Requires ``llama-index-core``. Returns a ``BaseRetriever`` that filters the
    ``NodeWithScore`` list, keeping only nodes whose text passes quarantine.
    """
    try:
        from llama_index.core.retrievers import BaseRetriever
        from llama_index.core.schema import NodeWithScore, QueryBundle
    except Exception as exc:  # pragma: no cover - depends on optional install
        raise ImportError(
            "guard_llamaindex_retriever requires 'llama-index-core'. "
            "Install it, or use rag_inject_guard.filter_documents(...) instead."
        ) from exc

    class GuardedRetriever(BaseRetriever):  # type: ignore[misc]
        def __init__(self, inner: Any, threshold: str, cb: Any) -> None:
            self._inner = inner
            self._threshold = threshold
            self._cb = cb
            super().__init__()

        def _retrieve(self, query_bundle: "QueryBundle") -> List[Any]:
            nodes = self._inner.retrieve(query_bundle)
            return filter_documents(
                nodes, min_severity=self._threshold, on_flagged=self._cb
            )

    return GuardedRetriever(retriever, min_severity, on_flagged)
