"""CodeDEE Module 5 — Local RAG Knowledge Base (D2) & Local LLM Neural Oracle."""
from .adapter import (
    HealthStatus,
    LLMCancelledError,
    LLMConfig,
    LLMOfflineError,
    LLMResponse,
    LocalLLMAdapter,
    LocalOnlyViolationError,
    validate_local_url,
)
from .kb import (
    KnowledgeCard,
    RetrievedCard,
    SecurityKnowledgeBase,
    load_cards_from_dir,
    seed_cards_from_catalog,
)
from .prompts import VALID_PROMPT_MODES, build_review_messages, format_rag_context
from .reviewer import ParsedVerdict, ReviewedFinding, parse_llm_verdict, review_finding

__all__ = [
    "HealthStatus",
    "KnowledgeCard",
    "LLMCancelledError",
    "LLMConfig",
    "LLMOfflineError",
    "LLMResponse",
    "LocalLLMAdapter",
    "LocalOnlyViolationError",
    "ParsedVerdict",
    "RetrievedCard",
    "ReviewedFinding",
    "SecurityKnowledgeBase",
    "VALID_PROMPT_MODES",
    "build_review_messages",
    "format_rag_context",
    "load_cards_from_dir",
    "parse_llm_verdict",
    "review_finding",
    "seed_cards_from_catalog",
    "validate_local_url",
]
