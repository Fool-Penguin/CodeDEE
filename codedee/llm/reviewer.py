"""Neural Oracle Reviewer & Resilient JSON Verdict Parser (FR-LLM-05 / T-24).

Runs ONLY on explicit user click (`Review with LLM`), never on file save.
Safely parses messy/broken LLM JSON without crashing (NFR-ACC-02) and degrades
gracefully when Ollama / LM Studio is offline (NFR-REL-02).
"""
from __future__ import annotations

import json
import re
import threading
from dataclasses import asdict, dataclass, field
from typing import Any

from codedee.security.pattern_scanner import Finding

from .adapter import LLMCancelledError, LLMOfflineError, LocalLLMAdapter
from .prompts import build_review_messages

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.S | re.I)
_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.S | re.I)
_CWE_RE = re.compile(r"\bCWE-(?:\d+|NONE)\b", re.I)


@dataclass(frozen=True)
class ParsedVerdict:
    cwe_id: str
    vulnerability_detected: bool
    reason: str
    cot_steps: dict[str, str] | None = None
    fallback_used: bool = False
    parse_error: str | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class ReviewedFinding:
    finding: dict[str, object]
    status: str  # "llm_confirmed" | "cleared_safe" | "symbolic_unverified"
    can_autofix: bool
    prompt_mode: str
    retrieved_cards: list[dict[str, object]] = field(default_factory=list)
    verdict: dict[str, object] | None = None
    model: str | None = None
    provider: str | None = None
    latency_ms: float | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _extract_first_json_object(text: str) -> str | None:
    """Locate the first balanced `{ ... }` JSON object inside arbitrary text."""
    start = text.find("{")
    if start == -1:
        return None
    depth = 0
    in_str = False
    escape = False
    for idx in range(start, len(text)):
        ch = text[idx]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : idx + 1]
    return None


def _normalize_cwe(raw_cwe: Any) -> str:
    if not raw_cwe:
        return "UNKNOWN"
    m = _CWE_RE.search(str(raw_cwe))
    return m.group(0).upper() if m else str(raw_cwe).strip().upper()


def parse_llm_verdict(raw_text: str) -> ParsedVerdict:
    """Resiliently parse LLM output into a ParsedVerdict without ever raising (NFR-ACC-02)."""
    cleaned = _THINK_BLOCK_RE.sub("", raw_text or "").strip()
    fence = _CODE_FENCE_RE.search(cleaned)
    candidate = fence.group(1).strip() if fence else cleaned

    # Pass 1: direct JSON load or balanced `{...}` extraction
    json_blob = _extract_first_json_object(candidate) or candidate
    try:
        obj = json.loads(json_blob)
        if isinstance(obj, dict):
            cwe = _normalize_cwe(obj.get("cwe_id"))
            detected = obj.get("vulnerability_detected")
            if isinstance(detected, str):
                detected = detected.strip().lower() == "true"
            elif detected is None:
                detected = cwe not in ("CWE-NONE", "UNKNOWN", "ERROR")
            reason = str(obj.get("reason") or "").strip() or "No explanation provided."
            cot = obj.get("cot_steps") if isinstance(obj.get("cot_steps"), dict) else None
            return ParsedVerdict(
                cwe_id=cwe,
                vulnerability_detected=bool(detected) and cwe != "CWE-NONE",
                reason=reason,
                cot_steps={str(k): str(v) for k, v in cot.items()} if cot else None,
                fallback_used=False,
            )
    except json.JSONDecodeError:
        pass

    # Pass 2: regex fallback for truncated or malformed JSON
    cwe_match = re.search(r'"cwe_id"\s*:\s*"([^"]+)"', cleaned, re.I) or _CWE_RE.search(cleaned)
    det_match = re.search(r'"vulnerability_detected"\s*:\s*(true|false)', cleaned, re.I)
    reason_match = re.search(r'"reason"\s*:\s*"([^"]*)', cleaned, re.I)

    if cwe_match:
        raw_cwe = cwe_match.group(1) if cwe_match.lastindex else cwe_match.group(0)
        cwe = _normalize_cwe(raw_cwe)
        detected = (
            det_match.group(1).lower() == "true"
            if det_match
            else cwe not in ("CWE-NONE", "UNKNOWN", "ERROR")
        )
        reason = (
            reason_match.group(1).strip()
            if reason_match and reason_match.group(1).strip()
            else cleaned[:300]
        )
        return ParsedVerdict(
            cwe_id=cwe,
            vulnerability_detected=detected and cwe != "CWE-NONE",
            reason=reason,
            fallback_used=True,
            parse_error="Malformed JSON recovered via regex fallback.",
        )

    return ParsedVerdict(
        cwe_id="ERROR",
        vulnerability_detected=False,
        reason="Unable to parse structured verdict from local LLM response.",
        fallback_used=True,
        parse_error=f"Unparseable LLM output: {cleaned[:160]}",
    )


def review_finding(
    finding: Finding,
    kb: Any,  # SecurityKnowledgeBase (typed as Any to avoid circular import)
    adapter: LocalLLMAdapter,
    mode: str = "zero-shot",
    top_k: int = 5,
    cancel_event: threading.Event | None = None,
) -> ReviewedFinding:
    """Retrieve Top-K language-filtered D2 cards and ask the local LLM to review `finding`."""
    code_to_inspect = finding.code_slice or finding.snippet
    retrieved = kb.retrieve(
        code_snippet=code_to_inspect,
        language=finding.language,
        top_k=top_k,
        hint_cwe=finding.cwe_id,
    )
    cards_dicts = [c.to_dict() for c in retrieved]

    hint = (
        f"Symbolic scanner flagged {finding.cwe_id} ({finding.catalogue_id} — {finding.name}) "
        f"at {finding.file_path}:{finding.start_line}: {finding.message}"
    )
    system_prompt, user_prompt = build_review_messages(
        code_slice=code_to_inspect,
        language=finding.language,
        retrieved_cards=cards_dicts,
        mode=mode,
        symbolic_hint=hint,
    )

    finding_dict = finding.to_dict()
    try:
        response = adapter.chat(system_prompt, user_prompt, cancel_event=cancel_event)
    except (LLMOfflineError, LLMCancelledError) as exc:
        return ReviewedFinding(
            finding=finding_dict,
            status="symbolic_unverified",
            can_autofix=False,
            prompt_mode=mode,
            retrieved_cards=cards_dicts,
            model=adapter.config.model,
            provider=adapter.provider,
            error=str(exc),
        )

    verdict = parse_llm_verdict(response.content)
    if verdict.cwe_id == "ERROR":
        new_status = "symbolic_unverified"
        can_autofix = False
    elif verdict.cwe_id == "CWE-NONE" or not verdict.vulnerability_detected:
        new_status = "cleared_safe"
        can_autofix = False
    else:
        new_status = "llm_confirmed"
        can_autofix = True

    updated_finding = {**finding_dict, "status": new_status}
    return ReviewedFinding(
        finding=updated_finding,
        status=new_status,
        can_autofix=can_autofix,
        prompt_mode=mode,
        retrieved_cards=cards_dicts,
        verdict=verdict.to_dict(),
        model=response.model,
        provider=response.provider,
        latency_ms=response.latency_ms,
        error=verdict.parse_error if verdict.cwe_id == "ERROR" else None,
    )
