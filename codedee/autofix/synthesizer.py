"""Dual-Mode Patch Synthesizer (FR-FIX-01 / T-30).

Generates candidate patches via the local LLM adapter (Ollama / LM Studio) in
two modes:
  - security: fixes a confirmed vulnerability using the matched D2 RAG card's
    sanitizer pattern and safe reference example.
  - refactor: simplifies a function exceeding a Module 3 maintainability limit
    (Cyclomatic, Cognitive, SLOC, or Params) while preserving its interface.
"""
from __future__ import annotations

import json
import re
import threading
from typing import Any

from codedee.llm.adapter import LocalLLMAdapter
from codedee.llm.kb import KnowledgeCard
from codedee.security.pattern_scanner import Finding

from .verifier import MaintainabilityViolation

_THINK_RE = re.compile(r"<think>.*?</think>", re.S | re.I)
_FENCE_RE = re.compile(r"```(?:[a-zA-Z0-9_+-]+)?\s*\n(.*?)\n```", re.S)

SECURITY_PATCH_SYSTEM = """You are CodeDEE Auto-Fix Synthesizer, an expert secure coding assistant.
Your task is to repair a specific security vulnerability in the provided code block.

### Strict Rules:
1. Return ONLY a single valid JSON object with keys:
   - "patched_code" (string): complete, syntactically valid drop-in replacement for the EXACT Target Code Block (preserving indentation, function name, and parameter list).
   - "required_imports" (array of strings, optional): ONLY new import statements that are NOT already in "Existing Imports in File" (e.g. ["import os"] or ["import shlex"]). Return [] if no new import is needed.
   - "summary" (string): short 1-sentence description of the fix.
2. Check "Existing Imports in File" before using any module or helper. If your patch uses a module not listed there, you MUST list its exact import line in "required_imports".
3. Eliminate the vulnerability using the recommended sanitizer / safe API (e.g., parameterized queries, os.getenv, SHA-256) WITHOUT adding unnecessary branches or increasing Cyclomatic Complexity.
4. Do NOT include markdown fences or explanations outside the JSON object."""

REFACTOR_PATCH_SYSTEM = """You are CodeDEE Refactoring Synthesizer, an expert software maintainability engineer.
Your task is to simplify the provided function so the violated maintainability metric improves below its threshold.

### Strict Rules:
1. Return ONLY a single valid JSON object with keys:
   - "patched_code" (string): complete, syntactically valid drop-in replacement for the EXACT Target Code Block (preserving indentation, function name, parameter list, and observable behavior).
   - "required_imports" (array of strings, optional): ONLY new import statements that are NOT already in "Existing Imports in File". Return [] if none needed.
   - "summary" (string): short 1-sentence description of the refactor.
2. Check "Existing Imports in File" before using any module or helper.
3. Reduce the target complexity/size metric without introducing any security vulnerability.
4. Do NOT include markdown fences or explanations outside the JSON object."""


def build_security_patch_prompt(
    target_block: str,
    finding: Finding,
    card: KnowledgeCard | dict[str, object] | None = None,
    previous_feedback: str | None = None,
    strategy_hint: str | None = None,
    existing_variants: list[str] | None = None,
    existing_imports: list[str] | None = None,
) -> tuple[str, str]:
    """Build `(system_prompt, user_prompt)` for security patch synthesis."""
    card_dict = card.to_dict() if isinstance(card, KnowledgeCard) else (card or {})
    sections = [
        f"### Vulnerability to Fix:\n"
        f"- CWE       : {finding.cwe_id} ({finding.catalogue_id} — {finding.name})\n"
        f"- Location  : {finding.file_path}:{finding.start_line}\n"
        f"- Language  : {finding.language}\n"
        f"- Issue     : {finding.message}"
    ]

    if existing_imports is not None:
        imp_body = "\n".join(existing_imports) if existing_imports else "(none)"
        sections.append(f"### Existing Imports in File ({finding.file_path}):\n```{finding.language}\n{imp_body}\n```")

    if strategy_hint:
        sections.append(f"### Required Patch Strategy:\n{strategy_hint}")

    if card_dict:
        san = card_dict.get("sanitizer_pattern") or ""
        fix_ex = card_dict.get("fixed_example") or ""
        sections.append(
            f"### Recommended Remediation Pattern (from Knowledge Base D2):\n"
            f"- Sanitizer Pattern: {san}\n"
            + (f"- Safe Reference Example:\n```{finding.language}\n{fix_ex}\n```" if fix_ex else "")
        )

    sections.append(
        f"### Target Code Block to Replace ({finding.language}):\n"
        f"```{finding.language}\n{target_block}\n```"
    )

    if existing_variants:
        joined = "\n\n---\n\n".join(existing_variants)
        sections.append(
            f"### Produce a DISTINCT Alternative (do NOT repeat these already-generated patches):\n{joined}"
        )

    if previous_feedback:
        sections.append(
            f"### Previous Attempt Failed Verification — Fix These Exact Issues:\n{previous_feedback}"
        )

    return SECURITY_PATCH_SYSTEM, "\n\n".join(sections)


def build_refactor_patch_prompt(
    target_block: str,
    violation: MaintainabilityViolation,
    previous_feedback: str | None = None,
    strategy_hint: str | None = None,
    existing_variants: list[str] | None = None,
    existing_imports: list[str] | None = None,
) -> tuple[str, str]:
    """Build `(system_prompt, user_prompt)` for maintainability refactoring."""
    sections = [
        f"### Maintainability Violation to Fix:\n"
        f"- File     : {violation.file_path} (lines {violation.start_line}-{violation.end_line})\n"
        f"- Function : {violation.func_name}\n"
        f"- Metric   : {violation.metric} = {violation.current_value} (limit: <= {violation.limit})\n"
        f"- Language : {violation.language}",
    ]
    if existing_imports is not None:
        imp_body = "\n".join(existing_imports) if existing_imports else "(none)"
        sections.append(f"### Existing Imports in File ({violation.file_path}):\n```{violation.language}\n{imp_body}\n```")
    if strategy_hint:
        sections.append(f"### Required Refactoring Strategy:\n{strategy_hint}")
    sections.append(
        f"### Target Function Block to Refactor ({violation.language}):\n"
        f"```{violation.language}\n{target_block}\n```"
    )
    if existing_variants:
        joined = "\n\n---\n\n".join(existing_variants)
        sections.append(
            f"### Produce a DISTINCT Alternative (do NOT repeat these already-generated refactors):\n{joined}"
        )
    if previous_feedback:
        sections.append(
            f"### Previous Attempt Failed Verification — Fix These Exact Issues:\n{previous_feedback}"
        )
    return REFACTOR_PATCH_SYSTEM, "\n\n".join(sections)


def extract_patch_payload(raw_text: str) -> tuple[str | None, list[str], str]:
    """Resiliently extract `(patched_code, required_imports, summary)` from an LLM patch response."""
    cleaned = _THINK_RE.sub("", raw_text or "").strip()

    # 1. Try JSON object with `patched_code`
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start != -1 and end > start:
        try:
            obj: Any = json.loads(cleaned[start : end + 1])
            if isinstance(obj, dict) and isinstance(obj.get("patched_code"), str):
                code = obj["patched_code"]
                fence = _FENCE_RE.search(code)
                if fence:
                    code = fence.group(1)
                raw_imps = obj.get("required_imports") or []
                req_imps = [str(x).strip() for x in raw_imps if isinstance(x, str) and x.strip()] if isinstance(raw_imps, list) else []
                summary = str(obj.get("summary") or "Generated candidate patch.")
                return code.rstrip("\n"), req_imps, summary
        except json.JSONDecodeError:
            pass

    # 2. Fallback: markdown code fence
    fence = _FENCE_RE.search(cleaned)
    if fence:
        return fence.group(1).rstrip("\n"), [], "Extracted candidate patch from code block."

    return None, [], "Could not extract patched_code from LLM response."


def extract_patched_code(raw_text: str) -> tuple[str | None, str]:
    """Resiliently extract `(patched_code, summary)` from an LLM patch response."""
    code, _req_imps, summary = extract_patch_payload(raw_text)
    return code, summary


def synthesize_security_patch(
    adapter: LocalLLMAdapter,
    target_block: str,
    finding: Finding,
    card: KnowledgeCard | dict[str, object] | None = None,
    previous_feedback: str | None = None,
    cancel_event: threading.Event | None = None,
    strategy_hint: str | None = None,
    existing_variants: list[str] | None = None,
    existing_imports: list[str] | None = None,
    return_imports: bool = False,
) -> tuple[Any, ...]:
    """Call local LLM to synthesize one security patch candidate."""
    sys_p, user_p = build_security_patch_prompt(
        target_block, finding, card, previous_feedback, strategy_hint, existing_variants, existing_imports
    )
    resp = adapter.chat(sys_p, user_p, cancel_event=cancel_event)
    code, req_imps, summary = extract_patch_payload(resp.content)
    if return_imports:
        return code, req_imps, summary, resp.latency_ms
    return code, summary, resp.latency_ms


def synthesize_refactor_patch(
    adapter: LocalLLMAdapter,
    target_block: str,
    violation: MaintainabilityViolation,
    previous_feedback: str | None = None,
    cancel_event: threading.Event | None = None,
    strategy_hint: str | None = None,
    existing_variants: list[str] | None = None,
    existing_imports: list[str] | None = None,
    return_imports: bool = False,
) -> tuple[Any, ...]:
    """Call local LLM to synthesize one maintainability refactor candidate."""
    sys_p, user_p = build_refactor_patch_prompt(
        target_block, violation, previous_feedback, strategy_hint, existing_variants, existing_imports
    )
    resp = adapter.chat(sys_p, user_p, cancel_event=cancel_event)
    code, req_imps, summary = extract_patch_payload(resp.content)
    if return_imports:
        return code, req_imps, summary, resp.latency_ms
    return code, summary, resp.latency_ms
