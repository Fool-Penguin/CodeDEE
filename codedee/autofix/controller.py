"""Closed-Loop Auto-Fix Controller & Diff Packaging (FR-FIX-03 / FR-FIX-04 / FR-FIX-05).

Orchestrates up to `max_attempts = 3` (k <= 3) iterations:
  1. Extract exact target code block (enclosing function or module line range).
  2. Synthesize candidate patch via local LLM (security or refactor mode).
  3. Splice candidate into the full file in memory and run the 3-Gate Verifier
     (G1 Syntax & Interface, G2 Security Re-Scan, G3 Maintainability).
  4. If all 3 gates pass -> package original code, patched code, line span,
     unified diff, and Gate 1-3 summary for Module 1's Side-by-Side Diff View.
  5. If any gate fails -> feed exact failure details back to the LLM and retry
     up to `k = 3`. If all 3 fail -> discard unverified patch safely (T-33).
"""
from __future__ import annotations

import difflib
import threading
from dataclasses import asdict, dataclass, field

from codedee.llm.adapter import LLMCancelledError, LLMOfflineError, LocalLLMAdapter
from codedee.llm.kb import KnowledgeCard, SecurityKnowledgeBase
from codedee.security.catalog import RuleCatalog, load_catalog
from codedee.security.graphs import FileGraph, WorkspaceGraph
from codedee.security.pattern_scanner import Finding

from .synthesizer import synthesize_refactor_patch, synthesize_security_patch
from .verifier import MaintainabilityViolation, verify_patch


@dataclass(frozen=True)
class AttemptRecord:
    attempt: int
    passed: bool
    summary: str
    latency_ms: float
    gates: list[dict[str, object]]
    feedback: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class PatchResult:
    """LSP / VS Code Diff View payload (FR-FIX-05 / T-34)."""

    verified: bool
    mode: str  # "security" | "refactor"
    file_path: str
    target_func: str | None
    start_line: int
    end_line: int
    original_code: str
    patched_code: str | None  # None when all attempts fail (FR-FIX-04 safe fallback)
    unified_diff: str
    attempts_used: int
    max_attempts: int
    gates: list[dict[str, object]] = field(default_factory=list)
    attempt_history: list[dict[str, object]] = field(default_factory=list)
    message: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _locate_target_span(fg: FileGraph, target_line: int) -> tuple[int, int, str | None]:
    """Return `(start_line, end_line, func_name)` of enclosing function, or the single line."""
    best = None
    for fn in fg.functions.values():
        if fn.start_line <= target_line <= fn.end_line:
            if best is None or (fn.end_line - fn.start_line) < (best.end_line - best.start_line):
                best = fn
    if best is not None:
        return best.start_line, best.end_line, best.name
    return target_line, target_line, None


def _extract_lines(text: str, start_line: int, end_line: int) -> str:
    lines = text.splitlines()
    return "\n".join(lines[start_line - 1 : end_line])


def _splice_lines(full_text: str, start_line: int, end_line: int, replacement: str) -> str:
    lines = full_text.splitlines()
    rep_lines = replacement.splitlines()
    merged = lines[: start_line - 1] + rep_lines + lines[end_line:]
    trailing = "\n" if full_text.endswith("\n") else ""
    return "\n".join(merged) + trailing


def _make_unified_diff(file_path: str, original_full: str, patched_full: str) -> str:
    diff_lines = difflib.unified_diff(
        original_full.splitlines(keepends=True),
        patched_full.splitlines(keepends=True),
        fromfile=f"a/{file_path}",
        tofile=f"b/{file_path}",
    )
    return "".join(diff_lines)


def generate_verified_security_patch(
    wg: WorkspaceGraph,
    finding: Finding,
    adapter: LocalLLMAdapter,
    kb: SecurityKnowledgeBase | None = None,
    catalog: RuleCatalog | None = None,
    max_attempts: int = 3,
    max_hops: int = 4,
    cancel_event: threading.Event | None = None,
) -> PatchResult:
    """Run closed-loop synthesis + 3-Gate verification (k <= 3) for a security finding."""
    cat = catalog or load_catalog()
    fg = wg.files.get(finding.file_path)
    if fg is None:
        return PatchResult(
            verified=False,
            mode="security",
            file_path=finding.file_path,
            target_func=None,
            start_line=finding.start_line,
            end_line=finding.end_line,
            original_code="",
            patched_code=None,
            unified_diff="",
            attempts_used=0,
            max_attempts=max_attempts,
            message=f"File '{finding.file_path}' not found in workspace.",
        )

    start_line, end_line, target_func = _locate_target_span(fg, finding.start_line)
    original_block = _extract_lines(fg.source_text, start_line, end_line)

    # Retrieve best matching D2 card for sanitizer guidance
    matched_card: KnowledgeCard | None = None
    if kb is not None:
        retrieved = kb.retrieve(
            finding.code_slice or original_block,
            language=finding.language,
            top_k=1,
            hint_cwe=finding.cwe_id,
        )
        if retrieved:
            matched_card = retrieved[0].card

    history: list[AttemptRecord] = []
    feedback: str | None = None

    for attempt in range(1, max_attempts + 1):
        try:
            cand_block, summary, latency_ms = synthesize_security_patch(
                adapter=adapter,
                target_block=original_block,
                finding=finding,
                card=matched_card,
                previous_feedback=feedback,
                cancel_event=cancel_event,
            )
        except (LLMOfflineError, LLMCancelledError) as exc:
            return PatchResult(
                verified=False,
                mode="security",
                file_path=finding.file_path,
                target_func=target_func,
                start_line=start_line,
                end_line=end_line,
                original_code=original_block,
                patched_code=None,
                unified_diff="",
                attempts_used=attempt - 1,
                max_attempts=max_attempts,
                attempt_history=[h.to_dict() for h in history],
                message=str(exc),
            )

        if not cand_block:
            feedback = "Previous response did not contain a valid JSON object with 'patched_code'."
            history.append(AttemptRecord(attempt, False, summary, latency_ms, [], feedback))
            continue

        patched_full = _splice_lines(fg.source_text, start_line, end_line, cand_block)
        report = verify_patch(
            wg=wg,
            rel_file=finding.file_path,
            patched_file_text=patched_full,
            target_func=target_func,
            target_finding=finding,
            catalog=cat,
            max_hops=max_hops,
        )
        gates_dicts = [g.to_dict() for g in report.gates]

        if report.passed:
            history.append(AttemptRecord(attempt, True, summary, latency_ms, gates_dicts))
            return PatchResult(
                verified=True,
                mode="security",
                file_path=finding.file_path,
                target_func=target_func,
                start_line=start_line,
                end_line=end_line,
                original_code=original_block,
                patched_code=cand_block,
                unified_diff=_make_unified_diff(finding.file_path, fg.source_text, patched_full),
                attempts_used=attempt,
                max_attempts=max_attempts,
                gates=gates_dicts,
                attempt_history=[h.to_dict() for h in history],
                message=f"Verified patch passed all 3 gates on attempt {attempt}/{max_attempts}: {summary}",
            )

        feedback = report.failure_feedback()
        history.append(AttemptRecord(attempt, False, summary, latency_ms, gates_dicts, feedback))

    # T-33 Safe Fallback: discard unverified patch, keep original warning
    last_gates = history[-1].gates if history else []
    failed_names = [g["gate"] for g in last_gates if not g.get("passed")]
    return PatchResult(
        verified=False,
        mode="security",
        file_path=finding.file_path,
        target_func=target_func,
        start_line=start_line,
        end_line=end_line,
        original_code=original_block,
        patched_code=None,
        unified_diff="",
        attempts_used=max_attempts,
        max_attempts=max_attempts,
        gates=last_gates,
        attempt_history=[h.to_dict() for h in history],
        message=(
            f"Auto-fix safely discarded after {max_attempts} failed attempts "
            f"(failed gates: {', '.join(failed_names) or 'extraction'}). Original warning preserved."
        ),
    )


def generate_verified_refactor_patch(
    wg: WorkspaceGraph,
    violation: MaintainabilityViolation,
    adapter: LocalLLMAdapter,
    catalog: RuleCatalog | None = None,
    max_attempts: int = 3,
    max_hops: int = 4,
    cancel_event: threading.Event | None = None,
) -> PatchResult:
    """Run closed-loop synthesis + 3-Gate verification (k <= 3) for a maintainability refactor."""
    cat = catalog or load_catalog()
    fg = wg.files.get(violation.file_path)
    if fg is None:
        return PatchResult(
            verified=False,
            mode="refactor",
            file_path=violation.file_path,
            target_func=violation.func_name,
            start_line=violation.start_line,
            end_line=violation.end_line,
            original_code="",
            patched_code=None,
            unified_diff="",
            attempts_used=0,
            max_attempts=max_attempts,
            message=f"File '{violation.file_path}' not found in workspace.",
        )

    original_block = _extract_lines(fg.source_text, violation.start_line, violation.end_line)
    history: list[AttemptRecord] = []
    feedback: str | None = None

    for attempt in range(1, max_attempts + 1):
        try:
            cand_block, summary, latency_ms = synthesize_refactor_patch(
                adapter=adapter,
                target_block=original_block,
                violation=violation,
                previous_feedback=feedback,
                cancel_event=cancel_event,
            )
        except (LLMOfflineError, LLMCancelledError) as exc:
            return PatchResult(
                verified=False,
                mode="refactor",
                file_path=violation.file_path,
                target_func=violation.func_name,
                start_line=violation.start_line,
                end_line=violation.end_line,
                original_code=original_block,
                patched_code=None,
                unified_diff="",
                attempts_used=attempt - 1,
                max_attempts=max_attempts,
                attempt_history=[h.to_dict() for h in history],
                message=str(exc),
            )

        if not cand_block:
            feedback = "Previous response did not contain a valid JSON object with 'patched_code'."
            history.append(AttemptRecord(attempt, False, summary, latency_ms, [], feedback))
            continue

        patched_full = _splice_lines(fg.source_text, violation.start_line, violation.end_line, cand_block)
        report = verify_patch(
            wg=wg,
            rel_file=violation.file_path,
            patched_file_text=patched_full,
            target_func=violation.func_name,
            refactor_violation=violation,
            catalog=cat,
            max_hops=max_hops,
        )
        gates_dicts = [g.to_dict() for g in report.gates]

        if report.passed:
            history.append(AttemptRecord(attempt, True, summary, latency_ms, gates_dicts))
            return PatchResult(
                verified=True,
                mode="refactor",
                file_path=violation.file_path,
                target_func=violation.func_name,
                start_line=violation.start_line,
                end_line=violation.end_line,
                original_code=original_block,
                patched_code=cand_block,
                unified_diff=_make_unified_diff(violation.file_path, fg.source_text, patched_full),
                attempts_used=attempt,
                max_attempts=max_attempts,
                gates=gates_dicts,
                attempt_history=[h.to_dict() for h in history],
                message=f"Verified refactor passed all 3 gates on attempt {attempt}/{max_attempts}: {summary}",
            )

        feedback = report.failure_feedback()
        history.append(AttemptRecord(attempt, False, summary, latency_ms, gates_dicts, feedback))

    last_gates = history[-1].gates if history else []
    return PatchResult(
        verified=False,
        mode="refactor",
        file_path=violation.file_path,
        target_func=violation.func_name,
        start_line=violation.start_line,
        end_line=violation.end_line,
        original_code=original_block,
        patched_code=None,
        unified_diff="",
        attempts_used=max_attempts,
        max_attempts=max_attempts,
        gates=last_gates,
        attempt_history=[h.to_dict() for h in history],
        message=f"Refactor safely discarded after {max_attempts} failed attempts.",
    )
