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
from typing import Callable

from codedee.llm.adapter import LLMCancelledError, LLMOfflineError, LocalLLMAdapter
from codedee.llm.kb import KnowledgeCard, SecurityKnowledgeBase
from codedee.security.catalog import RuleCatalog, load_catalog
from codedee.security.graphs import FileGraph, WorkspaceGraph
from codedee.security.pattern_scanner import Finding
from codedee.security.slicer import extract_import_lines, insert_missing_imports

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


SECURITY_STRATEGIES: tuple[tuple[str, str], ...] = (
    (
        "Minimal Drop-In",
        "Apply the smallest surgical fix using the canonical safe API (e.g., parameterized query placeholders `?`/`$1`, `os.getenv`, SHA-256). Keep structure nearly identical to the original.",
    ),
    (
        "Idiomatic Hardened",
        "Fix the vulnerability using clean idiomatic resource management and explicit named/bound parameters (e.g., `with` context manager, explicit constants, or named placeholders) without adding extra branches.",
    ),
    (
        "Clean Restructured",
        "Fix the vulnerability with a clear, self-documenting separation between query/config definition and execution while strictly preserving the function signature and keeping Cyclomatic Complexity <= original.",
    ),
)

REFACTOR_STRATEGIES: tuple[tuple[str, str], ...] = (
    (
        "Guard Clauses",
        "Flatten nested conditionals using early returns / guard clauses to reduce complexity.",
    ),
    (
        "Lookup / Dispatch Table",
        "Replace repetitive conditional branches with a clean dictionary / lookup mapping.",
    ),
    (
        "Decomposed Logic",
        "Simplify expressions and extract clean intermediate variables to reduce cognitive load.",
    ),
)


def generate_verified_patch_options(
    wg: WorkspaceGraph,
    adapter: LocalLLMAdapter,
    finding: Finding | None = None,
    violation: MaintainabilityViolation | None = None,
    kb: SecurityKnowledgeBase | None = None,
    catalog: RuleCatalog | None = None,
    num_variants: int = 3,
    retries_per_variant: int = 2,
    max_hops: int = 4,
    cancel_event: threading.Event | None = None,
    on_progress: Callable[[str], None] | None = None,
) -> dict[str, object]:
    """Generate up to `num_variants` (default 3) distinct 3-Gate verified patch options."""
    cat = catalog or load_catalog()
    mode = "refactor" if violation is not None else "security"

    if mode == "security" and finding is not None:
        rel_file = finding.file_path
        fg = wg.files.get(rel_file)
        if fg is None:
            return {"verified": False, "mode": mode, "options": [], "message": f"File '{rel_file}' not found."}
        start_line, end_line, target_func = _locate_target_span(fg, finding.start_line)
        strategies = SECURITY_STRATEGIES[:num_variants]
        matched_card: KnowledgeCard | None = None
        if kb is not None:
            retrieved = kb.retrieve(
                finding.code_slice or _extract_lines(fg.source_text, start_line, end_line),
                language=finding.language,
                top_k=1,
                hint_cwe=finding.cwe_id,
            )
            if retrieved:
                matched_card = retrieved[0].card
    elif mode == "refactor" and violation is not None:
        rel_file = violation.file_path
        fg = wg.files.get(rel_file)
        if fg is None:
            return {"verified": False, "mode": mode, "options": [], "message": f"File '{rel_file}' not found."}
        start_line, end_line, target_func = violation.start_line, violation.end_line, violation.func_name
        strategies = REFACTOR_STRATEGIES[:num_variants]
        matched_card = None
    else:
        return {"verified": False, "mode": mode, "options": [], "message": "No finding or violation provided."}

    original_block = _extract_lines(fg.source_text, start_line, end_line)
    existing_imports = extract_import_lines(fg.source_text, fg.language)
    verified_options: list[dict[str, object]] = []
    seen_normalized: set[str] = set()
    existing_blocks: list[str] = []
    failed_notes: list[str] = []
    total_attempts = 0

    for idx, (label, hint) in enumerate(strategies, 1):
        if cancel_event is not None and cancel_event.is_set():
            break
        feedback: str | None = None
        for attempt in range(1, retries_per_variant + 1):
            if cancel_event is not None and cancel_event.is_set():
                break
            total_attempts += 1
            if on_progress:
                on_progress(f"Synthesizing Option {idx}/{len(strategies)} ({label}) · try {attempt}/{retries_per_variant}...")
            try:
                if mode == "security" and finding is not None:
                    cand_block, req_imps, summary, latency_ms = synthesize_security_patch(
                        adapter=adapter,
                        target_block=original_block,
                        finding=finding,
                        card=matched_card,
                        previous_feedback=feedback,
                        cancel_event=cancel_event,
                        strategy_hint=hint,
                        existing_variants=existing_blocks or None,
                        existing_imports=existing_imports,
                        return_imports=True,
                    )
                else:
                    cand_block, req_imps, summary, latency_ms = synthesize_refactor_patch(
                        adapter=adapter,
                        target_block=original_block,
                        violation=violation,  # type: ignore[arg-type]
                        previous_feedback=feedback,
                        cancel_event=cancel_event,
                        strategy_hint=hint,
                        existing_variants=existing_blocks or None,
                        existing_imports=existing_imports,
                        return_imports=True,
                    )
            except (LLMOfflineError, LLMCancelledError) as exc:
                return {
                    "verified": bool(verified_options),
                    "mode": mode,
                    "file_path": rel_file,
                    "target_func": target_func,
                    "start_line": start_line,
                    "end_line": end_line,
                    "original_code": original_block,
                    "options": verified_options,
                    "attempts_used": total_attempts,
                    "message": str(exc),
                }

            if not cand_block:
                feedback = "Response did not contain a valid JSON object with 'patched_code'."
                continue

            norm = "\n".join(line.rstrip() for line in cand_block.strip().splitlines())
            if norm in seen_normalized:
                feedback = "Patch was identical to a previously generated option. Use a clearly distinct implementation."
                continue

            if on_progress:
                on_progress(f"Verifying Option {idx}/{len(strategies)} ({label}) through G1 Syntax · G2 Security · G3 Quality...")

            patched_full = _splice_lines(fg.source_text, start_line, end_line, cand_block)
            patched_full, added_imports = insert_missing_imports(patched_full, fg.language, req_imps)
            report = verify_patch(
                wg=wg,
                rel_file=rel_file,
                patched_file_text=patched_full,
                target_func=target_func,
                target_finding=finding if mode == "security" else None,
                refactor_violation=violation if mode == "refactor" else None,
                catalog=cat,
                max_hops=max_hops,
            )
            gates_dicts = [g.to_dict() for g in report.gates]

            if report.passed:
                seen_normalized.add(norm)
                existing_blocks.append(cand_block)
                verified_options.append(
                    {
                        "option_id": f"opt-{len(verified_options) + 1}",
                        "label": label,
                        "summary": summary,
                        "patched_code": cand_block,
                        "patched_full": patched_full,
                        "added_imports": added_imports,
                        "unified_diff": _make_unified_diff(rel_file, fg.source_text, patched_full),
                        "latency_ms": latency_ms,
                        "attempts": attempt,
                        "gates": gates_dicts,
                    }
                )
                break

            feedback = report.failure_feedback()
            if attempt == retries_per_variant:
                failed_notes.append(f"{label}: {feedback}")

    best = verified_options[0] if verified_options else None
    return {
        "verified": bool(verified_options),
        "mode": mode,
        "file_path": rel_file,
        "target_func": target_func,
        "start_line": start_line,
        "end_line": end_line,
        "original_code": original_block,
        "patched_code": best["patched_code"] if best else None,
        "unified_diff": best["unified_diff"] if best else "",
        "gates": best["gates"] if best else [],
        "options": verified_options,
        "attempts_used": total_attempts,
        "max_attempts": len(strategies) * retries_per_variant,
        "message": (
            f"Generated {len(verified_options)} verified patch option(s) (all passed G1/G2/G3)."
            if verified_options
            else f"No candidate passed all 3 gates. {'; '.join(failed_notes) or 'Check local LLM output.'}"
        ),
    }
