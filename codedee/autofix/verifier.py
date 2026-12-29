"""In-Memory 3-Gate Patch Verifier (FR-FIX-02 / T-31 & Proposal Section 4.7).

Every LLM-generated candidate patch must pass all 3 deterministic gates in
memory before it is ever shown to the developer:
  - Gate 1 (Syntax & Interface): Tree-sitter parses with zero syntax errors,
    and target function name + parameter signature are preserved.
  - Gate 2 (Security Re-Scan): Module 4 re-scans the in-memory workspace with
    the patched file substituted; confirms target vulnerability is eliminated
    and no new vulnerability is introduced.
  - Gate 3 (Maintainability): Re-measures with `scripts/metrics.py` (SonarQube-
    matched CC, Cognitive, Function SLOC, Params); confirms ΔCC <= 0 for
    security fixes and strict metric improvement for maintainability refactors.
"""
from __future__ import annotations

import sys
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

from tree_sitter_language_pack import get_parser

from codedee.security.catalog import RuleCatalog, load_catalog
from codedee.security.graphs import WorkspaceGraph, build_file_graph
from codedee.security.pattern_scanner import Finding, detect_language, scan_source
from codedee.security.taint_tracker import run_taint_analysis

# Reuse the exact SonarQube-matched maintainability engine from scripts/metrics.py
_SCRIPTS_DIR = str(Path(__file__).resolve().parents[2] / "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)
from metrics import measure as measure_maintainability  # noqa: E402


@dataclass(frozen=True)
class GateOutcome:
    gate: str  # "G1_syntax" | "G2_security" | "G3_maintainability"
    passed: bool
    summary: str
    details: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class VerificationReport:
    passed: bool
    gates: tuple[GateOutcome, ...]

    def failed_gates(self) -> list[GateOutcome]:
        return [g for g in self.gates if not g.passed]

    def failure_feedback(self) -> str:
        lines = []
        for g in self.failed_gates():
            lines.append(f"- {g.gate} FAILED: {g.summary}")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "gates": [g.to_dict() for g in self.gates],
        }


@dataclass(frozen=True)
class MaintainabilityViolation:
    """Payload from Module 3 (FR-MNT-06 / T-29) for maintainability refactor mode."""

    file_path: str
    language: str
    func_name: str
    metric: str  # "cyclomatic" | "cognitive" | "sloc" | "params"
    current_value: int
    limit: int
    start_line: int
    end_line: int


def _substitute_workspace(
    wg: WorkspaceGraph,
    rel_file: str,
    patched_text: str,
) -> WorkspaceGraph:
    """Create a shallow in-memory WorkspaceGraph copy with `rel_file` replaced by `patched_text`."""
    new_fg = build_file_graph(rel_file, patched_text)
    new_files = dict(wg.files)
    if new_fg is not None:
        new_files[rel_file] = new_fg

    # Re-resolve call sites using the existing import_edges (in-memory, zero disk I/O)
    new_wg = WorkspaceGraph(
        root=wg.root,
        files=new_files,
        import_edges={k: set(v) for k, v in wg.import_edges.items()},
        call_edges=[],
    )
    for rpath, fg in new_wg.files.items():
        imported = new_wg.import_edges.get(rpath, set())
        for call in fg.calls:
            call.resolved_file = None
            call.resolved_func = None
            if call.callee_name in fg.functions:
                call.resolved_file = rpath
                call.resolved_func = call.callee_name
            else:
                for imp in sorted(imported):
                    imp_fg = new_wg.files.get(imp)
                    if imp_fg and call.callee_name in imp_fg.functions:
                        call.resolved_file = imp
                        call.resolved_func = call.callee_name
                        break
            if call.resolved_file and call.resolved_func:
                new_wg.call_edges.append(
                    {
                        "from_file": rpath,
                        "from_func": call.caller_func,
                        "to_file": call.resolved_file,
                        "to_func": call.resolved_func,
                        "line": call.line,
                        "cross_file": call.resolved_file != rpath,
                    }
                )
    return new_wg


def _scan_in_memory(
    wg: WorkspaceGraph,
    catalog: RuleCatalog,
    max_hops: int = 4,
) -> list[Finding]:
    findings: list[Finding] = []
    for rel_path, fg in sorted(wg.files.items()):
        findings.extend(scan_source(rel_path, fg.source_text, catalog=catalog, language=fg.language))
    findings.extend(run_taint_analysis(wg, catalog=catalog, max_hops=max_hops))
    return findings


def _check_gate1_syntax_and_interface(
    rel_file: str,
    original_text: str,
    patched_text: str,
    target_func: str | None,
) -> GateOutcome:
    """Gate 1: Zero Tree-sitter syntax errors + function signature preservation."""
    detected = detect_language(rel_file)
    if detected is None:
        return GateOutcome("G1_syntax", False, f"Unsupported file extension for '{rel_file}'.")
    _lang, grammar = detected

    tree = get_parser(grammar).parse(patched_text.encode("utf-8", "replace"))
    if tree.root_node.has_error:
        return GateOutcome(
            "G1_syntax",
            False,
            "Patched code contains syntax errors according to Tree-sitter.",
            details={"has_error": True},
        )

    if target_func and target_func != "<module>":
        orig_fg = build_file_graph(rel_file, original_text)
        patch_fg = build_file_graph(rel_file, patched_text)
        orig_fn = orig_fg.functions.get(target_func) if orig_fg else None
        patch_fn = patch_fg.functions.get(target_func) if patch_fg else None
        if orig_fn is not None:
            if patch_fn is None:
                return GateOutcome(
                    "G1_syntax",
                    False,
                    f"Target function '{target_func}' was renamed or removed.",
                    details={"expected_func": target_func},
                )
            if patch_fn.params != orig_fn.params:
                return GateOutcome(
                    "G1_syntax",
                    False,
                    f"Function '{target_func}' signature changed: expected params {list(orig_fn.params)}, got {list(patch_fn.params)}.",
                    details={"expected_params": list(orig_fn.params), "actual_params": list(patch_fn.params)},
                )

    return GateOutcome(
        "G1_syntax",
        True,
        "Zero syntax errors; function interface preserved.",
        details={"target_func": target_func},
    )


def _check_gate2_security(
    wg: WorkspaceGraph,
    rel_file: str,
    patched_text: str,
    catalog: RuleCatalog,
    target_finding: Finding | None,
    max_hops: int = 4,
) -> GateOutcome:
    """Gate 2: Re-scan in-memory workspace; confirm target flaw gone & no new flaws."""
    before_findings = _scan_in_memory(wg, catalog=catalog, max_hops=max_hops)
    patched_wg = _substitute_workspace(wg, rel_file, patched_text)
    after_findings = _scan_in_memory(patched_wg, catalog=catalog, max_hops=max_hops)

    before_counts = Counter((f.file_path, f.catalogue_id) for f in before_findings)
    after_counts = Counter((f.file_path, f.catalogue_id) for f in after_findings)

    # Check whether any NEW vulnerability type or extra instance was introduced
    introduced: list[str] = []
    for key, count in after_counts.items():
        if count > before_counts.get(key, 0):
            introduced.append(f"{key[1]} in {key[0]} (+{count - before_counts.get(key, 0)})")

    if introduced:
        return GateOutcome(
            "G2_security",
            False,
            f"Patch introduced new security finding(s): {', '.join(introduced)}.",
            details={"before": len(before_findings), "after": len(after_findings), "introduced": introduced},
        )

    if target_finding is not None:
        key = (target_finding.file_path, target_finding.catalogue_id)
        if after_counts.get(key, 0) >= before_counts.get(key, 0) and before_counts.get(key, 0) > 0:
            return GateOutcome(
                "G2_security",
                False,
                f"Target vulnerability {target_finding.cwe_id} ({target_finding.catalogue_id}) in {target_finding.file_path} is still detected after patching.",
                details={
                    "target_cwe": target_finding.cwe_id,
                    "before_count": before_counts.get(key, 0),
                    "after_count": after_counts.get(key, 0),
                },
            )

    return GateOutcome(
        "G2_security",
        True,
        f"Security re-scan passed (findings: {len(before_findings)} -> {len(after_findings)}, no new CWEs introduced).",
        details={"before": len(before_findings), "after": len(after_findings)},
    )


def _unit_metrics(file_path: str, text: str, target_func: str | None) -> dict[str, int] | None:
    res = measure_maintainability(file_path, text.encode("utf-8", "replace"))
    if res is None:
        return None
    if target_func and target_func != "<module>":
        unit = next((u for u in res.units if u.name == target_func), None)
        if unit is not None:
            return {
                "cyclomatic": unit.cyclomatic,
                "cognitive": unit.cognitive if unit.cognitive is not None else 0,
                "sloc": unit.sloc,
                "params": unit.params,
            }
    # Module-level fallback (e.g. DEBUG = True at top level)
    return {
        "cyclomatic": sum(u.cyclomatic for u in res.units),
        "cognitive": sum(u.cognitive or 0 for u in res.units),
        "sloc": res.sloc,
        "params": 0,
    }


def _check_gate3_maintainability(
    rel_file: str,
    original_text: str,
    patched_text: str,
    target_func: str | None,
    refactor_violation: MaintainabilityViolation | None = None,
) -> GateOutcome:
    """Gate 3: Verify ΔCC <= 0 (security mode) or target metric improved (refactor mode)."""
    before = _unit_metrics(rel_file, original_text, target_func)
    after = _unit_metrics(rel_file, patched_text, target_func)

    if before is None or after is None:
        return GateOutcome(
            "G3_maintainability",
            False,
            "Unable to compute maintainability metrics on patched code.",
        )

    delta_cc = after["cyclomatic"] - before["cyclomatic"]
    delta_cog = after["cognitive"] - before["cognitive"]

    if refactor_violation is not None:
        metric = refactor_violation.metric
        b_val = before.get(metric, 0)
        a_val = after.get(metric, 0)
        if a_val >= b_val:
            return GateOutcome(
                "G3_maintainability",
                False,
                f"Target maintainability metric '{metric}' did not improve ({b_val} -> {a_val}, limit={refactor_violation.limit}).",
                details={"before": before, "after": after, "metric": metric},
            )
        return GateOutcome(
            "G3_maintainability",
            True,
            f"Maintainability improved: {metric} {b_val} -> {a_val} (ΔCC={delta_cc:+d}, ΔCog={delta_cog:+d}).",
            details={"before": before, "after": after, "delta_cc": delta_cc, "delta_cognitive": delta_cog},
        )

    # Security fix mode (Proposal Section 4.7 Gate 4: ΔCC <= 0)
    if delta_cc > 0:
        return GateOutcome(
            "G3_maintainability",
            False,
            f"Cyclomatic complexity regressed: {before['cyclomatic']} -> {after['cyclomatic']} (ΔCC={delta_cc:+d} > 0).",
            details={"before": before, "after": after, "delta_cc": delta_cc, "delta_cognitive": delta_cog},
        )

    return GateOutcome(
        "G3_maintainability",
        True,
        f"Maintainability preserved: CC {before['cyclomatic']} -> {after['cyclomatic']} (ΔCC={delta_cc:+d}), Cognitive {before['cognitive']} -> {after['cognitive']}.",
        details={"before": before, "after": after, "delta_cc": delta_cc, "delta_cognitive": delta_cog},
    )


def verify_patch(
    wg: WorkspaceGraph,
    rel_file: str,
    patched_file_text: str,
    target_func: str | None = None,
    target_finding: Finding | None = None,
    refactor_violation: MaintainabilityViolation | None = None,
    catalog: RuleCatalog | None = None,
    max_hops: int = 4,
) -> VerificationReport:
    """Run all 3 deterministic verification gates in memory."""
    cat = catalog or load_catalog()
    fg = wg.files.get(rel_file)
    if fg is None:
        return VerificationReport(
            passed=False,
            gates=(GateOutcome("G1_syntax", False, f"File '{rel_file}' not found in workspace."),),
        )

    original_text = fg.source_text
    g1 = _check_gate1_syntax_and_interface(rel_file, original_text, patched_file_text, target_func)
    if not g1.passed:
        # Short-circuit G2/G3 if syntax itself is broken, returning clear status for all 3 gates
        g2 = GateOutcome("G2_security", False, "Skipped because Gate 1 (Syntax) failed.")
        g3 = GateOutcome("G3_maintainability", False, "Skipped because Gate 1 (Syntax) failed.")
        return VerificationReport(passed=False, gates=(g1, g2, g3))

    g2 = _check_gate2_security(wg, rel_file, patched_file_text, cat, target_finding, max_hops=max_hops)
    g3 = _check_gate3_maintainability(rel_file, original_text, patched_file_text, target_func, refactor_violation)

    return VerificationReport(
        passed=g1.passed and g2.passed and g3.passed,
        gates=(g1, g2, g3),
    )
