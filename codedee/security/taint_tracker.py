"""Bounded Inter-Procedural Taint Tracker & Sanitizer Filter (FR-SEC-02 / FR-SEC-03).

Traces untrusted taint sources to sensitive sinks across intra-file and
cross-file call edges up to a configurable `max_hops` (default 4), using the
CFG/DFG/CG built by `graphs.py` (T-13) and rules from `catalog.py` (T-14).

Sanitizer recognition (T-16):
  - Clears taint when a variable passes through a rule's sanitizer call
    (e.g., `int()`, `parseInt()`, `escape_string()`, `sanitize()`).
  - Recognizes parameterized SQL sinks (e.g., `cursor.execute("... %s", (x,))`,
    `db.query("... $1", [x])`) where the query string (arg 0) is static and
    untrusted data is safely bound in params (arg 1+).
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from .catalog import RuleCatalog, VulnerabilityRule, load_catalog
from .graphs import CallSite, DFGEdge, FileGraph, WorkspaceGraph
from .pattern_scanner import Finding

# SQL execution sinks that support parameterized bound arguments as arg[1:]
PARAMETERIZED_SQL_SINKS = {"execute", "executemany", "query", "all", "get", "run"}
SQL_CWE_IDS = {"CWE-89", "CWE-943"}


@dataclass(frozen=True)
class TaintStep:
    file_path: str
    func_name: str
    line: int
    symbol: str
    role: str  # "source" | "propagate" | "call" | "return" | "sink"
    snippet: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _matches_source(ref: str, sources: tuple[str, ...]) -> bool:
    for src in sources:
        if ref == src or ref.startswith(src + ".") or ref.endswith("." + src):
            return True
    return False


def _matches_sink(call: CallSite, sinks: tuple[str, ...]) -> bool:
    for sink in sinks:
        if call.callee_name == sink or call.qualified_callee == sink or call.qualified_callee.endswith("." + sink):
            return True
    return False


def _is_sanitized_expr(snippet: str, sanitizers: tuple[str, ...]) -> bool:
    """Return True if an assignment RHS or argument expression invokes a known sanitizer."""
    for san in sanitizers:
        escaped = re.escape(san)
        if re.search(rf"(?<![\w.]){escaped}\s*\(", snippet):
            return True
    return False


def _is_parameterized_sql_call(
    rule: VulnerabilityRule,
    call: CallSite,
    tainted_vars: dict[str, list[TaintStep]],
    sources: tuple[str, ...],
) -> bool:
    """Return True when a SQL sink uses a static query template + bound params (safe)."""
    if rule.cwe_id not in SQL_CWE_IDS:
        return False
    if call.callee_name not in PARAMETERIZED_SQL_SINKS:
        return False
    if len(call.args_text) < 2:
        return False
    # Check whether arg 0 (the query string) references any tainted variable or source
    arg0_refs = call.arg_refs[0] if call.arg_refs else []
    arg0_tainted = any(
        (r in tainted_vars) or _matches_source(r, sources)
        for r in arg0_refs
    )
    return not arg0_tainted


def _call_arg_taint(
    call: CallSite,
    arg_index: int,
    tainted_vars: dict[str, list[TaintStep]],
    sources: tuple[str, ...],
    sanitizers: tuple[str, ...],
) -> list[TaintStep] | None:
    """Return the taint path feeding `call.args[arg_index]`, or None if clean/sanitized."""
    if arg_index >= len(call.args_text):
        return None
    arg_text = call.args_text[arg_index]
    if _is_sanitized_expr(arg_text, sanitizers):
        return None

    refs = call.arg_refs[arg_index] if arg_index < len(call.arg_refs) else []
    for ref in refs:
        if ref in tainted_vars:
            return tainted_vars[ref]
        if _matches_source(ref, sources):
            return [
                TaintStep(
                    file_path=call.file_path,
                    func_name=call.caller_func,
                    line=call.line,
                    symbol=ref,
                    role="source",
                    snippet=call.snippet,
                )
            ]
    return None


def _propagate_intraprocedural(
    fg: FileGraph,
    func_name: str,
    initial_taint: dict[str, list[TaintStep]],
    sources: tuple[str, ...],
    sanitizers: tuple[str, ...],
) -> tuple[dict[str, list[TaintStep]], dict[str, list[TaintStep]]]:
    """Fixed-point intra-procedural taint propagation over a function's DFG edges.

    Returns `(tainted_vars, sanitized_vars)`.
    """
    edges: list[DFGEdge] = sorted(
        (e for e in fg.dfg_edges if e.func_name == func_name),
        key=lambda e: e.line,
    )
    tainted: dict[str, list[TaintStep]] = {k: list(v) for k, v in initial_taint.items()}
    sanitized: set[str] = set()

    # Group RHS edges by (line, dst_var) so we evaluate each assignment statement atomically
    stmt_groups: dict[tuple[int, str], list[DFGEdge]] = {}
    for edge in edges:
        stmt_groups.setdefault((edge.line, edge.dst_var), []).append(edge)

    changed = True
    passes = 0
    while changed and passes < 6:
        changed = False
        passes += 1
        for (line, dst_var), group in sorted(stmt_groups.items()):
            snippet = group[0].snippet
            # Sanitizer kills taint on this assignment
            if _is_sanitized_expr(snippet, sanitizers):
                if dst_var in tainted:
                    del tainted[dst_var]
                    changed = True
                sanitized.add(dst_var)
                continue

            if dst_var in sanitized:
                continue

            # Check if any RHS reference is a direct source or already tainted
            incoming_path: list[TaintStep] | None = None
            for edge in group:
                if edge.src_var in tainted:
                    incoming_path = tainted[edge.src_var]
                    break
                if _matches_source(edge.src_var, sources):
                    incoming_path = [
                        TaintStep(
                            file_path=fg.file_path,
                            func_name=func_name,
                            line=line,
                            symbol=edge.src_var,
                            role="source",
                            snippet=snippet,
                        )
                    ]
                    break

            if incoming_path is not None and dst_var not in tainted:
                role = "return" if dst_var == "<return>" else "propagate"
                step = TaintStep(
                    file_path=fg.file_path,
                    func_name=func_name,
                    line=line,
                    symbol=dst_var,
                    role=role,
                    snippet=snippet,
                )
                # Avoid duplicating the exact same line/symbol step
                if incoming_path and incoming_path[-1].line == line and incoming_path[-1].symbol == dst_var:
                    tainted[dst_var] = list(incoming_path)
                else:
                    tainted[dst_var] = [*incoming_path, step]
                changed = True

    return tainted, {v: [] for v in sanitized}


def _analyze_function(
    wg: WorkspaceGraph,
    rule: VulnerabilityRule,
    file_path: str,
    func_name: str,
    initial_taint: dict[str, list[TaintStep]],
    hop: int,
    max_hops: int,
    visited: set[tuple[str, str, frozenset[str]]],
    findings: list[Finding],
    seen_findings: set[tuple[str, str, int]],
) -> list[TaintStep] | None:
    """Analyze one function for `rule`, following resolved calls up to `max_hops`.

    Returns the taint path reaching `<return>` if the function returns tainted data.
    """
    fg = wg.files.get(file_path)
    if fg is None or not rule.supports_language(fg.language):
        return None

    visit_key = (file_path, func_name, frozenset(initial_taint.keys()))
    if visit_key in visited:
        return None
    visited.add(visit_key)

    lang_rules = rule.languages[fg.language]
    sources = lang_rules.sources
    sinks = lang_rules.sinks
    sanitizers = lang_rules.sanitizers

    tainted, _ = _propagate_intraprocedural(fg, func_name, initial_taint, sources, sanitizers)

    func_calls = sorted(
        (c for c in fg.calls if c.caller_func == func_name),
        key=lambda c: c.line,
    )

    # First pass: resolve helper calls that return tainted values back into this function
    if hop < max_hops:
        for call in func_calls:
            if not call.resolved_file or not call.resolved_func:
                continue
            callee_fg = wg.files.get(call.resolved_file)
            if callee_fg is None or call.resolved_func not in callee_fg.functions:
                continue
            callee_info = callee_fg.functions[call.resolved_func]

            callee_taint: dict[str, list[TaintStep]] = {}
            for idx, param_name in enumerate(callee_info.params):
                arg_path = _call_arg_taint(call, idx, tainted, sources, sanitizers)
                if arg_path is not None:
                    call_step = TaintStep(
                        file_path=file_path,
                        func_name=func_name,
                        line=call.line,
                        symbol=f"{call.qualified_callee}({param_name})",
                        role="call",
                        snippet=call.snippet,
                    )
                    callee_taint[param_name] = [*arg_path, call_step]

            if callee_taint:
                ret_path = _analyze_function(
                    wg,
                    rule,
                    call.resolved_file,
                    call.resolved_func,
                    callee_taint,
                    hop + 1,
                    max_hops,
                    visited,
                    findings,
                    seen_findings,
                )
                # If helper returned tainted data and was assigned to a variable here, propagate!
                if ret_path is not None and call.assigned_to and call.assigned_to not in tainted:
                    tainted[call.assigned_to] = [
                        *ret_path,
                        TaintStep(
                            file_path=file_path,
                            func_name=func_name,
                            line=call.line,
                            symbol=call.assigned_to,
                            role="propagate",
                            snippet=call.snippet,
                        ),
                    ]
                    tainted, _ = _propagate_intraprocedural(fg, func_name, tainted, sources, sanitizers)

    # Second pass: check sensitive sinks in this function
    for call in func_calls:
        if not _matches_sink(call, sinks):
            continue
        # T-16: suppress parameterized SQL queries (static query + bound params)
        if _is_parameterized_sql_call(rule, call, tainted, sources):
            continue

        # For SQL sinks, check arg 0 (the query string); for general sinks, check all args
        arg_indices = [0] if (rule.cwe_id in SQL_CWE_IDS and call.args_text) else list(range(len(call.args_text)))
        matched_path: list[TaintStep] | None = None
        for idx in arg_indices:
            path = _call_arg_taint(call, idx, tainted, sources, sanitizers)
            if path is not None:
                matched_path = path
                break

        if matched_path is None:
            continue

        dedup_key = (rule.catalogue_id, file_path, call.line)
        if dedup_key in seen_findings:
            continue
        seen_findings.add(dedup_key)

        sink_step = TaintStep(
            file_path=file_path,
            func_name=func_name,
            line=call.line,
            symbol=call.qualified_callee,
            role="sink",
            snippet=call.snippet,
        )
        full_path = [*matched_path, sink_step]

        src_step = full_path[0]
        findings.append(
            Finding(
                catalogue_id=rule.catalogue_id,
                cwe_id=rule.cwe_id,
                name=rule.name,
                category=rule.category,
                owasp_web=rule.owasp_web,
                owasp_llm=rule.owasp_llm,
                cvss_v31_score=rule.cvss_v31_score,
                cvss_v31_vector=rule.cvss_v31_vector,
                severity=rule.severity,
                rule_id=f"taint-{rule.catalogue_id.lower()}",
                file_path=file_path,
                language=fg.language,
                start_line=call.line,
                end_line=call.line,
                start_col=0,
                end_col=len(call.snippet),
                message=(
                    f"{rule.name} ({rule.cwe_id}): untrusted data from '{src_step.symbol}' "
                    f"({src_step.file_path}:{src_step.line}) flows into sensitive sink "
                    f"'{call.qualified_callee}' without sanitization."
                ),
                snippet=call.snippet,
                status="symbolic_unverified",
                taint_path=[step.to_dict() for step in full_path],
            )
        )

    return tainted.get("<return>")


def run_taint_analysis(
    wg: WorkspaceGraph,
    catalog: RuleCatalog | None = None,
    max_hops: int = 4,
) -> list[Finding]:
    """Run bounded inter-procedural taint tracking across a WorkspaceGraph."""
    if catalog is None:
        catalog = load_catalog()

    findings: list[Finding] = []
    seen_findings: set[tuple[str, str, int]] = set()

    for rel_path, fg in sorted(wg.files.items()):
        active_rules = catalog.active_taint_rules(fg.language)
        if not active_rules:
            continue
        entry_funcs = ["<module>", *fg.functions.keys()]
        for rule in active_rules:
            for func_name in entry_funcs:
                _analyze_function(
                    wg=wg,
                    rule=rule,
                    file_path=rel_path,
                    func_name=func_name,
                    initial_taint={},
                    hop=0,
                    max_hops=max_hops,
                    visited=set(),
                    findings=findings,
                    seen_findings=seen_findings,
                )

    findings.sort(key=lambda f: (f.file_path, f.start_line, f.catalogue_id))
    return findings
