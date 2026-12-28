"""Tree-sitter CST Pattern Scanner for non-flow/config CWEs (FR-SEC-04 / T-17).

Features:
  - Data-driven: executes active PatternRules loaded from Rule Catalog D1.
  - Error-tolerant (NFR-REL-01): never crashes or bails out on syntax errors in
    half-typed code; scans all valid CST subtrees around ERROR nodes.
  - Zero LLM / GPU cost: emits `symbolic_unverified` candidate findings ready
    for LSP / VS Code presentation (FR-SEC-06 / T-19) or Module 5 LLM review.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Callable

from tree_sitter import Node, Query, QueryCursor
from tree_sitter_language_pack import get_language, get_parser

from .catalog import PatternRule, RuleCatalog, VulnerabilityRule, load_catalog

EXT_TO_LANGUAGE = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "typescript",
}

EXT_TO_GRAMMAR = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
}

ENCLOSING_TYPES = {
    "function_definition",
    "decorated_definition",
    "function_declaration",
    "function_expression",
    "arrow_function",
    "method_definition",
    "assignment",
    "variable_declaration",
    "lexical_declaration",
}

# Heuristic for catastrophic backtracking: a group containing a quantifier
# followed immediately by another quantifier, e.g. `(a+)+`, `([a-z]+)*`, `(.*a){2,}`
_NESTED_QUANTIFIER_RE = re.compile(
    r"\((?:[^()\\]|\\.)*(?:[+*]|\{\d+,\d*\})(?:[^()\\]|\\.)*\)(?:[+*]|\{\d+,\d*\})"
)


@dataclass(frozen=True)
class Finding:
    """Candidate security finding emitted by Module 4 (matches FR-SEC-06 / T-19)."""

    catalogue_id: str
    cwe_id: str
    name: str
    category: str
    owasp_web: str | None
    owasp_llm: str | None
    cvss_v31_score: float
    cvss_v31_vector: str
    severity: str
    rule_id: str
    file_path: str
    language: str
    start_line: int
    end_line: int
    start_col: int
    end_col: int
    message: str
    snippet: str
    status: str = "symbolic_unverified"
    taint_path: list[dict[str, object]] = field(default_factory=list)
    code_slice: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _node_text(node: Node) -> str:
    return node.text.decode("utf-8", "replace") if node.text is not None else ""


def _enclosing_context(node: Node) -> str:
    """Return text of the enclosing function / decorated def / declaration, or statement."""
    cur: Node | None = node
    best: Node = node
    while cur is not None:
        if cur.type in ENCLOSING_TYPES:
            best = cur
            # Keep climbing if we're inside a function that itself is decorated
            if cur.type != "function_definition":
                break
        cur = cur.parent
    return _node_text(best)


def _check_redos_nested_quantifier(captures: dict[str, Node], _finding: Node) -> bool:
    pat_node = captures.get("regex_pattern")
    if pat_node is None:
        return False
    raw = _node_text(pat_node).strip()
    # Strip Python/JS string quotes and raw-string prefix if captured as a string literal
    raw = re.sub(r"^[rRuUbBfF]{0,2}", "", raw)
    if len(raw) >= 2 and raw[0] in ("'", '"') and raw[-1] == raw[0]:
        raw = raw[1:-1]
    return bool(_NESTED_QUANTIFIER_RE.search(raw))


def _check_express_missing_auth_middleware(captures: dict[str, Node], finding: Node) -> bool:
    """Flag Express route registration `app.get('/admin...', handler)` with <= 2 args (no middleware)."""
    args_node = finding.child_by_field_name("arguments")
    if args_node is None:
        return False
    named_args = [c for c in args_node.named_children if c.type != "comment"]
    # 2 args = (path, handler) with no middleware in between.
    # If >= 3 args, check whether any intermediate argument looks like auth middleware.
    if len(named_args) <= 2:
        return True
    middleware_text = " ".join(_node_text(a) for a in named_args[1:-1])
    return not bool(re.search(r"(?i)(auth|login|jwt|guard|role|perm|admin|verify|protect|session)", middleware_text))


CUSTOM_CHECKS: dict[str, Callable[[dict[str, Node], Node], bool]] = {
    "redos_nested_quantifier": _check_redos_nested_quantifier,
    "express_missing_auth_middleware": _check_express_missing_auth_middleware,
}


@lru_cache(maxsize=256)
def _compile_query(grammar: str, query_text: str) -> Query:
    return Query(get_language(grammar), query_text)


def _format_message(rule: VulnerabilityRule, pat: PatternRule, captures: dict[str, Node]) -> str:
    template = pat.message or rule.description
    values = {k: _node_text(v) for k, v in captures.items()}
    try:
        return template.format(**values)
    except (KeyError, ValueError):
        return template


def detect_language(path: str | Path) -> tuple[str, str] | None:
    """Return `(language, grammar)` for a supported file path, or None."""
    ext = Path(path).suffix.lower()
    lang = EXT_TO_LANGUAGE.get(ext)
    if lang is None:
        return None
    return lang, EXT_TO_GRAMMAR[ext]


def scan_source(
    file_path: str,
    source: bytes | str,
    catalog: RuleCatalog | None = None,
    language: str | None = None,
    grammar: str | None = None,
) -> list[Finding]:
    """Run all active D1 CST pattern rules on `source` without crashing on syntax errors."""
    if catalog is None:
        catalog = load_catalog()

    if language is None or grammar is None:
        detected = detect_language(file_path)
        if detected is None:
            return []
        language = language or detected[0]
        grammar = grammar or detected[1]

    source_bytes = source.encode("utf-8", "replace") if isinstance(source, str) else source
    if source_bytes.startswith(b"\xef\xbb\xbf"):
        source_bytes = source_bytes[3:]

    parser = get_parser(grammar)
    tree = parser.parse(source_bytes)
    root = tree.root_node

    findings: list[Finding] = []
    seen: set[tuple[str, int, int]] = set()

    for vuln_rule, pat in catalog.active_pattern_rules(language):
        query = _compile_query(grammar, pat.query)
        cursor = QueryCursor(query)
        for _pattern_idx, raw_captures in cursor.matches(root):
            # tree-sitter 0.26 returns {capture_name: [Node, ...]}
            captures: dict[str, Node] = {
                name: nodes[0] for name, nodes in raw_captures.items() if nodes
            }
            target = captures.get(pat.capture)
            if target is None:
                continue

            # Apply positive regex filters
            if any(
                cap not in captures or not re.search(regex, _node_text(captures[cap]))
                for cap, regex in pat.match.items()
            ):
                continue

            # Apply negative regex filters
            if any(
                cap in captures and re.search(regex, _node_text(captures[cap]))
                for cap, regex in pat.not_match.items()
            ):
                continue

            # Apply enclosing-scope regex filters
            if pat.enclosing_match or pat.enclosing_not_match:
                ctx = _enclosing_context(target)
                if pat.enclosing_match and not re.search(pat.enclosing_match, ctx):
                    continue
                if pat.enclosing_not_match and re.search(pat.enclosing_not_match, ctx):
                    continue

            # Apply optional custom predicate check
            if pat.check:
                checker = CUSTOM_CHECKS.get(pat.check)
                if checker is None or not checker(captures, target):
                    continue

            start_line = target.start_point[0] + 1
            start_col = target.start_point[1]
            dedup_key = (vuln_rule.catalogue_id, start_line, start_col)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            findings.append(
                Finding(
                    catalogue_id=vuln_rule.catalogue_id,
                    cwe_id=vuln_rule.cwe_id,
                    name=vuln_rule.name,
                    category=vuln_rule.category,
                    owasp_web=vuln_rule.owasp_web,
                    owasp_llm=vuln_rule.owasp_llm,
                    cvss_v31_score=vuln_rule.cvss_v31_score,
                    cvss_v31_vector=vuln_rule.cvss_v31_vector,
                    severity=vuln_rule.severity,
                    rule_id=pat.id,
                    file_path=str(file_path),
                    language=language,
                    start_line=start_line,
                    end_line=target.end_point[0] + 1,
                    start_col=start_col,
                    end_col=target.end_point[1],
                    message=_format_message(vuln_rule, pat, captures),
                    snippet=_node_text(target)[:300],
                )
            )

    findings.sort(key=lambda f: (f.start_line, f.start_col, f.catalogue_id))
    return findings


def scan_file(path: str | Path, catalog: RuleCatalog | None = None) -> list[Finding]:
    """Read a file from disk and scan it with active D1 CST pattern rules."""
    p = Path(path)
    return scan_source(str(p), p.read_bytes(), catalog=catalog)
