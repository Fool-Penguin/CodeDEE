"""In-memory Program Graph Builder: CFG, DFG, and Call Graph (FR-LSP-06 / T-13).

Constructs lightweight, language-normalized Control-Flow Graphs (CFG),
Data-Flow Graphs (DFG), and intra-/cross-file Call Graphs (CG) from Tree-sitter
CSTs for Python, JavaScript, and TypeScript.

Design goals:
  - Syntax-error tolerant (NFR-REL-01): never crashes on half-typed code.
  - Fast local workspace scanning (no git clone, no heavy compiler pass).
  - Clean structured dataclasses that feed both T-15 Taint Tracking and T-18 Slicing.
"""
from __future__ import annotations

import json
import subprocess
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterable

from tree_sitter import Node
from tree_sitter_language_pack import get_parser

from .exclusions import (
    CONFIG_FILE_RE,
    MAX_BYTES,
    PY_ROOT_MARKER_RE,
    content_exclusion_reason,
    path_exclusion_reason,
)
from .pattern_scanner import EXT_TO_GRAMMAR, EXT_TO_LANGUAGE, detect_language

_REPO_ROOT = Path(__file__).resolve().parents[2]
_RESOLVE_IMPORTS_MJS = _REPO_ROOT / "scripts" / "resolve_imports.mjs"

PY_FUNC_TYPES = {"function_definition"}
JS_FUNC_TYPES = {
    "function_declaration",
    "function_expression",
    "arrow_function",
    "method_definition",
    "generator_function_declaration",
    "generator_function",
}

BRANCH_TYPES = {"if_statement", "switch_statement", "match_statement"}
LOOP_TYPES = {"for_statement", "for_in_statement", "while_statement", "do_statement"}
TRY_TYPES = {"try_statement"}
RETURN_TYPES = {"return_statement"}


@dataclass(frozen=True)
class CFGNode:
    id: str
    file_path: str
    func_name: str
    kind: str
    start_line: int
    end_line: int
    snippet: str


@dataclass(frozen=True)
class CFGEdge:
    src: str
    dst: str
    label: str = "next"


@dataclass(frozen=True)
class DFGEdge:
    file_path: str
    func_name: str
    src_var: str
    dst_var: str
    line: int
    kind: str
    snippet: str


@dataclass
class CallSite:
    file_path: str
    caller_func: str
    callee_name: str
    qualified_callee: str
    line: int
    args_text: list[str]
    arg_refs: list[list[str]]
    snippet: str
    assigned_to: str | None = None
    resolved_file: str | None = None
    resolved_func: str | None = None


@dataclass(frozen=True)
class FunctionInfo:
    file_path: str
    name: str
    language: str
    params: tuple[str, ...]
    start_line: int
    end_line: int
    snippet: str


@dataclass
class FileGraph:
    file_path: str
    language: str
    source_text: str
    imports: list[tuple[str, list[str]]] = field(default_factory=list)  # (module_spec, imported_names)
    functions: dict[str, FunctionInfo] = field(default_factory=dict)
    cfg_nodes: list[CFGNode] = field(default_factory=list)
    cfg_edges: list[CFGEdge] = field(default_factory=list)
    dfg_edges: list[DFGEdge] = field(default_factory=list)
    calls: list[CallSite] = field(default_factory=list)

    def to_summary_dict(self) -> dict[str, object]:
        return {
            "file_path": self.file_path,
            "language": self.language,
            "functions": [
                {
                    "name": f.name,
                    "params": list(f.params),
                    "lines": f"{f.start_line}-{f.end_line}",
                }
                for f in self.functions.values()
            ],
            "cfg": {
                "nodes": [asdict(n) for n in self.cfg_nodes],
                "edges": [asdict(e) for e in self.cfg_edges],
            },
            "dfg": [asdict(e) for e in self.dfg_edges],
            "calls": [asdict(c) for c in self.calls],
        }


@dataclass
class WorkspaceGraph:
    root: str
    files: dict[str, FileGraph] = field(default_factory=dict)
    import_edges: dict[str, set[str]] = field(default_factory=dict)
    call_edges: list[dict[str, object]] = field(default_factory=list)
    all_paths: list[str] = field(default_factory=list)
    config_texts: dict[str, str] = field(default_factory=dict)
    py_roots: list[str] = field(default_factory=list)
    excluded_counts: dict[str, int] = field(default_factory=dict)


def _text(node: Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", "replace")


def _short(text: str, limit: int = 120) -> str:
    one_line = " ".join(text.strip().splitlines())
    return one_line if len(one_line) <= limit else one_line[: limit - 3] + "..."


def _func_name(node: Node) -> str:
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        return _text(name_node)
    parent = node.parent
    if parent is not None and parent.type in (
        "variable_declarator",
        "assignment_expression",
        "assignment",
        "pair",
        "public_field_definition",
    ):
        target = (
            parent.child_by_field_name("name")
            or parent.child_by_field_name("key")
            or parent.child_by_field_name("left")
        )
        if target is not None:
            return _text(target).split(".")[-1]
    return f"<anonymous@{node.start_point[0] + 1}>"


def _func_params(node: Node, is_python: bool) -> tuple[str, ...]:
    plist = node.child_by_field_name("parameters")
    if plist is None:
        single = node.child_by_field_name("parameter")
        return (_text(single),) if single is not None else ()
    names: list[str] = []
    for child in plist.named_children:
        if child.type in ("comment", "keyword_separator", "positional_separator"):
            continue
        if child.type == "identifier":
            name = _text(child)
        else:
            ident = _first_identifier(child)
            name = _text(ident) if ident is not None else _text(child)
        if is_python and not names and name in ("self", "cls"):
            continue
        if not is_python and name == "this":
            continue
        if name:
            names.append(name)
    return tuple(names)


def _first_identifier(node: Node) -> Node | None:
    if node.type == "identifier":
        return node
    for child in node.named_children:
        found = _first_identifier(child)
        if found is not None:
            return found
    return None


def _collect_refs(node: Node | None) -> list[str]:
    """Collect variable identifiers and dotted attribute/member chains in `node`."""
    if node is None:
        return []
    refs: list[str] = []
    seen: set[str] = set()

    def add(ref: str) -> None:
        ref = ref.strip()
        if ref and ref not in seen:
            seen.add(ref)
            refs.append(ref)

    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type in ("attribute", "member_expression"):
            chain = _text(cur)
            # Keep clean dotted chains (e.g. `request.args`, `req.query.id`)
            if "(" not in chain and "[" not in chain and "\n" not in chain:
                add(chain)
            # Also descend into object so `request.args.get("id")` captures `request.args`
            obj = cur.child_by_field_name("object")
            if obj is not None:
                stack.append(obj)
            continue
        if cur.type == "subscript":
            val = cur.child_by_field_name("value")
            if val is not None:
                stack.append(val)
            continue
        if cur.type == "identifier":
            add(_text(cur))
            continue
        stack.extend(reversed(cur.named_children))
    return refs


def _extract_imports(root: Node, is_python: bool) -> list[tuple[str, list[str]]]:
    """Extract (module_spec, imported_names) pairs from a file CST."""
    imports: list[tuple[str, list[str]]] = []
    stack = [root]
    while stack:
        node = stack.pop()
        t = node.type
        if is_python:
            if t == "import_statement":
                for name_node in node.children_by_field_name("name"):
                    mod = _text(
                        name_node.child_by_field_name("name")
                        if name_node.type == "aliased_import"
                        else name_node
                    )
                    if mod:
                        imports.append((mod, []))
            elif t == "import_from_statement":
                mod_node = node.child_by_field_name("module_name")
                mod = _text(mod_node)
                names = [
                    _text(
                        n.child_by_field_name("name")
                        if n.type == "aliased_import"
                        else n
                    )
                    for n in node.children_by_field_name("name")
                ]
                if mod:
                    imports.append((mod, [n for n in names if n]))
        else:
            if t == "import_statement":
                src = node.child_by_field_name("source")
                spec = _text(src).strip("'\"")
                names: list[str] = []
                for sub in _walk(node):
                    if sub.type == "import_specifier":
                        nm = sub.child_by_field_name("name")
                        if nm is not None:
                            names.append(_text(nm))
                    elif sub.type == "identifier" and sub.parent and sub.parent.type == "import_clause":
                        names.append(_text(sub))
                if spec:
                    imports.append((spec, names))
            elif t == "call_expression":
                fn = node.child_by_field_name("function")
                args = node.child_by_field_name("arguments")
                if _text(fn) == "require" and args and args.named_child_count:
                    spec = _text(args.named_children[0]).strip("'\"")
                    if spec:
                        imports.append((spec, []))
        stack.extend(reversed(node.named_children))
    return imports


def _walk(node: Node) -> Iterable[Node]:
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.named_children))


def _assigned_target(call_node: Node) -> str | None:
    """If `call_node` is the RHS of an assignment/declarator, return the target variable name."""
    parent = call_node.parent
    while parent is not None and parent.type in ("await", "await_expression", "parenthesized_expression"):
        parent = parent.parent
    if parent is None:
        return None
    if parent.type == "assignment":
        return _text(parent.child_by_field_name("left")) or None
    if parent.type == "variable_declarator":
        return _text(parent.child_by_field_name("name")) or None
    if parent.type == "assignment_expression":
        return _text(parent.child_by_field_name("left")) or None
    return None


def _build_function_graphs(
    file_path: str,
    func_name: str,
    body_node: Node,
    is_python: bool,
    fg: FileGraph,
    node_counter: list[int],
) -> None:
    """Populate CFG, DFG, and CallSites for one function (or module top-level)."""
    func_types = PY_FUNC_TYPES if is_python else JS_FUNC_TYPES

    def next_id() -> str:
        node_counter[0] += 1
        return f"n{node_counter[0]}"

    def add_cfg_node(stmt: Node, kind: str) -> str:
        nid = next_id()
        fg.cfg_nodes.append(
            CFGNode(
                id=nid,
                file_path=file_path,
                func_name=func_name,
                kind=kind,
                start_line=stmt.start_point[0] + 1,
                end_line=stmt.end_point[0] + 1,
                snippet=_short(_text(stmt)),
            )
        )
        return nid

    def build_block(stmts: list[Node], prev_ids: list[str], edge_label: str = "next") -> list[str]:
        exits = prev_ids
        first = True
        for stmt in stmts:
            if stmt.type in ("comment", "pass_statement", "empty_statement"):
                continue
            if stmt.type in func_types or (stmt.type == "decorated_definition"):
                continue
            label = edge_label if first else "next"
            first = False

            if stmt.type in BRANCH_TYPES:
                cond_id = add_cfg_node(stmt, "branch")
                for p in exits:
                    fg.cfg_edges.append(CFGEdge(p, cond_id, label))
                branch_exits: list[str] = []
                cons = stmt.child_by_field_name("consequence")
                if cons is not None:
                    branch_exits.extend(build_block(list(cons.named_children), [cond_id], "true"))
                alt = stmt.child_by_field_name("alternative")
                if alt is not None:
                    branch_exits.extend(build_block(list(alt.named_children), [cond_id], "false"))
                else:
                    branch_exits.append(cond_id)
                exits = branch_exits
            elif stmt.type in LOOP_TYPES:
                loop_id = add_cfg_node(stmt, "loop")
                for p in exits:
                    fg.cfg_edges.append(CFGEdge(p, loop_id, label))
                body = stmt.child_by_field_name("body")
                if body is not None:
                    body_exits = build_block(list(body.named_children), [loop_id], "loop")
                    for be in body_exits:
                        fg.cfg_edges.append(CFGEdge(be, loop_id, "back"))
                exits = [loop_id]
            elif stmt.type in TRY_TYPES:
                try_id = add_cfg_node(stmt, "try")
                for p in exits:
                    fg.cfg_edges.append(CFGEdge(p, try_id, label))
                body = stmt.child_by_field_name("body")
                try_exits = build_block(list(body.named_children), [try_id], "next") if body else [try_id]
                exits = try_exits
            elif stmt.type in RETURN_TYPES:
                ret_id = add_cfg_node(stmt, "return")
                for p in exits:
                    fg.cfg_edges.append(CFGEdge(p, ret_id, label))
                exits = []
            else:
                sid = add_cfg_node(stmt, stmt.type)
                for p in exits:
                    fg.cfg_edges.append(CFGEdge(p, sid, label))
                exits = [sid]
        return exits

    entry_id = add_cfg_node(body_node, "entry")
    build_block(list(body_node.named_children), [entry_id])

    # Walk the function body (skipping nested functions) to extract DFG edges & CallSites
    stack = list(reversed(body_node.named_children))
    while stack:
        node = stack.pop()
        t = node.type
        if t in func_types or t == "decorated_definition":
            continue

        # 1. DFG: Assignments & variable declarations
        if t == "assignment":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            dst = _text(left)
            if dst and right is not None:
                kind = "interpolate" if right.type in ("string", "template_string", "binary_operator") else "assign"
                for ref in _collect_refs(right):
                    if ref != dst:
                        fg.dfg_edges.append(
                            DFGEdge(file_path, func_name, ref, dst, node.start_point[0] + 1, kind, _short(_text(node)))
                        )
        elif t in ("variable_declarator", "assignment_expression"):
            left = node.child_by_field_name("name") or node.child_by_field_name("left")
            right = node.child_by_field_name("value") or node.child_by_field_name("right")
            dst = _text(left)
            if dst and right is not None:
                kind = "interpolate" if right.type in ("template_string", "binary_expression") else "assign"
                for ref in _collect_refs(right):
                    if ref != dst:
                        fg.dfg_edges.append(
                            DFGEdge(file_path, func_name, ref, dst, node.start_point[0] + 1, kind, _short(_text(node)))
                        )
        elif t == "augmented_assignment":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            dst = _text(left)
            if dst and right is not None:
                for ref in _collect_refs(right):
                    fg.dfg_edges.append(
                        DFGEdge(file_path, func_name, ref, dst, node.start_point[0] + 1, "assign", _short(_text(node)))
                    )
        elif t in RETURN_TYPES:
            for ref in _collect_refs(node):
                fg.dfg_edges.append(
                    DFGEdge(file_path, func_name, ref, "<return>", node.start_point[0] + 1, "return", _short(_text(node)))
                )

        # 2. Call Graph: Function / method call sites
        if (is_python and t == "call") or (not is_python and t == "call_expression"):
            fn = node.child_by_field_name("function")
            args_node = node.child_by_field_name("arguments")
            if fn is not None:
                qualified = _text(fn)
                callee = qualified.split(".")[-1]
                arg_texts: list[str] = []
                arg_refs: list[list[str]] = []
                if args_node is not None:
                    for arg in args_node.named_children:
                        if arg.type == "comment":
                            continue
                        arg_texts.append(_text(arg))
                        arg_refs.append(_collect_refs(arg))
                fg.calls.append(
                    CallSite(
                        file_path=file_path,
                        caller_func=func_name,
                        callee_name=callee,
                        qualified_callee=qualified,
                        line=node.start_point[0] + 1,
                        args_text=arg_texts,
                        arg_refs=arg_refs,
                        snippet=_short(_text(node)),
                        assigned_to=_assigned_target(node),
                    )
                )

        stack.extend(reversed(node.named_children))


def build_file_graph(file_path: str, source: bytes | str) -> FileGraph | None:
    """Parse one source file into a FileGraph (CFG + DFG + Calls + Imports)."""
    detected = detect_language(file_path)
    if detected is None:
        return None
    language, grammar = detected
    is_python = language == "python"

    source_bytes = source.encode("utf-8", "replace") if isinstance(source, str) else source
    if source_bytes.startswith(b"\xef\xbb\xbf"):
        source_bytes = source_bytes[3:]

    tree = get_parser(grammar).parse(source_bytes)
    root = tree.root_node

    fg = FileGraph(
        file_path=str(file_path),
        language=language,
        source_text=source_bytes.decode("utf-8", "replace"),
        imports=_extract_imports(root, is_python),
    )

    func_types = PY_FUNC_TYPES if is_python else JS_FUNC_TYPES
    node_counter = [0]

    # Build top-level module graph
    _build_function_graphs(str(file_path), "<module>", root, is_python, fg, node_counter)

    # Build per-function graphs
    for node in _walk(root):
        if node.type in func_types and node.is_named:
            name = _func_name(node)
            params = _func_params(node, is_python)
            fg.functions[name] = FunctionInfo(
                file_path=str(file_path),
                name=name,
                language=language,
                params=params,
                start_line=node.start_point[0] + 1,
                end_line=node.end_point[0] + 1,
                snippet=_text(node),
            )
            body = node.child_by_field_name("body")
            if body is not None:
                _build_function_graphs(str(file_path), name, body, is_python, fg, node_counter)

    return fg


def _parent_posix(path: str) -> str:
    return path.rsplit("/", 1)[0] if "/" in path else ""


def _discover_python_roots(all_paths: list[str], py_paths: set[str]) -> list[str]:
    """Discover Python import roots (repo root, dirs with pyproject/setup/manage/requirements, and src/)."""
    roots = {""}
    for p in all_paths:
        if path_exclusion_reason(p):
            continue
        if PY_ROOT_MARKER_RE.search(p):
            roots.add(_parent_posix(p))
        elif PurePosixPath(p).name in ("wsgi.py", "asgi.py"):
            d = _parent_posix(p)
            roots.add(_parent_posix(d) if f"{d}/__init__.py".lstrip("/") in py_paths else d)
    src_roots = {
        f"{r}/src".lstrip("/")
        for r in roots
        if any(p.startswith(f"{r}/src/".lstrip("/")) for p in py_paths)
    }
    return sorted(roots | src_roots)


def _resolve_python_imports_for_file(
    from_rel: str,
    imports: list[tuple[str, list[str]]],
    py_paths: set[str],
    roots: list[str],
) -> set[str]:
    """Resolve internal Python imports for one file across discovered project roots."""
    def module_file(base: str, dotted: str) -> str | None:
        rel = "/".join(x for x in [base, *dotted.split(".")] if x)
        cands = (f"{rel}.py", f"{rel}/__init__.py") if dotted else (f"{rel}/__init__.py".lstrip("/"),)
        return next((c for c in cands if c in py_paths), None)

    here = _parent_posix(from_rel)
    ancestors = sorted(
        (r for r in roots if r == "" or from_rel.startswith(r + "/")),
        key=lambda r: (-r.count("/") - bool(r), r),
    )
    others = [r for r in roots if r not in ancestors]
    above: list[str] = []
    d = here
    while d:
        d = _parent_posix(d)
        above.append(d)
    abs_bases = list(dict.fromkeys(ancestors + others + [here] + above))

    targets: set[str] = set()
    for spec, names in imports:
        dots = len(spec) - len(spec.lstrip("."))
        mod = spec.lstrip(".")
        if dots:
            base = here
            for _ in range(dots - 1):
                base = _parent_posix(base)
            bases = [base]
        else:
            bases = abs_bases
        for base in bases:
            found = {
                f
                for f in (module_file(base, f"{mod}.{n}" if mod else n) for n in names)
                if f
            }
            if len(found) < len(names) or not names:
                pkg = module_file(base, mod)
                if pkg:
                    found.add(pkg)
            if found:
                targets |= found
                break
    targets.discard(from_rel)
    return targets


def _resolve_js_ts_relative(from_rel: str, spec: str, known_files: set[str]) -> str | None:
    """Fast pure-Python fallback for relative JS/TS imports."""
    if not spec.startswith("."):
        return None
    from_dir = Path(from_rel).parent
    joined = (from_dir / spec).as_posix()
    parts: list[str] = []
    for part in Path(joined).parts:
        if part == "..":
            if parts:
                parts.pop()
        elif part != ".":
            parts.append(part)
    base_str = "/".join(parts)
    if base_str in known_files:
        return base_str
    for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
        if base_str + ext in known_files:
            return base_str + ext
        if f"{base_str}/index{ext}" in known_files:
            return f"{base_str}/index{ext}"
    return None


def _resolve_js_ts_via_node(
    all_paths: list[str],
    config_texts: dict[str, str],
    queries: list[list[str]],
) -> list[str | None] | None:
    """Resolve JS/TS imports via `scripts/resolve_imports.mjs` (tsconfig paths, aliases, workspaces)."""
    if not queries or not _RESOLVE_IMPORTS_MJS.exists():
        return None
    clean_configs = {
        p: t
        for p, t in config_texts.items()
        if not (p.endswith("package.json") and path_exclusion_reason(p))
    }
    payload = json.dumps({"paths": all_paths, "configs": clean_configs, "queries": queries})
    try:
        proc = subprocess.run(
            ["node", str(_RESOLVE_IMPORTS_MJS)],
            input=payload.encode("utf-8"),
            capture_output=True,
            check=True,
            cwd=str(_REPO_ROOT),
            timeout=15,
        )
        out = json.loads(proc.stdout.decode("utf-8", "replace"))
        return out.get("resolved")
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None


def _rebuild_call_edges(wg: WorkspaceGraph) -> None:
    """Re-resolve intra-file and cross-file CallSites from `wg.files` and `wg.import_edges`."""
    wg.call_edges = []
    for rel, fg in sorted(wg.files.items()):
        imported_files = wg.import_edges.get(rel, set())
        for call in fg.calls:
            call.resolved_file = None
            call.resolved_func = None
            if call.callee_name in fg.functions:
                call.resolved_file = rel
                call.resolved_func = call.callee_name
            else:
                for imp_file in sorted(imported_files):
                    imp_fg = wg.files.get(imp_file)
                    if imp_fg and call.callee_name in imp_fg.functions:
                        call.resolved_file = imp_file
                        call.resolved_func = call.callee_name
                        break
            if call.resolved_file and call.resolved_func:
                wg.call_edges.append(
                    {
                        "from_file": rel,
                        "from_func": call.caller_func,
                        "to_file": call.resolved_file,
                        "to_func": call.resolved_func,
                        "line": call.line,
                        "cross_file": call.resolved_file != rel,
                    }
                )


def _resolve_imports_for_subset(wg: WorkspaceGraph, target_rels: Iterable[str]) -> None:
    """Resolve internal import edges for `target_rels` using Python roots + `resolve_imports.mjs`."""
    known = set(wg.files.keys())
    py_paths = {p for p in wg.all_paths if p.endswith(".py")} | {p for p in known if p.endswith(".py")}
    js_queries: list[list[str]] = []

    for rel in target_rels:
        fg = wg.files.get(rel)
        if fg is None:
            wg.import_edges.pop(rel, None)
            continue
        if fg.language == "python":
            targets = _resolve_python_imports_for_file(rel, fg.imports, py_paths, wg.py_roots)
            wg.import_edges[rel] = {t for t in targets if t in known and t != rel}
        else:
            wg.import_edges[rel] = set()
            for spec in sorted({s for s, _ in fg.imports}):
                js_queries.append([rel, spec])

    if js_queries:
        resolved = _resolve_js_ts_via_node(wg.all_paths, wg.config_texts, js_queries)
        if resolved is not None and len(resolved) == len(js_queries):
            for (rel, _spec), target in zip(js_queries, resolved):
                if target and target in known and target != rel:
                    wg.import_edges[rel].add(target)
        else:
            for rel, spec in js_queries:
                target = _resolve_js_ts_relative(rel, spec, known)
                if target and target in known and target != rel:
                    wg.import_edges[rel].add(target)


def update_workspace_file(
    wg: WorkspaceGraph,
    rel_file: str,
    source_text: str,
) -> bool:
    """Incrementally re-parse ONLY `rel_file` and update its import + call edges (FR-LSP-04 / T-04)."""
    if path_exclusion_reason(rel_file):
        return False
    raw = source_text.encode("utf-8", "replace")
    if content_exclusion_reason(raw, rel_file):
        wg.files.pop(rel_file, None)
        wg.import_edges.pop(rel_file, None)
        _rebuild_call_edges(wg)
        return False

    fg = build_file_graph(rel_file, raw)
    if fg is None:
        return False

    sloc = sum(1 for ln in source_text.splitlines() if ln.strip())
    if content_exclusion_reason(raw, rel_file, is_python=(fg.language == "python"), function_count=len(fg.functions), sloc=sloc):
        wg.files.pop(rel_file, None)
        wg.import_edges.pop(rel_file, None)
        _rebuild_call_edges(wg)
        return False

    wg.files[rel_file] = fg
    if rel_file not in wg.all_paths:
        wg.all_paths = sorted({*wg.all_paths, rel_file})
    _resolve_imports_for_subset(wg, [rel_file])
    _rebuild_call_edges(wg)
    return True


def build_workspace_graph(root_or_file: str | Path) -> WorkspaceGraph:
    """Build CFG, DFG, Import Graph (T-05), and Call Graph (T-13) with T-03 file exclusions."""
    target = Path(root_or_file).resolve()
    root_dir = target.parent if target.is_file() else target
    wg = WorkspaceGraph(root=str(root_dir))
    excluded: Counter[str] = Counter()

    all_paths: list[str] = []
    config_texts: dict[str, str] = {}

    if target.is_file():
        candidates = [target]
    else:
        candidates = []
        for path in sorted(target.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(root_dir).as_posix()
            # Fast prune hidden/node_modules/.git/.venv before reading anything
            parts = rel.lower().split("/")
            if any(p in (".git", "node_modules", ".venv", "venv", "__pycache__") for p in parts[:-1]):
                continue
            all_paths.append(rel)
            if CONFIG_FILE_RE.search(rel) and path.stat().st_size <= MAX_BYTES:
                try:
                    config_texts[rel] = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    pass
            if path.suffix.lower() in EXT_TO_LANGUAGE:
                candidates.append(path)

    for abs_path in candidates:
        rel = abs_path.relative_to(root_dir).as_posix()
        if not all_paths or rel not in all_paths:
            all_paths.append(rel)
        # T-03 path exclusion (skip only when scanning a directory; explicit single-file targets still scan)
        if not target.is_file():
            reason = path_exclusion_reason(rel)
            if reason:
                excluded[reason] += 1
                continue
        try:
            raw = abs_path.read_bytes()
        except OSError:
            continue
        reason = content_exclusion_reason(raw, rel)
        if reason:
            excluded[reason] += 1
            continue
        fg = build_file_graph(rel, raw)
        if fg is None:
            continue
        sloc = sum(1 for ln in fg.source_text.splitlines() if ln.strip())
        reason = content_exclusion_reason(
            raw,
            rel,
            is_python=(fg.language == "python"),
            function_count=len(fg.functions),
            sloc=sloc,
        )
        if reason:
            excluded[reason] += 1
            continue
        wg.files[rel] = fg

    wg.all_paths = sorted(set(all_paths))
    wg.config_texts = config_texts
    wg.excluded_counts = dict(sorted(excluded.items()))
    py_paths = {p for p in wg.all_paths if p.endswith(".py")}
    wg.py_roots = _discover_python_roots(wg.all_paths, py_paths)

    _resolve_imports_for_subset(wg, sorted(wg.files.keys()))
    _rebuild_call_edges(wg)
    return wg
