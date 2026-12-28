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

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

from tree_sitter import Node
from tree_sitter_language_pack import get_parser

from .pattern_scanner import EXT_TO_GRAMMAR, EXT_TO_LANGUAGE, detect_language

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    ".next",
    "coverage",
    "vendor",
    "migrations",
}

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


def _resolve_import_target(
    from_rel: str,
    spec: str,
    language: str,
    known_files: set[str],
) -> str | None:
    """Resolve an internal project import specifier to a relative workspace file path."""
    from_dir = Path(from_rel).parent

    if language == "python":
        dots = len(spec) - len(spec.lstrip("."))
        mod = spec.lstrip(".")
        base = from_dir
        for _ in range(max(0, dots - 1)):
            base = base.parent
        rel_parts = mod.split(".") if mod else []
        candidates: list[Path] = []
        if dots:
            candidates.append(base.joinpath(*rel_parts))
        else:
            candidates.append(from_dir.joinpath(*rel_parts))
            candidates.append(Path(*rel_parts))
        for cand in candidates:
            for suffix in (".py", "/__init__.py"):
                key = (cand.as_posix().rstrip("/") + suffix).lstrip("./")
                if key in known_files:
                    return key
        return None

    # JS / TS relative import resolution
    if spec.startswith("."):
        joined = (from_dir / spec).as_posix()
        # Normalize `..` segments
        norm = Path(joined)
        parts: list[str] = []
        for part in norm.parts:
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


def _iter_source_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root] if root.suffix.lower() in EXT_TO_LANGUAGE else []
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in EXCLUDED_DIRS or part.startswith(".") for part in path.relative_to(root).parts[:-1]):
            continue
        if path.suffix.lower() in EXT_TO_LANGUAGE:
            files.append(path)
    return files


def build_workspace_graph(root_or_file: str | Path) -> WorkspaceGraph:
    """Build CFG, DFG, Import Graph, and cross-file Call Graph for a file or folder."""
    target = Path(root_or_file).resolve()
    root_dir = target.parent if target.is_file() else target
    wg = WorkspaceGraph(root=str(root_dir))

    for abs_path in _iter_source_files(target):
        rel = abs_path.relative_to(root_dir).as_posix()
        fg = build_file_graph(rel, abs_path.read_bytes())
        if fg is not None:
            wg.files[rel] = fg

    known = set(wg.files.keys())

    # 1. Resolve internal import edges
    for rel, fg in wg.files.items():
        targets: set[str] = set()
        for spec, _names in fg.imports:
            resolved = _resolve_import_target(rel, spec, fg.language, known)
            if resolved and resolved != rel:
                targets.add(resolved)
        wg.import_edges[rel] = targets

    # 2. Resolve intra-file and cross-file call edges
    for rel, fg in wg.files.items():
        imported_files = wg.import_edges.get(rel, set())
        for call in fg.calls:
            # Intra-file match first
            if call.callee_name in fg.functions:
                call.resolved_file = rel
                call.resolved_func = call.callee_name
            else:
                # Cross-file match in imported workspace files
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

    return wg
