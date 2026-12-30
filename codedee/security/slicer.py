"""Program Slicer for candidate security findings (FR-SEC-05 / T-18).

Extracts a minimal, self-contained code slice containing the source,
propagation lines, sink, enclosing function(s), and any cross-file helper
functions involved in the taint path — ready for Module 5 LLM review.
"""
from __future__ import annotations

import re
from dataclasses import replace

from .graphs import FileGraph, WorkspaceGraph
from .pattern_scanner import Finding

_PY_IMPORT_RE = re.compile(r"^(?:import\s+\S|from\s+\S+\s+import\s+\S)")
_JS_IMPORT_RE = re.compile(
    r"^(?:import\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?['\"]|export\s+.*?\s+from\s+['\"]|(?:const|let|var)\s+.*?=\s*require\s*\()"
)


def extract_import_lines(source_text: str, language: str) -> list[str]:
    """Return top-level import lines present in `source_text` (in file order)."""
    is_python = language.lower() == "python"
    pattern = _PY_IMPORT_RE if is_python else _JS_IMPORT_RE
    imports: list[str] = []
    for raw in source_text.splitlines():
        if raw != raw.lstrip():
            continue  # top-level only
        stripped = raw.strip()
        if pattern.match(stripped):
            imports.append(stripped)
    return imports


def insert_missing_imports(
    source_text: str,
    language: str,
    required_imports: list[str],
) -> tuple[str, list[str]]:
    """Insert any missing import statements near the top of `source_text`.

    Returns `(updated_source, actually_added_imports)`.
    """
    existing = {line.strip().rstrip(";") for line in extract_import_lines(source_text, language)}
    to_add: list[str] = []
    for imp in required_imports:
        clean = imp.strip()
        if not clean:
            continue
        norm = clean.rstrip(";")
        if norm in existing:
            continue
        existing.add(norm)
        to_add.append(clean)

    if not to_add:
        return source_text, []

    lines = source_text.splitlines()
    is_python = language.lower() == "python"
    pattern = _PY_IMPORT_RE if is_python else _JS_IMPORT_RE

    # Find the line right after the last top-level import, or after shebang/docstring/comments
    last_import_idx = -1
    for i, raw in enumerate(lines):
        if raw == raw.lstrip() and pattern.match(raw.strip()):
            last_import_idx = i

    if last_import_idx >= 0:
        insert_at = last_import_idx + 1
    else:
        insert_at = 0
        # Skip shebang / encoding / comment header
        while insert_at < len(lines) and (
            lines[insert_at].startswith("#")
            or lines[insert_at].startswith("//")
            or lines[insert_at].strip() == ""
        ):
            insert_at += 1
        # Skip Python module docstring if present at top of file
        if is_python and insert_at < len(lines):
            first = lines[insert_at].lstrip()
            for q in ('"""', "'''"):
                if first.startswith(q):
                    if first.count(q) >= 2 and len(first) > len(q) * 2:
                        insert_at += 1
                    else:
                        insert_at += 1
                        while insert_at < len(lines) and q not in lines[insert_at]:
                            insert_at += 1
                        insert_at += 1
                    break

    merged = lines[:insert_at] + to_add + lines[insert_at:]
    trailing = "\n" if source_text.endswith("\n") else ""
    return "\n".join(merged) + trailing, to_add


def _numbered_lines(
    source_text: str,
    start_line: int,
    end_line: int,
    markers: dict[int, list[str]],
    comment_prefix: str,
) -> list[str]:
    all_lines = source_text.splitlines()
    lo = max(1, start_line)
    hi = min(len(all_lines), end_line)
    out: list[str] = []
    for lineno in range(lo, hi + 1):
        line_text = all_lines[lineno - 1]
        tags = markers.get(lineno)
        suffix = f"  {comment_prefix} [{', '.join(tags)}]" if tags else ""
        out.append(f"{lineno:4d} | {line_text}{suffix}")
    return out


def _enclosing_span(fg: FileGraph, target_line: int, pad: int = 4) -> tuple[int, int, str]:
    """Return `(start_line, end_line, label)` of the innermost enclosing function, or ±pad lines."""
    best = None
    for fn in fg.functions.values():
        if fn.start_line <= target_line <= fn.end_line:
            if best is None or (fn.end_line - fn.start_line) < (best.end_line - best.start_line):
                best = fn
    if best is not None:
        return best.start_line, best.end_line, best.name
    total = len(fg.source_text.splitlines())
    return max(1, target_line - pad), min(total, target_line + pad), "<module>"


def slice_finding(finding: Finding, wg: WorkspaceGraph) -> str:
    """Build a minimal, self-contained code slice for one Finding."""
    comment_prefix = "#" if finding.language == "python" else "//"

    # Collect (file_path, func_name) -> {line: [roles]}
    regions: dict[tuple[str, int, int, str], dict[int, list[str]]] = {}
    region_order: list[tuple[str, int, int, str]] = []

    def add_marker(file_path: str, line: int, role: str) -> None:
        fg = wg.files.get(file_path)
        if fg is None:
            return
        start, end, label = _enclosing_span(fg, line)
        key = (file_path, start, end, label)
        if key not in regions:
            regions[key] = {}
            region_order.append(key)
        tags = regions[key].setdefault(line, [])
        if role not in tags:
            tags.append(role)

    if finding.taint_path:
        for step in finding.taint_path:
            add_marker(str(step["file_path"]), int(step["line"]), str(step["role"]))
    else:
        add_marker(finding.file_path, finding.start_line, "finding")

    blocks: list[str] = []
    seen_import_files: set[str] = set()
    for file_path, start, end, label in region_order:
        fg = wg.files.get(file_path)
        if fg is None:
            continue
        if file_path not in seen_import_files:
            seen_import_files.add(file_path)
            imports = extract_import_lines(fg.source_text, fg.language)
            if imports:
                blocks.append(f"--- {file_path} :: imports ---\n" + "\n".join(imports))
        header = f"--- {file_path} :: {label} (lines {start}-{end}) ---"
        body = _numbered_lines(fg.source_text, start, end, regions[(file_path, start, end, label)], comment_prefix)
        blocks.append("\n".join([header, *body]))

    return "\n\n".join(blocks)


def attach_slices(findings: list[Finding], wg: WorkspaceGraph) -> list[Finding]:
    """Return copies of `findings` with `code_slice` populated via `slice_finding`."""
    return [replace(f, code_slice=slice_finding(f, wg)) for f in findings]
