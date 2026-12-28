"""Interactive CLI to run and inspect each Module 4 component directly.

Usage:
  python -m codedee.security.cli catalog
  python -m codedee.security.cli graphs  <file_or_dir>
  python -m codedee.security.cli pattern <file_or_dir>
  python -m codedee.security.cli taint   <file_or_dir> [--max-hops=4]
  python -m codedee.security.cli scan    <file_or_dir> [--max-hops=4] [--json]
"""
from __future__ import annotations

import argparse
import json
import sys

from .catalog import load_catalog
from .graphs import build_workspace_graph
from .pattern_scanner import Finding, scan_source
from .scanner import scan_workspace
from .taint_tracker import run_taint_analysis


def _print_findings(findings: list[Finding], show_slice: bool = False) -> None:
    if not findings:
        print("No security findings detected.")
        return

    for idx, f in enumerate(findings, 1):
        owasp = f.owasp_web or f.owasp_llm or "-"
        print("=" * 72)
        print(
            f"[{idx}] {f.cwe_id} ({f.catalogue_id}) | {f.name} | "
            f"severity={f.severity.upper()} | CVSS={f.cvss_v31_score} | OWASP={owasp}"
        )
        print(f"    Location : {f.file_path}:{f.start_line} (status={f.status}, rule={f.rule_id})")
        print(f"    Message  : {f.message}")
        if f.taint_path:
            print("    Taint Path:")
            for hop_i, step in enumerate(f.taint_path, 1):
                print(
                    f"      {hop_i}. [{step['role'].upper():9s}] "
                    f"{step['file_path']}:{step['line']} ({step['func_name']}) "
                    f"-> {step['symbol']}  |  {step['snippet']}"
                )
        if show_slice and f.code_slice:
            print("    Code Slice (for LLM Review):")
            for line in f.code_slice.splitlines():
                print(f"      {line}")
    print("=" * 72)
    print(f"Total findings: {len(findings)}")


def cmd_catalog(args: argparse.Namespace) -> int:
    cat = load_catalog(args.catalog)
    active = [r for r in cat.rules if r.is_active]
    placeholders = [r for r in cat.rules if not r.is_active]
    print(f"Rule Catalog D1 v{cat.version}")
    print(f"  Total vulnerability classes : {len(cat.rules)} ({len(cat.by_cwe_id)} unique CWEs)")
    print(f"  Language-scoped entries     : {cat.language_card_count}")
    print(f"  Active rules                : {len(active)}")
    print(f"  Placeholder rules           : {len(placeholders)}")
    print("\nActive Rules:")
    for r in active:
        langs = ", ".join(r.languages.keys())
        print(f"  - {r.catalogue_id:15s} {r.cwe_id:8s} [{r.detection_mode:7s}] {r.name} ({langs})")
    print("\nPlaceholder Rules (ready to populate in catalog.yaml):")
    for r in placeholders:
        print(f"  - {r.catalogue_id:15s} {r.cwe_id:8s} [{r.detection_mode:7s}] {r.name}")
    return 0


def cmd_graphs(args: argparse.Namespace) -> int:
    wg = build_workspace_graph(args.target)
    print(f"Workspace root: {wg.root}")
    print(f"Files parsed  : {', '.join(sorted(wg.files.keys())) or '(none)'}")

    print("\n--- Import Graph ---")
    for src, targets in sorted(wg.import_edges.items()):
        print(f"  {src} -> {sorted(targets)}")

    print("\n--- Call Graph (Resolved) ---")
    if not wg.call_edges:
        print("  (no resolved internal calls)")
    for edge in wg.call_edges:
        tag = "CROSS-FILE" if edge["cross_file"] else "intra-file"
        print(
            f"  [{tag}] {edge['from_file']}::{edge['from_func']} (L{edge['line']}) "
            f"-> {edge['to_file']}::{edge['to_func']}"
        )

    for rel, fg in sorted(wg.files.items()):
        print(f"\n=== {rel} ({fg.language}) ===")
        print(f"  Functions ({len(fg.functions)}):")
        for fn in fg.functions.values():
            print(f"    def {fn.name}({', '.join(fn.params)}) [L{fn.start_line}-L{fn.end_line}]")
        print(f"  CFG: {len(fg.cfg_nodes)} nodes, {len(fg.cfg_edges)} edges")
        for edge in fg.cfg_edges[:12]:
            print(f"    {edge.src} --[{edge.label}]--> {edge.dst}")
        if len(fg.cfg_edges) > 12:
            print(f"    ... ({len(fg.cfg_edges) - 12} more CFG edges)")
        print(f"  DFG ({len(fg.dfg_edges)} edges):")
        for edge in fg.dfg_edges:
            print(
                f"    L{edge.line:3d} ({edge.func_name}) [{edge.kind}] "
                f"{edge.src_var} -> {edge.dst_var}"
            )
    return 0


def cmd_pattern(args: argparse.Namespace) -> int:
    cat = load_catalog(args.catalog)
    wg = build_workspace_graph(args.target)
    findings: list[Finding] = []
    for rel, fg in sorted(wg.files.items()):
        findings.extend(scan_source(rel, fg.source_text, catalog=cat, language=fg.language))
    _print_findings(findings, show_slice=False)
    return 0


def cmd_taint(args: argparse.Namespace) -> int:
    cat = load_catalog(args.catalog)
    wg = build_workspace_graph(args.target)
    findings = run_taint_analysis(wg, catalog=cat, max_hops=args.max_hops)
    _print_findings(findings, show_slice=False)
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    cat = load_catalog(args.catalog)
    report = scan_workspace(args.target, catalog=cat, max_hops=args.max_hops)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"Scanned {len(report.files_scanned)} file(s) under {report.root} (max_hops={report.max_hops})")
        _print_findings(report.findings, show_slice=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m codedee.security.cli",
        description="CodeDEE Module 4 (Symbolic Security) inspection CLI",
    )
    parser.add_argument("--catalog", default=None, help="Optional custom D1 catalog.yaml path")
    sub = parser.add_subparsers(dest="command", required=True)

    p_cat = sub.add_parser("catalog", help="Inspect the 28-class Rule Catalog D1 (T-14)")
    p_cat.set_defaults(func=cmd_catalog)

    p_g = sub.add_parser("graphs", help="Inspect CFG, DFG, Import & Call Graphs (T-13)")
    p_g.add_argument("target", help="Source file or directory to analyze")
    p_g.set_defaults(func=cmd_graphs)

    p_pat = sub.add_parser("pattern", help="Run CST Pattern Scanner only (T-17)")
    p_pat.add_argument("target", help="Source file or directory to scan")
    p_pat.set_defaults(func=cmd_pattern)

    p_t = sub.add_parser("taint", help="Run Bounded Taint Tracker + Sanitizers (T-15/T-16)")
    p_t.add_argument("target", help="Source file or directory to scan")
    p_t.add_argument("--max-hops", type=int, default=4, help="Max inter-procedural hops (default: 4)")
    p_t.set_defaults(func=cmd_taint)

    p_s = sub.add_parser("scan", help="Run full Module 4 pipeline + Program Slicer (T-18/T-19)")
    p_s.add_argument("target", help="Source file or directory to scan")
    p_s.add_argument("--max-hops", type=int, default=4, help="Max inter-procedural hops (default: 4)")
    p_s.add_argument("--json", action="store_true", help="Output raw JSON payload for LSP/VS Code")
    p_s.set_defaults(func=cmd_scan)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
