"""Unified Module 4 Symbolic Security Scanner (FR-SEC-06 / T-19).

Orchestrates the full zero-GPU symbolic security pipeline:
  1. T-13: Build in-memory CFG, DFG, Import Graph, and Call Graph
  2. T-14: Load 28-class Rule Catalog D1
  3. T-17: Run error-tolerant CST Pattern Scanner (non-flow/config CWEs)
  4. T-15 & T-16: Run Bounded Inter-Procedural Taint Tracker + Sanitizer Filter
  5. T-18: Attach minimal self-contained Program Slices to every candidate finding
  6. T-19: Emit structured `symbolic_unverified` findings ready for LSP / VS Code
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .catalog import RuleCatalog, load_catalog
from .graphs import WorkspaceGraph, build_workspace_graph
from .pattern_scanner import Finding, scan_source
from .slicer import attach_slices
from .taint_tracker import run_taint_analysis


@dataclass
class SecurityScanReport:
    root: str
    files_scanned: list[str]
    max_hops: int
    findings: list[Finding]
    workspace_graph: WorkspaceGraph

    def to_dict(self) -> dict[str, object]:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "max_hops": self.max_hops,
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def scan_workspace(
    target: str | Path,
    catalog: RuleCatalog | None = None,
    max_hops: int = 4,
) -> SecurityScanReport:
    """Run the complete Module 4 symbolic security pipeline on a file or folder."""
    if catalog is None:
        catalog = load_catalog()

    wg = build_workspace_graph(target)

    # 1. T-17: CST Pattern Scanner (non-flow/config CWEs)
    pattern_findings: list[Finding] = []
    for rel_path, fg in sorted(wg.files.items()):
        pattern_findings.extend(
            scan_source(rel_path, fg.source_text, catalog=catalog, language=fg.language)
        )

    # 2. T-15 & T-16: Bounded Inter-Procedural Taint Tracker + Sanitizer Filter
    taint_findings = run_taint_analysis(wg, catalog=catalog, max_hops=max_hops)

    # 3. Combine & T-18: Attach minimal Program Slices
    combined = sorted(
        [*pattern_findings, *taint_findings],
        key=lambda f: (f.file_path, f.start_line, f.start_col, f.catalogue_id),
    )
    sliced = attach_slices(combined, wg)

    return SecurityScanReport(
        root=wg.root,
        files_scanned=sorted(wg.files.keys()),
        max_hops=max_hops,
        findings=sliced,
        workspace_graph=wg,
    )
