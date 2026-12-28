"""CodeDEE Stream 3B — Symbolic Security Analysis (Module 4)."""
from .catalog import (
    CatalogError,
    LanguageRuleSet,
    PatternRule,
    RuleCatalog,
    VulnerabilityRule,
    load_catalog,
)
from .graphs import (
    CFGEdge,
    CFGNode,
    CallSite,
    DFGEdge,
    FileGraph,
    FunctionInfo,
    WorkspaceGraph,
    build_file_graph,
    build_workspace_graph,
)
from .pattern_scanner import Finding, scan_file, scan_source
from .scanner import SecurityScanReport, scan_workspace
from .slicer import attach_slices, slice_finding
from .taint_tracker import TaintStep, run_taint_analysis

__all__ = [
    "CFGEdge",
    "CFGNode",
    "CallSite",
    "CatalogError",
    "DFGEdge",
    "FileGraph",
    "Finding",
    "FunctionInfo",
    "LanguageRuleSet",
    "PatternRule",
    "RuleCatalog",
    "SecurityScanReport",
    "TaintStep",
    "VulnerabilityRule",
    "WorkspaceGraph",
    "attach_slices",
    "build_file_graph",
    "build_workspace_graph",
    "load_catalog",
    "run_taint_analysis",
    "scan_file",
    "scan_source",
    "scan_workspace",
    "slice_finding",
]
