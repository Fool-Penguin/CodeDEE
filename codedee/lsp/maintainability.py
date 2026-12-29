"""Maintainability Threshold Checker & Report Builder (FR-MNT-04 / FR-MNT-06).

Wraps `scripts/metrics.py` (`measure()`) with the Alves/Vale default thresholds
from Proposal Table 5.2 and produces structured function/file reports and
warning payloads for both LSP Diagnostics and the Unified Sidebar Webview.
"""
from __future__ import annotations

import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parents[2] / "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)
from metrics import duplicated_blocks, measure  # noqa: E402

# Proposal Table 5.2: Default thresholds shipped with CodeDEE (warn when value > limit)
DEFAULT_THRESHOLDS: dict[str, dict[str, float]] = {
    "python": {
        "cyclomatic": 11,
        "cognitive": 18,
        "params": 3,
        "function_sloc": 63,
        "file_sloc": 1029,
        "ce": 10,
        "ca": 5,
        "comment_density_high": 33.62,
    },
    "javascript": {
        "cyclomatic": 10,
        "cognitive": 8,
        "params": 2,
        "function_sloc": 88,
        "file_sloc": 707,
        "ce": 9,
        "ca": 3,
        "comment_density_high": 18.31,
    },
    "typescript": {
        "cyclomatic": 10,
        "cognitive": 8,
        "params": 2,
        "function_sloc": 97,
        "file_sloc": 578,
        "ce": 11,
        "ca": 3,
        "comment_density_high": 17.74,
    },
}


@dataclass(frozen=True)
class MaintainabilityWarning:
    warning_id: str
    file_path: str
    language: str
    func_name: str | None
    metric: str  # "cyclomatic" | "cognitive" | "params" | "sloc" | "file_sloc" | "duplicated_blocks" | "ce" | "ca"
    value: int
    limit: int
    start_line: int
    end_line: int
    message: str
    can_refactor: bool = True

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class FileMaintainabilityReport:
    file_path: str
    language: str
    sloc: int
    cloc: int
    ce: int
    ca: int
    duplicated_blocks: int
    comment_density: float
    comment_density_label: str  # "low" | "medium" | "high"
    thresholds: dict[str, float]
    functions: list[dict[str, object]] = field(default_factory=list)
    warnings: list[MaintainabilityWarning] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "file_path": self.file_path,
            "language": self.language,
            "sloc": self.sloc,
            "cloc": self.cloc,
            "ce": self.ce,
            "ca": self.ca,
            "duplicated_blocks": self.duplicated_blocks,
            "comment_density": round(self.comment_density, 2),
            "comment_density_label": self.comment_density_label,
            "thresholds": self.thresholds,
            "functions": self.functions,
            "warnings": [w.to_dict() for w in self.warnings],
        }


def _merged_thresholds(language: str, overrides: dict[str, Any] | None = None) -> dict[str, float]:
    base = dict(DEFAULT_THRESHOLDS.get(language, DEFAULT_THRESHOLDS["python"]))
    if overrides:
        lang_ov = overrides.get(language) if isinstance(overrides.get(language), dict) else overrides
        for k, v in (lang_ov or {}).items():
            if k in base and isinstance(v, (int, float)):
                base[k] = float(v)
    return base


def analyze_file_maintainability(
    file_path: str,
    source_text: str,
    ce: int = 0,
    ca: int = 0,
    threshold_overrides: dict[str, Any] | None = None,
) -> FileMaintainabilityReport | None:
    """Compute all 8 maintainability metrics and Table 5.2 warnings for one file."""
    source_bytes = source_text.encode("utf-8", "replace")
    result = measure(file_path, source_bytes)
    if result is None:
        return None

    lang = result.language
    limits = _merged_thresholds(lang, threshold_overrides)
    dup = duplicated_blocks(file_path, source_bytes) or 0

    total_lines = result.sloc + result.cloc
    density = (result.cloc / total_lines * 100.0) if total_lines > 0 else 0.0
    if density == 0.0:
        density_label = "low"
    elif density <= limits["comment_density_high"]:
        density_label = "medium"
    else:
        density_label = "high"

    warnings: list[MaintainabilityWarning] = []
    funcs_out: list[dict[str, object]] = []

    for u in result.units:
        cog = u.cognitive if u.cognitive is not None else 0
        funcs_out.append(
            {
                "name": u.name,
                "kind": u.kind,
                "start_line": u.start_line,
                "end_line": u.end_line,
                "sloc": u.sloc,
                "cyclomatic": u.cyclomatic,
                "cognitive": u.cognitive,
                "params": u.params,
            }
        )

        checks = [
            ("cyclomatic", u.cyclomatic, int(limits["cyclomatic"]), "Cyclomatic Complexity"),
            ("cognitive", cog, int(limits["cognitive"]), "Cognitive Complexity"),
            ("params", u.params, int(limits["params"]), "Parameter Count"),
            ("sloc", u.sloc, int(limits["function_sloc"]), "Function SLOC"),
        ]
        for metric_key, val, lim, label in checks:
            if val > lim:
                warnings.append(
                    MaintainabilityWarning(
                        warning_id=f"mnt:{file_path}:{u.start_line}:{metric_key}",
                        file_path=file_path,
                        language=lang,
                        func_name=u.name,
                        metric=metric_key,
                        value=val,
                        limit=lim,
                        start_line=u.start_line,
                        end_line=u.end_line,
                        message=f"{label} of '{u.name}' is {val} (exceeds {lang} threshold of {lim}).",
                        can_refactor=True,
                    )
                )

    if result.sloc > int(limits["file_sloc"]):
        warnings.append(
            MaintainabilityWarning(
                warning_id=f"mnt:{file_path}:1:file_sloc",
                file_path=file_path,
                language=lang,
                func_name=None,
                metric="file_sloc",
                value=result.sloc,
                limit=int(limits["file_sloc"]),
                start_line=1,
                end_line=1,
                message=f"File SLOC is {result.sloc} (exceeds {lang} threshold of {int(limits['file_sloc'])}).",
                can_refactor=False,
            )
        )

    if ce > int(limits["ce"]):
        warnings.append(
            MaintainabilityWarning(
                warning_id=f"mnt:{file_path}:1:ce",
                file_path=file_path,
                language=lang,
                func_name=None,
                metric="ce",
                value=ce,
                limit=int(limits["ce"]),
                start_line=1,
                end_line=1,
                message=f"Efferent coupling (Ce) is {ce} (exceeds {lang} threshold of {int(limits['ce'])}).",
                can_refactor=False,
            )
        )

    if ca > int(limits["ca"]):
        warnings.append(
            MaintainabilityWarning(
                warning_id=f"mnt:{file_path}:1:ca",
                file_path=file_path,
                language=lang,
                func_name=None,
                metric="ca",
                value=ca,
                limit=int(limits["ca"]),
                start_line=1,
                end_line=1,
                message=f"Afferent coupling (Ca) is {ca} (exceeds {lang} threshold of {int(limits['ca'])}).",
                can_refactor=False,
            )
        )

    if dup > 0:
        warnings.append(
            MaintainabilityWarning(
                warning_id=f"mnt:{file_path}:1:duplicated_blocks",
                file_path=file_path,
                language=lang,
                func_name=None,
                metric="duplicated_blocks",
                value=dup,
                limit=0,
                start_line=1,
                end_line=1,
                message=f"File contains {dup} duplicated code block(s) (>=100 tokens across >=10 lines).",
                can_refactor=False,
            )
        )

    return FileMaintainabilityReport(
        file_path=file_path,
        language=lang,
        sloc=result.sloc,
        cloc=result.cloc,
        ce=ce,
        ca=ca,
        duplicated_blocks=dup,
        comment_density=density,
        comment_density_label=density_label,
        thresholds=limits,
        functions=funcs_out,
        warnings=warnings,
    )
