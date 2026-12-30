"""CodeDEE Local Python JSON-RPC 2.0 Language Server (FR-LSP-01..06 / Module 2).

Communicates with the VS Code extension over stdio using standard LSP
`Content-Length` framing. Zero external LSP library required.

Standard LSP methods:
  - initialize / initialized / shutdown / exit
  - textDocument/didOpen, textDocument/didSave, textDocument/didClose
  - workspace/didChangeConfiguration
  - textDocument/codeAction  (Review with LLM / Generate Verified Patch / Ignore)
  - textDocument/publishDiagnostics (Maintainability + Symbolic Security on open/save)

Custom CodeDEE JSON-RPC requests (click-only LLM, cancellable):
  - codedee/getFileReport
  - codedee/reviewFinding
  - codedee/synthesizePatch
  - codedee/checkLlmHealth
  - codedee/cancelRequest
  - codedee/ignoreFinding
"""
from __future__ import annotations

import json
import sys
import threading
import urllib.parse
from pathlib import Path
from typing import Any

from codedee.autofix.controller import (
    generate_verified_patch_options,
    generate_verified_refactor_patch,
    generate_verified_security_patch,
)
from codedee.autofix.verifier import MaintainabilityViolation
from codedee.llm.adapter import LLMConfig, LocalLLMAdapter, LocalOnlyViolationError
from codedee.llm.kb import SecurityKnowledgeBase
from codedee.llm.reviewer import review_finding
from codedee.security.catalog import load_catalog
from codedee.security.graphs import WorkspaceGraph, build_workspace_graph, update_workspace_file
from codedee.security.pattern_scanner import Finding, detect_language, scan_source
from codedee.security.slicer import attach_slices
from codedee.security.taint_tracker import run_taint_analysis

from .maintainability import FileMaintainabilityReport, analyze_file_maintainability


def _uri_to_path(uri: str) -> Path:
    parsed = urllib.parse.urlparse(uri)
    path_str = urllib.parse.unquote(parsed.path)
    # Windows file:///c:/foo -> c:/foo
    if len(path_str) >= 3 and path_str[0] == "/" and path_str[2] == ":":
        path_str = path_str[1:]
    return Path(path_str).resolve()


def _path_to_uri(path: Path) -> str:
    return path.resolve().as_uri()


def _finding_id(f: Finding) -> str:
    return f"sec:{f.file_path}:{f.start_line}:{f.catalogue_id}"


class CodeDEELanguageServer:
    """In-process JSON-RPC 2.0 LSP server backing the CodeDEE VS Code extension."""

    def __init__(self, stdin: Any = None, stdout: Any = None) -> None:
        self._in = stdin or sys.stdin.buffer
        self._out = stdout or sys.stdout.buffer
        self._write_lock = threading.Lock()
        self._state_lock = threading.Lock()

        self.workspace_root: Path | None = None
        self.catalog = load_catalog()
        self._kb: SecurityKnowledgeBase | None = None

        # Live settings (updated via workspace/didChangeConfiguration without restart)
        self.settings: dict[str, Any] = {
            "llm": {
                "provider": "ollama",
                "url": "",
                "model": "qwen2.5-coder:7b",
                "promptMode": "zero-shot",
            },
            "security": {"maxHops": 4},
            "thresholds": {},
        }

        # Cached workspace analysis state (T-04 incremental save cache)
        self._wg: WorkspaceGraph | None = None
        self._open_docs: dict[str, str] = {}  # uri -> text
        self._pattern_findings_by_rel: dict[str, list[Finding]] = {}
        self._sec_findings_by_rel: dict[str, list[Finding]] = {}
        self._reviewed_by_id: dict[str, dict[str, object]] = {}
        self._mnt_by_rel: dict[str, FileMaintainabilityReport] = {}
        self._ignored_ids: set[str] = set()
        self._cancel_events: dict[str, threading.Event] = {}
        self._running = True

    # ------------------------------------------------------------------
    # JSON-RPC 2.0 Framing (stdio)
    # ------------------------------------------------------------------
    def _send(self, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        with self._write_lock:
            self._out.write(header + body)
            self._out.flush()

    def _send_response(self, req_id: Any, result: Any = None, error: dict[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id}
        if error is not None:
            msg["error"] = error
        else:
            msg["result"] = result
        self._send(msg)

    def _send_notification(self, method: str, params: dict[str, Any]) -> None:
        self._send({"jsonrpc": "2.0", "method": method, "params": params})

    def _read_message(self) -> dict[str, Any] | None:
        content_length = 0
        while True:
            line = self._in.readline()
            if not line:
                return None
            decoded = line.decode("ascii", errors="ignore").strip()
            if decoded == "":
                break
            if decoded.lower().startswith("content-length:"):
                content_length = int(decoded.split(":", 1)[1].strip())
        if content_length <= 0:
            return None
        body = self._in.read(content_length)
        if not body:
            return None
        return json.loads(body.decode("utf-8", errors="replace"))

    # ------------------------------------------------------------------
    # Core Analysis (Zero GPU — runs on open/save)
    # ------------------------------------------------------------------
    def _llm_adapter(self) -> LocalLLMAdapter:
        llm_cfg = self.settings.get("llm") or {}
        provider = str(llm_cfg.get("provider") or "ollama")
        url = str(llm_cfg.get("url") or "").strip() or None
        model = str(llm_cfg.get("model") or "qwen2.5-coder:7b")
        return LocalLLMAdapter(LLMConfig(provider=provider, base_url=url, model=model))

    def _get_kb(self) -> SecurityKnowledgeBase:
        if self._kb is None:
            self._kb = SecurityKnowledgeBase()
            self._kb.ensure_loaded()
        return self._kb

    def _rel_path(self, uri: str) -> tuple[Path, str]:
        abs_path = _uri_to_path(uri)
        root = self.workspace_root or abs_path.parent
        try:
            rel = abs_path.relative_to(root).as_posix()
        except ValueError:
            rel = abs_path.name
        return abs_path, rel

    def _analyze_workspace_for_uri(self, uri: str, text: str | None = None) -> tuple[str, list[Finding], FileMaintainabilityReport | None]:
        """Incremental update on open/save (FR-LSP-04 / T-04): re-parses ONLY the changed file."""
        abs_path, rel = self._rel_path(uri)
        scan_root = self.workspace_root or abs_path.parent
        max_hops = int((self.settings.get("security") or {}).get("maxHops", 4))

        file_text = text if text is not None else abs_path.read_text(encoding="utf-8", errors="replace")

        with self._state_lock:
            cached_wg = self._wg

        if cached_wg is not None and Path(cached_wg.root) == scan_root and rel in cached_wg.files:
            # Incremental path: update only `rel` in memory, reuse cached pattern & mnt for other files
            update_workspace_file(cached_wg, rel, file_text)
            wg = cached_wg
            fg = wg.files.get(rel)
            if fg is not None:
                self._pattern_findings_by_rel[rel] = scan_source(
                    rel, fg.source_text, catalog=self.catalog, language=fg.language
                )
            else:
                self._pattern_findings_by_rel.pop(rel, None)
        else:
            # Initial cold scan
            wg = build_workspace_graph(scan_root)
            if text is not None and rel in wg.files:
                update_workspace_file(wg, rel, text)
            self._pattern_findings_by_rel = {
                rpath: scan_source(rpath, fg.source_text, catalog=self.catalog, language=fg.language)
                for rpath, fg in sorted(wg.files.items())
            }

        all_patterns = [f for flist in self._pattern_findings_by_rel.values() for f in flist]
        taint_findings = run_taint_analysis(wg, catalog=self.catalog, max_hops=max_hops)
        combined = attach_slices([*all_patterns, *taint_findings], wg)

        by_rel: dict[str, list[Finding]] = {}
        for f in combined:
            by_rel.setdefault(f.file_path, []).append(f)

        # Update maintainability for `rel` (and any files whose Ca changed)
        ce = len(wg.import_edges.get(rel, set()))
        ca = sum(1 for targets in wg.import_edges.values() if rel in targets)
        mnt = analyze_file_maintainability(
            rel,
            file_text,
            ce=ce,
            ca=ca,
            threshold_overrides=self.settings.get("thresholds"),
        )

        with self._state_lock:
            self._wg = wg
            self._sec_findings_by_rel = by_rel
            if mnt is not None:
                self._mnt_by_rel[rel] = mnt

        return rel, by_rel.get(rel, []), mnt

    def _publish_diagnostics(self, uri: str, rel: str) -> None:
        diagnostics: list[dict[str, Any]] = []

        with self._state_lock:
            sec_findings = list(self._sec_findings_by_rel.get(rel, []))
            mnt = self._mnt_by_rel.get(rel)
            ignored = set(self._ignored_ids)
            reviewed = dict(self._reviewed_by_id)

        # Security diagnostics
        for f in sec_findings:
            fid = _finding_id(f)
            if fid in ignored:
                continue
            rev = reviewed.get(fid)
            if rev and rev.get("status") == "cleared_safe":
                continue

            sev_map = {"critical": 1, "high": 1, "medium": 2, "low": 3}
            status_tag = "LLM Confirmed" if (rev and rev.get("status") == "llm_confirmed") else "Symbolic"
            msg = f"[{status_tag}] {f.cwe_id} ({f.name}): {f.message}"
            if rev and rev.get("verdict"):
                msg = f"[LLM Confirmed] {f.cwe_id}: {rev['verdict'].get('reason', f.message)}"

            line0 = max(0, f.start_line - 1)
            end_line0 = max(line0, f.end_line - 1)
            diagnostics.append(
                {
                    "range": {
                        "start": {"line": line0, "character": max(0, f.start_col)},
                        "end": {"line": end_line0, "character": max(f.start_col + 1, f.end_col)},
                    },
                    "severity": sev_map.get(f.severity, 2),
                    "code": f.cwe_id,
                    "source": "CodeDEE Security",
                    "message": msg,
                    "data": {"kind": "security", "findingId": fid, "catalogueId": f.catalogue_id},
                }
            )

        # Maintainability diagnostics
        if mnt is not None:
            for w in mnt.warnings:
                if w.warning_id in ignored:
                    continue
                line0 = max(0, w.start_line - 1)
                diagnostics.append(
                    {
                        "range": {
                            "start": {"line": line0, "character": 0},
                            "end": {"line": line0, "character": 120},
                        },
                        "severity": 2,  # Warning
                        "code": w.metric,
                        "source": "CodeDEE Maintainability",
                        "message": w.message,
                        "data": {
                            "kind": "maintainability",
                            "warningId": w.warning_id,
                            "metric": w.metric,
                            "funcName": w.func_name,
                            "canRefactor": w.can_refactor,
                        },
                    }
                )

        self._send_notification(
            "textDocument/publishDiagnostics",
            {"uri": uri, "diagnostics": diagnostics},
        )

    # ------------------------------------------------------------------
    # LSP & Custom Request Handlers
    # ------------------------------------------------------------------
    def _handle_initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        root_uri = params.get("rootUri")
        if root_uri:
            self.workspace_root = _uri_to_path(root_uri)
        elif params.get("rootPath"):
            self.workspace_root = Path(params["rootPath"]).resolve()

        return {
            "capabilities": {
                "textDocumentSync": {"openClose": True, "change": 1, "save": {"includeText": True}},
                "codeActionProvider": True,
            },
            "serverInfo": {"name": "codedee-lsp", "version": "1.0.0"},
        }

    def _handle_open_or_save(self, uri: str, text: str | None) -> None:
        if detect_language(_uri_to_path(uri)) is None:
            return
        if text is not None:
            self._open_docs[uri] = text
        rel, _sec, _mnt = self._analyze_workspace_for_uri(uri, text=text)
        self._publish_diagnostics(uri, rel)

    def _handle_code_action(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        uri = params["textDocument"]["uri"]
        diags = (params.get("context") or {}).get("diagnostics") or []
        actions: list[dict[str, Any]] = []

        for d in diags:
            data = d.get("data") or {}
            kind = data.get("kind")
            if kind == "security":
                fid = data.get("findingId")
                actions.append(
                    {
                        "title": f"CodeDEE: Review {d.get('code')} with Local LLM",
                        "kind": "quickfix",
                        "diagnostics": [d],
                        "command": {
                            "title": "Review with LLM",
                            "command": "codedee.reviewFinding",
                            "arguments": [uri, fid],
                        },
                    }
                )
                actions.append(
                    {
                        "title": f"CodeDEE: Generate Verified Patch for {d.get('code')}",
                        "kind": "quickfix",
                        "diagnostics": [d],
                        "command": {
                            "title": "Generate Verified Patch",
                            "command": "codedee.synthesizePatch",
                            "arguments": [uri, fid, "security"],
                        },
                    }
                )
                actions.append(
                    {
                        "title": f"CodeDEE: Ignore {d.get('code')} Finding",
                        "kind": "quickfix",
                        "diagnostics": [d],
                        "command": {
                            "title": "Ignore Finding",
                            "command": "codedee.ignoreFinding",
                            "arguments": [uri, fid],
                        },
                    }
                )
            elif kind == "maintainability":
                wid = data.get("warningId")
                if data.get("canRefactor"):
                    actions.append(
                        {
                            "title": f"CodeDEE: Refactor '{data.get('funcName')}' ({data.get('metric')})",
                            "kind": "refactor",
                            "diagnostics": [d],
                            "command": {
                                "title": "Refactor Function",
                                "command": "codedee.synthesizePatch",
                                "arguments": [uri, wid, "refactor"],
                            },
                        }
                    )
                actions.append(
                    {
                        "title": f"CodeDEE: Ignore {data.get('metric')} Warning",
                        "kind": "quickfix",
                        "diagnostics": [d],
                        "command": {
                            "title": "Ignore Finding",
                            "command": "codedee.ignoreFinding",
                            "arguments": [uri, wid],
                        },
                    }
                )
        return actions

    def _handle_get_file_report(self, params: dict[str, Any]) -> dict[str, Any]:
        uri = params["uri"]
        abs_path, rel = self._rel_path(uri)
        if detect_language(abs_path) is None:
            return {"supported": False, "file_path": rel}

        text = self._open_docs.get(uri)
        rel, sec_findings, mnt = self._analyze_workspace_for_uri(uri, text=text)
        self._publish_diagnostics(uri, rel)

        with self._state_lock:
            ignored = set(self._ignored_ids)
            reviewed = dict(self._reviewed_by_id)

        sec_out: list[dict[str, object]] = []
        for f in sec_findings:
            fid = _finding_id(f)
            if fid in ignored:
                continue
            item = f.to_dict()
            item["finding_id"] = fid
            rev = reviewed.get(fid)
            if rev:
                item["status"] = rev["status"]
                item["can_autofix"] = rev["can_autofix"]
                item["verdict"] = rev.get("verdict")
                item["retrieved_cards"] = rev.get("retrieved_cards", [])
                item["latency_ms"] = rev.get("latency_ms")
            else:
                item["can_autofix"] = True  # Allow direct patch or review-first
            sec_out.append(item)

        mnt_dict = mnt.to_dict() if mnt else None
        if mnt_dict is not None:
            mnt_dict["warnings"] = [w for w in mnt_dict["warnings"] if w["warning_id"] not in ignored]

        return {
            "supported": True,
            "uri": uri,
            "file_path": rel,
            "maintainability": mnt_dict,
            "security": sec_out,
        }

    def _analyze_entire_workspace(
        self,
        override_uri: str | None = None,
        override_text: str | None = None,
    ) -> tuple[WorkspaceGraph, dict[str, list[Finding]], dict[str, FileMaintainabilityReport]]:
        """Analyze ALL supported files in the workspace for both Security and Maintainability."""
        scan_root = self.workspace_root
        if scan_root is None and override_uri:
            scan_root = _uri_to_path(override_uri).parent
        if scan_root is None:
            scan_root = Path.cwd().resolve()

        max_hops = int((self.settings.get("security") or {}).get("maxHops", 4))
        wg = build_workspace_graph(scan_root)

        if override_uri and override_text is not None:
            _, ov_rel = self._rel_path(override_uri)
            if ov_rel in wg.files:
                from codedee.security.graphs import build_file_graph

                fg = build_file_graph(ov_rel, override_text)
                if fg is not None:
                    wg.files[ov_rel] = fg

        # 1. Symbolic Security across ALL workspace files
        pattern_by_rel: dict[str, list[Finding]] = {}
        for rpath, fg in sorted(wg.files.items()):
            pattern_by_rel[rpath] = scan_source(
                rpath, fg.source_text, catalog=self.catalog, language=fg.language
            )
        all_patterns = [f for flist in pattern_by_rel.values() for f in flist]
        taint_findings = run_taint_analysis(wg, catalog=self.catalog, max_hops=max_hops)
        combined = attach_slices([*all_patterns, *taint_findings], wg)

        by_rel: dict[str, list[Finding]] = {}
        for f in combined:
            by_rel.setdefault(f.file_path, []).append(f)

        # 2. Maintainability across ALL workspace files
        mnt_by_rel: dict[str, FileMaintainabilityReport] = {}
        for rpath, fg in sorted(wg.files.items()):
            ce = len(wg.import_edges.get(rpath, set()))
            ca = sum(1 for targets in wg.import_edges.values() if rpath in targets)
            mnt = analyze_file_maintainability(
                rpath,
                fg.source_text,
                ce=ce,
                ca=ca,
                threshold_overrides=self.settings.get("thresholds"),
            )
            if mnt is not None:
                mnt_by_rel[rpath] = mnt

        with self._state_lock:
            self._wg = wg
            self._pattern_findings_by_rel = pattern_by_rel
            self._sec_findings_by_rel = by_rel
            self._mnt_by_rel = mnt_by_rel

        return wg, by_rel, mnt_by_rel

    def _publish_all_diagnostics(self, wg: WorkspaceGraph) -> None:
        root = Path(wg.root)
        for rpath in sorted(wg.files.keys()):
            uri = _path_to_uri(root / rpath)
            self._publish_diagnostics(uri, rpath)

    def _handle_get_workspace_report(self, params: dict[str, Any]) -> dict[str, Any]:
        active_uri = params.get("activeUri")
        wg, by_rel, mnt_by_rel = self._analyze_entire_workspace(
            override_uri=active_uri,
            override_text=self._open_docs.get(active_uri) if active_uri else None,
        )
        self._publish_all_diagnostics(wg)

        root = Path(wg.root)
        with self._state_lock:
            ignored = set(self._ignored_ids)
            reviewed = dict(self._reviewed_by_id)

        sec_out: list[dict[str, object]] = []
        for rpath in sorted(by_rel.keys()):
            f_uri = _path_to_uri(root / rpath)
            for f in by_rel[rpath]:
                fid = _finding_id(f)
                if fid in ignored:
                    continue
                item = f.to_dict()
                item["finding_id"] = fid
                item["file_uri"] = f_uri
                # Attach file_uri to every taint_path hop so clicking any cross-file hop opens that file
                if item.get("taint_path"):
                    item["taint_path"] = [
                        {**step, "file_uri": _path_to_uri(root / str(step["file_path"]))}
                        for step in item["taint_path"]  # type: ignore[union-attr]
                    ]
                rev = reviewed.get(fid)
                if rev:
                    item["status"] = rev["status"]
                    item["can_autofix"] = rev["can_autofix"]
                    item["verdict"] = rev.get("verdict")
                    item["retrieved_cards"] = rev.get("retrieved_cards", [])
                    item["latency_ms"] = rev.get("latency_ms")
                else:
                    item["can_autofix"] = True
                sec_out.append(item)

        mnt_files: list[dict[str, object]] = []
        all_mnt_warnings: list[dict[str, object]] = []
        total_sloc = 0
        densities: list[float] = []
        for rpath in sorted(mnt_by_rel.keys()):
            m = mnt_by_rel[rpath].to_dict()
            f_uri = _path_to_uri(root / rpath)
            m["file_uri"] = f_uri
            m["warnings"] = [
                {**w, "file_uri": f_uri}
                for w in m["warnings"]  # type: ignore[union-attr]
                if w["warning_id"] not in ignored
            ]
            mnt_files.append(m)
            all_mnt_warnings.extend(m["warnings"])  # type: ignore[arg-type]
            total_sloc += int(m["sloc"])  # type: ignore[arg-type]
            densities.append(float(m["comment_density"]))  # type: ignore[arg-type]

        active_rel = self._rel_path(active_uri)[1] if active_uri else None
        return {
            "workspace_root": str(root),
            "workspace_name": root.name,
            "active_uri": active_uri,
            "active_file": active_rel,
            "files_scanned": sorted(wg.files.keys()),
            "security": sec_out,
            "maintainability_files": mnt_files,
            "maintainability_warnings": all_mnt_warnings,
            "summary": {
                "files": len(wg.files),
                "total_sloc": total_sloc,
                "security_total": len(sec_out),
                "critical_high": sum(1 for x in sec_out if x["severity"] in ("critical", "high")),
                "llm_confirmed": sum(1 for x in sec_out if x["status"] == "llm_confirmed"),
                "mnt_warnings": len(all_mnt_warnings),
                "avg_comment_density": round(sum(densities) / len(densities), 1) if densities else 0.0,
            },
        }

    def _emit_progress(self, target_id: str, stage: str, cancel_id: str) -> None:
        self._send_notification(
            "codedee/progress",
            {"targetId": target_id, "stage": stage, "cancelId": cancel_id},
        )

    def _handle_review_finding(self, params: dict[str, Any], req_id: Any) -> dict[str, Any]:
        uri = params["uri"]
        finding_id = params["findingId"]
        cancel_token = str(params.get("cancelId") or req_id)
        cancel_ev = threading.Event()
        self._cancel_events[cancel_token] = cancel_ev

        try:
            self._emit_progress(finding_id, "Retrieving Top-5 language-filtered D2 RAG cards...", cancel_token)
            rel, sec_findings, _ = self._analyze_workspace_for_uri(uri, text=self._open_docs.get(uri))
            target = next((f for f in sec_findings if _finding_id(f) == finding_id), None)
            if target is None:
                return {"error": f"Finding '{finding_id}' not found."}

            adapter = self._llm_adapter()
            mode = str((self.settings.get("llm") or {}).get("promptMode") or "zero-shot")
            self._emit_progress(
                finding_id,
                f"Querying {adapter.provider} ({adapter.config.model}) in {mode} mode...",
                cancel_token,
            )
            reviewed = review_finding(
                target,
                kb=self._get_kb(),
                adapter=adapter,
                mode=mode,
                cancel_event=cancel_ev,
            )
            res_dict = reviewed.to_dict()
            with self._state_lock:
                self._reviewed_by_id[finding_id] = res_dict
            self._publish_diagnostics(uri, rel)
            return res_dict
        except LocalOnlyViolationError as exc:
            return {"error": str(exc), "privacyBlocked": True}
        finally:
            self._cancel_events.pop(cancel_token, None)

    def _handle_synthesize_patch(self, params: dict[str, Any], req_id: Any) -> dict[str, Any]:
        uri = params["uri"]
        target_id = params["targetId"]
        mode = str(params.get("mode") or "security")
        num_variants = int(params.get("numVariants") or 3)
        cancel_token = str(params.get("cancelId") or req_id)
        cancel_ev = threading.Event()
        self._cancel_events[cancel_token] = cancel_ev

        try:
            self._emit_progress(target_id, "Preparing target code block & D2 remediation context...", cancel_token)
            rel, sec_findings, mnt = self._analyze_workspace_for_uri(uri, text=self._open_docs.get(uri))
            wg = self._wg
            if wg is None:
                return {"verified": False, "options": [], "message": "Workspace graph unavailable."}

            adapter = self._llm_adapter()
            max_hops = int((self.settings.get("security") or {}).get("maxHops", 4))
            progress_cb = lambda msg: self._emit_progress(target_id, msg, cancel_token)

            if mode == "refactor":
                if mnt is None:
                    return {"verified": False, "options": [], "message": "Maintainability report unavailable."}
                warn = next((w for w in mnt.warnings if w.warning_id == target_id), None)
                if warn is None or not warn.func_name:
                    return {"verified": False, "options": [], "message": f"Refactor target '{target_id}' not found."}
                viol = MaintainabilityViolation(
                    file_path=warn.file_path,
                    language=warn.language,
                    func_name=warn.func_name,
                    metric=warn.metric,
                    current_value=warn.value,
                    limit=warn.limit,
                    start_line=warn.start_line,
                    end_line=warn.end_line,
                )
                return generate_verified_patch_options(
                    wg=wg,
                    adapter=adapter,
                    violation=viol,
                    catalog=self.catalog,
                    num_variants=num_variants,
                    max_hops=max_hops,
                    cancel_event=cancel_ev,
                    on_progress=progress_cb,
                )

            target = next((f for f in sec_findings if _finding_id(f) == target_id), None)
            if target is None:
                return {"verified": False, "options": [], "message": f"Security finding '{target_id}' not found."}

            return generate_verified_patch_options(
                wg=wg,
                adapter=adapter,
                finding=target,
                kb=self._get_kb(),
                catalog=self.catalog,
                num_variants=num_variants,
                max_hops=max_hops,
                cancel_event=cancel_ev,
                on_progress=progress_cb,
            )
        except LocalOnlyViolationError as exc:
            return {"verified": False, "options": [], "message": str(exc), "privacyBlocked": True}
        finally:
            self._cancel_events.pop(cancel_token, None)

    def _handle_check_health(self) -> dict[str, Any]:
        try:
            adapter = self._llm_adapter()
            return adapter.check_health().to_dict()
        except LocalOnlyViolationError as exc:
            return {
                "online": False,
                "provider": str((self.settings.get("llm") or {}).get("provider") or "ollama"),
                "base_url": str((self.settings.get("llm") or {}).get("url") or ""),
                "models": [],
                "error": str(exc),
                "privacyBlocked": True,
            }

    def _dispatch(self, msg: dict[str, Any]) -> None:
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        if method == "initialize":
            self._send_response(req_id, self._handle_initialize(params))
        elif method == "initialized":
            return
        elif method == "shutdown":
            self._send_response(req_id, None)
        elif method == "exit":
            self._running = False
        elif method == "textDocument/didOpen":
            doc = params["textDocument"]
            self._handle_open_or_save(doc["uri"], doc.get("text"))
        elif method == "textDocument/didSave":
            doc = params["textDocument"]
            self._handle_open_or_save(doc["uri"], params.get("text"))
        elif method == "textDocument/didClose":
            uri = params["textDocument"]["uri"]
            self._open_docs.pop(uri, None)
        elif method == "workspace/didChangeConfiguration":
            cfg = (params.get("settings") or {}).get("codedee") or params.get("settings") or {}
            if isinstance(cfg, dict):
                for section in ("llm", "security", "thresholds"):
                    if isinstance(cfg.get(section), dict):
                        self.settings[section] = {**self.settings.get(section, {}), **cfg[section]}
        elif method == "textDocument/codeAction":
            self._send_response(req_id, self._handle_code_action(params))
        elif method == "codedee/getFileReport":
            self._send_response(req_id, self._handle_get_file_report(params))
        elif method == "codedee/getWorkspaceReport":
            self._send_response(req_id, self._handle_get_workspace_report(params))
        elif method == "codedee/checkLlmHealth":
            self._send_response(req_id, self._handle_check_health())
        elif method == "codedee/ignoreFinding":
            uri = params["uri"]
            fid = params["findingId"]
            self._ignored_ids.add(fid)
            _, rel = self._rel_path(uri)
            self._publish_diagnostics(uri, rel)
            self._send_response(req_id, {"ignored": fid})
        elif method == "codedee/cancelRequest":
            cancel_id = str(params.get("cancelId") or "")
            if cancel_id in self._cancel_events:
                self._cancel_events[cancel_id].set()
            else:
                for ev in self._cancel_events.values():
                    ev.set()
            self._send_response(req_id, {"cancelled": True})
        elif method in ("codedee/reviewFinding", "codedee/synthesizePatch"):
            # Run click-only LLM requests on a worker thread so typing/save never blocks (NFR-PERF-01)
            def worker() -> None:
                try:
                    res = (
                        self._handle_review_finding(params, req_id)
                        if method == "codedee/reviewFinding"
                        else self._handle_synthesize_patch(params, req_id)
                    )
                    self._send_response(req_id, res)
                except Exception as exc:  # noqa: BLE001
                    self._send_response(req_id, error={"code": -32603, "message": str(exc)})

            threading.Thread(target=worker, daemon=True).start()
        elif req_id is not None:
            self._send_response(req_id, error={"code": -32601, "message": f"Method not found: {method}"})

    def serve_forever(self) -> None:
        while self._running:
            msg = self._read_message()
            if msg is None:
                break
            try:
                self._dispatch(msg)
            except Exception as exc:  # noqa: BLE001
                if msg.get("id") is not None:
                    self._send_response(msg["id"], error={"code": -32603, "message": str(exc)})


def main() -> None:
    CodeDEELanguageServer().serve_forever()


if __name__ == "__main__":
    main()
