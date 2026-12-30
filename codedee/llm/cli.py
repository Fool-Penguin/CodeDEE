"""Interactive CLI to run and inspect each Module 5 component directly.

Usage:
  python -m codedee.llm.cli index    [--kb-dir data/kb] [--reset]
  python -m codedee.llm.cli retrieve <file_or_dir> [--top-k 5]
  python -m codedee.llm.cli health   [--provider ollama|lmstudio] [--url http://localhost:11434]
  python -m codedee.llm.cli prompt   <file_or_dir> [--mode zero-shot|one-shot|few-shot|cot]
  python -m codedee.llm.cli review   <file_or_dir> [--provider ollama|lmstudio] [--model qwen2.5-coder:7b] [--mode zero-shot] [--json]
"""
from __future__ import annotations

import argparse
import json
import sys

from codedee.security.scanner import scan_workspace

from .adapter import LLMConfig, LocalLLMAdapter, LocalOnlyViolationError
from .kb import DEFAULT_CHROMA_DIR, DEFAULT_KB_DIR, SecurityKnowledgeBase, load_cards_from_dir, seed_cards_from_catalog
from .prompts import VALID_PROMPT_MODES, build_review_messages
from .reviewer import review_finding


def cmd_index(args: argparse.Namespace) -> int:
    kb = SecurityKnowledgeBase(persist_dir=args.persist_dir, kb_dir=args.kb_dir)
    external = load_cards_from_dir(args.kb_dir)
    source_label = f"external files in {args.kb_dir}" if external else "Rule Catalog D1 (83 starter cards)"
    cards = external if external else seed_cards_from_catalog()
    n = kb.index_cards(cards, reset=args.reset)
    print(f"Indexed {n} security cards from {source_label}")
    print(f"  Backend          : {kb.backend}")
    print(f"  Persist Dir      : {kb.persist_dir}")
    print(f"  Cards by Language: {kb.count_by_language()}")
    return 0


def cmd_inspect_kb(args: argparse.Namespace) -> int:
    kb = SecurityKnowledgeBase(persist_dir=args.persist_dir, kb_dir=args.kb_dir)
    kb.ensure_loaded()
    cards = list(kb._cards.values())
    if args.language:
        cards = [c for c in cards if c.language == args.language.lower()]
    if args.cwe:
        cards = [c for c in cards if c.cwe_id.upper() == args.cwe.upper()]
    cards.sort(key=lambda c: (c.cwe_id, c.language, c.catalogue_id))

    print(f"KB Backend: {kb.backend}")
    print(f"Total shown: {len(cards)} / {kb.count()} cards")
    print("=" * 72)
    for c in cards:
        has_ex = "YES" if c.vulnerable_example else "NO (definition-only)"
        print(f"{c.kb_id:28s} | {c.cwe_id:8s} | {c.language:10s} | example={has_ex}")
        if args.verbose:
            print(f"  Name      : {c.cwe_name}")
            print(f"  OWASP     : {c.owasp_category}")
            print(f"  Sources   : {c.source_pattern[:160]}")
            print(f"  Sinks     : {c.sink_pattern[:160]}")
            print(f"  Sanitizers: {c.sanitizer_pattern[:160]}")
            if c.vulnerable_example:
                print(f"  Vuln Ex   : {c.vulnerable_example[:200].replace(chr(10), ' ')}")
            if c.fixed_example:
                print(f"  Fixed Ex  : {c.fixed_example[:200].replace(chr(10), ' ')}")
            print("-" * 72)
    return 0


def cmd_retrieve(args: argparse.Namespace) -> int:
    kb = SecurityKnowledgeBase(persist_dir=args.persist_dir, kb_dir=args.kb_dir)
    kb.ensure_loaded()
    report = scan_workspace(args.target)
    if not report.findings:
        print(f"No symbolic findings in {args.target} to retrieve cards for.")
        return 0

    print(f"KB Backend: {kb.backend} ({kb.count()} cards loaded)")
    for idx, finding in enumerate(report.findings, 1):
        code = finding.code_slice or finding.snippet
        retrieved = kb.retrieve(code, language=finding.language, top_k=args.top_k, hint_cwe=finding.cwe_id)
        print("=" * 72)
        print(f"Finding [{idx}]: {finding.cwe_id} ({finding.catalogue_id}) @ {finding.file_path}:{finding.start_line} [{finding.language}]")
        print(f"Top-{len(retrieved)} Language-Filtered D2 Cards:")
        for rank, item in enumerate(retrieved, 1):
            c = item.card
            print(
                f"  {rank}. {c.cwe_id:8s} ({c.catalogue_id:15s}) | {c.cwe_name} "
                f"[hybrid={item.hybrid_score:.3f}, vec={item.vector_score:.3f}, sink={item.sink_score:.3f}]"
            )
    return 0


def cmd_health(args: argparse.Namespace) -> int:
    try:
        adapter = LocalLLMAdapter(LLMConfig(provider=args.provider, base_url=args.url, model=args.model))
    except LocalOnlyViolationError as exc:
        print(f"PRIVACY BLOCKED (NFR-PRIV-01): {exc}")
        return 2
    status = adapter.check_health()
    print(json.dumps(status.to_dict(), indent=2))
    return 0 if status.online else 1


def cmd_prompt(args: argparse.Namespace) -> int:
    kb = SecurityKnowledgeBase(persist_dir=args.persist_dir, kb_dir=args.kb_dir)
    kb.ensure_loaded()
    report = scan_workspace(args.target)
    if not report.findings:
        print(f"No symbolic findings in {args.target}.")
        return 0

    finding = report.findings[min(args.finding_index, len(report.findings) - 1)]
    code = finding.code_slice or finding.snippet
    cards = [c.to_dict() for c in kb.retrieve(code, language=finding.language, top_k=args.top_k, hint_cwe=finding.cwe_id)]
    hint = f"Symbolic scanner flagged {finding.cwe_id} ({finding.catalogue_id}) at {finding.file_path}:{finding.start_line}"
    sys_p, user_p = build_review_messages(code, finding.language, cards, mode=args.mode, symbolic_hint=hint)
    print(f"=== SYSTEM PROMPT ({args.mode}) ===")
    print(sys_p)
    print(f"\n=== USER PROMPT ({finding.file_path}:{finding.start_line} / {finding.cwe_id}) ===")
    print(user_p)
    return 0


def cmd_review(args: argparse.Namespace) -> int:
    try:
        adapter = LocalLLMAdapter(LLMConfig(provider=args.provider, base_url=args.url, model=args.model))
    except LocalOnlyViolationError as exc:
        print(f"PRIVACY BLOCKED (NFR-PRIV-01): {exc}")
        return 2

    kb = SecurityKnowledgeBase(persist_dir=args.persist_dir, kb_dir=args.kb_dir)
    kb.ensure_loaded()
    report = scan_workspace(args.target)

    results = [
        review_finding(f, kb=kb, adapter=adapter, mode=args.mode, top_k=args.top_k)
        for f in report.findings
    ]

    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
        return 0

    if not results:
        print("No symbolic findings to review.")
        return 0

    for idx, res in enumerate(results, 1):
        f = res.finding
        print("=" * 72)
        print(
            f"[{idx}] {f['cwe_id']} ({f['catalogue_id']}) @ {f['file_path']}:{f['start_line']} "
            f"-> status={res.status} | can_autofix={res.can_autofix}"
        )
        print(f"    Retrieved D2 cards: {[c['cwe_id'] for c in res.retrieved_cards]}")
        if res.verdict:
            print(f"    LLM Verdict       : {res.verdict['cwe_id']} (detected={res.verdict['vulnerability_detected']}, latency={res.latency_ms}ms)")
            print(f"    LLM Explanation   : {res.verdict['reason']}")
        if res.error:
            print(f"    Note / Offline    : {res.error}")
    print("=" * 72)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m codedee.llm.cli",
        description="CodeDEE Module 5 (Local RAG D2 + Local LLM Neural Oracle) CLI",
    )
    parser.add_argument("--kb-dir", default=str(DEFAULT_KB_DIR), help="Directory containing D2 card files (.jsonl/.json/.yaml)")
    parser.add_argument("--persist-dir", default=str(DEFAULT_CHROMA_DIR), help="Local ChromaDB persistence directory")
    sub = parser.add_subparsers(dest="command", required=True)

    p_idx = sub.add_parser("index", help="Build/rebuild local ChromaDB D2 store (T-20)")
    p_idx.add_argument("--reset", action="store_true", help="Clear existing collection before indexing")
    p_idx.set_defaults(func=cmd_index)

    p_ins = sub.add_parser("inspect-kb", help="Browse cards stored in local ChromaDB SQLite (T-20)")
    p_ins.add_argument("--language", default=None, help="Filter by python|javascript|typescript")
    p_ins.add_argument("--cwe", default=None, help="Filter by CWE ID (e.g. CWE-89)")
    p_ins.add_argument("--verbose", "-v", action="store_true", help="Show sources, sinks, sanitizers & examples")
    p_ins.set_defaults(func=cmd_inspect_kb)

    p_ret = sub.add_parser("retrieve", help="Run language-filtered hybrid Top-K retrieval (T-21)")
    p_ret.add_argument("target", help="File or folder to scan and retrieve D2 cards for")
    p_ret.add_argument("--top-k", type=int, default=5)
    p_ret.set_defaults(func=cmd_retrieve)

    p_h = sub.add_parser("health", help="Check local Ollama / LM Studio health & localhost guard (T-22)")
    p_h.add_argument("--provider", default="ollama", choices=("ollama", "lmstudio"))
    p_h.add_argument("--url", default=None)
    p_h.add_argument("--model", default="qwen2.5-coder:7b")
    p_h.set_defaults(func=cmd_health)

    p_pr = sub.add_parser("prompt", help="Inspect assembled RAG + Neural Oracle prompt (T-23)")
    p_pr.add_argument("target", help="File or folder to scan")
    p_pr.add_argument("--mode", default="zero-shot", choices=VALID_PROMPT_MODES)
    p_pr.add_argument("--top-k", type=int, default=5)
    p_pr.add_argument("--finding-index", type=int, default=0, help="0-based index of finding to inspect")
    p_pr.set_defaults(func=cmd_prompt)

    p_rev = sub.add_parser("review", help="Run end-to-end Module 4 -> Module 5 LLM review (T-24)")
    p_rev.add_argument("target", help="File or folder to scan & review")
    p_rev.add_argument("--provider", default="ollama", choices=("ollama", "lmstudio"))
    p_rev.add_argument("--url", default=None)
    p_rev.add_argument("--model", default="qwen2.5-coder:7b")
    p_rev.add_argument("--mode", default="zero-shot", choices=VALID_PROMPT_MODES)
    p_rev.add_argument("--top-k", type=int, default=5)
    p_rev.add_argument("--json", action="store_true")
    p_rev.set_defaults(func=cmd_review)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
