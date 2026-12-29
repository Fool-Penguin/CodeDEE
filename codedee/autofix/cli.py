"""Interactive CLI to test Module 6 (3-Gate Verifier + Closed-Loop Auto-Fix).

Usage:
  # Test the 3-Gate Verifier directly on a candidate patched file (zero LLM):
  python -m codedee.autofix.cli verify <workspace> --patched-file <path> [--finding-index 0]

  # Run full closed-loop Auto-Fix (k <= 3) with local Ollama / LM Studio:
  python -m codedee.autofix.cli fix <workspace> [--finding-index 0] [--provider ollama|lmstudio] [--model qwen2.5-coder:7b] [--max-attempts 3] [--json]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from codedee.llm.adapter import LLMConfig, LocalLLMAdapter, LocalOnlyViolationError
from codedee.llm.kb import DEFAULT_CHROMA_DIR, DEFAULT_KB_DIR, SecurityKnowledgeBase
from codedee.security.scanner import scan_workspace

from .controller import generate_verified_security_patch
from .verifier import verify_patch


def _print_gates(gates: list[dict[str, object]]) -> None:
    for g in gates:
        badge = "PASS" if g["passed"] else "FAIL"
        print(f"    [{badge}] {g['gate']:18s}: {g['summary']}")


def cmd_verify(args: argparse.Namespace) -> int:
    report = scan_workspace(args.workspace, max_hops=args.max_hops)
    if not report.findings:
        print(f"No symbolic findings found in {args.workspace}.")
        return 0

    finding = report.findings[min(args.finding_index, len(report.findings) - 1)]
    patched_text = Path(args.patched_file).read_text(encoding="utf-8")

    # Infer enclosing function name if not specified
    fg = report.workspace_graph.files.get(finding.file_path)
    target_func = args.func
    if target_func is None and fg is not None:
        for fn in fg.functions.values():
            if fn.start_line <= finding.start_line <= fn.end_line:
                target_func = fn.name
                break

    ver = verify_patch(
        wg=report.workspace_graph,
        rel_file=finding.file_path,
        patched_file_text=patched_text,
        target_func=target_func,
        target_finding=finding,
        max_hops=args.max_hops,
    )
    print(f"Target Finding : {finding.cwe_id} ({finding.catalogue_id}) @ {finding.file_path}:{finding.start_line} (func={target_func})")
    print(f"Overall Result : {'VERIFIED (ALL 3 GATES PASSED)' if ver.passed else 'REJECTED'}")
    _print_gates([g.to_dict() for g in ver.gates])
    return 0 if ver.passed else 1


def cmd_fix(args: argparse.Namespace) -> int:
    try:
        adapter = LocalLLMAdapter(LLMConfig(provider=args.provider, base_url=args.url, model=args.model))
    except LocalOnlyViolationError as exc:
        print(f"PRIVACY BLOCKED (NFR-PRIV-01): {exc}")
        return 2

    report = scan_workspace(args.workspace, max_hops=args.max_hops)
    if not report.findings:
        print(f"No symbolic findings found in {args.workspace}.")
        return 0

    finding = report.findings[min(args.finding_index, len(report.findings) - 1)]
    kb = SecurityKnowledgeBase(persist_dir=args.persist_dir, kb_dir=args.kb_dir)
    kb.ensure_loaded()

    result = generate_verified_security_patch(
        wg=report.workspace_graph,
        finding=finding,
        adapter=adapter,
        kb=kb,
        max_attempts=args.max_attempts,
        max_hops=args.max_hops,
    )

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
        return 0 if result.verified else 1

    print("=" * 72)
    print(
        f"Auto-Fix Result : {'VERIFIED' if result.verified else 'REJECTED / SAFE FALLBACK'} "
        f"(attempts={result.attempts_used}/{result.max_attempts})"
    )
    print(f"Target          : {finding.cwe_id} ({finding.catalogue_id}) @ {result.file_path}:{result.start_line}-{result.end_line} (func={result.target_func})")
    print(f"Summary         : {result.message}")
    print("\n3-Gate Verification Results:")
    _print_gates(result.gates)

    if result.verified and result.unified_diff:
        print("\nVerified Unified Diff (ready for VS Code Side-by-Side Diff View):")
        print(result.unified_diff)
    elif result.attempt_history:
        print("\nAttempt History:")
        for att in result.attempt_history:
            print(f"  Attempt {att['attempt']} (passed={att['passed']}, latency={att['latency_ms']}ms): {att['summary']}")
            if att.get("feedback"):
                print(f"    Feedback: {att['feedback']}")
    print("=" * 72)
    return 0 if result.verified else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m codedee.autofix.cli",
        description="CodeDEE Module 6 (Auto-Fix Synthesizer & 3-Gate Verifier) CLI",
    )
    parser.add_argument("--kb-dir", default=str(DEFAULT_KB_DIR))
    parser.add_argument("--persist-dir", default=str(DEFAULT_CHROMA_DIR))
    sub = parser.add_subparsers(dest="command", required=True)

    p_ver = sub.add_parser("verify", help="Run 3-Gate Verifier directly on a candidate patched file (T-31)")
    p_ver.add_argument("workspace", help="Workspace folder or file")
    p_ver.add_argument("--patched-file", required=True, help="Path to candidate patched file")
    p_ver.add_argument("--finding-index", type=int, default=0)
    p_ver.add_argument("--func", default=None, help="Optional target function name")
    p_ver.add_argument("--max-hops", type=int, default=4)
    p_ver.set_defaults(func=cmd_verify)

    p_fix = sub.add_parser("fix", help="Run closed-loop Auto-Fix (k <= 3) with local LLM (T-30..T-34)")
    p_fix.add_argument("workspace", help="Workspace folder or file")
    p_fix.add_argument("--finding-index", type=int, default=0)
    p_fix.add_argument("--provider", default="ollama", choices=("ollama", "lmstudio"))
    p_fix.add_argument("--url", default=None)
    p_fix.add_argument("--model", default="qwen2.5-coder:7b")
    p_fix.add_argument("--max-attempts", type=int, default=3)
    p_fix.add_argument("--max-hops", type=int, default=4)
    p_fix.add_argument("--json", action="store_true")
    p_fix.set_defaults(func=cmd_fix)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
