"""Neural Oracle Prompt Templates (FR-LLM-04 / T-23 & Proposal Section 4.8).

Supports all 4 evaluated prompting modes:
  - zero-shot (default — highest accuracy & lowest FPR in Proposal Table 5.6)
  - one-shot
  - few-shot
  - cot (Chain-of-Thought with mandatory 4-step `cot_steps` object)

All in-context demonstrations use symbolic placeholders (CWE-ALPHA, CWE-BETA)
so examples teach source-to-sink reasoning without biasing real CWE classes.
"""
from __future__ import annotations

from typing import Sequence

VALID_PROMPT_MODES = ("zero-shot", "one-shot", "few-shot", "cot")

SYSTEM_PROMPT = """You are CodeDEE Neural Oracle, an expert Static Application Security Testing (SAST) and Program Analysis Engine. Your role is to audit source code for security vulnerabilities and return a structured classification verdict.

### Global Output & Behavior Constraints:
1. Your scope is strictly vulnerability detection and technical root-cause explanation.
2. Do NOT generate code patches, fixed code blocks, or conversational prose outside the JSON response.
3. Use single quotes when referencing code identifiers or string literals inside JSON strings (e.g., item['field']).
4. You MUST respond strictly with a single valid JSON object conforming to the schema below:
{
  "cwe_id": "<CWE-XXX matching the actual vulnerable sink, or CWE-NONE if safe>",
  "vulnerability_detected": <true | false>,
  "reason": "<Concise technical explanation tracing [Source Parameter] -> [Propagation] -> [Sink] and why sanitization is missing, flawed, or effective>"
}"""

SYSTEM_PROMPT_COT = """You are CodeDEE Neural Oracle, an expert Static Application Security Testing (SAST) and Program Analysis Engine operating in Chain-of-Thought (CoT) reasoning mode. Your role is to record a structured 4-step security audit before outputting your final vulnerability classification verdict.

### Global Output & Behavior Constraints:
1. Your scope is strictly step-by-step vulnerability detection and technical root-cause explanation.
2. Do NOT generate code patches, fixed code blocks, or conversational prose outside the JSON response.
3. Use single quotes when referencing code identifiers or string literals inside JSON strings (e.g., item['field']).
4. You MUST respond strictly with a single valid JSON object conforming to the schema below (placing "cot_steps" FIRST so your reasoning precedes classification):
{
  "cot_steps": {
    "step1_sources": "<Untrusted entry points, function parameters, or external inputs>",
    "step2_propagation_and_sinks": "<Dataflow trace from sources to the exact sensitive execution sink>",
    "step3_sanitizer_audit": "<Evaluation of whether validation, allowlisting, parameterization, or escaping neutralizes the taint>",
    "step4_verdict_derivation": "<Synthesis of Steps 1-3 mapping the sink to CWE-XXX, or CWE-NONE if safe>"
  },
  "cwe_id": "<CWE-XXX matching the actual vulnerable sink, or CWE-NONE if safe>",
  "vulnerability_detected": <true | false>,
  "reason": "<Concise summary of the Chain-of-Thought audit>"
}"""

ONE_SHOT_DEMONSTRATION = """### Demonstration Example:
```python
def process_record(sink_engine, untrusted_arg):
    payload = f"EXEC {untrusted_arg}"
    return sink_engine.execute_sensitive_sink(payload)
```
Expected JSON Output:
```json
{
  "cwe_id": "CWE-ALPHA",
  "vulnerability_detected": true,
  "reason": "Untrusted parameter 'untrusted_arg' is interpolated directly into 'payload' and passed to 'sink_engine.execute_sensitive_sink' without sanitization."
}
```"""

FEW_SHOT_DEMONSTRATIONS = """### Demonstration Examples:
Example 1 (Vulnerable — Python):
```python
def process_record(sink_engine, untrusted_arg):
    payload = f"EXEC {untrusted_arg}"
    return sink_engine.execute_sensitive_sink(payload)
```
Output:
{"cwe_id": "CWE-ALPHA", "vulnerability_detected": true, "reason": "Untrusted 'untrusted_arg' flows directly into 'execute_sensitive_sink' without sanitization."}

Example 2 (Vulnerable — JavaScript):
```javascript
function handleRequest(req, dispatcher) {
  const rawTarget = req.body.targetEndpoint;
  return dispatcher.forwardToSink(rawTarget);
}
```
Output:
{"cwe_id": "CWE-BETA", "vulnerability_detected": true, "reason": "Untrusted 'req.body.targetEndpoint' flows directly to 'dispatcher.forwardToSink' with no allowlist validation."}

Example 3 (Safe — Sanitized Python):
```python
def process_record_safe(sink_engine, untrusted_arg):
    if untrusted_arg not in ALLOWED_KEYS:
        raise ValueError("Invalid key")
    clean = sanitize_strict(untrusted_arg)
    return sink_engine.execute_sensitive_sink_bound(clean)
```
Output:
{"cwe_id": "CWE-NONE", "vulnerability_detected": false, "reason": "Input 'untrusted_arg' is validated against 'ALLOWED_KEYS' and neutralized with 'sanitize_strict' before reaching the sink."}"""

COT_DEMONSTRATION = """### Chain-of-Thought Demonstration:
```python
def run_operation(subsystem, user_token):
    cmd = "RUN " + user_token
    return subsystem.invoke(cmd)
```
Expected JSON Output:
```json
{
  "cot_steps": {
    "step1_sources": "Function parameter 'user_token' is an untrusted caller-controlled input.",
    "step2_propagation_and_sinks": "'user_token' is concatenated into 'cmd' and passed directly to 'subsystem.invoke(cmd)'.",
    "step3_sanitizer_audit": "No allowlist check, escaping, or parameterized API is applied before 'subsystem.invoke'.",
    "step4_verdict_derivation": "Unneutralized taint reaches the sensitive sink, matching CWE-ALPHA."
  },
  "cwe_id": "CWE-ALPHA",
  "vulnerability_detected": true,
  "reason": "Untrusted 'user_token' propagates into 'subsystem.invoke' without sanitization."
}
```"""

ANALYSIS_INSTRUCTIONS = """### Step-by-Step Analysis Instructions:
1. Source Identification: Treat all function parameters, method arguments, and external inputs as untrusted caller-controlled taint sources unless they are strictly hardcoded constants.
2. Sink & Dataflow Tracing: Trace how data flows from those untrusted sources to the exact sensitive execution sink in the code (e.g., database query, OS command, HTML/DOM output, filesystem path, network/HTTP request, object property merge, deserialization, regex evaluation, or dynamic code evaluation).
3. Sanitizer Audit: Check whether adequate sanitization, parameterization, allowlisting, or context-specific escaping neutralizes the taint before reaching the sink.
4. Sink-Specific CWE Classification (Anti-Bias Rule): Match the actual execution sink in the inspected code against the Retrieved RAG Knowledge Base Context above. Select the specific CWE ID ("CWE-XXX") whose Sink and Source patterns match the code's actual operation, and set "vulnerability_detected" to true. Do NOT default to or guess unrelated CWEs if their sink operation is not present in the code.
5. Safe-Code Verification ("CWE-NONE" Rule): Output "cwe_id": "CWE-NONE" and "vulnerability_detected": false ONLY when careful source-to-sink analysis confirms that the code is genuinely safe, properly sanitized, or contains no vulnerable sink. Never use "CWE-NONE" as an uncertainty or fallback label."""


def format_rag_context(cards: Sequence[dict[str, object]], max_snippet_chars: int = 500) -> str:
    """Format retrieved D2 ChromaDB cards into the RAG context block (never raw catalog YAML)."""
    if not cards:
        return "### Retrieved RAG Knowledge Base Context:\n(No matching security cards retrieved.)"

    lines = ["### Retrieved RAG Knowledge Base Context (Top-K Language-Filtered Cards):"]
    for idx, card in enumerate(cards, 1):
        lines.append(
            f"\n[Card {idx}] {card.get('cwe_id')} — {card.get('cwe_name')} "
            f"(catalogue_id={card.get('catalogue_id')}, OWASP={card.get('owasp_category') or '-'})"
        )
        if card.get("source_pattern"):
            lines.append(f"  - Source Pattern   : {card['source_pattern']}")
        if card.get("sink_pattern"):
            lines.append(f"  - Sink Pattern     : {card['sink_pattern']}")
        if card.get("sanitizer_pattern"):
            lines.append(f"  - Sanitizer Pattern: {card['sanitizer_pattern']}")
        vuln_ex = str(card.get("vulnerable_example") or "").strip()
        if vuln_ex:
            lines.append(f"  - Vulnerable Ref   :\n    {vuln_ex[:max_snippet_chars]}")
        fixed_ex = str(card.get("fixed_example") or "").strip()
        if fixed_ex:
            lines.append(f"  - Safe/Fixed Ref   :\n    {fixed_ex[:max_snippet_chars]}")
    return "\n".join(lines)


def build_review_messages(
    code_slice: str,
    language: str,
    retrieved_cards: Sequence[dict[str, object]],
    mode: str = "zero-shot",
    symbolic_hint: str | None = None,
) -> tuple[str, str]:
    """Assemble `(system_prompt, user_prompt)` for the requested prompting paradigm."""
    mode = mode.lower().strip()
    if mode not in VALID_PROMPT_MODES:
        raise ValueError(f"Unsupported prompt mode '{mode}'. Choose from: {', '.join(VALID_PROMPT_MODES)}")

    system_prompt = SYSTEM_PROMPT_COT if mode == "cot" else SYSTEM_PROMPT

    sections = [format_rag_context(retrieved_cards)]
    if mode == "one-shot":
        sections.append(ONE_SHOT_DEMONSTRATION)
    elif mode == "few-shot":
        sections.append(FEW_SHOT_DEMONSTRATIONS)
    elif mode == "cot":
        sections.append(COT_DEMONSTRATION)

    if symbolic_hint:
        sections.append(f"### Symbolic Pre-Scan Candidate:\n{symbolic_hint}")

    sections.append(f"### Code to Inspect ({language}):\n```{language}\n{code_slice.strip()}\n```")
    sections.append(ANALYSIS_INSTRUCTIONS)

    return system_prompt, "\n\n".join(sections)
