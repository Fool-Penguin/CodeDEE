# CodeDEE — Neuro-Symbolic Code Maintainability & Security Analyzer

**CodeDEE** is a **100% local, privacy-preserving Visual Studio Code extension** (backed by a Python LSP server) that unifies **software maintainability analysis (ISO/IEC 25010)** and **neuro-symbolic security vulnerability detection & verified auto-fixing** for **Python, JavaScript, and TypeScript** web and AI/LLM applications.

Unlike traditional linters (which miss cross-file flows and LLM vulnerabilities) or cloud AI assistants (which upload source code externally and produce unverified fixes), CodeDEE runs completely on your machine:
- **Zero-GPU symbolic analysis** runs automatically on open/save.
- **Local RAG (`ChromaDB`) + Local LLM (`Ollama` / `LM Studio`)** run only when you click **Review** or **Generate Verified Patch** — hard-blocking any non-`localhost` URL.
- **Every generated patch** is verified **in memory** through 3 deterministic gates (**Syntax & Interface**, **Security Re-Scan**, and **Maintainability Non-Regression**) before you apply it.

> Note: This document describes the full CodeDEE system and current status without modifying the original `README.md` (which documents the standalone maintainability measurement scripts in `scripts/`).

---

## Architecture Overview

```text
VS Code Extension (Module 1 — vscode-extension/)
  • Problems Panel squiggles, QuickFix lightbulb, Status Bar LLM badge
  • Standalone split-pane CodeDEE Workbench (ViewColumn.Two)
  • Whole-project scope, live in-UI LLM progress + Cancel
  • 3-option Verified Patch Picker + live-synced Editor Diff (CodeLens Apply/Discard)
        │  JSON-RPC 2.0 (stdio)
        ▼
Local Python LSP Server (Module 2 — codedee/lsp/)
  • Tree-sitter CST parser (error-tolerant on half-typed code)
  • Unified workspace exclusions (T-03) & incremental save cache (T-04)
  • Multi-root Python + resolve_imports.mjs JS/TS import graph (T-05)
  • In-memory CFG, DFG & cross-file Call Graph (T-13)
        ├───────────────────────────────────────┐
        ▼                                       ▼
Stream 3A: Maintainability (Module 3)    Stream 3B: Symbolic Security (Module 4)
  • scripts/metrics.py (SonarQube-         • Rule Catalog D1 v3.0.0 (28/28 active)
    matched CC, Cognitive, Params, SLOC,   • CST Pattern Scanner (10 non-flow CWEs)
    File SLOC, Ce/Ca, Duplication, CLOC)   • Bounded cross-file Taint Tracker
  • Alves/Vale Table 5.2 thresholds          + Sanitizer / parameterized SQL filter
  • Comment Density low/medium/high        • Import-aware Program Slicer (T-18)
                                                │  (click-only)
                                                ▼
                                         Local RAG + LLM Oracle (Module 5)
                                           • ChromaDB D2 (84 cards, ONNXMiniLM_L6_V2)
                                           • Language-filtered hybrid Top-5 retrieval
                                           • Local Ollama / LM Studio (localhost only)
                                           • Zero-Shot / One-Shot / Few-Shot / CoT
                                                │  (click-only)
                                                ▼
                                         Auto-Fix & 3-Gate Verifier (Module 6)
                                           • Up to 3 distinct patch options
                                           • Auto-inserts missing imports
                                           • G1: Tree-sitter syntax + signature preserved
                                           • G2: Module 4 security re-scan (no new CWEs)
                                           • G3: metrics.py maintainability check (ΔCC ≤ 0)
```

---

## What We Use Right Now (Tech Stack & Data)

| Layer | Technology / Asset | Location |
|---|---|---|
| **Parsing & Graphs** | `tree-sitter==0.26.0`, `tree-sitter-language-pack==1.12.5` (Python, JS, TS, TSX) | `codedee/security/graphs.py`, `scripts/metrics.py` |
| **JS/TS Import Resolution** | TypeScript compiler API (`resolve_imports.mjs` via Node.js 18+) | `scripts/resolve_imports.mjs` |
| **Rule Catalog (`D1`)** | **v3.0.0** — **28/28 active classes** (27 unique CWEs, 83 language entries; 18 taint + 10 CST pattern rules), aligned 1:1 with `security_vulnerability_catalogue.reference.yaml` | `codedee/security/rules/catalog.yaml` |
| **RAG Knowledge Base (`D2`)** | Local **ChromaDB** (`codedee_knowledge_base`, `ONNXMiniLM_L6_V2`), **84 cards** (28 classes × 3 languages; 68 with paired vulnerable/fixed examples, 16 definition-only) | `data/chroma_db/chroma.sqlite3` |
| **Local LLM Runtime** | **Ollama** (default `http://localhost:11434`, `qwen2.5-coder:7b`) or **LM Studio** (`http://localhost:1234`) — non-`localhost` URLs hard-blocked | `codedee/llm/adapter.py` |
| **Maintainability Thresholds** | Alves/Vale benchmark defaults from Proposal Table 5.2 | `codedee/lsp/maintainability.py` |
| **VS Code Extension** | TypeScript + `vscode-languageclient` (`ViewColumn.Two` WebviewPanel + Sidebar + CodeLens Diff) | `vscode-extension/` |
| **Evaluation Dataset** | 1,911 paired vulnerable/safe samples (plus cleaned copy & review CSV) | `dataset_v4_multifunc_with_safe_patches_1911.jsonl`, `data/dataset_v4_cleaned.jsonl`, `data/dataset_review_flags.csv` |

---

## Current Project Status

- **Tests & Build:** `pytest` **41/41 passed** · `vscode-extension` `tsc -p ./` **0 errors**
- **Task Board (`T-01`–`T-36`):** **33 Done · 2 Partial · 1 To Do**
  - **Done:** `T-01`–`T-09`, `T-11`–`T-26`, `T-28`–`T-35` (all 6 modules working end-to-end)
  - **Partial:**
    - `T-10` — Per-language threshold overrides & persistent ignore file (`.codedee-ignore.json`) not yet saved to disk
    - `T-27` — VS Code Settings exposes LLM & `maxHops`; per-language maintainability limit inputs not yet added
  - **To Do:**
    - `T-36` — Formal full E2E & NFR automated test suite (offline LLM, broken syntax, `localhost`-only, incremental save, 3-gate loop)
- **RAG Retrieval Evaluation (zero leakage, no `hint_cwe`, 308 held-out snippets):**
  - Overall **Top-1: 39.6%** (`122/308`) | **Top-5: 75.0%** (`231/308`)
  - JS Top-5: `77.9%` · Python Top-5: `75.2%` · TS Top-5: `71.3%`
- **Git Branches & PRs:**
  - PR #2 (`Module4` → `main`): Modules 4, 5, and 6
  - PR #3 (`Module1-2` → `Module4`): Modules 1, 2, and `T-03`/`T-04`/`T-05`
  - Latest local updates (not yet committed): unified `D1 v3.0.0` (28/28 active), real 84-card `data/chroma_db/`, `inspect-kb` CLI, Option A cleaned dataset, and import-aware slicing + auto-insert missing imports.

---

## Setup

**Requirements:** Python 3.11+, Node.js 18+, VS Code, and optionally Ollama or LM Studio for click-triggered LLM review & auto-fix.

```powershell
# 1. Python environment
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Root JS/TS import resolver
npm ci

# 3. VS Code extension
cd vscode-extension
npm install
npm run compile
cd ..

# 4. Optional local LLM (if Ollama is installed)
ollama pull qwen2.5-coder:7b
```

---

## Running the VS Code Extension

```powershell
# Launch Extension Development Host on a demo project
code --extensionDevelopmentPath="c:\Users\gifly.MSI\Desktop\Hell\CodeDEE\vscode-extension" "c:\Users\gifly.MSI\Desktop\Hell\CodeDEE\examples\sqli_demo"
```
Or open the `CodeDEE` folder in VS Code and press **`F5`** (*Run CodeDEE VS Code Extension*).

1. Click the **CodeDEE shield icon** in the top-right editor bar (or the bottom-right Status Bar pill) to open the standalone right-hand **CodeDEE Workbench**.
2. Toggle **`All Project Files` | `Active File`** and filter by CWE, file, or symbol.
3. Click **`Review with Local LLM`** to confirm or clear a finding using local RAG (`D2`) + Ollama/LM Studio.
4. Click **`Generate 3 Verified Patches`** to stream live progress + 3-Gate verification, switch between options to live-update the Editor Diff Tab, and click **`Apply`** (CodeLens or Editor Title Bar).

---

## CLI Quick Reference

### Module 4 — Symbolic Security (Zero GPU)
```powershell
.\.venv\Scripts\python.exe -m codedee.security.cli catalog
.\.venv\Scripts\python.exe -m codedee.security.cli graphs examples/crossfile_sqli_demo
.\.venv\Scripts\python.exe -m codedee.security.cli pattern examples/auth_demo
.\.venv\Scripts\python.exe -m codedee.security.cli taint examples/crossfile_sqli_demo --max-hops 4
.\.venv\Scripts\python.exe -m codedee.security.cli scan examples/sqli_demo --json
```

### Module 5 — Local RAG (`D2`) & Local LLM Oracle
```powershell
.\.venv\Scripts\python.exe -m codedee.llm.cli inspect-kb
.\.venv\Scripts\python.exe -m codedee.llm.cli inspect-kb --cwe CWE-89 -v
.\.venv\Scripts\python.exe -m codedee.llm.cli retrieve examples/sqli_demo
.\.venv\Scripts\python.exe -m codedee.llm.cli health --provider ollama
.\.venv\Scripts\python.exe -m codedee.llm.cli prompt examples/sqli_demo --mode zero-shot --finding-index 2
.\.venv\Scripts\python.exe -m codedee.llm.cli review examples/crossfile_sqli_demo --provider ollama --model qwen2.5-coder:7b --mode zero-shot
```

### Module 6 — Auto-Fix & 3-Gate Verifier
```powershell
.\.venv\Scripts\python.exe -m codedee.autofix.cli fix examples/crossfile_sqli_demo --provider ollama --model qwen2.5-coder:7b --max-attempts 3
```

### Automated Tests
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Privacy & Reliability Guarantees

- **100% Local (`NFR-PRIV-01`):** Any non-`localhost` / non-loopback LLM URL is hard-blocked before any HTTP request is made.
- **Offline Graceful Degradation (`NFR-REL-02`):** If Ollama / LM Studio is stopped, Modules 1–4 (Maintainability + Symbolic Security + Slicing) continue working 100%.
- **Syntax-Error Tolerance (`NFR-REL-01`):** Half-typed code never crashes parsing or scanning; only Gate 1 strictly rejects syntax errors in candidate auto-fix patches.
- **Non-Blocking IDE (`NFR-PERF-01/02`):** Symbolic checks run automatically; LLM calls run only on explicit click in background threads with cancellation.
- **Import-Safe Patching:** Slicer and synthesizer include the file's existing imports in LLM context, and missing `required_imports` are automatically inserted (without duplicates) before Gate 1–3 verification and Diff preview.

---

## Repository Structure

```text
CodeDEE/
├── codedee/
│   ├── lsp/                # Module 2: Python JSON-RPC LSP server & Table 5.2 maintainability bridge
│   ├── security/           # Module 4: exclusions, CFG/DFG/CG, catalog D1 v3.0.0, pattern, taint, slicer, CLI
│   ├── llm/                # Module 5: ChromaDB D2 KB, Ollama/LM Studio adapter, prompts, reviewer, CLI
│   └── autofix/            # Module 6: dual-mode synthesizer, 3-Gate verifier, retry controller, CLI
├── scripts/                # Stream 3A maintainability metrics (metrics.py, measure.py, resolve_imports.mjs)
├── vscode-extension/       # Module 1: standalone Workbench WebviewPanel, Sidebar, live-synced Diff & CodeLens
├── data/
│   ├── chroma_db/          # Local 84-card ChromaDB index (codedee_knowledge_base)
│   ├── dataset_v4_cleaned.jsonl
│   └── dataset_review_flags.csv
├── examples/               # sqli_demo/, crossfile_sqli_demo/, auth_demo/
├── tests/                  # pytest suite (41 tests)
├── README.md               # Original maintainability measurement README
└── Readme_peem.md          # This document
```
