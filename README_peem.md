# CodeDEE

Maintainability metrics for **Python, JavaScript and TypeScript**, computed with
[tree-sitter](https://tree-sitter.github.io/), including a project-internal **import graph** (coupling).
Metric definitions follow SonarQube where it defines them.

## Files

| File | Role |
|---|---|
| `scripts/metrics.py` | **Parser + metric calculation for one file.** `measure(path, source_bytes)` parses with tree-sitter and returns file SLOC/CLOC, every function (unit) with its metrics, and the file's import specifiers. No I/O, no other files needed. |
| `scripts/measure.py` | **Repository level.** Fetches a GitHub repo at a pinned commit, drops non-product files (tests, generated / vendored / minified code, examples / docs, build-tool config), runs `metrics.py` on every file, resolves imports into a file-level import graph (Ce / Ca), writes CSV + JSON. |
| `scripts/resolve_imports.mjs` | Resolves JS/TS import specifiers to repository files with the TypeScript compiler (tsconfig `paths` / `baseUrl`, `index` files, extensions, workspace packages). Called by `measure.py` through Node. |

## Metrics

| Level | Metric | Definition (short) |
|---|---|---|
| File | `sloc` | Rows with at least one code token (Python docstrings are comments) |
| File | `cloc` | Rows with comment text (letter/digit); leading license header not counted |
| File | `ce` | Efferent coupling: number of distinct project files this file imports |
| File | `ca` | Afferent coupling: number of project files that import this file |
| Function | `sloc` | Code rows of the function |
| Function | `cyclomatic` | 1 + decision points, as SonarQube counts them |
| Function | `cognitive` | Cognitive complexity (SonarSource white paper, as SonarQube implements it) |
| Function | `params` | Declared parameters (Python `self`/`cls` and TS `this:` not counted) |

Units: Python `def` / `async def` (a lambda belongs to its enclosing def); JS/TS function declarations and
expressions, arrow functions, generators and methods. Full rules are in the docstring of `scripts/metrics.py`.

### Import graph
1. `metrics.py` collects imports while parsing: Python `import` / `from ... import` / `importlib.import_module("...")`;
   JS/TS `import`, `export ... from`, `require()`, `import()`, `import x = require()`. Type-only imports
   (`import type`, Python `if TYPE_CHECKING:`) are flagged.
2. `measure.py` resolves them to files of the same repository:
   Python from the file's package (relative) or from project roots (dirs with `pyproject.toml`, `setup.py`,
   `requirements*.txt`, `manage.py`, and their `src/`); JS/TS through `resolve_imports.mjs`.
   Imports of external packages resolve to nothing and are ignored.
3. Edge A → B = file A imports file B (measured files only). Ce/Ca are the out/in degrees.

## Setup
Python 3.11+, git, Node.js 18+.
```
pip install -r requirements.txt
npm ci
```

## Usage

**Repositories** (`repos.csv` with columns `key,url,branch,sha`; see `repos.example.csv`):
```
python -I scripts/measure.py --repos=repos.example.csv --jobs=4
```
Output per repo in `output/repo_metrics/<key>/`:
- `files.csv`: `path, language, sloc, cloc, ce, ca`
- `functions.csv`: `path, language, name, kind, start_line, end_line, sloc, cyclomatic, cognitive, params, cognitive_sloc`
- `summary.json`: files measured / excluded (by reason), function count, unresolved imports, commit, tool versions

Repos that already have `summary.json` are skipped, so an interrupted run can be resumed.

**One file** (from Python):
```python
import sys; sys.path.insert(0, "scripts")
from metrics import measure
r = measure("app.py", open("app.py", "rb").read())
print(r.sloc, r.cloc, [(u.name, u.cyclomatic, u.cognitive, u.params) for u in r.units])
```

## Limits
- Input is a git repository at a commit (no local-folder mode yet).
- Imports through computed names (`require(variable)`, `sys.path` changes) are not resolved: Ce/Ca are lower bounds.
- Generated files without a header, path or minification marker are measured.
