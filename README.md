# wholeaudit

[![CI](https://github.com/arman1o1/wholeaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/arman1o1/wholeaudit/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Zero-dependency whole-repository + git-history cross-file invariant, doc-drift, and security auditor with deterministic local `file:line:quote` citation verification for 1M–4M context LLMs.**

Single-file linters catch syntax patterns, and PR bots only inspect isolated diffs. `wholeaudit` packs an **entire repository** (1-indexed line-numbered source, docs, configs, tests, and recent `git log --stat`) into a single mega-context pass against any OpenAI-compatible 1M–4M model (defaulting to **SubQ Savant 1.4**), then **programmatically verifies every cited `file:line:quote` against your local checkout on disk** to eliminate hallucinated findings before exporting **JSON, Markdown, HTML, and GitHub Code Scanning SARIF 2.1.0**.

## Live Showcase: Auditing `encode/httpx` (111 Files, 380K Tokens, \$0.01)

Run live against `encode/httpx` (`subq-savant-1.4`, `reasoning_effort=low`, `max_tokens=24576`) on December 14, 2026. Full verified outputs (`report.json`, `report.md`, `report.html`, `report.sarif`, and sanitized `cassette.jsonl`) are bundled in [`examples/httpx-audit/`](examples/httpx-audit/), and the interactive HTML dashboard is published at **[arman1o1.github.io/wholeaudit](https://arman1o1.github.io/wholeaudit/)**.

- **Scope:** 111 files + 25-commit git history (`380,681` prompt tokens; `380,672` cached = **99.998% prefix cache hit**, **2.39s TTFT**, est. cost **\$0.0107**)
- **Verification:** **11 / 11 findings verified** (**100.0% exact `file:line:quote` citation match rate** against disk)
- **Highlights caught in one pass:**
  - **`WA-001` (`reliability`, verified `exact`):** `DigestAuth._parse_challenge()` (`httpx/_auth.py:238-240`) passes empty values from a malformed `WWW-Authenticate: Digest realm=` header to `httpx._utils.unquote()` (`httpx/_utils.py:91-92`), which unconditionally indexes `value[0]` and crashes with `IndexError` instead of raising `httpx.ProtocolError`.
  - **`WA-002`–`WA-011` (`doc_drift`, verified `exact`):** 10 real cross-file contradictions across 14 doc, config, and source files (`README.md`, `pyproject.toml`, `CHANGELOG.md`, `docs/index.md`, `docs/api.md`, `docs/advanced/transports.md`, `docs/advanced/event-hooks.md`, `docs/compatibility.md`, `docs/troubleshooting.md`, `httpx/_client.py`, `httpx/_models.py`, `httpx/_urls.py`, `httpx/_transports/base.py`, and `httpx/_transports/wsgi.py`), including stale Python 3.9+ / `sniffio` claims, removed `Response.next()` / `URL.authority` / `Client(app=...)` APIs, and contradicting event-hook mutation docs.

## Quickstart

Requires Python 3.11+. Zero third-party runtime dependencies.

```bash
uv venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1

uv pip install -e ".[dev]"
```

### 1. Inspect a Repository's Token Budget

```bash
wholeaudit pack /path/to/repo --git-commits 25
```

### 2. Run a Live Whole-Repo Audit + Local Verification

```bash
export SUBQ_API_KEY="your-key-here"

wholeaudit audit /path/to/repo \
  --model subq-savant-1.4 \
  --base-url https://api.subq.ai/v1 \
  --reasoning-effort low \
  --max-tokens 24576 \
  --record-cassette runs/cassette.jsonl \
  --out-json runs/report.json \
  --out-md runs/report.md \
  --out-html runs/report.html \
  --out-sarif runs/report.sarif \
  --strict-grounding \
  --fail-on high
```

### 3. Re-Verify Existing Findings After Fixes or Render SARIF/HTML

```bash
# Re-check every file:line:quote citation against an updated checkout (require 100% grounding)
wholeaudit verify examples/httpx-audit/report.json /path/to/httpx --strict-grounding --out-json verified.json

# Re-render Markdown, HTML, or SARIF 2.1.0 from JSON
wholeaudit report examples/httpx-audit/report.json --verified-only --strict-grounding --out-sarif audit.sarif --out-html audit.html
```

## Architecture

- `src/wholeaudit/packer.py` – Deterministic 1-indexed line-numbered repo packer (docs → configs → source → tests) with `.gitignore` awareness (`git ls-files --cached --others --exclude-standard`, overridable via `--no-gitignore`), binary/lockfile filtering, and `git log --stat` injection.
- `src/wholeaudit/verifier.py` – Local grounding engine validating file containment (`os.path.commonpath`), line bounds, and exact or shifted verbatim quotes on disk (with `--strict-grounding` requiring `grounding_ratio == 1.0`).
- `src/wholeaudit/client.py` – Zero-dependency SSE streaming OpenAI-compatible client (omits `temperature` for reasoning models, defaults to `max_tokens=24576`, fails loudly on reasoning-budget truncation or malformed/empty JSON) + sanitized VCR cassette store.
- `src/wholeaudit/report.py` – Strict JSON (`allow_nan=False`), GitHub Code Scanning **SARIF 2.1.0**, Markdown, and zero-CDN HTML dashboard renderers.
- `src/wholeaudit/cli.py` – `pack`, `audit`, `verify`, and `report` subcommands with CI severity gating (`--fail-on`).

## Development & Testing

```bash
ruff check src tests
ruff format --check src tests
pytest -v
```

## License

MIT License. See [LICENSE](LICENSE).
