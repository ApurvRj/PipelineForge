# PipelineForge: Repo-to-CI/CD Pipeline Generator

> Analyzes a GitHub repository from verified manifest facts, generates a least-privilege **GitHub Actions** (or experimental **Harness**) CI/CD pipeline with optional **Groq LLM** refinement and a validate/repair loop, and flags risky or uncertain outputs for human review.

![status](https://img.shields.io/badge/status-live--ready-38e8ff) ![python](https://img.shields.io/badge/python-3.11+-blue) ![tests](https://img.shields.io/badge/tests-49%20passed-brightgreen)

## What It Does

- **Deterministic manifest analysis** (`app/analyzers/scanner.py`): extracts language(s), runtime versions, build tools, lockfiles (`uv.lock`, `poetry.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`), test frameworks, linters (`ruff`, `flake8`, `eslint`), Java wrappers (`mvnw`/`gradlew` vs. `mvn`/`gradle`), Node `scripts`, Dockerfiles, monorepo/multi-service layouts, and the exact **evidence file** behind each detection.
- **Serverless GitHub fetcher** (`app/fetcher.py`): downloads repositories via `codeload.github.com` HTTPS tarballs (no `git` binary needed — runs cleanly on Vercel). Supports `/tree/<branch>` URLs, explicit `branch`, optional read-only `GITHUB_TOKEN` for private repos, commit-SHA resolution, strict redirect allowlists, Tar-Slip protection, and streaming byte/file caps.
- **Grounded YAML synthesis** (`app/generator.py`): emits GitHub Actions workflows with `permissions: contents: read`, `concurrency` cancellation, `timeout-minutes`, version-pinned actions, dependency caching, optional **lint**, **security** (`gitleaks` + dependency audit), and placeholder **deploy** stages, plus a rationale list explaining every choice. Harness YAML is available and explicitly labelled **Experimental**.
- **Optional Groq LLM refinement + repair loop** (`app/llm.py`): uses **Groq** (`llama-3.3-70b-versatile` via stdlib HTTPS, zero extra SDKs) with compact token-saving prompts, `max_tokens: 1500`, prompt-injection isolation (`<repo_facts trusted="false">`), per-IP rate limiting, a UTC daily call cap, capped repair attempts, and automatic fallback to the verified deterministic baseline.
- **Honest validation & secret scanning** (`app/validator.py`): unique-key `SafeLoader`, alias-bomb guard, strict allowed GitHub Actions step keys (catches hallucinated keys like `name_prefix:`), `needs:` dependency checks, unpinned/floating ref checks, risky `github.event.*` / `curl | sh` blocking, hard-coded secret detection, and automatic **`actionlint`** execution when installed on `PATH`. The UI reports the exact engine that ran (`actionlint`, `schema+semantic`, or `harness-schema`).
- **Live editor with protected baseline copy** (`ui/`): architectural dark-mode single-screen workspace with 4 one-click sample repos, step-by-step loading progress, `Edit` / `Original` / `Diff` tabs, real-time `POST /validate`, **`Reset to generated`**, `Save` & `Copy`, and a dedicated **`/info`** architecture page with an inline SVG flowchart.
- **Commit-SHA TTL caching** (`app/cache.py`): caches non-fallback responses by `(repo_url, branch, commit_sha, target, options)` to avoid repeat downloads and LLM calls.

## Architecture

```mermaid
flowchart LR
    A["POST /run<br/>URL · branch · options"] --> B["Security & Rate Limit<br/>URL allowlist · 64 KB cap"]
    B --> C{"SHA Cache Hit?"}
    C -- Yes --> J["Return Cached Response"]
    C -- No --> D["GitHub Tarball Fetcher<br/>HTTPS · Tar-Slip & SSRF guards"]
    D --> E["Manifest Scanner<br/>Py / Node / Java / Docker<br/>Prompt-injection check"]
    E --> F["Baseline Generator<br/>Grounded YAML + rationale"]
    F --> G{"Groq AI Enabled?"}
    G -- Yes --> H["Groq Refine + Repair Loop<br/>Rate limit · Daily cap · Fallback"]
    G -- No --> I["Validator & Secret Scan<br/>actionlint or schema+semantic"]
    H --> I
    I --> K{"Confidence Gate"}
    K -- Clear --> L["status: generated"]
    K -- Risky / Uncertain --> M["status: needs_human_review"]
```

## API Contract

### `POST /run`

Request:
```json
{
  "input": {
    "repo_url": "https://github.com/ApurvRj/migratemate",
    "target": "github_actions",
    "options": {
      "use_llm": true,
      "include_lint": false,
      "include_security": true,
      "include_deploy": false,
      "environment": "staging",
      "branch": null
    }
  }
}
```

Response:
```json
{
  "run_id": "uuid",
  "tool": "pipelineforge",
  "status": "generated",
  "confidence": 0.95,
  "needs_human_review": false,
  "review_reasons": [],
  "artifacts": {
    "pipeline_yaml": "name: CI\n...",
    "detected": {
      "language": "python",
      "build_tool": "pyproject",
      "test_framework": "pytest",
      "dockerfile": false,
      "languages": ["python"],
      "versions": { "python": "3.11" },
      "evidence": {
        "language": "pyproject.toml",
        "version": "pyproject.toml (requires-python)"
      },
      "lockfile": null,
      "linter": null,
      "monorepo": false,
      "services": [],
      "has_wrapper": false,
      "scripts": {}
    }
  },
  "report": {
    "schema_valid": true,
    "validator_engine": "schema+semantic",
    "generation_mode": "groq",
    "llm_model": "llama-3.3-70b-versatile",
    "warnings": [],
    "repairs_needed": 0,
    "stages": ["build", "test", "scan"],
    "assumptions": [],
    "explanations": [],
    "commit_sha": "9f4e2087e03b",
    "branch": null,
    "cached": false
  }
}
```

Other routes:
- `POST /validate` — real-time validation for live-edited YAML (`valid`, `validator_engine`, `errors`, `warnings`, `secret_findings`, `used_actionlint`).
- `GET /` — Generator UI.
- `GET /info` — Architecture overview, inline SVG flowchart, security matrix, and limitations.
- `GET /health` — Liveness check.

## Security Controls

- **URL / SSRF lockdown:** accepts only clean `https://github.com/<owner>/<repo>` (or `/tree/<branch>`) URLs; validates redirects stay on GitHub HTTPS hosts.
- **Local paths disabled by default:** enable only for local testing via `PIPELINEFORGE_ALLOW_LOCAL_REPOS=true` and optional `PIPELINEFORGE_ALLOWED_REPO_ROOT`.
- **Tar-Slip & bomb protection:** blocks `..` / absolute paths, skips symlinks/hardlinks/devices, enforces streaming byte (`50 MB`) and file-count (`2,500`) caps.
- **Prompt-injection defense:** strips ANSI/control/Unicode bidi overrides, scans manifests & READMEs for override/exfiltration/`curl | sh` patterns (flagging for human review), and isolates structured facts inside `<repo_facts trusted="false">` delimiters — never sending raw READMEs to the LLM.
- **Hard-coded secret scan:** flags literal API keys, tokens, private keys, and credential assignments while permitting `${{ secrets.* }}` and Harness secret expressions.
- **Rate limiting & spend caps:** separate per-IP sliding-window limiters for `/run`, `/validate`, and LLM calls, plus a UTC daily LLM call cap, request payload caps (`64 KB` / `192 KB`), strict Pydantic `extra="forbid"`, optional constant-time `X-API-Key` auth, and hardened HTTP headers (`CSP`, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, `no-store`).

## Project Structure

```text
PipelineForge/
├── app/
│   ├── analyzers/scanner.py   # Manifest, version, wrapper, monorepo & injection scanner
│   ├── api.py                 # FastAPI routes, security middleware & rate limiting
│   ├── cache.py               # Bounded LRU/TTL commit-SHA cache
│   ├── engine.py              # Shared synthesis, LLM, validation & gating flow
│   ├── fetcher.py             # Serverless GitHub HTTPS tarball fetcher
│   ├── generator.py           # Grounded GitHub Actions & experimental Harness YAML
│   ├── llm.py                 # Groq REST client, rate limit, daily cap & repair loop
│   ├── models.py              # Shared Pydantic request/response contracts
│   ├── security.py            # URL/branch/path validation, sanitizer, secret scanner, limiter
│   └── validator.py           # Unique-key YAML, semantic rules, step-key & actionlint checks
├── eval/
│   ├── cases.jsonl            # 18 labelled synthetic evaluation cases
│   ├── run_eval.py            # Standalone CLI eval runner
│   └── RESULTS.md             # Honest baseline evaluation report
├── tests/                     # 49 unit, security, quality, fetcher & mocked LLM tests
├── ui/
│   ├── index.html             # Single-screen Generator workspace
│   ├── info.html              # Architecture info page with SVG flowchart
│   ├── app.js                 # Live editor, Diff, Reset to generated, samples & progress
│   ├── styles.css             # Dark architectural theme
│   └── icon.svg               # SVG app icon / favicon
├── pyproject.toml             # Includes [tool.vercel] entrypoint = "app.api:app"
├── requirements.txt           # Lean runtime deps for Vercel
├── .env.example
└── .vercelignore
```

## Local Setup

```bash
git clone https://github.com/ApurvRj/PipelineForge.git
cd PipelineForge
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
# Optional: brew install actionlint

cp .env.example .env   # Add GROQ_API_KEY (optional) and other settings
uvicorn app.api:app --reload
```

### Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `GROQ_API_KEY` | _(unset)_ | Optional Groq key for LLM refinement & repair (falls back to deterministic YAML if unset) |
| `GROQ_MODEL` | `llama-3.3-70b-versatile` | Groq model ID |
| `GITHUB_TOKEN` | _(unset)_ | Optional read-only token for private repos & higher GitHub API rate limits |
| `PIPELINEFORGE_API_KEY` | _(unset)_ | Optional `X-API-Key` enforcement on API routes |
| `PIPELINEFORGE_RATE_LIMIT_PER_MIN` | `10` | Per-IP `/run` limit |
| `PIPELINEFORGE_VALIDATE_RATE_LIMIT_PER_MIN` | `60` | Per-IP `/validate` limit |
| `PIPELINEFORGE_LLM_RATE_LIMIT_PER_MIN` | `5` | Per-IP LLM call limit |
| `PIPELINEFORGE_LLM_DAILY_LIMIT` | `100` | UTC daily cap across LLM + repair calls |
| `PIPELINEFORGE_LLM_MAX_REPAIRS` | `2` | Max LLM validation-repair retries |
| `PIPELINEFORGE_MAX_REPO_MB` | `50` | Max downloaded/extracted repo size (MB) |
| `PIPELINEFORGE_TRUST_PROXY` | `false` | Set `true` behind Vercel's edge proxy to read `X-Forwarded-For` |
| `PIPELINEFORGE_ALLOW_LOCAL_REPOS` | `false` | Keep `false` in production; allows local filesystem paths when `true` |
| `PIPELINEFORGE_CACHE_TTL_SECONDS` | `900` | Result cache TTL (seconds) |

## Test & Evaluate

```bash
pytest -v                 # 49 unit, security, fetcher, quality & mocked LLM tests
python eval/run_eval.py   # 18-case offline synthetic evaluation suite
node --check ui/app.js    # Frontend syntax check
```

Latest offline eval ([`eval/RESULTS.md`](eval/RESULTS.md) — **18 synthetic cases labelled by author**):
- Detection accuracy: **18 / 18 (100%)**
- Valid on 1st pass (`schema+semantic` / `harness-schema`): **18 / 18 (100%)**
- Required stages match: **18 / 18 (100%)**
- Human-review gate accuracy: **18 / 18 (100%)**
- Hard-coded secrets found: **0 / 18**
- Avg. runtime: **1.53 ms**

## Deploy on Vercel

Configured for Vercel's native zero-config FastAPI runtime (`[tool.vercel] entrypoint = "app.api:app"` in `pyproject.toml`). Import the GitHub repo in Vercel, add `GROQ_API_KEY` and `PIPELINEFORGE_TRUST_PROXY=true` in **Project Settings → Environment Variables**, and deploy.

## Current Limitations

- **No bundled `actionlint` on Vercel:** runs full YAML + semantic + step-key + secret checks everywhere, and invokes `actionlint` automatically when installed locally.
- **No automated fork green-runs yet:** live GitHub Actions execution verification on forks requires a fork token and is not yet automated.
- **Serverless in-memory limits/cache:** rate limits, daily LLM caps, and commit-SHA caches apply per warm instance (pair with Upstash Redis for globally shared limits across regions).
- **Harness target is experimental** and deploy stages remain placeholder templates (never invent target hosts or credentials).
- **DeployDoctor chaining** is planned on top of the shared Pydantic API contract.
