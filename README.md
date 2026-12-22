# PipelineForge

PipelineForge analyzes a repository and generates a GitHub Actions pipeline with an explicit human-review gate.

## Start

```bash
uv python install 3.11
uv venv --python 3.11 .venv
source .venv/bin/activate
uv pip install -e ".[dev]"
uvicorn app.api:app --reload
```

## Run

```bash
curl -X POST http://127.0.0.1:8000/run \
  -H "Content-Type: application/json" \
  -d '{"input":{"repo_url":"/absolute/path/to/repo","target":"github_actions"}}'
```

## Test

```bash
pytest
```
