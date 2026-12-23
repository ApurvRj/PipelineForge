# PipelineForge Evaluation Results

> **Transparency note:** All 18 cases in [`eval/cases.jsonl`](cases.jsonl) are **synthetic fixtures** created and labelled by the repository author (Apurv Raj). Live green-run checks by pushing workflows to GitHub forks have **not yet been executed**. Validation ran with the built-in `schema+semantic` / `harness-schema` engines because `actionlint` is not installed in this environment.

## Summary (18 synthetic cases)

| Metric | Result |
|---|---|
| Detection accuracy (language, build tool, test framework, Dockerfile) | **18 / 18 (100.0%)** |
| Valid on first attempt (`schema+semantic` / `harness-schema`) | **18 / 18 (100.0%)** |
| Required stages present | **18 / 18 (100.0%)** |
| Gate accuracy (ambiguous / risky repos flagged, clear repos pass) | **18 / 18 (100.0%)** |
| Hard-coded secrets found | **0 / 18** (target: 0) |
| Avg. generation time (offline fixtures) | **1.52 ms** |
| Pipeline actually runs green on GitHub Actions fork | _Not yet run_ |

## Notable Issues Caught During Evaluation

1. **Poetry cache bug:** Earlier generator emitted `cache: "poetry"` in `actions/setup-python@v5` before Poetry itself was installed on `ubuntu-latest`. Fixed by installing Poetry explicitly before running `poetry install`.
2. **Missing Node lockfile confidence:** Repos without `package-lock.json` / `pnpm-lock.yaml` / `yarn.lock` previously passed without review. Now flagged (`needs_human_review: true`, confidence lowered to `0.85`).
3. **Java wrapper assumption:** Earlier generator always emitted `./mvnw` / `./gradlew` even without wrappers present. Now checks for `mvnw`/`gradlew` explicitly and falls back to `mvn`/`gradle`.

## Coverage

- **Python (6):** `pyproject`+`pytest`, `uv.lock`+lint, `poetry.lock`, `pip`+Docker, no-tests (ambiguous), security+deploy (`staging`).
- **Node (4):** `npm`+lockfile+Jest+lint, `pnpm`+Vitest+Docker, `yarn`+Mocha, missing lockfile (flagged).
- **Java (3):** Maven+wrapper+Docker, Maven without wrapper, Gradle+wrapper.
- **Ambiguous / Security / Experimental (5):** Monorepo (`services/*`), multi-language root, unsupported `Cargo.toml`, prompt-injection README, experimental Harness target.

Reproduce locally:

```bash
python eval/run_eval.py
```
