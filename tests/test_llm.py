import json
import urllib.request

import pytest

from app import llm
from app.models import Detected, RunOptions, Target
from app.validator import validate_pipeline

_VALID_GHA_YAML = """name: CI

on:
  push:
  pull_request:

permissions:
  contents: read

concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

jobs:
  build:
    name: Build & Test Python
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
      - name: Setup Python 3.11
        uses: actions/setup-python@v5
        with:
          python-version: "3.11"
          cache: "pip"
      - name: Install dependencies
        run: python -m pip install -e ".[dev]"
      - name: Run pytest
        run: python -m pytest
"""


def _detected() -> Detected:
    return Detected(
        language="python",
        build_tool="pyproject",
        test_framework="pytest",
        versions={"python": "3.11"},
        evidence={"language": "pyproject.toml", "version": "pyproject.toml (requires-python)"},
    )


def test_prompt_isolates_untrusted_facts() -> None:
    prompt = llm.build_user_prompt(
        _detected(),
        Target.GITHUB_ACTIONS,
        RunOptions(),
        _VALID_GHA_YAML,
        ['pip install -e ".[dev]"'],
    )
    assert '<repo_facts trusted="false">' in prompt
    assert "</repo_facts>" in prompt
    assert '<baseline_yaml trusted="false">' in prompt


def test_call_gemini_uses_header_auth_not_query_string(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = {}

    class _FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, _n: int) -> bytes:
            return json.dumps(
                {"candidates": [{"content": {"parts": [{"text": f"```yaml\n{_VALID_GHA_YAML}```"}]}}]}
            ).encode("utf-8")

    def _fake_urlopen(req: urllib.request.Request, timeout: int = 25):
        captured["url"] = req.full_url
        captured["headers"] = {k.lower(): v for k, v in req.header_items()}
        return _FakeResp()

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    out = llm.call_gemini(
        api_key="test-header-key",
        model="gemini-3.5-flash-lite",
        system_instruction="sys",
        user_prompt="usr",
    )
    assert "key=" not in captured["url"]
    assert captured["headers"]["x-goog-api-key"] == "test-header-key"
    assert not out.startswith("```")
    assert "Build & Test Python" in out


def test_enhance_with_gemini_success_and_repair_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    monkeypatch.setenv("PIPELINEFORGE_LLM_MAX_REPAIRS", "2")
    baseline_val = validate_pipeline(_VALID_GHA_YAML, Target.GITHUB_ACTIONS)

    # First call returns invalid YAML (missing runs-on), second call repairs it.
    calls = iter(
        [
            "name: CI\non: push\njobs:\n  build:\n    steps:\n      - run: echo oops\n",
            _VALID_GHA_YAML,
        ]
    )
    monkeypatch.setattr(llm, "call_gemini", lambda **_kwargs: next(calls))

    res = llm.enhance_with_gemini(
        detected=_detected(),
        target=Target.GITHUB_ACTIONS,
        options=RunOptions(use_llm=True),
        baseline_yaml=_VALID_GHA_YAML,
        baseline_validation=baseline_val,
        python_install_commands=['pip install -e ".[dev]"'],
        client_ip="127.0.0.1",
    )
    assert res.generation_mode == "gemini"
    assert res.repairs_needed == 1
    assert res.validation.valid is True


def test_enhance_with_gemini_rejects_secret_leak_and_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    monkeypatch.setenv("PIPELINEFORGE_LLM_MAX_REPAIRS", "1")
    baseline_val = validate_pipeline(_VALID_GHA_YAML, Target.GITHUB_ACTIONS)

    leaky = _VALID_GHA_YAML + "      - run: echo ghp_1234567890abcdefghij1234567890\n"
    monkeypatch.setattr(llm, "call_gemini", lambda **_kwargs: leaky)

    res = llm.enhance_with_gemini(
        detected=_detected(),
        target=Target.GITHUB_ACTIONS,
        options=RunOptions(use_llm=True),
        baseline_yaml=_VALID_GHA_YAML,
        baseline_validation=baseline_val,
        python_install_commands=['pip install -e ".[dev]"'],
        client_ip="127.0.0.1",
    )
    assert res.generation_mode == "deterministic_fallback"
    assert res.yaml_text == _VALID_GHA_YAML
    assert res.validation.secret_findings == []


def test_llm_rate_limiter_and_daily_spend_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key")
    monkeypatch.setenv("PIPELINEFORGE_LLM_RATE_LIMIT_PER_MIN", "1")
    monkeypatch.setenv("PIPELINEFORGE_LLM_DAILY_LIMIT", "2")
    baseline_val = validate_pipeline(_VALID_GHA_YAML, Target.GITHUB_ACTIONS)

    hit_count = 0

    def _fake_call(**_kwargs):
        nonlocal hit_count
        hit_count += 1
        return _VALID_GHA_YAML

    monkeypatch.setattr(llm, "call_gemini", _fake_call)

    # 1st call succeeds for IP A
    r1 = llm.enhance_with_gemini(
        detected=_detected(),
        target=Target.GITHUB_ACTIONS,
        options=RunOptions(use_llm=True),
        baseline_yaml=_VALID_GHA_YAML,
        baseline_validation=baseline_val,
        python_install_commands=None,
        client_ip="10.0.0.1",
    )
    assert r1.generation_mode == "gemini"

    # 2nd call from same IP hits per-IP LLM rate limit -> falls back without calling Gemini
    r2 = llm.enhance_with_gemini(
        detected=_detected(),
        target=Target.GITHUB_ACTIONS,
        options=RunOptions(use_llm=True),
        baseline_yaml=_VALID_GHA_YAML,
        baseline_validation=baseline_val,
        python_install_commands=None,
        client_ip="10.0.0.1",
    )
    assert r2.generation_mode == "deterministic_fallback"
    assert "rate limit" in r2.notes[0].lower()
    assert hit_count == 1

    # Different IP succeeds once, then global daily spend cap blocks IP C
    r3 = llm.enhance_with_gemini(
        detected=_detected(),
        target=Target.GITHUB_ACTIONS,
        options=RunOptions(use_llm=True),
        baseline_yaml=_VALID_GHA_YAML,
        baseline_validation=baseline_val,
        python_install_commands=None,
        client_ip="10.0.0.2",
    )
    assert r3.generation_mode == "gemini"

    r4 = llm.enhance_with_gemini(
        detected=_detected(),
        target=Target.GITHUB_ACTIONS,
        options=RunOptions(use_llm=True),
        baseline_yaml=_VALID_GHA_YAML,
        baseline_validation=baseline_val,
        python_install_commands=None,
        client_ip="10.0.0.3",
    )
    assert r4.generation_mode == "deterministic_fallback"
    assert "quota" in r4.notes[0].lower()
    assert hit_count == 2
