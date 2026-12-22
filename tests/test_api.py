from pathlib import Path

from fastapi.testclient import TestClient

from app.api import app, rate_limiter, validate_rate_limiter

client = TestClient(app)


def test_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"


def test_frontend_is_served() -> None:
    response = client.get("/")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "PipelineForge" in response.text
    assert "content-security-policy" in response.headers
    assert '/static/icon.svg' in response.text
    assert client.get("/static/icon.svg").status_code == 200
    assert client.get("/favicon.ico").status_code == 200
    assert 'href="/info"' in response.text


def test_info_page_is_served_with_flowchart() -> None:
    response = client.get("/info")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "content-security-policy" in response.headers
    assert "flowchart-svg" in response.text
    assert "POST /run" in response.text
    assert "POST /validate" in response.text


def test_run_generates_python_pipeline(tmp_path: Path, monkeypatch) -> None:
    rate_limiter.reset()
    monkeypatch.setenv("PIPELINEFORGE_ALLOW_LOCAL_REPOS", "1")
    monkeypatch.setenv("PIPELINEFORGE_ALLOWED_REPO_ROOT", str(tmp_path))

    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname="demo"\ndependencies=[]\n[project.optional-dependencies]\ndev=["pytest"]\n',
        encoding="utf-8",
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_demo.py").write_text(
        "def test_demo():\n    assert True\n",
        encoding="utf-8",
    )

    response = client.post(
        "/run",
        json={"input": {"repo_url": str(tmp_path), "target": "github_actions"}},
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["tool"] == "pipelineforge"
    assert body["status"] == "generated"
    assert body["report"]["schema_valid"] is True
    assert body["artifacts"]["detected"]["language"] == "python"
    yaml_text = body["artifacts"]["pipeline_yaml"]
    assert 'pip install -e ".[dev]"' in yaml_text
    assert "permissions:\n  contents: read" in yaml_text
    assert "python -m pytest" in yaml_text


def test_run_with_deploy_and_harness(tmp_path: Path, monkeypatch) -> None:
    rate_limiter.reset()
    monkeypatch.setenv("PIPELINEFORGE_ALLOW_LOCAL_REPOS", "1")
    monkeypatch.setenv("PIPELINEFORGE_ALLOWED_REPO_ROOT", str(tmp_path))

    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname="demo"\ndependencies=[]\n',
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text("FROM python:3.11\n", encoding="utf-8")

    gh_response = client.post(
        "/run",
        json={
            "input": {
                "repo_url": str(tmp_path),
                "target": "github_actions",
                "options": {"include_deploy": True, "environment": "staging"},
            }
        },
    )
    assert gh_response.status_code == 200
    gh_body = gh_response.json()
    assert gh_body["needs_human_review"] is True
    assert "deploy" in gh_body["report"]["stages"]
    assert 'environment: "staging"' in gh_body["artifacts"]["pipeline_yaml"]
    assert gh_body["report"]["schema_valid"] is True

    harness_response = client.post(
        "/run",
        json={
            "input": {
                "repo_url": str(tmp_path),
                "target": "harness",
                "options": {"include_deploy": True, "environment": "prod-us"},
            }
        },
    )
    assert harness_response.status_code == 200
    h_body = harness_response.json()
    assert h_body["needs_human_review"] is True
    assert h_body["report"]["schema_valid"] is True
    assert "deploy" in h_body["report"]["stages"]
    assert "pipeline:" in h_body["artifacts"]["pipeline_yaml"]
    assert "prod-us" in h_body["artifacts"]["pipeline_yaml"]


def test_frontend_includes_editor_and_revert_controls() -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert 'id="yaml-editor"' in response.text
    assert 'id="revert-button"' in response.text
    assert 'id="yaml-original-view"' in response.text
    assert 'id="yaml-diff-view"' in response.text
    assert 'id="validation-bar"' in response.text
    assert "<aside" not in response.text
    assert "Templates" not in response.text
    assert "Evaluations" not in response.text


def test_validate_endpoint_valid_invalid_and_secret() -> None:
    validate_rate_limiter.reset()
    valid_yaml = (
        "name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - run: echo ok\n"
    )
    ok = client.post("/validate", json={"target": "github_actions", "pipeline_yaml": valid_yaml})
    assert ok.status_code == 200
    assert ok.headers["cache-control"] == "no-store"
    assert ok.json()["valid"] is True

    bad = client.post("/validate", json={"target": "github_actions", "pipeline_yaml": "name: [unclosed"})
    assert bad.status_code == 200
    assert bad.json()["valid"] is False
    assert bad.json()["errors"]

    secret = client.post(
        "/validate",
        json={
            "target": "github_actions",
            "pipeline_yaml": valid_yaml + "      - run: echo ghp_1234567890abcdefghij1234567890\n",
        },
    )
    assert secret.status_code == 200
    assert secret.json()["valid"] is False
    assert secret.json()["secret_findings"]


def test_validate_endpoint_rate_limit_and_api_key(monkeypatch) -> None:
    validate_rate_limiter.reset()
    monkeypatch.setenv("PIPELINEFORGE_VALIDATE_RATE_LIMIT_PER_MIN", "2")
    yaml_text = "name: CI\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"

    assert client.post("/validate", json={"target": "github_actions", "pipeline_yaml": yaml_text}).status_code == 200
    assert client.post("/validate", json={"target": "github_actions", "pipeline_yaml": yaml_text}).status_code == 200
    blocked = client.post("/validate", json={"target": "github_actions", "pipeline_yaml": yaml_text})
    assert blocked.status_code == 429
    assert "retry-after" in blocked.headers

    validate_rate_limiter.reset()
    monkeypatch.setenv("PIPELINEFORGE_API_KEY", "secret-val-key")
    assert client.post("/validate", json={"target": "github_actions", "pipeline_yaml": yaml_text}).status_code == 401
    assert (
        client.post(
            "/validate",
            json={"target": "github_actions", "pipeline_yaml": yaml_text},
            headers={"X-API-Key": "secret-val-key"},
        ).status_code
        == 200
    )
