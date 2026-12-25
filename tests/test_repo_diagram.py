import json

from fastapi.testclient import TestClient
import pytest

from app import repo_diagram
from app.api import app

client = TestClient(app)


def _sample_tree() -> dict:
    return {
        "owner": "ccch1mneyyy",
        "repo": "dsh-Go",
        "branch": "main",
        "commit_sha": "abc123456789",
        "description": "Multi-service Dart and Go workspace",
        "primary_language": "Dart",
        "size_kb": 1200000,
        "truncated": False,
        "total_entries": 10,
        "entries": [
            {"path": "README.md", "type": "blob"},
            {"path": "app/pubspec.yaml", "type": "blob"},
            {"path": "app/lib/main.dart", "type": "blob"},
            {"path": "services/api/go.mod", "type": "blob"},
            {"path": "services/api/main.go", "type": "blob"},
            {"path": "runtime/core.go", "type": "blob"},
            {"path": "sdk/client.dart", "type": "blob"},
            {"path": "infra/Dockerfile", "type": "blob"},
            {"path": ".github/workflows/ci.yml", "type": "blob"},
        ],
    }


def test_build_deterministic_repo_graph_maps_architecture() -> None:
    graph = repo_diagram.build_deterministic_repo_graph(_sample_tree())
    assert graph["ok"] is True
    assert graph["repo"] == "ccch1mneyyy/dsh-Go"
    assert graph["mode"] == "deterministic"

    labels = {n["label"] for n in graph["nodes"]}
    assert "ccch1mneyyy/dsh-Go" in labels
    assert "app" in labels
    assert "services" in labels
    assert "runtime" in labels
    assert "sdk" in labels
    assert "infra" in labels
    assert ".github/workflows" in labels

    # App connects into service/runtime layer
    node_ids = {n["id"]: n["label"] for n in graph["nodes"]}
    assert any(
        node_ids[e["source"]] == "app" and node_ids[e["target"]] in ("services", "runtime")
        for e in graph["edges"]
    )
    # Every node has a valid GitHub URL
    assert all(n["github_url"].startswith("https://github.com/ccch1mneyyy/dsh-Go/") for n in graph["nodes"])


def test_refine_repo_graph_filters_dangling_edges_and_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    base = repo_diagram.build_deterministic_repo_graph(_sample_tree())
    monkeypatch.setenv("GROQ_API_KEY", "fake-key")

    monkeypatch.setattr(
        repo_diagram,
        "call_groq",
        lambda **_k: json.dumps(
            {
                "summary": "Dart app connects to Go services and runtime.",
                "labels": {"dir:app": "Flutter Client"},
                "edges": [
                    {"source": "dir:app", "target": "dir:services", "label": "gRPC"},
                    {"source": "dir:app", "target": "dir:DOES_NOT_EXIST", "label": "bad"},
                ],
            }
        ),
    )
    refined = repo_diagram.refine_repo_graph_with_llm(base, _sample_tree(), client_ip="1.2.3.4")
    assert refined["mode"] == "groq"
    assert refined["summary"] == "Dart app connects to Go services and runtime."
    assert len(refined["edges"]) == 1
    assert refined["edges"][0]["label"] == "gRPC"

    # Bad JSON safely falls back to deterministic graph
    monkeypatch.setattr(repo_diagram, "call_groq", lambda **_k: "not json at all")
    fallback = repo_diagram.refine_repo_graph_with_llm(base, _sample_tree(), client_ip="1.2.3.5")
    assert fallback["mode"] == "deterministic"


def test_repo_flow_endpoint_rejects_bad_url_and_ui_has_button() -> None:
    resp = client.post("/repo-flow", json={"repo_url": "https://evil.example.com/a/b"})
    assert resp.status_code == 400

    page = client.get("/")
    assert page.status_code == 200
    assert 'id="form-view-flow-button"' in page.text
    assert 'id="flow-modal"' in page.text


def test_modern_ml_and_data_folder_classification() -> None:
    tree = {
        "owner": "ApurvRj",
        "repo": "sutra-atelier",
        "branch": "main",
        "commit_sha": "1234567",
        "description": "",
        "primary_language": "TypeScript",
        "size_kb": 1000,
        "truncated": False,
        "total_entries": 8,
        "entries": [
            {"path": "src/app/page.tsx", "type": "blob"},
            {"path": "recommender/Dockerfile", "type": "blob"},
            {"path": "serving/main.py", "type": "blob"},
            {"path": "prisma/schema.prisma", "type": "blob"},
            {"path": "supabase/config.toml", "type": "blob"},
            {"path": "features/embeddings.py", "type": "blob"},
            {"path": "eval/run.py", "type": "blob"},
            {"path": "stitch_boutique/home.html", "type": "blob"},
        ],
    }
    graph = repo_diagram.build_deterministic_repo_graph(tree)
    by_label = {n["label"]: n for n in graph["nodes"]}
    assert by_label["src"]["kind"] == "trigger"
    assert by_label["recommender"]["kind"] == "job"
    assert by_label["serving"]["kind"] == "job"
    assert by_label["prisma"]["kind"] == "registry"
    assert "Prisma" in by_label["prisma"]["tech"]
    assert by_label["supabase"]["kind"] == "registry"
    assert by_label["features"]["kind"] == "step"
    assert by_label["eval"]["kind"] == "artifact"
    assert by_label["stitch_boutique"]["kind"] == "artifact"
    assert by_label["stitch_boutique"]["is_artifact"] is True
