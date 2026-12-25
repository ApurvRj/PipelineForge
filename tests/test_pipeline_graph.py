from pathlib import Path

from fastapi.testclient import TestClient
import yaml

from app.analyzers.scanner import analyze_repository_detailed
from app.generator import generate_pipeline
from app.models import RunOptions, Target
from app.pipeline_graph import parse_pipeline_graph
from app.api import app

client = TestClient(app)


def test_github_actions_full_mapping() -> None:
    gha_yaml = """name: Full CI/CD
on:
  push:
  pull_request:
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
          cache: "npm"
      - run: npm ci
      - run: npm run build
      - run: npm test
      - uses: actions/upload-artifact@v4
        with:
          name: dist-bundle
          path: dist/
      - uses: docker/build-push-action@v6
        with:
          tags: ghcr.io/org/app:latest
          push: true
  deploy:
    needs: build
    if: github.event_name == 'push'
    runs-on: ubuntu-latest
    environment: staging
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: dist-bundle
      - name: Deploy placeholder
        run: echo "Configure deployment command"
"""
    graph = parse_pipeline_graph(gha_yaml, Target.GITHUB_ACTIONS)
    assert graph["ok"] is True
    assert graph["trigger"]["kind"] == "trigger"
    assert "push" in graph["trigger"]["label"] and "pull_request" in graph["trigger"]["label"]

    by_kind = {}
    for n in graph["nodes"]:
        by_kind.setdefault(n["kind"], []).append(n)

    job_ids = {n["id"] for n in by_kind["job"]}
    assert job_ids == {"job:build", "job:deploy"}

    # needs: edge carries if: condition label
    needs_edges = [e for e in graph["edges"] if e["source"] == "job:build" and e["target"] == "job:deploy"]
    assert len(needs_edges) == 1
    assert needs_edges[0]["label"] == "github.event_name == 'push'"

    # Artifacts: source, cache, build output, test report, uploaded dist-bundle, docker image
    art_labels = [n["label"] for n in by_kind["artifact"]]
    assert "Source code" in art_labels
    assert any("Cache:" in lbl for lbl in art_labels)
    assert "dist-bundle" in art_labels
    assert "Docker image" in art_labels
    assert "Test report" in art_labels
    assert "Build output" in art_labels

    # upload-artifact connects to download-artifact step
    upload_node = next(n for n in by_kind["artifact"] if n["label"] == "dist-bundle")
    assert any(e["source"] == upload_node["id"] and e["label"] == "download" for e in graph["edges"])

    # Registry node extracted from ghcr.io tag
    assert any(n["label"] == "ghcr.io" for n in by_kind["registry"])

    # Environment gate + placeholder flagged needs_input
    assert any(n["kind"] == "gate" and "staging" in n["label"] for n in by_kind["gate"])
    assert any(n["kind"] == "environment" and n["needs_input"] is True for n in by_kind["environment"])
    assert any(n["kind"] == "step" and n["needs_input"] is True for n in by_kind["step"])

    # Exact line spans check
    build_job = next(n for n in by_kind["job"] if n["id"] == "job:build")
    lines = gha_yaml.splitlines()
    assert build_job["start_line"] < build_job["end_line"]
    assert "runs-on: ubuntu-latest" in lines[build_job["start_line"] - 1 : build_job["end_line"]][0] or any(
        "runs-on" in ln for ln in lines[build_job["start_line"] - 1 : build_job["end_line"]]
    )


def test_harness_stages_approval_registry_rollback_and_unmapped() -> None:
    harness_yaml = """pipeline:
  name: Demo Harness
  identifier: demo_harness
  stages:
    - stage:
        name: Build
        identifier: build
        type: CI
        spec:
          execution:
            steps:
              - step:
                  type: BuildAndPushDockerRegistry
                  name: Push Image
                  identifier: push_img
                  spec:
                    repo: ghcr.io/acme/svc
              - step:
                  type: MysteryPlugin
                  name: Custom Thing
                  identifier: custom
                  spec: {}
    - stage:
        name: Prod Approval
        identifier: approve_prod
        type: Approval
        spec:
          execution:
            steps:
              - step:
                  type: HarnessApproval
                  name: Lead Signoff
                  identifier: signoff
                  spec: {}
    - stage:
        name: Deploy
        identifier: deploy
        type: Custom
        spec:
          execution:
            steps:
              - step:
                  type: ShellScript
                  name: Deploy Placeholder
                  identifier: deploy_sh
                  spec:
                    source:
                      type: Inline
                      spec:
                        script: echo "Configure deployment command"
            rollbackSteps:
              - step:
                  type: ShellScript
                  name: Rollback Release
                  identifier: rb_1
                  spec: {}
"""
    graph = parse_pipeline_graph(harness_yaml, Target.HARNESS)
    assert graph["ok"] is True
    assert any(n["kind"] == "registry" and n["label"] == "ghcr.io" for n in graph["nodes"])
    assert any(n["kind"] == "gate" and "Approval" in n["label"] for n in graph["nodes"])
    assert any(n["kind"] == "rollback" and n["label"] == "Rollback Release" for n in graph["nodes"])
    assert any(e["kind"] == "rollback" and e["label"] == "on failure" for e in graph["edges"])
    assert any(n["kind"] == "unmapped" for n in graph["nodes"])
    assert len(graph["unmapped"]) == 1
    assert any(n["needs_input"] is True for n in graph["nodes"])


def test_unmapped_reusable_workflow_and_invalid_yaml() -> None:
    reusable = """name: Reuse
on: push
jobs:
  call_shared:
    uses: org/repo/.github/workflows/ci.yml@v1
"""
    g = parse_pipeline_graph(reusable, Target.GITHUB_ACTIONS)
    assert g["ok"] is True
    assert any(n["kind"] == "unmapped" for n in g["nodes"])

    bad = parse_pipeline_graph("name: [unclosed", Target.GITHUB_ACTIONS)
    assert bad["ok"] is False
    assert bad["error"]


def test_five_example_repos_exact_job_and_needs_fidelity(tmp_path: Path) -> None:
    fixtures = [
        (
            "py_full",
            Target.GITHUB_ACTIONS,
            RunOptions(include_security=True, include_deploy=True, environment="staging"),
            {
                "pyproject.toml": '[project]\nname="a"\nrequires-python=">=3.11"\ndependencies=["pytest"]\n',
                "Dockerfile": "FROM python:3.11\n",
            },
        ),
        (
            "node_pnpm",
            Target.GITHUB_ACTIONS,
            RunOptions(include_lint=True, include_deploy=True, environment="prod"),
            {
                "package.json": '{"engines":{"node":">=20"},"scripts":{"build":"vite build","test":"vitest","lint":"eslint ."}}',
                "pnpm-lock.yaml": "lockfileVersion: '9.0'\n",
                "Dockerfile": "FROM node:20\n",
            },
        ),
        (
            "java_maven",
            Target.GITHUB_ACTIONS,
            RunOptions(include_deploy=True, environment="staging"),
            {
                "pom.xml": "<project><properties><java.version>17</java.version></properties></project>",
                "mvnw": "#!/bin/sh\n",
            },
        ),
        (
            "go_svc",
            Target.GITHUB_ACTIONS,
            RunOptions(include_lint=True, include_security=True),
            {"go.mod": "module example.com/svc\n\ngo 1.23\n"},
        ),
        (
            "harness_py",
            Target.HARNESS,
            RunOptions(include_deploy=True, environment="staging"),
            {
                "pyproject.toml": '[project]\nname="h"\ndependencies=["pytest"]\n',
                "Dockerfile": "FROM python:3.11\n",
            },
        ),
    ]

    for name, target, options, files in fixtures:
        repo = tmp_path / name
        repo.mkdir()
        for rel, content in files.items():
            (repo / rel).write_text(content, encoding="utf-8")

        analysis = analyze_repository_detailed(repo)
        yaml_text, _assumptions, _stages, _explanations = generate_pipeline(
            analysis.detected, target, options=options, python_install_commands=analysis.python_install_commands
        )
        graph = parse_pipeline_graph(yaml_text, target)
        assert graph["ok"] is True, f"{name} failed to parse: {graph.get('error')}"

        parsed_yaml = yaml.safe_load(yaml_text)
        graph_job_nodes = {n["id"] for n in graph["nodes"] if n["source_type"] == "yaml_job"}

        if target == Target.GITHUB_ACTIONS:
            yaml_jobs = parsed_yaml["jobs"]
            expected_job_ids = {f"job:{k}" for k in yaml_jobs.keys()}
            assert graph_job_nodes == expected_job_ids, f"{name}: job mismatch {graph_job_nodes} vs {expected_job_ids}"

            edge_pairs = {(e["source"], e["target"]) for e in graph["edges"] if e["kind"] == "flow"}
            for job_key, job_cfg in yaml_jobs.items():
                needs = job_cfg.get("needs")
                deps = [needs] if isinstance(needs, str) else needs if isinstance(needs, list) else []
                for dep in deps:
                    assert (f"job:{dep}", f"job:{job_key}") in edge_pairs, f"{name}: missing edge {dep} -> {job_key}"
        else:
            expected_stage_ids = {f"job:{s['stage']['identifier']}" for s in parsed_yaml["pipeline"]["stages"]}
            assert graph_job_nodes == expected_stage_ids, f"{name}: stage mismatch {graph_job_nodes} vs {expected_stage_ids}"


def test_parse_flow_api_and_ui_controls() -> None:
    page = client.get("/")
    assert page.status_code == 200
    assert 'data-view="design"' not in page.text
    assert 'id="view-pipeline-flow-button"' in page.text
    assert 'id="pipeline-flow-modal"' in page.text
    assert 'id="form-view-flow-button"' in page.text
    assert 'id="flow-modal"' in page.text
    assert "/static/flow.js" in page.text

    sample = "name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
    resp = client.post("/parse-flow", json={"target": "github_actions", "pipeline_yaml": sample})
    assert resp.status_code == 200
    assert resp.headers["cache-control"] == "no-store"
    body = resp.json()
    assert body["ok"] is True
    assert any(n["id"] == "job:build" for n in body["nodes"])
