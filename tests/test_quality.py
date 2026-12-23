from pathlib import Path

import pytest

from app.analyzers.scanner import analyze_repository_detailed
from app.cache import ResultCache
from app.engine import synthesize_and_gate
from app.models import RunOptions, Target
from app.security import parse_github_url, sanitize_git_ref
from app.validator import validate_pipeline


def test_parse_github_url_with_branch_and_validation() -> None:
    owner, repo, branch = parse_github_url("https://github.com/ApurvRj/PipelineForge/tree/feat/ci-v2")
    assert (owner, repo, branch) == ("ApurvRj", "PipelineForge", "feat/ci-v2")
    with pytest.raises(ValueError):
        sanitize_git_ref("main..evil")
    with pytest.raises(ValueError):
        sanitize_git_ref("bad ref name")


def test_result_cache_hit_and_ttl() -> None:
    cache = ResultCache(max_entries=2, ttl_seconds=60)
    k1 = ResultCache.build_key("https://github.com/a/b", "main", "abc1234", "github_actions", {"include_deploy": False})
    k2 = ResultCache.build_key("https://github.com/a/b", "main", "def5678", "github_actions", {"include_deploy": False})
    cache.set(k1, {"value": 1})
    assert cache.get(k1) == {"value": 1}
    assert cache.get(k2) is None


def test_scanner_grounds_versions_evidence_wrappers_and_monorepos(tmp_path: Path) -> None:
    # Node with engines, scripts, no lockfile
    node_dir = tmp_path / "node_nolock"
    node_dir.mkdir()
    (node_dir / "package.json").write_text(
        '{"engines":{"node":">=22"},"scripts":{"build":"vite build","test":"vitest run","lint":"eslint ."}}',
        encoding="utf-8",
    )
    node_res = analyze_repository_detailed(node_dir)
    assert node_res.detected.versions["node"] == "22"
    assert node_res.detected.evidence["version"] == "package.json (engines.node)"
    assert node_res.detected.lockfile is None
    assert "lint" in node_res.detected.scripts
    outcome = synthesize_and_gate(node_res, Target.GITHUB_ACTIONS, RunOptions(include_lint=True, include_security=True))
    assert "npm install" in outcome.pipeline_yaml
    assert "npm ci" not in outcome.pipeline_yaml
    assert "lint" in outcome.stages and "scan" in outcome.stages
    assert "timeout-minutes: 15" in outcome.pipeline_yaml
    assert outcome.explanations

    # Java Maven without wrapper uses mvn, not ./mvnw
    java_dir = tmp_path / "java_no_wrap"
    java_dir.mkdir()
    (java_dir / "pom.xml").write_text("<project><properties><java.version>21</java.version></properties></project>", encoding="utf-8")
    java_res = analyze_repository_detailed(java_dir)
    assert java_res.detected.has_wrapper is False
    assert java_res.detected.versions["java"] == "21"
    java_out = synthesize_and_gate(java_res, Target.GITHUB_ACTIONS, RunOptions())
    assert "mvn test" in java_out.pipeline_yaml
    assert "./mvnw" not in java_out.pipeline_yaml

    # Monorepo detection
    mono_dir = tmp_path / "mono"
    (mono_dir / "services" / "api").mkdir(parents=True)
    (mono_dir / "services" / "web").mkdir(parents=True)
    (mono_dir / "services" / "api" / "pyproject.toml").write_text('[project]\nname="api"\n', encoding="utf-8")
    (mono_dir / "services" / "web" / "package.json").write_text('{"name":"web"}', encoding="utf-8")
    mono_res = analyze_repository_detailed(mono_dir)
    assert mono_res.detected.monorepo is True
    assert len(mono_res.detected.services) == 2
    mono_out = synthesize_and_gate(mono_res, Target.GITHUB_ACTIONS, RunOptions())
    assert mono_out.needs_human_review is True


def test_semantic_validator_catches_real_workflow_mistakes() -> None:
    bad_needs = """name: CI
on: push
jobs:
  deploy:
    needs: missing_job
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
"""
    res = validate_pipeline(bad_needs, Target.GITHUB_ACTIONS)
    assert res.valid is False
    assert any("missing_job" in err for err in res.errors)
    assert any("permissions" in warn.lower() for warn in res.warnings)
    assert any("timeout-minutes" in warn.lower() for warn in res.warnings)

    unpinned = """name: CI
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout
"""
    res2 = validate_pipeline(unpinned, Target.GITHUB_ACTIONS)
    assert res2.valid is False
    assert any("missing a version/SHA pin" in err for err in res2.errors)
    assert res2.validator_engine in ("schema+semantic", "actionlint")

    floating = """name: CI
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: some/action@main
"""
    res3 = validate_pipeline(floating, Target.GITHUB_ACTIONS)
    assert any("floating ref" in warn for warn in res3.warnings)

    bad_key = """name: CI
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - name: Build
        name_prefix: maven
        run: mvn test
"""
    res4 = validate_pipeline(bad_key, Target.GITHUB_ACTIONS)
    assert res4.valid is False
    assert any("unknown key" in err and "name_prefix" in err for err in res4.errors)


def test_go_module_detection_and_pipeline(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module example.com/svc\n\ngo 1.23\n", encoding="utf-8")
    res = analyze_repository_detailed(tmp_path)
    assert res.detected.language == "go"
    assert res.detected.build_tool == "go"
    assert res.detected.versions["go"] == "1.23"
    outcome = synthesize_and_gate(res, Target.GITHUB_ACTIONS, RunOptions(include_lint=True, include_security=True))
    assert outcome.validation.valid is True
    assert "actions/setup-go@v5" in outcome.pipeline_yaml
    assert 'go-version: "1.23"' in outcome.pipeline_yaml
    assert "go vet ./..." in outcome.pipeline_yaml
    assert "go test ./..." in outcome.pipeline_yaml
