from pathlib import Path

from app.analyzers import analyze_repository


def test_detect_python_pytest(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname="demo"\n[project.optional-dependencies]\ndev=["pytest"]\n',
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text("FROM python:3.11\n", encoding="utf-8")

    detected, assumptions = analyze_repository(tmp_path)

    assert detected.language == "python"
    assert detected.build_tool == "pyproject"
    assert detected.test_framework == "pytest"
    assert detected.dockerfile is True
    assert assumptions == []


def test_detect_node_npm(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        '{"scripts":{"test":"jest","build":"vite build"},"devDependencies":{"jest":"29"}}',
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")

    detected, _ = analyze_repository(tmp_path)

    assert detected.language == "javascript"
    assert detected.build_tool == "npm"
    assert detected.test_framework == "jest"
