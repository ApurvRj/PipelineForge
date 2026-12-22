from dataclasses import dataclass, field
import json
from pathlib import Path
import tomllib

from app.models import Detected
from app.security import detect_prompt_injection, sanitize_extra_name, sanitize_untrusted_text

MAX_MANIFEST_BYTES = 256 * 1024
_INSPECT_FILENAMES = (
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "package.json",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "Dockerfile",
    "README.md",
)


@dataclass
class AnalysisResult:
    detected: Detected
    assumptions: list[str] = field(default_factory=list)
    security_findings: list[str] = field(default_factory=list)
    python_install_commands: list[str] = field(default_factory=list)


def analyze_repository(repo_path: str | Path) -> tuple[Detected, list[str]]:
    """Backward-compatible wrapper returning (Detected, assumptions)."""
    result = analyze_repository_detailed(repo_path)
    return result.detected, result.assumptions


def analyze_repository_detailed(repo_path: str | Path) -> AnalysisResult:
    root = Path(repo_path).resolve()
    if not root.is_dir():
        raise ValueError("Repository path does not exist or is not a directory.")

    languages: list[str] = []
    build_tool: str | None = None
    test_framework: str | None = None
    assumptions: list[str] = []
    python_install_commands: list[str] = []

    if _safe_file(root, "pyproject.toml") or _safe_file(root, "requirements.txt"):
        languages.append("python")
        if _safe_file(root, "pyproject.toml"):
            build_tool = "pyproject"
        else:
            build_tool = "pip"
        test_framework = _detect_python_tests(root)
        python_install_commands = _detect_python_install_commands(root, test_framework)
    elif _safe_file(root, "package.json"):
        languages.append("javascript")
        build_tool = _detect_node_tool(root)
        test_framework = _detect_node_tests(root)
    elif _safe_file(root, "pom.xml"):
        languages.append("java")
        build_tool = "maven"
        test_framework = "junit"
    elif _safe_file(root, "build.gradle") or _safe_file(root, "build.gradle.kts"):
        languages.append("java")
        build_tool = "gradle"
        test_framework = "junit"

    dockerfile = _safe_file(root, "Dockerfile") is not None
    if len(languages) > 1:
        assumptions.append("Multiple languages detected; choose the primary language explicitly.")
    if test_framework is None:
        assumptions.append("No recognized test framework was detected.")
    if build_tool is None:
        assumptions.append("No recognized build tool was detected.")

    security_findings = _scan_repo_for_prompt_injection(root)
    language = languages[0] if languages else None
    return AnalysisResult(
        detected=Detected(
            language=language,
            build_tool=build_tool,
            test_framework=test_framework,
            dockerfile=dockerfile,
        ),
        assumptions=assumptions,
        security_findings=security_findings,
        python_install_commands=python_install_commands,
    )


def _safe_file(root: Path, filename: str) -> Path | None:
    """Return path only if it is a regular file strictly inside `root` (blocks symlink escapes)."""
    candidate = root / filename
    try:
        if candidate.is_symlink():
            return None
        resolved = candidate.resolve()
        resolved.relative_to(root)
    except (OSError, ValueError):
        return None
    return resolved if resolved.is_file() else None


def _read_safe_text(path: Path | None) -> str:
    if path is None:
        return ""
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_MANIFEST_BYTES)
    except OSError:
        return ""
    return sanitize_untrusted_text(raw.decode("utf-8", errors="ignore"), max_length=MAX_MANIFEST_BYTES)


def _scan_repo_for_prompt_injection(root: Path) -> list[str]:
    findings: list[str] = []
    seen: set[str] = set()
    for name in _INSPECT_FILENAMES:
        content = _read_safe_text(_safe_file(root, name))
        if not content:
            continue
        for label in detect_prompt_injection(content):
            message = f"Potential prompt injection or unsafe pattern ({label}) detected in {name}."
            if message not in seen:
                seen.add(message)
                findings.append(message)
    return findings


def _detect_python_tests(root: Path) -> str | None:
    combined = "\n".join(
        _read_safe_text(_safe_file(root, name))
        for name in ("pyproject.toml", "requirements.txt", "requirements-dev.txt")
    ).lower()
    if "pytest" in combined:
        return "pytest"
    tests_dir = root / "tests"
    try:
        if not tests_dir.is_symlink() and tests_dir.resolve().is_dir():
            tests_dir.resolve().relative_to(root)
            return "pytest"
    except (OSError, ValueError):
        return None
    return None


def _detect_python_install_commands(root: Path, test_framework: str | None) -> list[str]:
    commands: list[str] = []
    pyproject_path = _safe_file(root, "pyproject.toml")
    dev_extra: str | None = None
    has_pyproject = pyproject_path is not None

    if pyproject_path is not None:
        text = _read_safe_text(pyproject_path)
        try:
            data = tomllib.loads(text)
            opt_deps = data.get("project", {}).get("optional-dependencies", {})
            if isinstance(opt_deps, dict):
                for candidate in ("dev", "test", "tests"):
                    if candidate in opt_deps:
                        dev_extra = sanitize_extra_name(candidate)
                        break
        except tomllib.TOMLDecodeError:
            pass

    if has_pyproject:
        if dev_extra:
            commands.append(f'pip install -e ".[{dev_extra}]"')
        else:
            commands.append("pip install -e .")
    elif _safe_file(root, "requirements.txt") is not None:
        commands.append("pip install -r requirements.txt")

    if _safe_file(root, "requirements-dev.txt") is not None:
        commands.append("pip install -r requirements-dev.txt")
    elif test_framework == "pytest" and not dev_extra and has_pyproject:
        pyproject_text = _read_safe_text(pyproject_path).lower()
        if "pytest" not in pyproject_text:
            commands.append("pip install pytest")

    return commands


def _detect_node_tool(root: Path) -> str:
    if _safe_file(root, "package-lock.json"):
        return "npm"
    if _safe_file(root, "pnpm-lock.yaml"):
        return "pnpm"
    if _safe_file(root, "yarn.lock"):
        return "yarn"
    return "npm"


def _detect_node_tests(root: Path) -> str | None:
    package_file = _safe_file(root, "package.json")
    if package_file is None:
        return None
    raw = _read_safe_text(package_file)
    try:
        package = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(package, dict):
        return None

    scripts = package.get("scripts", {})
    if isinstance(scripts, dict):
        for name in ("test", "test:unit"):
            if name in scripts:
                value = str(scripts[name]).lower()
                if "jest" in value:
                    return "jest"
                if "vitest" in value:
                    return "vitest"
                if "mocha" in value:
                    return "mocha"
                return "test script"

    for dependency_type in ("dependencies", "devDependencies"):
        dependencies = package.get(dependency_type, {})
        if isinstance(dependencies, dict):
            for framework in ("jest", "vitest", "mocha"):
                if framework in dependencies:
                    return framework
    return None
