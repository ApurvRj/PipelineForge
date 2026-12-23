from dataclasses import dataclass, field
import json
from pathlib import Path
import re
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
_IGNORED_DIRS = frozenset(
    {".git", ".github", "node_modules", ".venv", "venv", "dist", "build", "target", "__pycache__", "tests", "test", "docs"}
)
_MANIFEST_NAMES = ("pyproject.toml", "requirements.txt", "package.json", "pom.xml", "build.gradle", "build.gradle.kts", "Cargo.toml", "go.mod")

_PY_VERSION_RE = re.compile(r"(\d+\.\d+)")
_NODE_VERSION_RE = re.compile(r"(\d{2})(?:\.\d+)?")
_JAVA_POM_VERSION_RE = re.compile(
    r"<(?:java\.version|maven\.compiler\.release|maven\.compiler\.source)>\s*(\d+(?:\.\d+)?)\s*</",
    re.IGNORECASE,
)
_JAVA_GRADLE_VERSION_RE = re.compile(
    r"(?:sourceCompatibility\s*=\s*['\"]?(?:VERSION_)?|JavaLanguageVersion\.of\()(\d+(?:_\d+|\.\d+)?)",
    re.IGNORECASE,
)
_GO_VERSION_RE = re.compile(r"^go\s+(\d+\.\d+(?:\.\d+)?)", re.MULTILINE)


@dataclass
class AnalysisResult:
    detected: Detected
    assumptions: list[str] = field(default_factory=list)
    security_findings: list[str] = field(default_factory=list)
    python_install_commands: list[str] = field(default_factory=list)
    unsupported_reason: str | None = None


def analyze_repository(repo_path: str | Path) -> tuple[Detected, list[str]]:
    """Backward-compatible wrapper returning (Detected, assumptions)."""
    result = analyze_repository_detailed(repo_path)
    return result.detected, result.assumptions


def analyze_repository_detailed(repo_path: str | Path) -> AnalysisResult:
    root = Path(repo_path).resolve()
    if not root.is_dir():
        raise ValueError("Repository path does not exist or is not a directory.")

    languages: list[str] = []
    versions: dict[str, str] = {}
    evidence: dict[str, str] = {}
    scripts: dict[str, str] = {}
    build_tool: str | None = None
    test_framework: str | None = None
    lockfile: str | None = None
    linter: str | None = None
    has_wrapper = False
    assumptions: list[str] = []
    python_install_commands: list[str] = []
    unsupported_reason: str | None = None

    # Inspect root manifests for all supported languages.
    py_pyproject = _safe_file(root, "pyproject.toml")
    py_reqs = _safe_file(root, "requirements.txt")
    node_pkg = _safe_file(root, "package.json")
    java_pom = _safe_file(root, "pom.xml")
    java_gradle = _safe_file(root, "build.gradle") or _safe_file(root, "build.gradle.kts")
    go_mod = _safe_file(root, "go.mod")

    if py_pyproject or py_reqs:
        languages.append("python")
    if node_pkg:
        languages.append("javascript")
    if java_pom or java_gradle:
        languages.append("java")
    if go_mod:
        languages.append("go")

    # Detect secondary/unusual ecosystems explicitly.
    unusual_tools: list[str] = []
    for marker, label in (("Cargo.toml", "Rust/Cargo"), ("Makefile", "Make")):
        if _safe_file(root, marker):
            unusual_tools.append(label)

    # Primary language extraction with grounded versions & evidence.
    primary = languages[0] if languages else None
    if primary == "python":
        py_info = _analyze_python(root, py_pyproject, py_reqs)
        build_tool = py_info["build_tool"]
        test_framework = py_info["test_framework"]
        lockfile = py_info["lockfile"]
        linter = py_info["linter"]
        python_install_commands = py_info["install_commands"]
        versions.update(py_info["versions"])
        evidence.update(py_info["evidence"])
        assumptions.extend(py_info["assumptions"])
    elif primary == "javascript":
        node_info = _analyze_node(root, node_pkg)
        build_tool = node_info["build_tool"]
        test_framework = node_info["test_framework"]
        lockfile = node_info["lockfile"]
        linter = node_info["linter"]
        scripts.update(node_info["scripts"])
        versions.update(node_info["versions"])
        evidence.update(node_info["evidence"])
        assumptions.extend(node_info["assumptions"])
    elif primary == "java":
        java_info = _analyze_java(root, java_pom, java_gradle)
        build_tool = java_info["build_tool"]
        test_framework = java_info["test_framework"]
        has_wrapper = java_info["has_wrapper"]
        versions.update(java_info["versions"])
        evidence.update(java_info["evidence"])
        assumptions.extend(java_info["assumptions"])
    elif primary == "go":
        go_info = _analyze_go(go_mod)
        build_tool = go_info["build_tool"]
        test_framework = go_info["test_framework"]
        linter = go_info["linter"]
        versions.update(go_info["versions"])
        evidence.update(go_info["evidence"])
        assumptions.extend(go_info["assumptions"])

    dockerfile = _safe_file(root, "Dockerfile") is not None
    if dockerfile:
        evidence["dockerfile"] = "Dockerfile"

    # Monorepo / multi-service scan (bounded depth-1 and container folders like services/*, apps/*, packages/*).
    services, service_langs = _detect_services(root)
    for lang in service_langs:
        if lang not in languages:
            languages.append(lang)
    monorepo = len(services) >= 2 or (not primary and len(services) >= 1)

    if len(languages) > 1:
        if primary:
            assumptions.append(
                f"Multiple languages detected ({', '.join(languages)}); generated pipeline targets root '{primary}' — review secondary stacks."
            )
        else:
            assumptions.append(
                f"Multiple languages detected in subdirectories ({', '.join(languages)}) with no supported root manifest — configure per-service jobs."
            )
    if monorepo:
        assumptions.append(
            f"Monorepo / multi-service layout detected ({', '.join(services[:5])}); configure per-service jobs or working-directory paths."
        )
    if not primary and unusual_tools:
        unsupported_reason = f"Unsupported build tool(s) detected: {', '.join(unusual_tools)}."
        assumptions.append(f"{unsupported_reason} Manual workflow configuration required.")
    elif not primary and not monorepo:
        unsupported_reason = "No supported manifests found (expected Python, Node/JS, Java, or Go)."
        assumptions.append(unsupported_reason)

    if test_framework is None:
        assumptions.append("No recognized test framework was detected.")
    if build_tool is None:
        assumptions.append("No recognized build tool was detected.")

    security_findings = _scan_repo_for_prompt_injection(root)
    return AnalysisResult(
        detected=Detected(
            language=primary,
            build_tool=build_tool,
            test_framework=test_framework,
            dockerfile=dockerfile,
            languages=languages,
            versions=versions,
            evidence=evidence,
            lockfile=lockfile,
            linter=linter,
            monorepo=monorepo,
            services=services[:10],
            has_wrapper=has_wrapper,
            scripts=scripts,
        ),
        assumptions=assumptions,
        security_findings=security_findings,
        python_install_commands=python_install_commands,
        unsupported_reason=unsupported_reason,
    )


def _analyze_python(root: Path, pyproject: Path | None, reqs: Path | None) -> dict:
    versions: dict[str, str] = {}
    evidence: dict[str, str] = {}
    assumptions: list[str] = []
    lockfile: str | None = None
    linter: str | None = None
    build_tool = "pyproject" if pyproject else "pip"
    evidence["language"] = "pyproject.toml" if pyproject else "requirements.txt"
    evidence["build_tool"] = evidence["language"]

    pyproject_text = _read_safe_text(pyproject)
    reqs_text = _read_safe_text(reqs)
    reqs_dev_path = _safe_file(root, "requirements-dev.txt")
    reqs_dev_text = _read_safe_text(reqs_dev_path)
    combined = "\n".join((pyproject_text, reqs_text, reqs_dev_text)).lower()

    if _safe_file(root, "uv.lock"):
        lockfile = "uv.lock"
        build_tool = "uv"
        evidence["build_tool"] = "uv.lock"
    elif _safe_file(root, "poetry.lock"):
        lockfile = "poetry.lock"
        build_tool = "poetry"
        evidence["build_tool"] = "poetry.lock"
    elif reqs:
        assumptions.append("No Python lockfile (uv.lock or poetry.lock) detected; dependency versions may drift.")

    # Python version grounding
    if pyproject is not None:
        try:
            data = tomllib.loads(pyproject_text)
            requires_py = data.get("project", {}).get("requires-python")
            if isinstance(requires_py, str):
                match = _PY_VERSION_RE.search(requires_py)
                if match:
                    versions["python"] = match.group(1)
                    evidence["version"] = "pyproject.toml (requires-python)"
        except tomllib.TOMLDecodeError:
            assumptions.append("pyproject.toml could not be parsed cleanly; review Python install steps.")
    if "python" not in versions:
        for file_name in (".python-version", "runtime.txt"):
            ver_path = _safe_file(root, file_name)
            if ver_path:
                match = _PY_VERSION_RE.search(_read_safe_text(ver_path))
                if match:
                    versions["python"] = match.group(1)
                    evidence["version"] = file_name
                    break

    # Linter detection
    if "ruff" in combined:
        linter = "ruff"
        evidence["linter"] = "pyproject.toml" if "ruff" in pyproject_text.lower() else "requirements"
    elif "flake8" in combined:
        linter = "flake8"
        evidence["linter"] = "pyproject.toml" if "flake8" in pyproject_text.lower() else "requirements"

    # Test framework detection
    test_framework = _detect_python_tests(root, combined, evidence)

    # Install commands grounded in lockfile/manifests
    install_commands: list[str] = []
    if build_tool == "uv":
        install_commands.append("uv sync --frozen --all-extras")
    elif build_tool == "poetry":
        install_commands.append("poetry install --no-interaction")
    else:
        install_commands = _detect_python_install_commands(root, pyproject, pyproject_text, reqs_dev_path, test_framework)

    return {
        "build_tool": build_tool,
        "test_framework": test_framework,
        "lockfile": lockfile,
        "linter": linter,
        "install_commands": install_commands,
        "versions": versions,
        "evidence": evidence,
        "assumptions": assumptions,
    }


def _analyze_node(root: Path, pkg_path: Path | None) -> dict:
    versions: dict[str, str] = {}
    evidence: dict[str, str] = {"language": "package.json"}
    assumptions: list[str] = []
    scripts: dict[str, str] = {}
    lockfile: str | None = None
    linter: str | None = None

    if _safe_file(root, "package-lock.json"):
        build_tool, lockfile = "npm", "package-lock.json"
    elif _safe_file(root, "pnpm-lock.yaml"):
        build_tool, lockfile = "pnpm", "pnpm-lock.yaml"
    elif _safe_file(root, "yarn.lock"):
        build_tool, lockfile = "yarn", "yarn.lock"
    else:
        build_tool = "npm"
        assumptions.append("No Node lockfile detected (package-lock.json / pnpm-lock.yaml / yarn.lock); using install instead of frozen ci.")
    evidence["build_tool"] = lockfile or "package.json"

    test_framework: str | None = None
    raw = _read_safe_text(pkg_path)
    try:
        pkg = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        pkg = {}
        assumptions.append("package.json could not be parsed cleanly.")

    if isinstance(pkg, dict):
        engines = pkg.get("engines", {})
        if isinstance(engines, dict) and isinstance(engines.get("node"), str):
            match = _NODE_VERSION_RE.search(engines["node"])
            if match:
                versions["node"] = match.group(1)
                evidence["version"] = "package.json (engines.node)"

        raw_scripts = pkg.get("scripts", {})
        if isinstance(raw_scripts, dict):
            for key in ("build", "test", "lint"):
                if key in raw_scripts and isinstance(raw_scripts[key], str):
                    scripts[key] = raw_scripts[key][:120]
            if "lint" in scripts:
                linter = "eslint" if "eslint" in scripts["lint"].lower() else "npm lint script"
                evidence["linter"] = f"package.json (scripts.lint)"

            for name in ("test", "test:unit"):
                if name in raw_scripts:
                    val = str(raw_scripts[name]).lower()
                    if "jest" in val:
                        test_framework = "jest"
                    elif "vitest" in val:
                        test_framework = "vitest"
                    elif "mocha" in val:
                        test_framework = "mocha"
                    else:
                        test_framework = "test script"
                    evidence["test_framework"] = f"package.json (scripts.{name})"
                    break

        if not test_framework:
            for dep_group in ("dependencies", "devDependencies"):
                deps = pkg.get(dep_group, {})
                if isinstance(deps, dict):
                    for fw in ("jest", "vitest", "mocha"):
                        if fw in deps:
                            test_framework = fw
                            evidence["test_framework"] = f"package.json ({dep_group}.{fw})"
                            break
                if test_framework:
                    break

        if not linter:
            for dep_group in ("dependencies", "devDependencies"):
                deps = pkg.get(dep_group, {})
                if isinstance(deps, dict) and "eslint" in deps:
                    linter = "eslint"
                    evidence["linter"] = f"package.json ({dep_group}.eslint)"
                    break

    if "node" not in versions:
        for file_name in (".nvmrc", ".node-version"):
            ver_path = _safe_file(root, file_name)
            if ver_path:
                match = _NODE_VERSION_RE.search(_read_safe_text(ver_path))
                if match:
                    versions["node"] = match.group(1)
                    evidence["version"] = file_name
                    break

    return {
        "build_tool": build_tool,
        "test_framework": test_framework,
        "lockfile": lockfile,
        "linter": linter,
        "scripts": scripts,
        "versions": versions,
        "evidence": evidence,
        "assumptions": assumptions,
    }


def _analyze_java(root: Path, pom: Path | None, gradle: Path | None) -> dict:
    versions: dict[str, str] = {}
    evidence: dict[str, str] = {}
    assumptions: list[str] = []
    if pom:
        build_tool = "maven"
        evidence["language"] = "pom.xml"
        evidence["build_tool"] = "pom.xml"
        has_wrapper = _safe_file(root, "mvnw") is not None
        if has_wrapper:
            evidence["wrapper"] = "mvnw"
        else:
            assumptions.append("No Maven wrapper (mvnw) found; using system 'mvn'.")
        match = _JAVA_POM_VERSION_RE.search(_read_safe_text(pom))
        if match:
            versions["java"] = match.group(1)
            evidence["version"] = "pom.xml"
    else:
        build_tool = "gradle"
        gradle_name = gradle.name if gradle else "build.gradle"
        evidence["language"] = gradle_name
        evidence["build_tool"] = gradle_name
        has_wrapper = _safe_file(root, "gradlew") is not None
        if has_wrapper:
            evidence["wrapper"] = "gradlew"
        else:
            assumptions.append("No Gradle wrapper (gradlew) found; using system 'gradle'.")
        match = _JAVA_GRADLE_VERSION_RE.search(_read_safe_text(gradle))
        if match:
            versions["java"] = match.group(1).replace("_", ".")
            evidence["version"] = gradle_name

    evidence["test_framework"] = evidence["build_tool"]
    return {
        "build_tool": build_tool,
        "test_framework": "junit",
        "has_wrapper": has_wrapper,
        "versions": versions,
        "evidence": evidence,
        "assumptions": assumptions,
    }


def _analyze_go(go_mod: Path | None) -> dict:
    versions: dict[str, str] = {}
    evidence: dict[str, str] = {
        "language": "go.mod",
        "build_tool": "go.mod",
        "test_framework": "go.mod (stdlib go test)",
        "linter": "go.mod (go vet)",
    }
    text = _read_safe_text(go_mod)
    match = _GO_VERSION_RE.search(text)
    if match:
        versions["go"] = match.group(1)
        evidence["version"] = "go.mod"
    return {
        "build_tool": "go",
        "test_framework": "go test",
        "linter": "go vet",
        "versions": versions,
        "evidence": evidence,
        "assumptions": [],
    }


def _detect_services(root: Path) -> tuple[list[str], list[str]]:
    services: list[str] = []
    found_langs: list[str] = []
    candidates: list[Path] = []
    for child in sorted(root.iterdir()):
        if not child.is_dir() or child.is_symlink() or child.name in _IGNORED_DIRS or child.name.startswith("."):
            continue
        candidates.append(child)
        if child.name in ("services", "apps", "packages"):
            for nested in sorted(child.iterdir()):
                if nested.is_dir() and not nested.is_symlink() and not nested.name.startswith("."):
                    candidates.append(nested)

    for folder in candidates[:60]:
        for manifest in _MANIFEST_NAMES:
            if _safe_file(folder, manifest):
                rel = str(folder.relative_to(root))
                if rel not in services:
                    services.append(rel)
                lang = _manifest_to_language(manifest)
                if lang and lang not in found_langs:
                    found_langs.append(lang)
                break
    return services, found_langs


def _manifest_to_language(manifest: str) -> str | None:
    if manifest in ("pyproject.toml", "requirements.txt"):
        return "python"
    if manifest == "package.json":
        return "javascript"
    if manifest in ("pom.xml", "build.gradle", "build.gradle.kts"):
        return "java"
    if manifest == "go.mod":
        return "go"
    return None


def _safe_file(root: Path, filename: str) -> Path | None:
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


def _detect_python_tests(root: Path, combined: str, evidence: dict[str, str]) -> str | None:
    if "pytest" in combined:
        evidence["test_framework"] = "pyproject.toml / requirements"
        return "pytest"
    tests_dir = root / "tests"
    try:
        if not tests_dir.is_symlink() and tests_dir.resolve().is_dir():
            tests_dir.resolve().relative_to(root)
            evidence["test_framework"] = "tests/"
            return "pytest"
    except (OSError, ValueError):
        return None
    return None


def _detect_python_install_commands(
    root: Path,
    pyproject_path: Path | None,
    pyproject_text: str,
    reqs_dev_path: Path | None,
    test_framework: str | None,
) -> list[str]:
    commands: list[str] = []
    dev_extra: str | None = None
    has_pyproject = pyproject_path is not None

    if has_pyproject:
        try:
            data = tomllib.loads(pyproject_text)
            opt_deps = data.get("project", {}).get("optional-dependencies", {})
            if isinstance(opt_deps, dict):
                for candidate in ("dev", "test", "tests"):
                    if candidate in opt_deps:
                        dev_extra = sanitize_extra_name(candidate)
                        break
        except tomllib.TOMLDecodeError:
            pass

    if has_pyproject:
        commands.append(f'pip install -e ".[{dev_extra}]"' if dev_extra else "pip install -e .")
    elif _safe_file(root, "requirements.txt") is not None:
        commands.append("pip install -r requirements.txt")

    if reqs_dev_path is not None:
        commands.append("pip install -r requirements-dev.txt")
    elif test_framework == "pytest" and not dev_extra and has_pyproject:
        if "pytest" not in pyproject_text.lower():
            commands.append("pip install pytest")

    return commands
