from app.models import Detected, Explanation, RunOptions, Target
from app.security import sanitize_environment


def generate_github_actions(
    detected: Detected,
    options: RunOptions | None = None,
    python_install_commands: list[str] | None = None,
) -> tuple[str, list[str], list[str], list[Explanation]]:
    opts = options or RunOptions()
    stages = ["build"]
    assumptions: list[str] = []
    explanations: list[Explanation] = [
        Explanation(
            stage="security",
            choice="permissions: contents: read & concurrency",
            reason="Follows least-privilege GITHUB_TOKEN defaults and cancels superseded PR runs.",
            evidence="GitHub Actions best practice",
        ),
        Explanation(
            stage="reliability",
            choice="timeout-minutes: 15",
            reason="Prevents hung builds from consuming runner minutes indefinitely.",
            evidence="GitHub Actions best practice",
        ),
    ]

    setup_lines: list[str] = []
    extra_build_lines: list[str] = []
    lint_command: str | None = None
    audit_command: str | None = None
    test_command: str | None = None
    package_command: str | None = None

    if detected.language == "python":
        py_ver = detected.versions.get("python", "3.11")
        if "python" not in detected.versions:
            assumptions.append("Python version not declared in repo; defaulted to 3.11.")
        explanations.append(
            Explanation(
                stage="build",
                choice=f"Python {py_ver}",
                reason=(
                    f"Detected from {detected.evidence.get('version')}."
                    if "python" in detected.versions
                    else "Defaulted to Python 3.11 because no version constraint was found."
                ),
                evidence=detected.evidence.get("version") or detected.evidence.get("language"),
            )
        )
        setup_lines = [
            "      - uses: actions/setup-python@v5",
            "        with:",
            f'          python-version: "{py_ver}"',
        ]
        if detected.build_tool == "uv":
            setup_lines.extend(
                [
                    "      - uses: astral-sh/setup-uv@v5",
                    "        with:",
                    "          enable-cache: true",
                ]
            )
            install_cmds = python_install_commands or ["uv sync --frozen"]
            test_command = "uv run pytest" if detected.test_framework == "pytest" else None
            lint_command = "uv run ruff check ." if detected.linter == "ruff" else None
        elif detected.build_tool == "poetry":
            # Avoid cache: "poetry" before Poetry itself is installed on ubuntu-latest.
            extra_build_lines.append("      - run: python -m pip install --upgrade pip poetry")
            install_cmds = python_install_commands or ["poetry install --no-interaction"]
            test_command = "poetry run pytest" if detected.test_framework == "pytest" else None
            lint_command = "poetry run ruff check ." if detected.linter == "ruff" else None
        else:
            if detected.build_tool == "pip":
                setup_lines.append('          cache: "pip"')
            extra_build_lines.append("      - run: python -m pip install --upgrade pip")
            install_cmds = python_install_commands or ["pip install -e ."]
            test_command = "python -m pytest" if detected.test_framework == "pytest" else None
            if detected.linter == "ruff":
                lint_command = "ruff check ."
            elif detected.linter == "flake8":
                lint_command = "flake8"
        for cmd in install_cmds:
            extra_build_lines.append(f"      - run: {cmd}")
        audit_command = "python -m pip install pip-audit && pip-audit"
    elif detected.language == "javascript":
        pkg_manager = detected.build_tool if detected.build_tool in ("npm", "pnpm", "yarn") else "npm"
        node_ver = detected.versions.get("node", "20")
        if "node" not in detected.versions:
            assumptions.append("Node version not declared in package.json engines or .nvmrc; defaulted to 20.")
        explanations.append(
            Explanation(
                stage="build",
                choice=f"Node {node_ver} with {pkg_manager}",
                reason=(
                    f"Version from {detected.evidence.get('version')}; package manager from {detected.evidence.get('build_tool')}."
                    if "node" in detected.versions
                    else f"Defaulted to Node 20; package manager inferred from {detected.evidence.get('build_tool')}."
                ),
                evidence=detected.evidence.get("build_tool"),
            )
        )
        setup_lines = [
            "      - uses: actions/setup-node@v4",
            "        with:",
            f'          node-version: "{node_ver}"',
        ]
        if detected.lockfile:
            setup_lines.append(f'          cache: "{pkg_manager}"')

        if pkg_manager == "pnpm":
            extra_build_lines = [
                "      - uses: pnpm/action-setup@v4",
                "        with:",
                "          version: 9",
                f"      - run: {'pnpm install --frozen-lockfile' if detected.lockfile else 'pnpm install'}",
            ]
            package_command = "pnpm run build" if "build" in detected.scripts else None
            test_command = "pnpm test" if ("test" in detected.scripts or detected.test_framework) else None
            lint_command = "pnpm run lint" if "lint" in detected.scripts else None
            audit_command = "pnpm audit --audit-level=high"
        elif pkg_manager == "yarn":
            extra_build_lines = [f"      - run: {'yarn install --frozen-lockfile' if detected.lockfile else 'yarn install'}"]
            package_command = "yarn build" if "build" in detected.scripts else None
            test_command = "yarn test" if ("test" in detected.scripts or detected.test_framework) else None
            lint_command = "yarn lint" if "lint" in detected.scripts else None
            audit_command = "yarn npm audit --severity high"
        else:
            extra_build_lines = [f"      - run: {'npm ci' if detected.lockfile else 'npm install'}"]
            package_command = "npm run build" if "build" in detected.scripts else None
            test_command = "npm test" if ("test" in detected.scripts or detected.test_framework) else None
            lint_command = "npm run lint" if "lint" in detected.scripts else None
            audit_command = "npm audit --audit-level=high"
    elif detected.language == "java":
        tool = detected.build_tool if detected.build_tool in ("maven", "gradle") else "maven"
        java_ver = detected.versions.get("java", "17")
        if "java" not in detected.versions:
            assumptions.append("Java version not declared in build file; defaulted to 17.")
        cmd_prefix = (
            "./mvnw"
            if (tool == "maven" and detected.has_wrapper)
            else "mvn"
            if tool == "maven"
            else "./gradlew"
            if detected.has_wrapper
            else "gradle"
        )
        explanations.append(
            Explanation(
                stage="build",
                choice=f"Java {java_ver} ({cmd_prefix})",
                reason=f"Detected {tool} build{' with wrapper' if detected.has_wrapper else ' without wrapper'}.",
                evidence=detected.evidence.get("version") or detected.evidence.get("build_tool"),
            )
        )
        setup_lines = [
            "      - uses: actions/setup-java@v4",
            "        with:",
            '          distribution: "temurin"',
            f'          java-version: "{java_ver}"',
            f'          cache: "{tool}"',
        ]
        test_command = f"{cmd_prefix} test"
        package_command = f"{cmd_prefix} package -DskipTests" if tool == "maven" else f"{cmd_prefix} assemble"
    elif detected.language == "go":
        go_ver = detected.versions.get("go", "1.22")
        if "go" not in detected.versions:
            assumptions.append("Go version not declared in go.mod; defaulted to 1.22.")
        explanations.append(
            Explanation(
                stage="build",
                choice=f"Go {go_ver} (go build / go test)",
                reason=(
                    f"Version from {detected.evidence.get('version')}."
                    if "go" in detected.versions
                    else "Defaulted to Go 1.22 because no go directive was found."
                ),
                evidence=detected.evidence.get("version") or "go.mod",
            )
        )
        setup_lines = [
            "      - uses: actions/setup-go@v5",
            "        with:",
            f'          go-version: "{go_ver}"',
            "          cache: true",
        ]
        package_command = "go build ./..."
        test_command = "go test ./..."
        lint_command = "go vet ./..."
        audit_command = "go install golang.org/x/vuln/cmd/govulncheck@latest && govulncheck ./..."
    else:
        assumptions.append("Unknown language: pipeline steps require manual review.")

    lines = [
        "name: CI",
        "",
        "on:",
        "  push:",
        "  pull_request:",
        "",
        "permissions:",
        "  contents: read",
        "",
        "concurrency:",
        "  group: ci-${{ github.workflow }}-${{ github.ref }}",
        "  cancel-in-progress: true",
        "",
        "jobs:",
        "  build:",
        "    runs-on: ubuntu-latest",
        "    timeout-minutes: 15",
        "    steps:",
        "      - uses: actions/checkout@v4",
        *setup_lines,
        *extra_build_lines,
    ]
    if opts.include_lint and lint_command:
        stages.append("lint")
        lines.append(f"      - name: Lint\n        run: {lint_command}")
        explanations.append(
            Explanation(
                stage="lint",
                choice=lint_command,
                reason="Added optional lint stage using the linter detected in repo manifests.",
                evidence=detected.evidence.get("linter"),
            )
        )
    elif opts.include_lint and not lint_command:
        assumptions.append("Lint stage requested, but no linter or lint script was detected.")

    if package_command:
        lines.append(f"      - run: {package_command}")
        explanations.append(
            Explanation(
                stage="build",
                choice=package_command,
                reason="Runs the repository's configured build/package command.",
                evidence="package.json (scripts.build)" if detected.language == "javascript" else detected.evidence.get("build_tool"),
            )
        )

    if test_command:
        stages.append("test")
        lines.append(f"      - run: {test_command}")
        explanations.append(
            Explanation(
                stage="test",
                choice=test_command,
                reason=f"Grounded in detected test framework ({detected.test_framework}).",
                evidence=detected.evidence.get("test_framework"),
            )
        )
    else:
        assumptions.append("No test command could be inferred.")

    if detected.dockerfile:
        stages.append("package")
        lines.append("      - run: docker build -t pipelineforge-app .")
        explanations.append(
            Explanation(
                stage="package",
                choice="docker build",
                reason="Added container build step because a root Dockerfile was detected.",
                evidence="Dockerfile",
            )
        )

    if opts.include_security:
        stages.append("scan")
        lines.extend(
            [
                "",
                "  security:",
                "    runs-on: ubuntu-latest",
                "    timeout-minutes: 10",
                "    permissions:",
                "      contents: read",
                "    steps:",
                "      - uses: actions/checkout@v4",
                "      - uses: gitleaks/gitleaks-action@v2",
                "        env:",
                "          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
            ]
        )
        if audit_command:
            lines.extend(
                [
                    *setup_lines,
                    "      - name: Dependency audit",
                    f"        run: {audit_command}",
                ]
            )
        explanations.append(
            Explanation(
                stage="scan",
                choice="gitleaks + dependency audit",
                reason="Scans repository history for leaked secrets and checks known vulnerable dependencies.",
                evidence="Security stage option",
            )
        )

    if opts.include_deploy:
        env_name = sanitize_environment(opts.environment) or "staging"
        stages.append("deploy")
        assumptions.append(
            f"Deploy stage targets '{env_name}' using placeholder secrets; verify credentials and target host before running."
        )
        explanations.append(
            Explanation(
                stage="deploy",
                choice=f"Template for '{env_name}'",
                reason="Uses ${{ secrets.DEPLOY_TOKEN }} placeholder — PipelineForge never invents deployment targets or credentials.",
                evidence="Deploy stage option",
            )
        )
        lines.extend(
            [
                "",
                "  deploy:",
                "    needs: build",
                "    if: github.event_name == 'push'",
                "    runs-on: ubuntu-latest",
                "    timeout-minutes: 10",
                f'    environment: "{env_name}"',
                "    permissions:",
                "      contents: read",
                "    steps:",
                "      - uses: actions/checkout@v4",
                "      - name: Deploy placeholder",
                "        env:",
                "          DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}",
                f'          DEPLOY_ENV: "{env_name}"',
                '        run: echo "Configure deployment command for $DEPLOY_ENV"',
            ]
        )

    return "\n".join(lines) + "\n", assumptions, stages, explanations


def generate_harness(
    detected: Detected,
    options: RunOptions | None = None,
    python_install_commands: list[str] | None = None,
) -> tuple[str, list[str], list[str], list[Explanation]]:
    opts = options or RunOptions()
    stages = ["build"]
    assumptions = [
        "Harness YAML is experimental and generated from a starter template; verify connector references and runner image before production use."
    ]
    explanations = [
        Explanation(
            stage="target",
            choice="Harness CI (Experimental)",
            reason="Starter YAML generated for Harness schema compatibility; verify connectors before running.",
            evidence="Harness starter template",
        )
    ]

    commands = _build_harness_commands(detected, python_install_commands)
    if detected.test_framework:
        stages.append("test")
    else:
        assumptions.append("No test command could be inferred.")

    step_blocks: list[str] = [
        "              - step:",
        "                  type: Run",
        "                  name: Build and Test",
        "                  identifier: build_and_test",
        "                  spec:",
        "                    shell: Sh",
        "                    command: |-",
        *[f"                      {cmd}" for cmd in commands],
    ]

    if detected.dockerfile:
        stages.append("package")
        step_blocks.extend(
            [
                "              - step:",
                "                  type: Run",
                "                  name: Build Docker Image",
                "                  identifier: build_docker",
                "                  spec:",
                "                    shell: Sh",
                "                    command: docker build -t pipelineforge-app .",
            ]
        )

    lines = [
        "pipeline:",
        "  name: PipelineForge CI",
        "  identifier: pipelineforge_ci",
        "  stages:",
        "    - stage:",
        "        name: CI",
        "        identifier: ci",
        "        type: CI",
        "        spec:",
        "          execution:",
        "            steps:",
        *step_blocks,
    ]

    if opts.include_deploy:
        env_name = sanitize_environment(opts.environment) or "staging"
        safe_env_id = env_name.replace("-", "_").lower()
        stages.append("deploy")
        assumptions.append(
            f"Deploy stage targets '{env_name}' using placeholder Harness secret; configure environment connector before running."
        )
        lines.extend(
            [
                "    - stage:",
                f'        name: "Deploy {env_name}"',
                f"        identifier: deploy_{safe_env_id}",
                "        type: Custom",
                "        spec:",
                "          execution:",
                "            steps:",
                "              - step:",
                "                  type: ShellScript",
                "                  name: Deploy Placeholder",
                "                  identifier: deploy_placeholder",
                "                  spec:",
                "                    shell: Bash",
                "                    environmentVariables:",
                "                      - name: DEPLOY_TOKEN",
                "                        type: String",
                '                        value: <+secrets.getValue("deploy_token")>',
                "                      - name: DEPLOY_ENV",
                "                        type: String",
                f'                        value: "{env_name}"',
                "                    source:",
                "                      type: Inline",
                "                      spec:",
                '                        script: echo "Configure deployment command for $DEPLOY_ENV"',
            ]
        )

    return "\n".join(lines) + "\n", assumptions, stages, explanations


def _build_harness_commands(detected: Detected, python_install_commands: list[str] | None) -> list[str]:
    if detected.language == "python":
        if detected.build_tool == "uv":
            cmds = python_install_commands or ["uv sync --frozen"]
            if detected.test_framework == "pytest":
                cmds.append("uv run pytest")
            return cmds
        if detected.build_tool == "poetry":
            cmds = python_install_commands or ["poetry install --no-interaction"]
            if detected.test_framework == "pytest":
                cmds.append("poetry run pytest")
            return cmds
        cmds = ["python -m pip install --upgrade pip", *(python_install_commands or ["pip install -e ."])]
        if detected.test_framework == "pytest":
            cmds.append("python -m pytest")
        return cmds
    if detected.language == "javascript":
        tool = detected.build_tool if detected.build_tool in ("npm", "pnpm", "yarn") else "npm"
        install = (
            f"{tool} install --frozen-lockfile"
            if (tool in ("pnpm", "yarn") and detected.lockfile)
            else "npm ci"
            if (tool == "npm" and detected.lockfile)
            else f"{tool} install"
        )
        cmds = [install]
        if "build" in detected.scripts:
            cmds.append(f"{tool} build" if tool == "yarn" else f"{tool} run build")
        if "test" in detected.scripts or detected.test_framework:
            cmds.append(f"{tool} test")
        return cmds
    if detected.language == "java":
        prefix = (
            "./mvnw"
            if (detected.build_tool == "maven" and detected.has_wrapper)
            else "mvn"
            if detected.build_tool == "maven"
            else "./gradlew"
            if detected.has_wrapper
            else "gradle"
        )
        return [f"{prefix} package -DskipTests" if detected.build_tool == "maven" else f"{prefix} assemble", f"{prefix} test"]
    if detected.language == "go":
        return ["go build ./...", "go test ./..."]
    return ['echo "Unknown language: configure build and test steps manually"']


def generate_pipeline(
    detected: Detected,
    target: Target,
    options: RunOptions | None = None,
    python_install_commands: list[str] | None = None,
) -> tuple[str, list[str], list[str], list[Explanation]]:
    if target == Target.HARNESS:
        return generate_harness(detected, options=options, python_install_commands=python_install_commands)
    return generate_github_actions(detected, options=options, python_install_commands=python_install_commands)
