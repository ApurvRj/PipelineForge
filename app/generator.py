from app.models import Detected, RunOptions, Target
from app.security import sanitize_environment


def generate_github_actions(
    detected: Detected,
    options: RunOptions | None = None,
    python_install_commands: list[str] | None = None,
) -> tuple[str, list[str], list[str]]:
    opts = options or RunOptions()
    stages = ["build"]
    assumptions: list[str] = []

    setup_lines: list[str] = []
    extra_build_lines: list[str] = []
    test_command: str | None = None
    package_command: str | None = None

    if detected.language == "python":
        setup_lines = [
            "      - uses: actions/setup-python@v5",
            "        with:",
            '          python-version: "3.11"',
            "      - run: python -m pip install --upgrade pip",
        ]
        install_cmds = python_install_commands or ["pip install -e ."]
        for cmd in install_cmds:
            extra_build_lines.append(f"      - run: {cmd}")
        test_command = "python -m pytest" if detected.test_framework == "pytest" else None
    elif detected.language == "javascript":
        pkg_manager = detected.build_tool if detected.build_tool in ("npm", "pnpm", "yarn") else "npm"
        setup_lines = [
            "      - uses: actions/setup-node@v4",
            "        with:",
            '          node-version: "20"',
            f'          cache: "{pkg_manager}"',
        ]
        if pkg_manager == "pnpm":
            extra_build_lines = [
                "      - uses: pnpm/action-setup@v4",
                "        with:",
                "          version: 9",
                "      - run: pnpm install --frozen-lockfile",
            ]
            test_command = "pnpm test" if detected.test_framework else None
            package_command = "pnpm run build"
        elif pkg_manager == "yarn":
            extra_build_lines = ["      - run: yarn install --frozen-lockfile"]
            test_command = "yarn test" if detected.test_framework else None
            package_command = "yarn build"
        else:
            extra_build_lines = ["      - run: npm ci"]
            test_command = "npm test" if detected.test_framework else None
            package_command = "npm run build"
    elif detected.language == "java":
        tool = detected.build_tool if detected.build_tool in ("maven", "gradle") else "maven"
        setup_lines = [
            "      - uses: actions/setup-java@v4",
            "        with:",
            '          distribution: "temurin"',
            '          java-version: "17"',
            f'          cache: "{tool}"',
        ]
        test_command = "./mvnw test" if tool == "maven" else "./gradlew test"
        package_command = "./mvnw package -DskipTests" if tool == "maven" else "./gradlew assemble"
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
        "    steps:",
        "      - uses: actions/checkout@v4",
        *setup_lines,
        *extra_build_lines,
    ]
    if package_command:
        lines.append(f"      - run: {package_command}")
    if test_command:
        stages.append("test")
        lines.append(f"      - run: {test_command}")
    else:
        assumptions.append("No test command could be inferred.")
    if detected.dockerfile:
        stages.append("package")
        lines.append("      - run: docker build -t pipelineforge-app .")

    if opts.include_deploy:
        env_name = sanitize_environment(opts.environment) or "staging"
        stages.append("deploy")
        assumptions.append(
            f"Deploy stage targets '{env_name}' using placeholder secrets; verify credentials and target host before running."
        )
        lines.extend(
            [
                "",
                "  deploy:",
                "    needs: build",
                "    if: github.event_name == 'push'",
                "    runs-on: ubuntu-latest",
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

    return "\n".join(lines) + "\n", assumptions, stages


def generate_harness(
    detected: Detected,
    options: RunOptions | None = None,
    python_install_commands: list[str] | None = None,
) -> tuple[str, list[str], list[str]]:
    opts = options or RunOptions()
    stages = ["build"]
    assumptions = [
        "Harness YAML generated from starter template; verify connector references and runner image before production use."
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

    return "\n".join(lines) + "\n", assumptions, stages


def _build_harness_commands(detected: Detected, python_install_commands: list[str] | None) -> list[str]:
    if detected.language == "python":
        cmds = ["python -m pip install --upgrade pip", *(python_install_commands or ["pip install -e ."])]
        if detected.test_framework == "pytest":
            cmds.append("python -m pytest")
        return cmds
    if detected.language == "javascript":
        tool = detected.build_tool if detected.build_tool in ("npm", "pnpm", "yarn") else "npm"
        if tool == "pnpm":
            cmds = ["pnpm install --frozen-lockfile", "pnpm run build"]
            if detected.test_framework:
                cmds.append("pnpm test")
            return cmds
        if tool == "yarn":
            cmds = ["yarn install --frozen-lockfile", "yarn build"]
            if detected.test_framework:
                cmds.append("yarn test")
            return cmds
        cmds = ["npm ci", "npm run build"]
        if detected.test_framework:
            cmds.append("npm test")
        return cmds
    if detected.language == "java":
        if detected.build_tool == "gradle":
            return ["./gradlew assemble", "./gradlew test"]
        return ["./mvnw package -DskipTests", "./mvnw test"]
    return ['echo "Unknown language: configure build and test steps manually"']


def generate_pipeline(
    detected: Detected,
    target: Target,
    options: RunOptions | None = None,
    python_install_commands: list[str] | None = None,
) -> tuple[str, list[str], list[str]]:
    if target == Target.HARNESS:
        return generate_harness(detected, options=options, python_install_commands=python_install_commands)
    return generate_github_actions(detected, options=options, python_install_commands=python_install_commands)
