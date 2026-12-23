"""Validation for generated and user-edited GitHub Actions and Harness pipeline YAML."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
import shutil
import subprocess
import yaml

from app.models import Target
from app.security import scan_for_secrets

MAX_YAML_BYTES = 128 * 1024

_RISKY_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(issue|pull_request|comment|head_commit|commits)",
    re.IGNORECASE,
)
_PIPE_SHELL_RE = re.compile(r"\b(curl|wget)\b[^\n|]{0,160}\|\s*(sh|bash|zsh|python3?)\b", re.IGNORECASE)
_FLOATING_REF_RE = re.compile(r"@(main|master|HEAD|latest)$", re.IGNORECASE)
_ALLOWED_STEP_KEYS = frozenset(
    {
        "id",
        "if",
        "name",
        "uses",
        "run",
        "working-directory",
        "shell",
        "with",
        "env",
        "continue-on-error",
        "timeout-minutes",
    }
)


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """SafeLoader subclass that rejects duplicate mapping keys and disables alias bombs."""


def _construct_mapping_no_duplicates(loader: _UniqueKeySafeLoader, node: yaml.MappingNode, deep: bool = False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping_no_duplicates,
)


@dataclass
class ValidationResult:
    valid: bool
    validator_engine: str = "schema+semantic"
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    secret_findings: list[str] = field(default_factory=list)
    used_actionlint: bool = False


def validate_pipeline(pipeline_yaml: str, target: Target) -> ValidationResult:
    """Validate YAML syntax, semantic rules, secrets, and actionlint (when installed)."""
    errors: list[str] = []
    warnings: list[str] = []
    engine = "harness-schema" if target == Target.HARNESS else "schema+semantic"

    if not pipeline_yaml.strip():
        return ValidationResult(valid=False, validator_engine=engine, errors=["Generated pipeline YAML is empty."])
    if len(pipeline_yaml.encode("utf-8")) > MAX_YAML_BYTES:
        return ValidationResult(valid=False, validator_engine=engine, errors=["Generated pipeline YAML exceeds size limit."])

    secret_findings = scan_for_secrets(pipeline_yaml)
    if secret_findings:
        errors.append(f"Potential hard-coded secrets detected: {', '.join(secret_findings)}.")

    if pipeline_yaml.count("&") > 20 or pipeline_yaml.count("*") > 30:
        return ValidationResult(
            valid=False,
            validator_engine=engine,
            errors=["YAML contains an excessive number of anchors or aliases."],
            secret_findings=secret_findings,
        )

    try:
        parsed = yaml.load(pipeline_yaml, Loader=_UniqueKeySafeLoader)
    except yaml.YAMLError as exc:
        return ValidationResult(
            valid=False,
            validator_engine=engine,
            errors=[f"Invalid YAML syntax: {exc.__class__.__name__}."],
            secret_findings=secret_findings,
        )

    if not isinstance(parsed, dict):
        return ValidationResult(
            valid=False,
            validator_engine=engine,
            errors=["Pipeline YAML root must be a mapping."],
            secret_findings=secret_findings,
        )

    used_actionlint = False
    if target == Target.GITHUB_ACTIONS:
        gha_errors, gha_warnings = _validate_github_actions(parsed, pipeline_yaml)
        errors.extend(gha_errors)
        warnings.extend(gha_warnings)
        actionlint_bin = shutil.which("actionlint")
        if actionlint_bin:
            used_actionlint = True
            engine = "actionlint"
            errors.extend(_run_actionlint(actionlint_bin, pipeline_yaml))
    elif target == Target.HARNESS:
        errors.extend(_validate_harness_schema(parsed))

    return ValidationResult(
        valid=len(errors) == 0,
        validator_engine=engine,
        errors=errors,
        warnings=warnings,
        secret_findings=secret_findings,
        used_actionlint=used_actionlint,
    )


def _validate_github_actions(parsed: dict, raw_yaml: str) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []

    if "on" not in parsed and True not in parsed:
        errors.append("GitHub Actions workflow is missing required 'on' trigger.")
    if "permissions" not in parsed:
        warnings.append("Missing top-level 'permissions:' block; consider setting 'permissions: contents: read'.")

    if _RISKY_EXPR_RE.search(raw_yaml):
        errors.append("Unsafe github.event.* expression detected; pass untrusted inputs via env: instead.")
    if _PIPE_SHELL_RE.search(raw_yaml):
        errors.append("Unsafe curl/wget pipe-to-shell command detected.")

    jobs = parsed.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        errors.append("GitHub Actions workflow must define at least one job under 'jobs'.")
        return errors, warnings

    job_names = set(jobs.keys())
    for job_name, job_cfg in jobs.items():
        if not isinstance(job_cfg, dict):
            errors.append(f"Job '{job_name}' must be a mapping.")
            continue
        if "runs-on" not in job_cfg:
            errors.append(f"Job '{job_name}' is missing 'runs-on'.")
        if "timeout-minutes" not in job_cfg:
            warnings.append(f"Job '{job_name}' has no 'timeout-minutes:' limit.")

        needs = job_cfg.get("needs")
        if needs is not None:
            deps = [needs] if isinstance(needs, str) else needs if isinstance(needs, list) else []
            for dep in deps:
                if dep == job_name:
                    errors.append(f"Job '{job_name}' cannot depend on itself in 'needs'.")
                elif dep not in job_names:
                    errors.append(f"Job '{job_name}' references unknown dependency '{dep}' in 'needs'.")

        steps = job_cfg.get("steps")
        if not isinstance(steps, list) or not steps:
            errors.append(f"Job '{job_name}' must define at least one step.")
            continue
        for idx, step in enumerate(steps, start=1):
            if not isinstance(step, dict) or ("uses" not in step and "run" not in step):
                errors.append(f"Job '{job_name}' step {idx} must include 'uses' or 'run'.")
                continue
            unknown_keys = sorted(str(k) for k in step.keys() if str(k) not in _ALLOWED_STEP_KEYS)
            if unknown_keys:
                errors.append(
                    f"Job '{job_name}' step {idx} contains unknown key(s): {', '.join(unknown_keys)}."
                )
            uses = step.get("uses")
            if isinstance(uses, str) and not uses.startswith("./") and not uses.startswith("docker://"):
                if "@" not in uses:
                    errors.append(f"Job '{job_name}' step {idx} action '{uses}' is missing a version/SHA pin.")
                elif _FLOATING_REF_RE.search(uses):
                    warnings.append(f"Job '{job_name}' step {idx} action '{uses}' uses a floating ref; pin to a version tag or SHA.")

    return errors, warnings


def _validate_harness_schema(parsed: dict) -> list[str]:
    errors: list[str] = []
    pipeline = parsed.get("pipeline")
    if not isinstance(pipeline, dict):
        errors.append("Harness YAML must contain a top-level 'pipeline' mapping.")
        return errors
    for required_key in ("name", "identifier", "stages"):
        if required_key not in pipeline:
            errors.append(f"Harness pipeline is missing required '{required_key}'.")
    stages = pipeline.get("stages")
    if not isinstance(stages, list) or not stages:
        errors.append("Harness pipeline 'stages' must be a non-empty list.")
    return errors


def _run_actionlint(actionlint_bin: str, pipeline_yaml: str) -> list[str]:
    try:
        proc = subprocess.run(
            [actionlint_bin, "-no-color", "-"],
            input=pipeline_yaml,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ["actionlint execution failed or timed out."]

    if proc.returncode != 0:
        details = [line.strip() for line in (proc.stdout + "\n" + proc.stderr).splitlines() if line.strip()]
        return [f"actionlint: {line[:200]}" for line in details[:5]] or ["actionlint reported errors."]
    return []
