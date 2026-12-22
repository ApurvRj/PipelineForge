"""Validation for generated GitHub Actions and Harness pipeline YAML."""

from __future__ import annotations

from dataclasses import dataclass, field
import shutil
import subprocess
import yaml

from app.models import Target
from app.security import scan_for_secrets

MAX_YAML_BYTES = 128 * 1024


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
    errors: list[str] = field(default_factory=list)
    secret_findings: list[str] = field(default_factory=list)
    used_actionlint: bool = False


def validate_pipeline(pipeline_yaml: str, target: Target) -> ValidationResult:
    """Validate YAML syntax, structural schema, secrets, and actionlint (when installed)."""
    errors: list[str] = []
    if not pipeline_yaml.strip():
        return ValidationResult(valid=False, errors=["Generated pipeline YAML is empty."])
    if len(pipeline_yaml.encode("utf-8")) > MAX_YAML_BYTES:
        return ValidationResult(valid=False, errors=["Generated pipeline YAML exceeds size limit."])

    secret_findings = scan_for_secrets(pipeline_yaml)
    if secret_findings:
        errors.append(f"Potential hard-coded secrets detected: {', '.join(secret_findings)}.")

    # Guard against YAML alias bombs before loading.
    if pipeline_yaml.count("&") > 20 or pipeline_yaml.count("*") > 30:
        return ValidationResult(
            valid=False,
            errors=["YAML contains an excessive number of anchors or aliases."],
            secret_findings=secret_findings,
        )

    try:
        parsed = yaml.load(pipeline_yaml, Loader=_UniqueKeySafeLoader)
    except yaml.YAMLError as exc:
        return ValidationResult(
            valid=False,
            errors=[f"Invalid YAML syntax: {exc.__class__.__name__}."],
            secret_findings=secret_findings,
        )

    if not isinstance(parsed, dict):
        return ValidationResult(
            valid=False,
            errors=["Pipeline YAML root must be a mapping."],
            secret_findings=secret_findings,
        )

    used_actionlint = False
    if target == Target.GITHUB_ACTIONS:
        errors.extend(_validate_github_actions_schema(parsed))
        actionlint_bin = shutil.which("actionlint")
        if actionlint_bin:
            used_actionlint = True
            errors.extend(_run_actionlint(actionlint_bin, pipeline_yaml))
    elif target == Target.HARNESS:
        errors.extend(_validate_harness_schema(parsed))

    return ValidationResult(
        valid=len(errors) == 0,
        errors=errors,
        secret_findings=secret_findings,
        used_actionlint=used_actionlint,
    )


def _validate_github_actions_schema(parsed: dict) -> list[str]:
    errors: list[str] = []
    # PyYAML parses bare `on:` as boolean True unless quoted.
    if "on" not in parsed and True not in parsed:
        errors.append("GitHub Actions workflow is missing required 'on' trigger.")
    jobs = parsed.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        errors.append("GitHub Actions workflow must define at least one job under 'jobs'.")
        return errors

    for job_name, job_cfg in jobs.items():
        if not isinstance(job_cfg, dict):
            errors.append(f"Job '{job_name}' must be a mapping.")
            continue
        if "runs-on" not in job_cfg:
            errors.append(f"Job '{job_name}' is missing 'runs-on'.")
        steps = job_cfg.get("steps")
        if not isinstance(steps, list) or not steps:
            errors.append(f"Job '{job_name}' must define at least one step.")
            continue
        for idx, step in enumerate(steps, start=1):
            if not isinstance(step, dict) or ("uses" not in step and "run" not in step):
                errors.append(f"Job '{job_name}' step {idx} must include 'uses' or 'run'.")
    return errors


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
