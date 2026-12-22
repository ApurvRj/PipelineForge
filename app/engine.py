"""Shared pipeline synthesis, validation, and human-review gating."""

from __future__ import annotations

from dataclasses import dataclass

from app.analyzers.scanner import AnalysisResult
from app.generator import generate_pipeline
from app.models import RunOptions, Target
from app.validator import ValidationResult, validate_pipeline


@dataclass
class SynthesisOutcome:
    pipeline_yaml: str
    stages: list[str]
    assumptions: list[str]
    review_reasons: list[str]
    needs_human_review: bool
    confidence: float
    validation: ValidationResult


def synthesize_and_gate(
    analysis: AnalysisResult,
    target: Target,
    options: RunOptions,
) -> SynthesisOutcome:
    detected = analysis.detected
    pipeline_yaml, generation_assumptions, stages = generate_pipeline(
        detected,
        target,
        options=options,
        python_install_commands=analysis.python_install_commands,
    )
    validation = validate_pipeline(pipeline_yaml, target)

    assumptions = [
        *analysis.assumptions,
        *generation_assumptions,
        *analysis.security_findings,
        *validation.errors,
    ]
    needs_human_review = (
        detected.language is None
        or detected.build_tool is None
        or detected.test_framework is None
        or target == Target.HARNESS
        or options.include_deploy
        or bool(analysis.security_findings)
        or not validation.valid
    )

    confidence = 0.95
    if detected.language is None:
        confidence -= 0.35
    if detected.build_tool is None:
        confidence -= 0.25
    if detected.test_framework is None:
        confidence -= 0.20
    if target == Target.HARNESS:
        confidence -= 0.20
    if options.include_deploy:
        confidence -= 0.10
    if analysis.security_findings:
        confidence -= 0.35
    if not validation.valid:
        confidence -= 0.40
    confidence = round(max(0.0, confidence), 2)

    return SynthesisOutcome(
        pipeline_yaml=pipeline_yaml,
        stages=stages,
        assumptions=assumptions,
        review_reasons=assumptions if needs_human_review else [],
        needs_human_review=needs_human_review,
        confidence=confidence,
        validation=validation,
    )

