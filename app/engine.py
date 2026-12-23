"""Shared pipeline synthesis, optional Gemini enhancement, validation, and gating."""

from __future__ import annotations

from dataclasses import dataclass, field

from app.analyzers.scanner import AnalysisResult
from app.generator import generate_pipeline
from app.llm import enhance_with_gemini
from app.models import Explanation, RunOptions, Target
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
    explanations: list[Explanation] = field(default_factory=list)
    generation_mode: str = "deterministic"
    llm_model: str | None = None
    repairs_needed: int = 0


def synthesize_and_gate(
    analysis: AnalysisResult,
    target: Target,
    options: RunOptions,
    *,
    allow_llm: bool = False,
    client_ip: str = "internal",
) -> SynthesisOutcome:
    detected = analysis.detected
    baseline_yaml, generation_assumptions, stages, explanations = generate_pipeline(
        detected,
        target,
        options=options,
        python_install_commands=analysis.python_install_commands,
    )
    baseline_validation = validate_pipeline(baseline_yaml, target)

    pipeline_yaml = baseline_yaml
    validation = baseline_validation
    generation_mode = "deterministic"
    llm_model: str | None = None
    repairs_needed = 0
    llm_notes: list[str] = []

    if allow_llm and options.use_llm and detected.language is not None:
        llm_res = enhance_with_gemini(
            detected=detected,
            target=target,
            options=options,
            baseline_yaml=baseline_yaml,
            baseline_validation=baseline_validation,
            python_install_commands=analysis.python_install_commands,
            client_ip=client_ip,
        )
        pipeline_yaml = llm_res.yaml_text
        validation = llm_res.validation
        generation_mode = llm_res.generation_mode
        llm_model = llm_res.llm_model
        repairs_needed = llm_res.repairs_needed
        llm_notes = llm_res.notes
        if generation_mode == "gemini":
            explanations = [
                Explanation(
                    stage="llm",
                    choice=f"Gemini ({llm_model})",
                    reason=(
                        "Refined the deterministic baseline with clearer step names, caching, and best practices; "
                        "validated against schema, semantic rules, and secret scanning."
                    ),
                    evidence=f"Repairs executed: {repairs_needed}",
                ),
                *explanations,
            ]

    assumptions = [
        *analysis.assumptions,
        *generation_assumptions,
        *analysis.security_findings,
        *llm_notes,
        *validation.errors,
        *validation.warnings,
    ]
    needs_human_review = (
        detected.language is None
        or detected.build_tool is None
        or detected.test_framework is None
        or detected.monorepo
        or len(detected.languages) > 1
        or (detected.language == "javascript" and not detected.lockfile)
        or target == Target.HARNESS
        or options.include_deploy
        or bool(analysis.security_findings)
        or not validation.valid
        or bool(validation.warnings)
    )

    confidence = 0.95
    if detected.language is None:
        confidence -= 0.35
    if detected.build_tool is None:
        confidence -= 0.25
    if detected.test_framework is None:
        confidence -= 0.20
    if detected.monorepo:
        confidence -= 0.15
    if len(detected.languages) > 1:
        confidence -= 0.10
    if detected.language == "javascript" and not detected.lockfile:
        confidence -= 0.10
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
        explanations=explanations,
        generation_mode=generation_mode,
        llm_model=llm_model,
        repairs_needed=repairs_needed,
    )
