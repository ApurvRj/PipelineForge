from enum import Enum
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.security import sanitize_environment, sanitize_git_ref


class Target(str, Enum):
    GITHUB_ACTIONS = "github_actions"
    HARNESS = "harness"


class RunOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    use_llm: bool = True
    include_deploy: bool = False
    include_lint: bool = False
    include_security: bool = False
    environment: str | None = Field(default=None, max_length=63)
    branch: str | None = Field(default=None, max_length=128)

    @field_validator("environment")
    @classmethod
    def _validate_environment(cls, value: str | None) -> str | None:
        return sanitize_environment(value)

    @field_validator("branch")
    @classmethod
    def _validate_branch(cls, value: str | None) -> str | None:
        return sanitize_git_ref(value)


class RunInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repo_url: str = Field(min_length=1, max_length=300)
    target: Target = Target.GITHUB_ACTIONS
    options: RunOptions = Field(default_factory=RunOptions)

    @field_validator("repo_url")
    @classmethod
    def _strip_repo_url(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("repo_url must not be empty.")
        return stripped


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: UUID = Field(default_factory=uuid4)
    input: RunInput


class Detected(BaseModel):
    language: str | None = None
    build_tool: str | None = None
    test_framework: str | None = None
    dockerfile: bool = False
    languages: list[str] = Field(default_factory=list)
    versions: dict[str, str] = Field(default_factory=dict)
    evidence: dict[str, str] = Field(default_factory=dict)
    lockfile: str | None = None
    linter: str | None = None
    monorepo: bool = False
    services: list[str] = Field(default_factory=list)
    has_wrapper: bool = False
    scripts: dict[str, str] = Field(default_factory=dict)


class Explanation(BaseModel):
    stage: str
    choice: str
    reason: str
    evidence: str | None = None


class Artifacts(BaseModel):
    pipeline_yaml: str = ""
    detected: Detected


class Report(BaseModel):
    schema_valid: bool = False
    validator_engine: str = "schema+semantic"
    generation_mode: str = "deterministic"
    llm_model: str | None = None
    warnings: list[str] = Field(default_factory=list)
    repairs_needed: int = 0
    stages: list[str] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)
    explanations: list[Explanation] = Field(default_factory=list)
    commit_sha: str | None = None
    branch: str | None = None
    cached: bool = False


class RunResponse(BaseModel):
    run_id: UUID
    tool: Literal["pipelineforge"] = "pipelineforge"
    status: Literal["generated", "needs_human_review"] = "needs_human_review"
    confidence: float = Field(ge=0.0, le=1.0)
    needs_human_review: bool = True
    review_reasons: list[str] = Field(default_factory=list)
    artifacts: Artifacts
    report: Report


class ValidateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: Target = Target.GITHUB_ACTIONS
    pipeline_yaml: str = Field(max_length=131_072)


class ValidateResponse(BaseModel):
    valid: bool
    validator_engine: str = "schema+semantic"
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    secret_findings: list[str] = Field(default_factory=list)
    used_actionlint: bool = False


class RepoFlowRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repo_url: str = Field(min_length=1, max_length=300)
    branch: str | None = Field(default=None, max_length=128)
    use_llm: bool = True

    @field_validator("branch")
    @classmethod
    def _validate_branch(cls, value: str | None) -> str | None:
        return sanitize_git_ref(value)
