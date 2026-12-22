import os
from pathlib import Path
import subprocess
import tempfile

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.analyzers.scanner import analyze_repository_detailed
from app.generator import generate_pipeline
from app.models import RunRequest, RunResponse, ValidateRequest, ValidateResponse
from app.security import (
    RateLimiter,
    check_directory_size_mb,
    env_int,
    resolve_local_path,
    validate_github_url,
    verify_api_key,
)
from app.validator import validate_pipeline

MAX_REQUEST_BODY_BYTES = 64 * 1024
MAX_VALIDATE_BODY_BYTES = 192 * 1024

app = FastAPI(title="PipelineForge", version="0.1.0")
rate_limiter = RateLimiter(
    max_requests=env_int("PIPELINEFORGE_RATE_LIMIT_PER_MIN", 10, minimum=1, maximum=600),
    window_seconds=60,
)
validate_rate_limiter = RateLimiter(
    max_requests=env_int("PIPELINEFORGE_VALIDATE_RATE_LIMIT_PER_MIN", 60, minimum=1, maximum=600),
    window_seconds=60,
)

ui_dir = Path(__file__).resolve().parent.parent / "ui"
if ui_dir.is_dir():
    app.mount("/static", StaticFiles(directory=ui_dir), name="static")


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    max_bytes = MAX_VALIDATE_BODY_BYTES if request.url.path == "/validate" else MAX_REQUEST_BODY_BYTES
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > max_bytes:
                return JSONResponse(
                    status_code=413,
                    content={"detail": "Request payload exceeds maximum allowed size."},
                )
        except ValueError:
            return JSONResponse(
                status_code=400,
                content={"detail": "Invalid Content-Length header."},
            )

    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-XSS-Protection", "0")
    response.headers.setdefault(
        "Permissions-Policy",
        "geolocation=(), microphone=(), camera=(), payment=()",
    )
    response.headers.setdefault(
        "Content-Security-Policy",
        (
            "default-src 'self'; "
            "style-src 'self' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "script-src 'self'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        ),
    )
    if request.url.path in ("/run", "/validate"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def frontend() -> FileResponse:
    index = ui_dir / "index.html"
    if not index.is_file():
        raise HTTPException(status_code=404, detail="Frontend not found")
    return FileResponse(index)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/validate", response_model=ValidateResponse)
def validate(request: ValidateRequest, http_request: Request) -> ValidateResponse:
    api_key = http_request.headers.get("X-API-Key")
    if not verify_api_key(api_key):
        raise HTTPException(status_code=401, detail="Invalid or missing API key.")

    client_ip = _get_client_ip(http_request)
    limit = env_int("PIPELINEFORGE_VALIDATE_RATE_LIMIT_PER_MIN", 60, minimum=1, maximum=600)
    validate_rate_limiter.max_requests = limit
    allowed, _remaining, retry_after = validate_rate_limiter.allow(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Validation rate limit exceeded. Please slow down.",
            headers={"Retry-After": str(retry_after)},
        )

    result = validate_pipeline(request.pipeline_yaml, request.target)
    return ValidateResponse(
        valid=result.valid,
        errors=result.errors,
        secret_findings=result.secret_findings,
        used_actionlint=result.used_actionlint,
    )


@app.post("/run", response_model=RunResponse)
def run(request: RunRequest, http_request: Request) -> RunResponse:
    api_key = http_request.headers.get("X-API-Key")
    if not verify_api_key(api_key):
        raise HTTPException(status_code=401, detail="Invalid or missing API key.")

    client_ip = _get_client_ip(http_request)
    limit = env_int("PIPELINEFORGE_RATE_LIMIT_PER_MIN", 10, minimum=1, maximum=600)
    rate_limiter.max_requests = limit
    allowed, remaining, retry_after = rate_limiter.allow(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Please wait before submitting another request.",
            headers={
                "Retry-After": str(retry_after),
                "X-RateLimit-Limit": str(limit),
                "X-RateLimit-Remaining": "0",
            },
        )

    repo_url = request.input.repo_url
    temp_dir: tempfile.TemporaryDirectory[str] | None = None
    try:
        path = url_to_local_path(repo_url)
        if path is None:
            safe_url = validate_github_url(repo_url)
            temp_dir = tempfile.TemporaryDirectory(prefix="pipelineforge-")
            path = Path(temp_dir.name) / "repository"
            clone_repository(safe_url, path)
            max_repo_mb = env_int("PIPELINEFORGE_MAX_REPO_MB", 100, minimum=1, maximum=500)
            check_directory_size_mb(path, max_repo_mb)

        analysis = analyze_repository_detailed(path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(status_code=504, detail="Repository clone timed out.") from exc
    except subprocess.CalledProcessError as exc:
        raise HTTPException(
            status_code=404,
            detail="Unable to clone the repository. Verify that the public GitHub URL is accessible.",
        ) from exc
    finally:
        if temp_dir is not None:
            temp_dir.cleanup()

    detected = analysis.detected
    pipeline_yaml, generation_assumptions, stages = generate_pipeline(
        detected,
        request.input.target,
        options=request.input.options,
        python_install_commands=analysis.python_install_commands,
    )
    validation = validate_pipeline(pipeline_yaml, request.input.target)

    assumptions = [
        *analysis.assumptions,
        *generation_assumptions,
        *analysis.security_findings,
        *validation.errors,
    ]

    needs_review = (
        detected.language is None
        or detected.build_tool is None
        or detected.test_framework is None
        or request.input.target.value == "harness"
        or request.input.options.include_deploy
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
    if request.input.target.value == "harness":
        confidence -= 0.20
    if request.input.options.include_deploy:
        confidence -= 0.10
    if analysis.security_findings:
        confidence -= 0.35
    if not validation.valid:
        confidence -= 0.40
    confidence = max(0.0, confidence)

    status = "needs_human_review" if needs_review else "generated"
    return RunResponse(
        run_id=request.run_id,
        status=status,
        confidence=round(confidence, 2),
        needs_human_review=needs_review,
        review_reasons=assumptions if needs_review else [],
        artifacts={"pipeline_yaml": pipeline_yaml, "detected": detected},
        report={
            "schema_valid": validation.valid,
            "repairs_needed": 0,
            "stages": stages,
            "assumptions": assumptions,
        },
    )


def url_to_local_path(repo_url: str) -> Path | None:
    return resolve_local_path(repo_url)


def clone_repository(repo_url: str, destination: Path) -> None:
    safe_url = validate_github_url(repo_url)
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "https",
    }
    subprocess.run(
        [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.symlinks=false",
            "-c",
            "protocol.file.allow=never",
            "clone",
            "--depth",
            "1",
            "--single-branch",
            "--no-recurse-submodules",
            "--",
            safe_url,
            str(destination),
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=60,
        env=env,
    )


def _get_client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"
