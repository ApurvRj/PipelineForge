from pathlib import Path
import tempfile

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.analyzers.scanner import analyze_repository_detailed
from app.cache import ResultCache
from app.engine import synthesize_and_gate
from app.fetcher import (
    RepositoryEmptyError,
    RepositoryFetchError,
    RepositoryNotFoundError,
    RepositorySizeError,
    fetch_github_repository,
    resolve_commit_sha,
)
from app.llm import load_local_env
from app.models import RepoFlowRequest, RunRequest, RunResponse, ValidateRequest, ValidateResponse
from app.pipeline_graph import parse_pipeline_graph
from app.repo_diagram import generate_repo_flow

load_local_env()
from app.security import (
    RateLimiter,
    env_flag,
    env_int,
    parse_github_url,
    resolve_local_path,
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
result_cache = ResultCache(
    max_entries=env_int("PIPELINEFORGE_CACHE_MAX_ENTRIES", 128, minimum=1, maximum=2048),
    ttl_seconds=env_int("PIPELINEFORGE_CACHE_TTL_SECONDS", 900, minimum=10, maximum=86400),
)

ui_dir = Path(__file__).resolve().parent.parent / "ui"
if ui_dir.is_dir():
    app.mount("/static", StaticFiles(directory=ui_dir), name="static")


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    max_bytes = (
        MAX_VALIDATE_BODY_BYTES
        if request.url.path in ("/validate", "/parse-flow")
        else MAX_REQUEST_BODY_BYTES
    )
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
    if request.url.path in ("/run", "/validate", "/parse-flow", "/repo-flow"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def frontend() -> FileResponse:
    index = ui_dir / "index.html"
    if not index.is_file():
        raise HTTPException(status_code=404, detail="Frontend not found")
    return FileResponse(index)


@app.get("/info")
def info_page() -> FileResponse:
    page = ui_dir / "info.html"
    if not page.is_file():
        raise HTTPException(status_code=404, detail="Info page not found")
    return FileResponse(page)


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> FileResponse:
    icon = ui_dir / "icon.svg"
    if not icon.is_file():
        raise HTTPException(status_code=404, detail="Icon not found")
    return FileResponse(icon, media_type="image/svg+xml")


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
        validator_engine=result.validator_engine,
        errors=result.errors,
        warnings=result.warnings,
        secret_findings=result.secret_findings,
        used_actionlint=result.used_actionlint,
    )


@app.post("/parse-flow")
def parse_flow(request: ValidateRequest, http_request: Request) -> dict:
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
            detail="Flow parse rate limit exceeded. Please slow down.",
            headers={"Retry-After": str(retry_after)},
        )

    return parse_pipeline_graph(request.pipeline_yaml, request.target)


@app.post("/repo-flow")
def repo_flow(request: RepoFlowRequest, http_request: Request) -> dict:
    api_key = http_request.headers.get("X-API-Key")
    if not verify_api_key(api_key):
        raise HTTPException(status_code=401, detail="Invalid or missing API key.")

    client_ip = _get_client_ip(http_request)
    limit = env_int("PIPELINEFORGE_RATE_LIMIT_PER_MIN", 10, minimum=1, maximum=600)
    rate_limiter.max_requests = limit
    allowed, _remaining, retry_after = rate_limiter.allow(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded. Please wait before requesting another repo diagram.",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        owner, repo, url_branch = parse_github_url(request.repo_url)
        resolved_branch = request.branch or url_branch
        cache_key = ResultCache.build_key(
            f"repo-flow:https://github.com/{owner}/{repo}",
            resolved_branch,
            "",
            "repo_flow",
            {"use_llm": request.use_llm},
        )
        cached = result_cache.get(cache_key)
        if cached is not None:
            return {**cached, "cached": True}

        diagram = generate_repo_flow(
            request.repo_url,
            branch=resolved_branch,
            use_llm=request.use_llm,
            client_ip=client_ip,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RepositoryNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RepositoryFetchError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    result_cache.set(cache_key, diagram)
    return {**diagram, "cached": False}


@app.post("/run", response_model=RunResponse)
def run(request: RunRequest, http_request: Request) -> RunResponse:
    api_key = http_request.headers.get("X-API-Key")
    if not verify_api_key(api_key):
        raise HTTPException(status_code=401, detail="Invalid or missing API key.")

    client_ip = _get_client_ip(http_request)
    limit = env_int("PIPELINEFORGE_RATE_LIMIT_PER_MIN", 10, minimum=1, maximum=600)
    rate_limiter.max_requests = limit
    allowed, _remaining, retry_after = rate_limiter.allow(client_ip)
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
    requested_branch = request.input.options.branch
    commit_sha: str | None = None
    resolved_branch: str | None = requested_branch
    cache_key: str | None = None
    temp_dir: tempfile.TemporaryDirectory[str] | None = None

    try:
        path = url_to_local_path(repo_url)
        if path is None:
            owner, repo, url_branch = parse_github_url(repo_url)
            resolved_branch = requested_branch or url_branch
            commit_sha = resolve_commit_sha(repo_url, branch=resolved_branch)
            normalized_repo = f"https://github.com/{owner}/{repo}"
            cache_key = ResultCache.build_key(
                normalized_repo,
                resolved_branch,
                commit_sha,
                request.input.target.value,
                request.input.options.model_dump(),
            )
            if commit_sha:
                cached_payload = result_cache.get(cache_key)
                if cached_payload is not None:
                    return RunResponse(
                        **{
                            **cached_payload,
                            "run_id": request.run_id,
                            "report": {**cached_payload["report"], "cached": True},
                        }
                    )

            temp_dir = tempfile.TemporaryDirectory(prefix="pipelineforge-")
            path = Path(temp_dir.name) / "repository"
            max_repo_mb = env_int("PIPELINEFORGE_MAX_REPO_MB", 50, minimum=1, maximum=250)
            fetch_github_repository(
                repo_url,
                path,
                branch=resolved_branch,
                max_mb=max_repo_mb,
            )

        analysis = analyze_repository_detailed(path)
    except RepositorySizeError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RepositoryEmptyError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RepositoryNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RepositoryFetchError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    finally:
        if temp_dir is not None:
            temp_dir.cleanup()

    outcome = synthesize_and_gate(
        analysis,
        request.input.target,
        request.input.options,
        allow_llm=True,
        client_ip=client_ip,
    )
    status = "needs_human_review" if outcome.needs_human_review else "generated"
    response = RunResponse(
        run_id=request.run_id,
        status=status,
        confidence=outcome.confidence,
        needs_human_review=outcome.needs_human_review,
        review_reasons=outcome.review_reasons,
        artifacts={"pipeline_yaml": outcome.pipeline_yaml, "detected": analysis.detected},
        report={
            "schema_valid": outcome.validation.valid,
            "validator_engine": outcome.validation.validator_engine,
            "generation_mode": outcome.generation_mode,
            "llm_model": outcome.llm_model,
            "warnings": outcome.validation.warnings,
            "repairs_needed": outcome.repairs_needed,
            "stages": outcome.stages,
            "assumptions": outcome.assumptions,
            "explanations": outcome.explanations,
            "commit_sha": commit_sha,
            "branch": resolved_branch,
            "cached": False,
        },
    )
    if cache_key and commit_sha and outcome.generation_mode != "deterministic_fallback":
        result_cache.set(cache_key, response.model_dump(mode="json"))
    return response


def url_to_local_path(repo_url: str) -> Path | None:
    return resolve_local_path(repo_url)


def _get_client_ip(request: Request) -> str:
    if env_flag("PIPELINEFORGE_TRUST_PROXY", default=False):
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            return forwarded.split(",")[0].strip() or "unknown"
    if request.client and request.client.host:
        return request.client.host
    return "unknown"
