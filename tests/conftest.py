import pytest

from app.api import rate_limiter, result_cache, validate_rate_limiter
from app.llm import llm_daily_quota, llm_rate_limiter


@pytest.fixture(autouse=True)
def _isolate_env_and_limiters(monkeypatch: pytest.MonkeyPatch) -> None:
    # Prevent unit tests from accidentally making real Groq/GitHub calls.
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    rate_limiter.reset()
    validate_rate_limiter.reset()
    llm_rate_limiter.reset()
    llm_daily_quota.reset()
    result_cache.clear()
