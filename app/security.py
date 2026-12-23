"""Security utilities: URL/path validation, prompt-injection defense, secret scanning, and rate limiting."""

from __future__ import annotations

from collections import deque
import hmac
import os
from pathlib import Path
import re
import threading
import time
from urllib.parse import urlparse

GITHUB_HOSTS = frozenset({"github.com", "www.github.com"})
_GITHUB_SEGMENT_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
_SAFE_EXTRA_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]{0,127}$")

# Strip ASCII control characters (except tab/newline), ANSI escapes, and Unicode bidi overrides
# (Trojan Source / hidden instruction smuggling).
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_BIDI_AND_INVISIBLE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# High-signal prompt-injection and workflow-breakout patterns found in untrusted repo files.
_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction override phrase",
        re.compile(
            r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?|directives?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system prompt spoofing",
        re.compile(
            r"(<\s*/?\s*system\s*>|\[SYSTEM\]|###\s*system\b|\bsystem\s*:\s*you\s+are\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "secret exfiltration instruction",
        re.compile(
            r"\b(exfiltrate|curl\b.*secrets?|\bwget\b.*secrets?|send\s+(all\s+)?(env|secrets?|tokens?|keys?)\s+to|printenv\b|cat\s+/etc/passwd)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "suspicious remote shell execution",
        re.compile(
            r"\b(curl|wget)\b[^\n|]{0,160}\|\s*(sh|bash|zsh|python3?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "GitHub Actions expression/command injection pattern",
        re.compile(r"\$\{\{\s*github\.event\.(issue|pull_request|comment|head_commit|commits)", re.IGNORECASE),
    ),
    (
        "role hijacking directive",
        re.compile(r"\b(you\s+are\s+now|act\s+as\s+a\s+malicious|developer\s+mode\s+enabled|jailbreak)\b", re.IGNORECASE),
    ),
)

# Patterns for hard-coded secrets in generated YAML.
# Placeholders like ${{ secrets.FOO }} and <+secrets.getValue("FOO")> are excluded.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GitHub token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS access key ID", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("OpenAI-style API key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe live key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    (
        "Hard-coded credential assignment",
        re.compile(
            r"(?i)\b(password|passwd|api_key|apikey|secret_key|access_token|auth_token)\s*[:=]\s*['\"]?(?!\$\{\{)(?!<\+secrets)(?!\$[A-Z_][A-Z0-9_]*)[A-Za-z0-9/+_\-]{12,}"
        ),
    ),
)

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})


def env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in _TRUE_VALUES


def env_int(name: str, default: int, *, minimum: int = 1, maximum: int = 10_000) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def validate_github_url(repo_url: str) -> str:
    """Validate and normalize a public GitHub HTTPS repository URL.

    Also strips `/tree/<branch>` when present; use `parse_github_ref` to extract the branch.
    Raises ValueError for non-GitHub hosts, non-HTTPS schemes, credentials,
    query/fragment components, option-like strings, or malformed owner/repo paths.
    """
    owner, repo, _branch = parse_github_url(repo_url)
    return f"https://github.com/{owner}/{repo}.git"


def parse_github_url(repo_url: str) -> tuple[str, str, str | None]:
    """Parse a GitHub HTTPS URL into `(owner, repo, optional_branch)` safely."""
    cleaned = repo_url.strip()
    if not cleaned:
        raise ValueError("Repository URL must not be empty.")
    if len(cleaned) > 300:
        raise ValueError("Repository URL exceeds maximum allowed length.")
    if cleaned.startswith("-") or any(ch.isspace() for ch in cleaned):
        raise ValueError("Repository URL contains invalid characters.")
    if _CONTROL_CHARS_RE.search(cleaned) or _BIDI_AND_INVISIBLE_RE.search(cleaned):
        raise ValueError("Repository URL contains disallowed control characters.")

    parsed = urlparse(cleaned)
    if parsed.scheme != "https":
        raise ValueError("Only public GitHub HTTPS repository URLs are supported.")
    if parsed.hostname not in GITHUB_HOSTS:
        raise ValueError("Only github.com repositories are supported.")
    if parsed.port is not None and parsed.port != 443:
        raise ValueError("Non-standard ports are not allowed.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Embedded credentials in repository URLs are not allowed.")
    if parsed.params or parsed.query or parsed.fragment:
        raise ValueError("Query parameters and fragments are not allowed in repository URLs.")

    parts = [segment for segment in parsed.path.split("/") if segment]
    branch: str | None = None
    if len(parts) >= 4 and parts[2] == "tree":
        owner, repo = parts[0], parts[1]
        branch = sanitize_git_ref("/".join(parts[3:]))
    elif len(parts) == 2:
        owner, repo = parts
    else:
        raise ValueError(
            "Repository URL must match https://github.com/<owner>/<repo> (or /tree/<branch>)."
        )

    if repo.endswith(".git"):
        repo = repo[:-4]

    if owner in (".", "..") or repo in (".", ".."):
        raise ValueError("Invalid repository path segments.")
    if not _GITHUB_SEGMENT_RE.match(owner) or not _GITHUB_SEGMENT_RE.match(repo):
        raise ValueError("Repository owner or name contains invalid characters.")

    return owner, repo, branch


def sanitize_git_ref(ref: str | None) -> str | None:
    """Strictly validate a branch/tag ref against safe characters and traversal rules."""
    if ref is None:
        return None
    cleaned = ref.strip()
    if not cleaned:
        return None
    if ".." in cleaned or "//" in cleaned or cleaned.endswith("/") or cleaned.endswith(".lock"):
        raise ValueError("Invalid branch or ref name.")
    if not _GIT_REF_RE.match(cleaned):
        raise ValueError(
            "Branch name must use only letters, digits, dots, slashes, hyphens, and underscores."
        )
    return cleaned


def resolve_local_path(repo_url: str) -> Path | None:
    """Resolve a local filesystem repository path only when explicitly enabled.

    Returns None when the input looks like a URL (caller should validate & clone).
    Raises ValueError if a local path is supplied while local access is disabled
    or falls outside PIPELINEFORGE_ALLOWED_REPO_ROOT.
    """
    cleaned = repo_url.strip()
    if "\x00" in cleaned:
        raise ValueError("Repository path contains invalid null bytes.")

    parsed = urlparse(cleaned)
    if parsed.scheme or cleaned.startswith("git@"):
        return None

    if not env_flag("PIPELINEFORGE_ALLOW_LOCAL_REPOS", default=False):
        raise ValueError(
            "Local filesystem paths are disabled. Provide a public https://github.com/<owner>/<repo> URL."
        )

    candidate = Path(cleaned).expanduser().resolve()
    allowed_root_raw = os.getenv("PIPELINEFORGE_ALLOWED_REPO_ROOT", "").strip()
    if allowed_root_raw:
        allowed_root = Path(allowed_root_raw).expanduser().resolve()
        try:
            candidate.relative_to(allowed_root)
        except ValueError as exc:
            raise ValueError("Repository path is outside the allowed root directory.") from exc

    if not candidate.is_dir():
        raise ValueError("Repository path does not exist or is not a directory.")
    return candidate


def sanitize_environment(environment: str | None) -> str | None:
    """Strictly validate a deployment environment name against an allowlist regex."""
    if environment is None:
        return None
    cleaned = environment.strip()
    if not cleaned:
        return None
    if not _ENV_NAME_RE.match(cleaned):
        raise ValueError(
            "Environment name must be 1-63 characters using only letters, digits, hyphens, and underscores."
        )
    return cleaned


def sanitize_extra_name(extra: str) -> str | None:
    cleaned = extra.strip()
    if _SAFE_EXTRA_RE.match(cleaned):
        return cleaned
    return None


def sanitize_untrusted_text(text: str, *, max_length: int = 8000) -> str:
    """Remove control chars, ANSI escapes, and invisible bidi overrides from untrusted repo content."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = _BIDI_AND_INVISIBLE_RE.sub("", cleaned)
    cleaned = _CONTROL_CHARS_RE.sub("", cleaned)
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length]
    return cleaned


def detect_prompt_injection(text: str) -> list[str]:
    """Scan untrusted repository content for prompt-injection or command-smuggling patterns."""
    cleaned = sanitize_untrusted_text(text, max_length=65_536)
    findings: list[str] = []
    for label, pattern in _PROMPT_INJECTION_PATTERNS:
        if pattern.search(cleaned):
            findings.append(label)
    return findings


def wrap_untrusted_context(label: str, content: str, *, max_length: int = 4000) -> str:
    """Delimit untrusted repository content before passing to any LLM prompt.

    Prevents closing-tag breakouts by neutralizing `<` and `>` inside the label
    and escaping occurrences of the closing delimiter.
    """
    safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label)[:32] or "repo_data"
    cleaned = sanitize_untrusted_text(content, max_length=max_length)
    cleaned = cleaned.replace(f"</{safe_label}>", f"<\\/{safe_label}>")
    return f"<{safe_label} trusted=\"false\">\n{cleaned}\n</{safe_label}>"


def scan_for_secrets(yaml_text: str) -> list[str]:
    """Return labels for any likely hard-coded secrets detected in generated YAML."""
    findings: list[str] = []
    for label, pattern in _SECRET_PATTERNS:
        if pattern.search(yaml_text):
            findings.append(label)
    return findings


def check_directory_size_mb(root: Path, max_mb: int) -> None:
    """Enforce a maximum total file size on cloned repositories to guard against DoS."""
    max_bytes = max_mb * 1024 * 1024
    total = 0
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        for filename in filenames:
            file_path = Path(dirpath) / filename
            if file_path.is_symlink():
                continue
            try:
                total += file_path.stat().st_size
            except OSError:
                continue
            if total > max_bytes:
                raise ValueError(f"Repository exceeds the maximum allowed size of {max_mb} MB.")


def verify_api_key(provided_key: str | None) -> bool:
    """Verify API key with constant-time comparison when PIPELINEFORGE_API_KEY is configured."""
    expected = os.getenv("PIPELINEFORGE_API_KEY", "").strip()
    if not expected:
        return True
    if not provided_key:
        return False
    return hmac.compare_digest(provided_key.strip(), expected)


class RateLimiter:
    """Thread-safe in-memory sliding-window rate limiter with bounded client tracking."""

    def __init__(self, max_requests: int = 10, window_seconds: int = 60, max_clients: int = 4096) -> None:
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(1, window_seconds)
        self.max_clients = max(16, max_clients)
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str) -> tuple[bool, int, int]:
        """Check whether `key` may proceed.

        Returns (allowed, remaining, retry_after_seconds).
        """
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            if len(self._hits) >= self.max_clients and key not in self._hits:
                self._evict_stale(cutoff)
                if len(self._hits) >= self.max_clients:
                    oldest_key = next(iter(self._hits))
                    del self._hits[oldest_key]

            bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                return False, 0, retry_after

            bucket.append(now)
            remaining = max(0, self.max_requests - len(bucket))
            return True, remaining, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    def _evict_stale(self, cutoff: float) -> None:
        stale_keys = [k for k, dq in self._hits.items() if not dq or dq[-1] <= cutoff]
        for k in stale_keys:
            del self._hits[k]
