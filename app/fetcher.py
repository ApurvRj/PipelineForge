"""Serverless-safe GitHub repository fetcher (no `git` binary required).

Streams public (or token-authenticated private) GitHub tarballs directly from
codeload.github.com without buffering the entire archive in RAM. Only manifest,
marker, wrapper, and README files needed by the analyzer are extracted — keeping
memory and runtime tiny even on huge repositories like vitejs/vite on Vercel.
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path, PurePosixPath
import tarfile
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
import urllib.request

from app.security import parse_github_url, sanitize_git_ref

_ALLOWED_DOWNLOAD_HOSTS = frozenset({"github.com", "www.github.com", "codeload.github.com", "api.github.com"})
_MAX_FILES = 2500
_MAX_MANIFEST_FILE_BYTES = 256 * 1024
_CHUNK_BYTES = 64 * 1024
_TIMEOUT_SECONDS = 12
_API_TIMEOUT_SECONDS = 3

# Files whose contents are read by the analyzer.
_CONTENT_FILES = frozenset(
    {
        "pyproject.toml",
        "requirements.txt",
        "requirements-dev.txt",
        "package.json",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "Dockerfile",
        "go.mod",
        "README.md",
        ".python-version",
        "runtime.txt",
        ".nvmrc",
        ".node-version",
    }
)
# Files where only existence matters (written as 0-byte markers to save RAM & disk).
_MARKER_FILES = frozenset(
    {
        "uv.lock",
        "poetry.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "mvnw",
        "gradlew",
        "Cargo.toml",
        "Makefile",
    }
)
_SUBDIR_CONTAINERS = frozenset({"services", "apps", "packages"})
_IGNORED_DIRS = frozenset(
    {".git", ".github", "node_modules", ".venv", "venv", "dist", "build", "target", "__pycache__", "docs"}
)


class RepositoryNotFoundError(Exception):
    """Raised when a GitHub repository or branch cannot be found or requires auth."""


class RepositoryEmptyError(Exception):
    """Raised when a GitHub repository exists but contains no files."""


class RepositorySizeError(ValueError):
    """Raised when a repository exceeds the configured size limit."""


class RepositoryFetchError(Exception):
    """Raised when fetching a GitHub repository fails or times out."""


class _SafeGitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlparse(newurl)
        if parsed.scheme != "https" or parsed.hostname not in _ALLOWED_DOWNLOAD_HOSTS:
            raise RepositoryFetchError("Blocked redirect to disallowed host.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _BoundedStreamReader:
    """Wraps a streaming HTTP response to enforce a hard byte cap while reading."""

    def __init__(self, stream, max_bytes: int) -> None:
        self._stream = stream
        self._max_bytes = max_bytes
        self.bytes_read = 0

    def read(self, size: int = -1) -> bytes:
        chunk = self._stream.read(size)
        if chunk:
            self.bytes_read += len(chunk)
            if self.bytes_read > self._max_bytes:
                raise RepositorySizeError("Repository exceeds the maximum allowed download size.")
        return chunk


def _github_headers(accept: str) -> dict[str, str]:
    headers = {
        "User-Agent": "PipelineForge/0.1 (+https://github.com/ApurvRj/PipelineForge)",
        "Accept": accept,
    }
    token = os.getenv("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def github_tarball_url(repo_url: str, branch: str | None = None) -> str:
    """Convert a validated GitHub repo URL (+ optional branch) into its codeload tarball URL."""
    owner, repo, url_branch = parse_github_url(repo_url)
    ref = sanitize_git_ref(branch) or url_branch or "HEAD"
    if ref == "HEAD":
        return f"https://codeload.github.com/{owner}/{repo}/tar.gz/HEAD"
    return f"https://codeload.github.com/{owner}/{repo}/tar.gz/refs/heads/{quote(ref, safe='/')}"


def resolve_commit_sha(repo_url: str, branch: str | None = None) -> str | None:
    """Best-effort commit SHA lookup for caching (returns None if rate-limited or slow)."""
    owner, repo, url_branch = parse_github_url(repo_url)
    ref = sanitize_git_ref(branch) or url_branch or "HEAD"
    api_url = f"https://api.github.com/repos/{owner}/{repo}/commits/{quote(ref, safe='/')}"
    opener = urllib.request.build_opener(_SafeGitHubRedirectHandler())
    request = urllib.request.Request(
        api_url,
        headers=_github_headers("application/vnd.github+json"),
        method="GET",
    )
    try:
        with opener.open(request, timeout=_API_TIMEOUT_SECONDS) as response:
            data = json.loads(response.read(64 * 1024).decode("utf-8", errors="ignore"))
            sha = data.get("sha")
            if isinstance(sha, str) and len(sha) >= 7:
                return sha[:12]
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError, RepositoryFetchError):
        return None
    return None


def _classify_manifest_member(rel_parts: tuple[str, ...]) -> str | None:
    """Return 'content', 'marker', 'tests_dir', or None if not needed for analysis."""
    if not rel_parts:
        return None
    depth = len(rel_parts)
    name = rel_parts[-1]

    if depth == 1:
        if name in _CONTENT_FILES:
            return "content"
        if name in _MARKER_FILES:
            return "marker"
        if name == "tests":
            return "tests_dir"
        return None

    # Allow manifest/marker detection inside depth-1 subdirs (e.g. backend/package.json)
    # and depth-2 container subdirs (e.g. services/api/pyproject.toml).
    if rel_parts[0] in _IGNORED_DIRS or rel_parts[0].startswith("."):
        return None
    is_service_manifest = (
        (depth == 2 and (name in _CONTENT_FILES or name in _MARKER_FILES))
        or (depth == 3 and rel_parts[0] in _SUBDIR_CONTAINERS and (name in _CONTENT_FILES or name in _MARKER_FILES))
    )
    if is_service_manifest:
        # Only marker files are needed for monorepo service discovery; saves RAM/disk.
        return "marker"
    if rel_parts[0] == "tests" and depth == 2:
        return "tests_dir"
    return None


def fetch_github_repository(
    repo_url: str,
    destination: Path,
    *,
    branch: str | None = None,
    max_mb: int = 50,
) -> None:
    """Stream and safely extract only needed manifest/marker files from a GitHub tarball."""
    tarball_url = github_tarball_url(repo_url, branch=branch)
    max_bytes = max(1, max_mb) * 1024 * 1024
    opener = urllib.request.build_opener(_SafeGitHubRedirectHandler())
    request = urllib.request.Request(
        tarball_url,
        headers=_github_headers("application/x-gzip"),
        method="GET",
    )

    try:
        with opener.open(request, timeout=_TIMEOUT_SECONDS) as response:
            content_length = response.headers.get("Content-Length")
            if content_length:
                try:
                    if int(content_length) > max_bytes:
                        raise RepositorySizeError(
                            f"Repository exceeds the maximum allowed size of {max_mb} MB."
                        )
                except ValueError:
                    pass

            bounded = _BoundedStreamReader(response, max_bytes=max_bytes)
            file_count = extract_tarball_safely(
                bounded,
                destination,
                max_bytes=max_bytes,
                manifest_only=True,
                streaming=True,
            )
    except RepositorySizeError:
        raise
    except HTTPError as exc:
        if exc.code == 409:
            raise RepositoryEmptyError("Repository appears to be empty (no commits yet).") from exc
        if exc.code in (401, 403):
            raise RepositoryNotFoundError(
                "Repository requires authentication or GitHub rate limit was reached. "
                "For private repos, configure a read-only GITHUB_TOKEN environment variable."
            ) from exc
        if exc.code == 404:
            ref_note = f" (branch '{branch}')" if branch else ""
            raise RepositoryNotFoundError(
                f"Repository or branch not found{ref_note}. Verify the URL is public or set a read-only GITHUB_TOKEN."
            ) from exc
        raise RepositoryFetchError("GitHub returned an unexpected error while downloading the repository.") from exc
    except TimeoutError as exc:
        raise RepositoryFetchError("Repository download timed out. Try a smaller repo or retry.") from exc
    except URLError as exc:
        raise RepositoryFetchError("Unable to reach GitHub to download the repository.") from exc

    if file_count == 0:
        raise RepositoryEmptyError("Repository archive contained no files.")


def extract_tarball_safely(
    stream,
    destination: Path,
    *,
    max_bytes: int,
    max_files: int = _MAX_FILES,
    manifest_only: bool = False,
    streaming: bool = False,
) -> int:
    """Extract a gzipped GitHub tarball while blocking Tar Slip, symlinks, hardlinks, and bombs."""
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()
    extracted_bytes = 0
    extracted_files = 0
    seen_entries = 0
    mode = "r|gz" if streaming else "r:gz"

    try:
        with tarfile.open(fileobj=stream, mode=mode) as archive:
            for member in archive:
                if not (member.isfile() or member.isdir()):
                    continue

                raw_parts = PurePosixPath(member.name).parts
                if not raw_parts or member.name.startswith("/") or ".." in raw_parts:
                    raise ValueError("Archive contains unsafe path entries.")

                rel_parts = raw_parts[1:]
                if not rel_parts:
                    continue

                seen_entries += 1
                if manifest_only:
                    kind = _classify_manifest_member(rel_parts)
                    if kind is None:
                        continue
                    target_path = (root.joinpath(*rel_parts)).resolve()
                    target_path.relative_to(root)
                    if kind == "tests_dir":
                        (root / "tests").mkdir(parents=True, exist_ok=True)
                        continue
                    if kind == "marker":
                        if member.isfile():
                            target_path.parent.mkdir(parents=True, exist_ok=True)
                            target_path.write_bytes(b"")
                        continue
                    # kind == "content"
                    if not member.isfile():
                        continue
                    target_path.parent.mkdir(parents=True, exist_ok=True)
                    source = archive.extractfile(member)
                    if source is None:
                        continue
                    with source, target_path.open("wb") as out:
                        out.write(source.read(_MAX_MANIFEST_FILE_BYTES))
                    continue

                target_path = (root.joinpath(*rel_parts)).resolve()
                try:
                    target_path.relative_to(root)
                except ValueError as exc:
                    raise ValueError("Archive path escapes extraction directory.") from exc

                if member.isdir():
                    target_path.mkdir(parents=True, exist_ok=True)
                    continue

                extracted_files += 1
                if extracted_files > max_files:
                    raise RepositorySizeError("Repository contains too many files to analyze safely.")

                if member.size < 0:
                    continue
                extracted_bytes += member.size
                if extracted_bytes > max_bytes:
                    raise RepositorySizeError("Extracted repository exceeds the maximum allowed size.")

                target_path.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    continue
                with source, target_path.open("wb") as out:
                    written = 0
                    while True:
                        chunk = source.read(_CHUNK_BYTES)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > max_bytes:
                            raise RepositorySizeError("Extracted file exceeds the maximum allowed size.")
                        out.write(chunk)
    except tarfile.TarError as exc:
        raise RepositoryFetchError("Downloaded repository archive is invalid or corrupted.") from exc

    return seen_entries if manifest_only else extracted_files
