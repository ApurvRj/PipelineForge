"""Serverless-safe GitHub repository fetcher (no `git` binary required).

Downloads public (or token-authenticated private) GitHub repositories via HTTPS tarballs
from codeload.github.com with strict redirect validation, streaming byte caps,
Tar-Slip-safe extraction, branch/ref selection, and commit SHA resolution.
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
_CHUNK_BYTES = 64 * 1024
_TIMEOUT_SECONDS = 30
_API_TIMEOUT_SECONDS = 8


class RepositoryNotFoundError(Exception):
    """Raised when a GitHub repository or branch cannot be found or requires auth."""


class RepositoryEmptyError(Exception):
    """Raised when a GitHub repository exists but contains no files."""


class RepositoryFetchError(Exception):
    """Raised when fetching a GitHub repository fails or times out."""


class _SafeGitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlparse(newurl)
        if parsed.scheme != "https" or parsed.hostname not in _ALLOWED_DOWNLOAD_HOSTS:
            raise RepositoryFetchError("Blocked redirect to disallowed host.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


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
    """Best-effort commit SHA lookup for caching (returns None if rate-limited or offline)."""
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


def fetch_github_repository(
    repo_url: str,
    destination: Path,
    *,
    branch: str | None = None,
    max_mb: int = 50,
) -> None:
    """Download and safely extract a GitHub repository tarball into `destination`."""
    tarball_url = github_tarball_url(repo_url, branch=branch)
    max_bytes = max(1, max_mb) * 1024 * 1024
    opener = urllib.request.build_opener(_SafeGitHubRedirectHandler())
    request = urllib.request.Request(
        tarball_url,
        headers=_github_headers("application/x-gzip"),
        method="GET",
    )

    buffer = io.BytesIO()
    downloaded = 0
    try:
        with opener.open(request, timeout=_TIMEOUT_SECONDS) as response:
            content_length = response.headers.get("Content-Length")
            if content_length:
                try:
                    if int(content_length) > max_bytes:
                        raise ValueError(f"Repository exceeds the maximum allowed size of {max_mb} MB.")
                except ValueError as exc:
                    if "exceeds" in str(exc):
                        raise

            while True:
                chunk = response.read(_CHUNK_BYTES)
                if not chunk:
                    break
                downloaded += len(chunk)
                if downloaded > max_bytes:
                    raise ValueError(f"Repository exceeds the maximum allowed size of {max_mb} MB.")
                buffer.write(chunk)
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

    buffer.seek(0)
    file_count = extract_tarball_safely(buffer, destination, max_bytes=max_bytes)
    if file_count == 0:
        raise RepositoryEmptyError("Repository archive contained no files.")


def extract_tarball_safely(
    stream: io.BytesIO,
    destination: Path,
    *,
    max_bytes: int,
    max_files: int = _MAX_FILES,
) -> int:
    """Extract a gzipped GitHub tarball while blocking Tar Slip, symlinks, hardlinks, and zip bombs."""
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()
    extracted_bytes = 0
    extracted_files = 0

    try:
        with tarfile.open(fileobj=stream, mode="r:gz") as archive:
            for member in archive:
                if not (member.isfile() or member.isdir()):
                    continue

                raw_parts = PurePosixPath(member.name).parts
                if not raw_parts or member.name.startswith("/") or ".." in raw_parts:
                    raise ValueError("Archive contains unsafe path entries.")

                rel_parts = raw_parts[1:]
                if not rel_parts:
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
                    raise ValueError("Repository contains too many files to analyze safely.")

                if member.size < 0:
                    continue
                extracted_bytes += member.size
                if extracted_bytes > max_bytes:
                    raise ValueError("Extracted repository exceeds the maximum allowed size.")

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
                            raise ValueError("Extracted file exceeds the maximum allowed size.")
                        out.write(chunk)
    except tarfile.TarError as exc:
        raise RepositoryFetchError("Downloaded repository archive is invalid or corrupted.") from exc

    return extracted_files
