"""Serverless-safe GitHub repository fetcher (no `git` binary required).

Downloads public GitHub repositories via HTTPS tarballs from codeload.github.com
with strict redirect validation, streaming byte caps, and Tar-Slip-safe extraction.
"""

from __future__ import annotations

import io
from pathlib import Path, PurePosixPath
import tarfile
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
import urllib.request

from app.security import validate_github_url

_ALLOWED_DOWNLOAD_HOSTS = frozenset({"github.com", "www.github.com", "codeload.github.com"})
_MAX_FILES = 2500
_CHUNK_BYTES = 64 * 1024
_TIMEOUT_SECONDS = 30


class RepositoryNotFoundError(Exception):
    """Raised when a public GitHub repository cannot be downloaded (404 / private)."""


class RepositoryFetchError(Exception):
    """Raised when fetching a GitHub repository fails or times out."""


class _SafeGitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlparse(newurl)
        if parsed.scheme != "https" or parsed.hostname not in _ALLOWED_DOWNLOAD_HOSTS:
            raise RepositoryFetchError("Blocked redirect to disallowed host.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def github_tarball_url(repo_url: str) -> str:
    """Convert a validated GitHub repo URL into its codeload tarball URL."""
    normalized = validate_github_url(repo_url)
    parsed = urlparse(normalized)
    owner, repo = [part for part in parsed.path.split("/") if part]
    if repo.endswith(".git"):
        repo = repo[:-4]
    return f"https://codeload.github.com/{owner}/{repo}/tar.gz/HEAD"


def fetch_github_repository(repo_url: str, destination: Path, *, max_mb: int = 50) -> None:
    """Download and safely extract a public GitHub repository tarball into `destination`."""
    tarball_url = github_tarball_url(repo_url)
    max_bytes = max(1, max_mb) * 1024 * 1024
    opener = urllib.request.build_opener(_SafeGitHubRedirectHandler())
    request = urllib.request.Request(
        tarball_url,
        headers={
            "User-Agent": "PipelineForge/0.1 (+https://github.com/ApurvRj/PipelineForge)",
            "Accept": "application/x-gzip",
        },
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
        if exc.code in (403, 404):
            raise RepositoryNotFoundError(
                "Unable to fetch the repository. Verify that the public GitHub URL is accessible."
            ) from exc
        raise RepositoryFetchError("GitHub returned an unexpected error while downloading the repository.") from exc
    except TimeoutError as exc:
        raise RepositoryFetchError("Repository download timed out.") from exc
    except URLError as exc:
        raise RepositoryFetchError("Unable to reach GitHub to download the repository.") from exc

    buffer.seek(0)
    extract_tarball_safely(buffer, destination, max_bytes=max_bytes)


def extract_tarball_safely(stream: io.BytesIO, destination: Path, *, max_bytes: int, max_files: int = _MAX_FILES) -> None:
    """Extract a gzipped GitHub tarball while blocking Tar Slip, symlinks, hardlinks, and zip bombs."""
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()
    extracted_bytes = 0
    extracted_files = 0

    try:
        with tarfile.open(fileobj=stream, mode="r:gz") as archive:
            for member in archive:
                # Skip symlinks, hardlinks, device nodes, FIFOs.
                if not (member.isfile() or member.isdir()):
                    continue

                raw_parts = PurePosixPath(member.name).parts
                if not raw_parts or member.name.startswith("/") or ".." in raw_parts:
                    raise ValueError("Archive contains unsafe path entries.")

                # GitHub tarballs wrap everything in a single top-level `<repo>-<sha>/` folder.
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
