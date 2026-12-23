import io
from pathlib import Path
import tarfile
import urllib.request

from fastapi.testclient import TestClient
import pytest

from app.api import app as vercel_app
from app.fetcher import (
    RepositoryFetchError,
    _SafeGitHubRedirectHandler,
    extract_tarball_safely,
    github_tarball_url,
)


def _make_tar_gz(entries: list[tuple[str, bytes | None, int]]) -> io.BytesIO:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name=name)
            info.type = kind
            if kind == tarfile.REGTYPE and data is not None:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            elif kind == tarfile.SYMTYPE:
                info.linkname = "/etc/passwd"
                tar.addfile(info)
            else:
                tar.addfile(info)
    buf.seek(0)
    return buf


def test_fastapi_entrypoint_serves_health_and_frontend() -> None:
    client = TestClient(vercel_app)
    assert client.get("/health").json() == {"status": "ok"}
    resp = client.get("/")
    assert resp.status_code == 200
    assert "PipelineForge" in resp.text


def test_github_tarball_url_normalization() -> None:
    assert github_tarball_url("https://github.com/ApurvRj/migratemate") == (
        "https://codeload.github.com/ApurvRj/migratemate/tar.gz/HEAD"
    )
    with pytest.raises(ValueError):
        github_tarball_url("https://evil.example.com/a/b")


def test_extract_tarball_safely_strips_top_dir_and_skips_symlinks(tmp_path: Path) -> None:
    buf = _make_tar_gz(
        [
            ("repo-abc/pyproject.toml", b'[project]\nname="demo"\n', tarfile.REGTYPE),
            ("repo-abc/evil_link", None, tarfile.SYMTYPE),
        ]
    )
    extract_tarball_safely(buf, tmp_path / "out", max_bytes=1024 * 1024)
    assert (tmp_path / "out" / "pyproject.toml").is_file()
    assert not (tmp_path / "out" / "evil_link").exists()


def test_extract_tarball_blocks_tar_slip_and_size_bomb(tmp_path: Path) -> None:
    slip = _make_tar_gz([("repo-abc/../../etc/evil", b"boom", tarfile.REGTYPE)])
    with pytest.raises(ValueError, match="unsafe"):
        extract_tarball_safely(slip, tmp_path / "slip", max_bytes=1024 * 1024)

    big = _make_tar_gz([("repo-abc/big.bin", b"x" * 2048, tarfile.REGTYPE)])
    with pytest.raises(ValueError, match="exceeds"):
        extract_tarball_safely(big, tmp_path / "big", max_bytes=512)


def test_extract_tarball_manifest_only_skips_heavy_blobs(tmp_path: Path) -> None:
    buf = _make_tar_gz(
        [
            ("repo-abc/package.json", b'{"name":"demo","scripts":{"test":"vitest"}}', tarfile.REGTYPE),
            ("repo-abc/pnpm-lock.yaml", b"huge-lockfile" * 100, tarfile.REGTYPE),
            ("repo-abc/assets/video.mp4", b"x" * 5000, tarfile.REGTYPE),
            ("repo-abc/services/api/pyproject.toml", b'[project]\nname="api"\n', tarfile.REGTYPE),
        ]
    )
    out = tmp_path / "manifest_only"
    extract_tarball_safely(buf, out, max_bytes=1024 * 1024, manifest_only=True, streaming=True)
    assert (out / "package.json").read_bytes() == b'{"name":"demo","scripts":{"test":"vitest"}}'
    # Marker files are stored as 0-byte existence markers
    assert (out / "pnpm-lock.yaml").exists() and (out / "pnpm-lock.yaml").stat().st_size == 0
    assert (out / "services" / "api" / "pyproject.toml").exists()
    assert not (out / "assets" / "video.mp4").exists()


def test_redirect_handler_blocks_non_github_hosts() -> None:
    handler = _SafeGitHubRedirectHandler()
    req = urllib.request.Request("https://codeload.github.com/a/b/tar.gz/HEAD")
    with pytest.raises(RepositoryFetchError, match="disallowed host"):
        handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example.com/payload.tgz")
    with pytest.raises(RepositoryFetchError, match="disallowed host"):
        handler.redirect_request(req, None, 302, "Found", {}, "http://codeload.github.com/a/b")
