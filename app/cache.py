"""Bounded in-memory TTL cache for PipelineForge run results keyed by repo, ref/SHA, target, and options."""

from __future__ import annotations

from collections import OrderedDict
import hashlib
import json
import threading
import time
from typing import Any


class ResultCache:
    """Thread-safe LRU + TTL cache with bounded entry count."""

    def __init__(self, max_entries: int = 128, ttl_seconds: int = 900) -> None:
        self.max_entries = max(1, max_entries)
        self.ttl_seconds = max(1, ttl_seconds)
        self._lock = threading.Lock()
        self._items: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()

    @staticmethod
    def build_key(
        repo_url: str,
        ref: str | None,
        commit_sha: str | None,
        target: str,
        options: dict[str, Any],
    ) -> str:
        payload = {
            "repo_url": repo_url.strip().lower(),
            "ref": ref or "HEAD",
            "commit_sha": commit_sha or "",
            "target": target,
            "options": options,
        }
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
        return digest

    def get(self, key: str) -> dict[str, Any] | None:
        now = time.monotonic()
        with self._lock:
            entry = self._items.get(key)
            if entry is None:
                return None
            expires_at, value = entry
            if now >= expires_at:
                del self._items[key]
                return None
            self._items.move_to_end(key)
            return value

    def set(self, key: str, value: dict[str, Any]) -> None:
        expires_at = time.monotonic() + self.ttl_seconds
        with self._lock:
            self._items[key] = (expires_at, value)
            self._items.move_to_end(key)
            while len(self._items) > self.max_entries:
                self._items.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()
