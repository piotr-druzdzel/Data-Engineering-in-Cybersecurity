"""Shared test doubles: feeds served from memory, a controllable clock, catalog files."""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from threatfeeds.catalog import Source, load_catalog
from threatfeeds.events import EventLog
from threatfeeds.layout import Layout

FIXTURES = Path(__file__).parent / "fixtures"
BASE = "https://feeds.test"


@dataclass
class FakeFeeds:
    """An HTTP server in memory: set a body per path, then hand ``client()`` to the code."""

    bodies: dict[str, bytes] = field(default_factory=dict)
    statuses: dict[str, list[int]] = field(default_factory=dict)
    etags: dict[str, str] = field(default_factory=dict)
    requests: list[httpx.Request] = field(default_factory=list)

    def serve(self, path: str, body: bytes | str, etag: str | None = None) -> None:
        self.bodies[path] = body.encode() if isinstance(body, str) else body
        if etag:
            self.etags[path] = etag

    def fail(self, path: str, *codes: int) -> None:
        """Answer the next requests for ``path`` with these status codes, in order."""
        self.statuses[path] = list(codes)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        queued = self.statuses.get(path)
        if queued:
            return httpx.Response(queued.pop(0))
        if path not in self.bodies:
            return httpx.Response(404)
        etag = self.etags.get(path)
        if etag and request.headers.get("If-None-Match") == etag:
            return httpx.Response(304, headers={"ETag": etag})
        headers = {"ETag": etag} if etag else {}
        return httpx.Response(200, content=self.bodies[path], headers=headers)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler))


@dataclass
class Clock:
    now: datetime = field(default_factory=lambda: datetime(2026, 12, 1, 6, 0, tzinfo=UTC))

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **delta: float) -> None:
        self.now += timedelta(**delta)


def _toml_value(value: Any) -> str:
    return json.dumps(value)  # strings, numbers and lists of strings are valid TOML this way


def write_catalog(
    folder: Path, sources: list[dict[str, Any]], defaults: dict[str, Any] | None = None
) -> Path:
    lines: list[str] = []
    if defaults:
        lines.append("[defaults]")
        lines += [f"{k} = {_toml_value(v)}" for k, v in defaults.items()]
    for source in sources:
        lines.append("\n[[source]]")
        lines += [f"{k} = {_toml_value(v)}" for k, v in source.items()]
    path = folder / "sources.toml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def source(**fields: Any) -> Source:
    """A Source with sensible defaults for tests."""
    fields.setdefault("name", "feed")
    fields.setdefault("category", "malware")
    fields.setdefault("format", "domains")
    if "path" not in fields:
        fields.setdefault("url", f"{BASE}/{fields['name']}")
    return Source(**fields)


@pytest.fixture
def feeds() -> FakeFeeds:
    return FakeFeeds()


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def layout(tmp_path: Path) -> Layout:
    return Layout(tmp_path / "data")


@pytest.fixture
def events(layout: Layout) -> Iterator[EventLog]:
    log = EventLog.for_run(layout.logs, "test-run")
    yield log
    log.close()


@pytest.fixture
def fixture_catalog() -> list[Source]:
    return load_catalog(FIXTURES / "catalog.toml")
