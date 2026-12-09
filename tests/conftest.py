"""Offline helpers: saved responses and a fake HTTP get."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


class FakeResponse:
    """Minimal stand-in for requests.Response."""

    def __init__(self, status_code: int = 200, text: str = "", payload=None, url: str = ""):
        self.status_code = status_code
        self.text = text
        self._payload = payload
        self.url = url

    def json(self):
        if self._payload is None:
            raise ValueError("no JSON in this response")
        return self._payload


@pytest.fixture
def fixture_text():
    """Read a saved text response by file name."""

    def load(name: str) -> str:
        return (FIXTURES / name).read_text(encoding="utf-8")

    return load


@pytest.fixture
def fixture_json():
    """Read a saved JSON response by file name."""

    def load(name: str):
        return json.loads((FIXTURES / name).read_text(encoding="utf-8"))

    return load


@pytest.fixture
def fake_response():
    return FakeResponse


@pytest.fixture
def patch_get(monkeypatch):
    """Route get() calls by URL part. An unknown URL fails, so no live calls."""

    def install(module, routes: dict[str, FakeResponse]):
        def fake_get(session, url, **kwargs):
            for part, response in routes.items():
                if part in url:
                    return response
            raise AssertionError(f"live HTTP call was not expected: {url}")

        monkeypatch.setattr(module, "get", fake_get)

    return install
