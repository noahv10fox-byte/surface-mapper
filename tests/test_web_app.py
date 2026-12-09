"""Smoke test for the web app. Runs when the web extras are installed."""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi")


def test_app_builds_and_has_routes():
    from surface_mapper.web.app import app

    paths = {route.path for route in app.routes}

    assert app.title == "Ciberespai"
    assert "/health" in paths
    assert "/api/scan" in paths
    assert "/api/username" in paths
