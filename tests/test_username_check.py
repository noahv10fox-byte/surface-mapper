"""Offline tests for the username check."""

from __future__ import annotations

from surface_mapper.modules import username_check


def test_profile_page_means_found(patch_get, fixture_text, fake_response):
    patch_get(
        username_check,
        {"github.com": fake_response(200, text=fixture_text("github_profile.html"))},
    )
    [result] = username_check.check_username(
        "torvalds", platforms=[{"name": "GitHub", "url": "https://github.com/{u}"}]
    )

    assert result["found"] is True
    assert result["platform"] == "GitHub"
    assert result["url"] == "https://github.com/torvalds"


def test_200_not_found_page_is_not_found(patch_get, fixture_text, fake_response):
    patch_get(
        username_check,
        {"github.com": fake_response(200, text=fixture_text("github_missing.html"))},
    )
    [result] = username_check.check_username(
        "missing", platforms=[{"name": "GitHub", "url": "https://github.com/{u}"}]
    )

    assert result["found"] is False


def test_404_is_not_found(patch_get, fake_response):
    patch_get(username_check, {"github.com": fake_response(404, text="Not Found")})
    [result] = username_check.check_username(
        "missing", platforms=[{"name": "GitHub", "url": "https://github.com/{u}"}]
    )

    assert result["found"] is False


def test_network_error_is_not_found(monkeypatch):
    def boom(*args, **kwargs):
        raise TimeoutError("read timeout")

    monkeypatch.setattr(username_check, "get", boom)
    [result] = username_check.check_username(
        "torvalds", platforms=[{"name": "GitHub", "url": "https://github.com/{u}"}]
    )

    assert result["found"] is False


def test_at_sign_is_removed(monkeypatch, fake_response):
    seen: list[str] = []

    def route(session, url, **kwargs):
        seen.append(url)
        return fake_response(200, text="<html>profile</html>")

    monkeypatch.setattr(username_check, "get", route)
    results = username_check.check_username(
        "@torvalds", platforms=[{"name": "GitHub", "url": "https://github.com/{u}"}]
    )

    assert results[0]["url"] == "https://github.com/torvalds"
    assert seen == ["https://github.com/torvalds"]


def test_empty_username_is_skipped():
    assert username_check.check_username("   ") == []
    assert username_check.check_username("@") == []


def test_platform_order_is_kept(patch_get, fake_response):
    patch_get(username_check, {"example": fake_response(200, text="profile")})
    platforms = [
        {"name": "A", "url": "https://example.com/a/{u}"},
        {"name": "B", "url": "https://example.com/b/{u}"},
        {"name": "C", "url": "https://example.com/c/{u}"},
    ]
    names = [r["platform"] for r in username_check.check_username("name", platforms=platforms)]

    assert names == ["A", "B", "C"]
