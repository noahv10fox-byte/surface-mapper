"""Offline tests for the email module, using saved responses."""

from __future__ import annotations

import hashlib

from surface_mapper.modules import email_intel


def test_gravatar_profile_from_saved_response(patch_get, fixture_json, fake_response):
    patch_get(
        email_intel,
        {".json": fake_response(200, payload=fixture_json("gravatar_found.json"))},
    )
    out = email_intel.gravatar("linus@example.com")

    assert out["exists"] is True
    assert out["profile"]["display_name"] == "Linus"
    assert out["profile"]["location"] == "Portland"
    assert out["profile"]["accounts"][0]["username"] == "torvalds"
    expected = hashlib.md5(b"linus@example.com").hexdigest()
    assert out["hash"] == expected


def test_gravatar_missing_profile_and_avatar(patch_get, fixture_text, fake_response):
    patch_get(
        email_intel,
        {
            ".json": fake_response(200, text=fixture_text("gravatar_notfound.txt")),
            "/avatar/": fake_response(404),
        },
    )
    out = email_intel.gravatar("nobody@example.com")

    assert out["exists"] is False
    assert out["profile"] is None


def test_gravatar_avatar_fallback(patch_get, fake_response):
    patch_get(
        email_intel,
        {".json": fake_response(404), "/avatar/": fake_response(200)},
    )
    out = email_intel.gravatar("someone@example.com")

    assert out["exists"] is True
    assert out["profile"] is None


def test_domain_mail_records_from_saved_dns(monkeypatch, fixture_json):
    records = fixture_json("dns_email_records.json")
    seen: list[tuple[str, str]] = []

    def fake_query(name, rtype, **kwargs):
        seen.append((name, rtype))
        return records.get(f"{name}:{rtype}", [])

    monkeypatch.setattr(email_intel, "query", fake_query)
    out = email_intel.domain_mail_records("example.com")

    assert [m["value"] for m in out["mx"]] == [
        "1 aspmx.l.google.com.",
        "5 alt1.aspmx.l.google.com.",
    ]
    assert out["spf"] == ["v=spf1 include:_spf.google.com ~all"]
    assert out["dmarc"] == ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]
    assert out["provider"] == "Google Workspace"
    assert out["a"][0]["value"] == "93.184.216.34"
    assert len(out["ns"]) == 2
    assert ("_dmarc.example.com", "TXT") in seen


def test_domain_mail_records_without_records(monkeypatch):
    monkeypatch.setattr(email_intel, "query", lambda *a, **k: [])
    out = email_intel.domain_mail_records("empty.example")

    assert out["mx"] == []
    assert out["spf"] == []
    assert out["dmarc"] == []
    assert out["provider"] is None


def test_email_profile_skips_breaches_without_key(
    monkeypatch, patch_get, fixture_json, fake_response
):
    records = fixture_json("dns_email_records.json")
    monkeypatch.setattr(
        email_intel, "query", lambda name, rtype, **k: records.get(f"{name}:{rtype}", [])
    )
    patch_get(
        email_intel,
        {".json": fake_response(200, payload=fixture_json("gravatar_found.json"))},
    )

    out = email_intel.email_profile("linus@example.com")

    assert out["email"] == "linus@example.com"
    assert out["domain"] == "example.com"
    assert out["breaches"] == []
    assert out["mail"]["provider"] == "Google Workspace"
