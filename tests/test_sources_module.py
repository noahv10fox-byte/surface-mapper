"""Offline tests for the extra open sources, using saved responses."""

from __future__ import annotations

from surface_mapper.modules import sources


def test_wayback_parses_cdx(patch_get, fixture_json, fake_response):
    patch_get(sources, {"cdx": fake_response(200, payload=fixture_json("wayback_cdx.json"))})
    out = sources.wayback("example.com")

    assert out["count"] == 2
    assert out["first"] == "20020120142510"
    assert out["last"] == "20240101000000"
    assert out["snapshots"][0]["url"] == "http://example.com:80/"


def test_wayback_without_header(patch_get, fake_response):
    rows = [["20240101000000", "https://example.com/", "200"]]
    patch_get(sources, {"cdx": fake_response(200, payload=rows)})
    out = sources.wayback("example.com")

    assert out["count"] == 1
    assert out["snapshots"][0]["status"] == "200"


def test_wayback_empty_answer(patch_get, fake_response):
    patch_get(sources, {"cdx": fake_response(200, payload=[])})
    out = sources.wayback("nothing.example")

    assert out == {"count": 0, "first": None, "last": None, "snapshots": []}


def test_wayback_network_error(monkeypatch):
    def boom(*args, **kwargs):
        raise TimeoutError("read timeout")

    monkeypatch.setattr(sources, "get", boom)
    assert "error" in sources.wayback("example.com")


def test_hackertarget_parses_hosts(patch_get, fixture_text, fake_response):
    patch_get(sources, {"hostsearch": fake_response(200, text=fixture_text("hackertarget_hosts.txt"))})
    out = sources.hackertarget("example.com")

    assert out["count"] == 2
    assert {"host": "example.com", "ip": "172.66.147.243"} in out["hosts"]


def test_hackertarget_quota_error(patch_get, fixture_text, fake_response):
    patch_get(
        sources,
        {"hostsearch": fake_response(200, text=fixture_text("hackertarget_error.txt"))},
    )
    out = sources.hackertarget("example.com")

    assert "count" not in out
    assert "API count exceeded" in out["error"]


def test_internetdb_ports_and_vulns(patch_get, fixture_json, fake_response):
    patch_get(sources, {"internetdb": fake_response(200, payload=fixture_json("internetdb_ip.json"))})
    out = sources.internetdb("172.66.147.243")

    assert out["ports"] == [80, 443, 8080, 8443]
    assert out["vulns"] == ["CVE-2021-44228"]
    assert out["hostnames"] == ["example.com"]
    assert "error" not in out


def test_internetdb_no_data(patch_get, fixture_json, fake_response):
    patch_get(
        sources,
        {"internetdb": fake_response(404, payload=fixture_json("internetdb_none.json"))},
    )
    out = sources.internetdb("192.0.2.1")

    assert out["error"] == "No information available"
    assert out["ip"] == "192.0.2.1"


def test_rdap_parses_registration(patch_get, fixture_json, fake_response):
    patch_get(sources, {"rdap.org": fake_response(200, payload=fixture_json("rdap_example.json"))})
    out = sources.rdap("example.com")

    assert out["handle"] == "2336799_DOMAIN_COM-VRSN"
    assert out["registrar"] == "RESERVED-Internet Assigned Numbers Authority"
    assert out["events"]["registration"] == "1995-08-14T04:00:00Z"
    assert out["nameservers"] == ["ELLIOTT.NS.CLOUDFLARE.COM", "HERA.NS.CLOUDFLARE.COM"]
    assert "client transfer prohibited" in out["status"]


def test_rdap_unexpected_answer(patch_get, fake_response):
    patch_get(sources, {"rdap.org": fake_response(200, payload={"error": "not found"})})
    assert sources.rdap("missing.example")["error"] == "no RDAP answer"


def test_urlscan_parses_results(patch_get, fixture_json, fake_response):
    patch_get(sources, {"urlscan.io": fake_response(200, payload=fixture_json("urlscan_search.json"))})
    out = sources.urlscan("example.com")

    assert out["count"] == 2
    assert out["results"][0]["url"] == "https://example.com/"
    assert out["results"][0]["scan_date"] == "2026-12-09T10:14:31.000Z"


def test_urlscan_bad_status(patch_get, fake_response):
    patch_get(sources, {"urlscan.io": fake_response(429, payload=None)})
    out = sources.urlscan("example.com")

    assert out["count"] == 0
    assert out["results"] == []


def test_extra_sources_offline(patch_get, fixture_json, fixture_text, fake_response):
    patch_get(
        sources,
        {
            "cdx": fake_response(200, payload=fixture_json("wayback_cdx.json")),
            "hostsearch": fake_response(200, text=fixture_text("hackertarget_hosts.txt")),
            "rdap.org": fake_response(200, payload=fixture_json("rdap_example.json")),
            "urlscan.io": fake_response(200, payload=fixture_json("urlscan_search.json")),
            "internetdb.shodan.io": fake_response(200, payload=fixture_json("internetdb_ip.json")),
        },
    )
    out = sources.extra_sources("example.com", ["172.66.147.243", "104.20.23.154"])

    assert out["wayback"]["count"] == 2
    assert out["hackertarget"]["count"] == 2
    assert out["rdap"]["handle"] == "2336799_DOMAIN_COM-VRSN"
    assert out["urlscan"]["count"] == 2
    assert len(out["internetdb"]) == 2
    assert out["internetdb"][0]["ports"] == [80, 443, 8080, 8443]


def test_extra_sources_limits_ips(monkeypatch, fixture_json, fake_response):
    calls: list[str] = []

    def route(session, url, **kwargs):
        calls.append(url)
        if "cdx" in url:
            return fake_response(200, payload=[])
        if "hostsearch" in url:
            return fake_response(200, text="")
        if "internetdb.shodan.io" in url:
            return fake_response(200, payload=fixture_json("internetdb_ip.json"))
        return fake_response(404, payload={})

    monkeypatch.setattr(sources, "get", route)
    out = sources.extra_sources(
        "example.com", ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]
    )

    assert len(out["internetdb"]) == 3
    assert sum("internetdb.shodan.io" in url for url in calls) == 3
