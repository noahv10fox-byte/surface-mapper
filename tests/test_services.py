from __future__ import annotations

from surface_mapper import services


def test_empty_input() -> None:
    assert services.normalize_services(None) == []
    assert services.normalize_services([]) == []


def test_repeated_port_is_deduplicated() -> None:
    entries = [
        {"host": "example.com", "port": 443, "service": "https"},
        {"host": "example.com", "port": 443, "service": "https-alt"},
        {"host": "example.com", "port": "443", "service": "https"},
    ]
    out = services.normalize_services(entries)
    assert len(out) == 1
    assert out[0]["port"] == 443
    assert out[0]["service"] == "https"


def test_weird_service_name_is_preserved() -> None:
    entries = [{"host": "h.example", "port": 8080, "service": "  HττP/2 weird!!  "}]
    out = services.normalize_services(entries)
    assert out[0]["service"] == "HττP/2 weird!!"


def test_incomplete_entries_are_skipped() -> None:
    entries = [
        None,
        "not-a-record",
        {"host": "example.com", "service": "http"},  # no port
        {"host": "example.com", "port": "abc", "service": "http"},
        {"host": "example.com", "port": 80, "service": "http"},
    ]
    out = services.normalize_services(entries)
    assert len(out) == 1
    assert out[0]["host"] == "example.com"
    assert out[0]["port"] == 80


def test_different_hosts_keep_same_port() -> None:
    entries = [
        {"host": "a.example", "port": 22},
        {"host": "b.example", "port": 22},
    ]
    out = services.normalize_services(entries)
    assert len(out) == 2


def test_single_and_tuple_inputs() -> None:
    assert services.normalize_services(80)[0]["port"] == 80
    out = services.normalize_services([("host.example", 443, "https")])
    assert out[0] == {
        "host": "host.example",
        "port": 443,
        "protocol": "tcp",
        "service": "https",
        "banner": "",
        "source": "",
    }


def test_aliases_exist() -> None:
    assert services.summarize_services is services.normalize_services
    assert services.extract_services is services.normalize_services
