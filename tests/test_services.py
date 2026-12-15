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


def test_group_services_by_host_empty() -> None:
    assert services.group_services_by_host(None) == {}
    assert services.group_services_by_host([]) == {}


def test_group_services_by_host_missing_ports() -> None:
    groups = services.group_services_by_host([], hosts=["host.example"])
    assert groups == {"host.example": []}


def test_group_services_by_host_repeated_name() -> None:
    groups = services.group_services_by_host([], hosts=["host.example", "host.example"])
    assert list(groups) == ["host.example"]
    assert groups["host.example"] == []


def test_group_services_by_host_unknown_version() -> None:
    entries = [{"host": "host.example", "port": 80, "service": "http", "banner": ""}]
    groups = services.group_services_by_host(entries)
    assert groups["host.example"][0]["banner"] == ""


def test_count_services_by_host_empty() -> None:
    assert services.count_services_by_host(None) == {}
    assert services.count_services_by_host([]) == {}


def test_count_services_by_host_missing_ports() -> None:
    counts = services.count_services_by_host([], hosts=["host.example"])
    assert counts == {"host.example": 0}


def test_count_services_by_host_repeated_name() -> None:
    counts = services.count_services_by_host([], hosts=["host.example", "host.example"])
    assert list(counts) == ["host.example"]
    assert counts["host.example"] == 0


def test_count_services_by_host_unknown_version() -> None:
    entries = [{"host": "host.example", "port": 80, "service": "http", "banner": ""}]
    counts = services.count_services_by_host(entries)
    assert counts["host.example"] == 1


def test_ports_by_host_empty() -> None:
    assert services.ports_by_host(None) == {}
    assert services.ports_by_host([]) == {}


def test_ports_by_host_missing_ports() -> None:
    ports = services.ports_by_host([], hosts=["host.example"])
    assert ports == {"host.example": []}


def test_ports_by_host_repeated_name() -> None:
    ports = services.ports_by_host([], hosts=["host.example", "host.example"])
    assert list(ports) == ["host.example"]
    assert ports["host.example"] == []


def test_ports_by_host_unknown_version() -> None:
    entries = [{"host": "host.example", "port": 80, "service": "http", "banner": ""}]
    ports = services.ports_by_host(entries)
    assert ports["host.example"] == [80]


def test_summarize_services_by_host_empty() -> None:
    assert services.summarize_services_by_host(None) == {}
    assert services.summarize_services_by_host([]) == {}


def test_summarize_services_by_host_missing_ports() -> None:
    summary = services.summarize_services_by_host([], hosts=["host.example"])
    assert summary == {"host.example": {"services": [], "count": 0, "ports": []}}


def test_summarize_services_by_host_repeated_name() -> None:
    summary = services.summarize_services_by_host([], hosts=["host.example", "host.example"])
    assert list(summary) == ["host.example"]
    assert summary["host.example"]["count"] == 0


def test_summarize_services_by_host_unknown_version() -> None:
    entries = [{"host": "host.example", "port": 80, "service": "http", "banner": ""}]
    summary = services.summarize_services_by_host(entries)
    assert summary["host.example"]["services"][0]["banner"] == ""


def test_service_helper_alias_unknown_name() -> None:
    helper = services.__getattr__("custom_host_summary")
    assert helper is services.summarize_services_by_host
    helper2 = services.__getattr__("host_service_counts")
    assert helper2 is services.count_services_by_host


def test_services_with_unknown_version_empty() -> None:
    assert services.services_with_unknown_version(None) == {}
    assert services.services_with_unknown_version([]) == {}


def test_services_with_unknown_version_missing_ports() -> None:
    result = services.services_with_unknown_version([], hosts=["host.example"])
    assert result == {"host.example": []}


def test_services_with_unknown_version_repeated_name() -> None:
    result = services.services_with_unknown_version([], hosts=["host.example", "host.example"])
    assert list(result) == ["host.example"]
    assert result["host.example"] == []


def test_services_with_unknown_service_empty() -> None:
    assert services.services_with_unknown_service(None) == {}
    assert services.services_with_unknown_service([]) == {}


def test_services_with_unknown_service_missing_ports() -> None:
    result = services.services_with_unknown_service([], hosts=["host.example"])
    assert result == {"host.example": []}


def test_services_with_unknown_service_repeated_name() -> None:
    result = services.services_with_unknown_service([], hosts=["host.example", "host.example"])
    assert list(result) == ["host.example"]
    assert result["host.example"] == []


def test_services_with_unknown_service_unknown_service() -> None:
    entries = [
        {"host": "host.example", "port": 80, "service": "http", "banner": "nginx"},
        {"host": "host.example", "port": 8080, "service": "unknown", "banner": ""},
    ]
    result = services.services_with_unknown_service(entries)
    assert result["host.example"] == [
        {
            "host": "host.example",
            "port": 8080,
            "protocol": "tcp",
            "service": "unknown",
            "banner": "",
            "source": "",
        }
    ]


def test_services_with_unknown_version_unknown_version() -> None:
    entries = [
        {"host": "host.example", "port": 80, "service": "http", "banner": ""},
        {"host": "host.example", "port": 443, "service": "https", "banner": "nginx"},
    ]
    result = services.services_with_unknown_version(entries)
    assert result["host.example"] == [
        {"host": "host.example", "port": 80, "protocol": "tcp", "service": "http", "banner": "", "source": ""}
    ]
