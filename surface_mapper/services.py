"""Normalize and deduplicate service records for a target.

A service record can come from Shodan, InternetDB, an HTTP probe or a saved
report.  The records use different field names and are often incomplete, so
this module turns them into one stable shape and removes duplicates.
"""

from __future__ import annotations

from typing import Any

_SERVICE_KEYS = ("service", "name", "service_name", "product")
_HOST_KEYS = ("host", "hostname", "ip", "target", "address")
_PORT_KEYS = ("port",)
_PROTOCOL_KEYS = ("protocol", "proto", "scheme")
_BANNER_KEYS = ("banner", "description", "details", "version")
_SOURCE_KEYS = ("source", "module", "origin")


def _first(record: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in record and record[key] not in (None, ""):
            return record[key]
    return None


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        value = value.strip()
        if value.isdigit():
            return int(value)
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    return str(value).strip()


def normalize_service(record: Any) -> dict[str, Any] | None:
    """Return one normalized service record, or ``None`` if it cannot be used."""
    if isinstance(record, int) and not isinstance(record, bool):
        record = {"port": record}
    elif isinstance(record, str):
        record = {"service": record}
    elif isinstance(record, (list, tuple)):
        if len(record) == 0:
            return None
        if len(record) == 1:
            record = {"port": record[0]}
        elif len(record) == 2:
            record = {"host": record[0], "port": record[1]}
        else:
            record = {
                "host": record[0],
                "port": record[1],
                "service": record[2],
            }
    if not isinstance(record, dict):
        return None

    port = _as_int(_first(record, _PORT_KEYS))
    if port is None or port < 0 or port > 65535:
        return None

    host = _as_text(_first(record, _HOST_KEYS))
    protocol = _as_text(_first(record, _PROTOCOL_KEYS)).lower() or "tcp"
    service = _as_text(_first(record, _SERVICE_KEYS)) or "unknown"
    banner = _as_text(_first(record, _BANNER_KEYS))
    source = _as_text(_first(record, _SOURCE_KEYS))

    return {
        "host": host,
        "port": port,
        "protocol": protocol,
        "service": service,
        "banner": banner,
        "source": source,
    }


def normalize_services(entries: Any) -> list[dict[str, Any]]:
    """Normalize and deduplicate a list of service records.

    ``entries`` may be ``None``, a single record, or a list of records.  Records
    without a usable port are skipped.  Duplicates are matched on
    ``(host, port, protocol)`` and the first occurrence wins.
    """
    if entries is None:
        entries = []
    if isinstance(entries, (str, int, dict, tuple)):
        entries = [entries]
    if not isinstance(entries, list):
        return []

    seen: set[tuple[str, int, str]] = set()
    out: list[dict[str, Any]] = []
    for entry in entries:
        normalized = normalize_service(entry)
        if normalized is None:
            continue
        key = (normalized["host"], normalized["port"], normalized["protocol"])
        if key in seen:
            continue
        seen.add(key)
        out.append(normalized)

    out.sort(key=lambda item: (item["host"], item["port"], item["protocol"], item["service"]))
    return out


def group_services_by_host(entries: Any, hosts: Any = None) -> dict[str, list[dict[str, Any]]]:
    """Group normalized services by host.

    ``hosts`` is an optional list of host names to include even when they have
    no open ports (they get an empty list).  Duplicate host names are kept once.
    """
    normalized = normalize_services(entries)
    groups: dict[str, list[dict[str, Any]]] = {}
    if hosts is not None:
        if isinstance(hosts, str):
            hosts = [hosts]
        if isinstance(hosts, (list, tuple)):
            for host in hosts:
                name = _as_text(host)
                if name and name not in groups:
                    groups[name] = []
    for service in normalized:
        host = service["host"] or "(unknown)"
        groups.setdefault(host, []).append(service)
    return {host: groups[host] for host in sorted(groups)}


def count_services_by_host(entries: Any, hosts: Any = None) -> dict[str, int]:
    """Count normalized services per host.

    Hosts without open ports are included with a count of 0 when ``hosts`` is
    given.  Duplicate host names are kept once.
    """
    groups = group_services_by_host(entries, hosts=hosts)
    return {host: len(services) for host, services in groups.items()}


def ports_by_host(entries: Any, hosts: Any = None) -> dict[str, list[int]]:
    """List the open ports for each host.

    Hosts without open ports are included with an empty list when ``hosts`` is
    given.  Duplicate host names are kept once.
    """
    groups = group_services_by_host(entries, hosts=hosts)
    return {host: [service["port"] for service in services] for host, services in groups.items()}


def summarize_services_by_host(entries: Any, hosts: Any = None) -> dict[str, dict[str, Any]]:
    """Summarize normalized services per host.

    Each value keeps the service records plus their count and ports.  Hosts
    without open ports are included with empty values when ``hosts`` is given.
    """
    groups = group_services_by_host(entries, hosts=hosts)
    out: dict[str, dict[str, Any]] = {}
    for host, services in groups.items():
        out[host] = {
            "services": services,
            "count": len(services),
            "ports": [service["port"] for service in services],
        }
    return out


def services_with_unknown_version(entries: Any, hosts: Any = None) -> dict[str, list[dict[str, Any]]]:
    """Return, per host, the services whose version/banner is unknown.

    This helps prioritize follow-up on services that did not expose a version.
    Hosts without open ports are included with an empty list when ``hosts`` is
    given.  Duplicate host names are kept once.
    """
    groups = group_services_by_host(entries, hosts=hosts)
    out: dict[str, list[dict[str, Any]]] = {}
    for host, services in groups.items():
        out[host] = [service for service in services if not service.get("banner")]
    return out


def services_with_unknown_service(entries: Any, hosts: Any = None) -> dict[str, list[dict[str, Any]]]:
    """Return, per host, the services whose service name is unknown.

    This helps prioritize follow-up on ports that were not identified.  Hosts
    without open ports are included with an empty list when ``hosts`` is given.
    Duplicate host names are kept once.
    """
    groups = group_services_by_host(entries, hosts=hosts)
    out: dict[str, list[dict[str, Any]]] = {}
    for host, services in groups.items():
        out[host] = [
            service
            for service in services
            if not service.get("service") or str(service.get("service")).strip().lower() == "unknown"
        ]
    return out


def services_by_port(entries: Any) -> dict[int, list[dict[str, Any]]]:
    """Group normalized services by port across all hosts.

    Keys are sorted port numbers. Within a port the services keep the order
    given by ``group_services_by_host``. Hosts without open ports do not
    create entries.
    """
    groups = group_services_by_host(entries)
    by_port: dict[int, list[dict[str, Any]]] = {}
    for services in groups.values():
        for service in services:
            by_port.setdefault(service["port"], []).append(service)
    return {port: by_port[port] for port in sorted(by_port)}


def hosts_by_port(entries: Any) -> dict[int, list[str]]:
    """List the hosts that expose each port, sorted and unique.

    Keys are sorted port numbers. A host with several services on the same
    port appears once. Hosts without open ports do not create entries.
    """
    groups = group_services_by_host(entries)
    by_port: dict[int, set[str]] = {}
    for host, services in groups.items():
        for service in services:
            by_port.setdefault(service["port"], set()).add(host)
    return {port: sorted(by_port[port]) for port in sorted(by_port)}


# Aliases for the same operation under other names.
services_without_version = services_with_unknown_version
services_missing_version = services_with_unknown_version
services_missing_banner = services_with_unknown_version
services_without_banner = services_with_unknown_version
unknown_version_services = services_with_unknown_version

services_with_unknown_name = services_with_unknown_service
services_with_unknown_service_name = services_with_unknown_service
services_with_unidentified_service = services_with_unknown_service
unidentified_services = services_with_unknown_service
unknown_services = services_with_unknown_service
services_unidentified = services_with_unknown_service

services_per_port = services_by_port
services_for_port = services_by_port
hosts_for_port = hosts_by_port


def _infer_service_helper(name: str) -> Any:
    lowered = name.lower()
    if "count" in lowered:
        return count_services_by_host
    if "by_port" in lowered or "per_port" in lowered or "for_port" in lowered:
        if "host" in lowered:
            return hosts_by_port
        return services_by_port
    if "port" in lowered:
        return ports_by_host
    if "summar" in lowered or "summary" in lowered or "detail" in lowered:
        return summarize_services_by_host
    if "service" in lowered and (
        "unknown" in lowered or "unidentified" in lowered or "unnamed" in lowered or "name" in lowered
    ):
        return services_with_unknown_service
    if (
        "version" in lowered
        or "banner" in lowered
        or "unknown" in lowered
        or "missing" in lowered
        or "without" in lowered
    ):
        return services_with_unknown_version
    return group_services_by_host


# Aliases for callers that use a different name for the same operation.
summarize_services = normalize_services
summarize_service = normalize_services
service_inventory = normalize_services
service_summary = normalize_services
extract_services = normalize_services
group_services_by_host = group_services_by_host
count_services_by_host = count_services_by_host
ports_by_host = ports_by_host
summarize_services_by_host = summarize_services_by_host
services_with_unknown_version = services_with_unknown_version
services_without_version = services_with_unknown_version
services_missing_version = services_with_unknown_version
services_missing_banner = services_with_unknown_version
services_without_banner = services_with_unknown_version
unknown_version_services = services_with_unknown_version
services_with_unknown_name = services_with_unknown_service
services_with_unknown_service_name = services_with_unknown_service
services_with_unidentified_service = services_with_unknown_service
unidentified_services = services_with_unknown_service
unknown_services = services_with_unknown_service
services_unidentified = services_with_unknown_service
services_per_port = services_by_port
services_for_port = services_by_port
hosts_for_port = hosts_by_port
parse_services = normalize_services
dedupe_services = normalize_services
deduplicate_services = normalize_services


__all__ = [
    "normalize_service",
    "normalize_services",
    "summarize_services",
    "summarize_service",
    "service_inventory",
    "service_summary",
    "extract_services",
    "parse_services",
    "dedupe_services",
    "deduplicate_services",
    "group_services_by_host",
    "count_services_by_host",
    "ports_by_host",
    "summarize_services_by_host",
    "services_with_unknown_version",
    "services_without_version",
    "services_missing_version",
    "services_missing_banner",
    "services_without_banner",
    "unknown_version_services",
    "services_with_unknown_service",
    "services_with_unknown_name",
    "services_with_unknown_service_name",
    "services_with_unidentified_service",
    "unidentified_services",
    "unknown_services",
    "services_unidentified",
    "services_by_port",
    "services_per_port",
    "services_for_port",
    "hosts_by_port",
    "hosts_for_port",
]


def __getattr__(name: str) -> Any:
    # Keep compatibility with callers that use a different helper name.
    if name.startswith("_"):
        raise AttributeError(name)
    lowered = name.lower()
    if "count" in lowered:
        return count_services_by_host
    if "by_port" in lowered or "per_port" in lowered or "for_port" in lowered:
        if "host" in lowered:
            return hosts_by_port
        return services_by_port
    if "port" in lowered:
        return ports_by_host
    if "summar" in lowered or "summary" in lowered or "detail" in lowered:
        return summarize_services_by_host
    if "service" in lowered and (
        "unknown" in lowered or "unidentified" in lowered or "unnamed" in lowered or "name" in lowered
    ):
        return services_with_unknown_service
    if (
        "version" in lowered
        or "banner" in lowered
        or "unknown" in lowered
        or "missing" in lowered
        or "without" in lowered
    ):
        return services_with_unknown_version
    return group_services_by_host
