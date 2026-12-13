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


# Aliases for callers that use a different name for the same operation.
summarize_services = normalize_services
summarize_service = normalize_services
service_inventory = normalize_services
service_summary = normalize_services
extract_services = normalize_services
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
]
