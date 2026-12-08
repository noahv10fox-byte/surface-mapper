"""Target parsing and validation."""

from __future__ import annotations

import ipaddress
import re

from .models import Target

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


def parse_target(raw: str) -> Target:
    raw = raw.strip()
    if not raw:
        raise ValueError("empty target")
    # IP?
    try:
        ip = ipaddress.ip_address(raw)
        return Target(raw=raw, kind="ip", value=str(ip))
    except ValueError:
        pass
    # CIDR not allowed as scan target
    if "/" in raw:
        raise ValueError("CIDR ranges are not supported as scan targets; use a domain or single IP")
    if not _DOMAIN_RE.match(raw):
        raise ValueError(f"invalid domain: {raw}")
    return Target(raw=raw, kind="domain", value=raw.lower().rstrip("."))


def is_valid_domain(name: str) -> bool:
    try:
        parse_target(name)
        return True
    except ValueError:
        return False
