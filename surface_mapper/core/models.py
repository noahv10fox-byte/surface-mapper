"""Shared data models for surface-mapper."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Target:
    """A scan target. Only domains and single IPs are supported (no CIDR sweeps)."""

    raw: str
    kind: str  # "domain" | "ip"
    value: str

    def is_domain(self) -> bool:
        return self.kind == "domain"


@dataclass
class Scope:
    """Authorization scope: which targets the user is allowed to map."""

    domains: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    note: str = ""

    def allows(self, target: Target) -> bool:
        if target.kind == "domain":
            for d in self.domains:
                d = d.lower().lstrip(".")
                if target.value.lower() == d or target.value.lower().endswith("." + d):
                    return True
            return False
        # ip
        return target.value in self.ips


@dataclass
class Finding:
    module: str
    kind: str
    value: str
    details: dict[str, Any] = field(default_factory=dict)
    severity: str = "info"  # info | low | medium | high


@dataclass
class ScanResult:
    target: str
    started_at: str
    finished_at: str
    modules: list[str]
    data: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
