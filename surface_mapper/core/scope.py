"""Authorization scope helpers."""

from __future__ import annotations

import yaml

from .models import Scope, Target


def load_scope(path: str) -> Scope:
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return Scope(
        domains=[str(x) for x in (data.get("domains") or [])],
        ips=[str(x) for x in (data.get("ips") or [])],
        note=str(data.get("note") or ""),
    )


def scope_from_acknowledgement() -> Scope:
    """A catch-all scope used only when the user explicitly acknowledges ownership."""
    return Scope(domains=["*"], ips=["*"], note="user acknowledged ownership of all targets")


def check_scope(target: Target, scope: Scope | None, acknowledged: bool) -> None:
    if acknowledged:
        return
    if scope is None:
        raise PermissionError(
            "No scope provided. Pass --scope-file scope.yaml or --i-own-it to acknowledge authorization."
        )
    if not scope.allows(target):
        raise PermissionError(
            f"Target {target.value!r} is not in the authorized scope. "
            "Update scope.yaml or use --i-own-it only if you own the target."
        )
