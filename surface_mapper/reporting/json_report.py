"""JSON report writer."""

from __future__ import annotations

import json
from datetime import datetime, timezone


def build_report(result: dict) -> dict:
    return {
        "tool": "surface-mapper",
        "version": "0.3.0",
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        **result,
    }


def write_json(path: str, result: dict) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(build_report(result), f, indent=2, ensure_ascii=False, default=str)
