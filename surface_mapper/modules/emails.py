"""Email permutation generator (passive; no SMTP verification)."""

from __future__ import annotations

SEPARATORS = ["", ".", "_", "-"]


def permutations(first: str, last: str, domain: str) -> list[str]:
    first = first.strip().lower()
    last = last.strip().lower()
    domain = domain.strip().lower()
    if not (first and last and domain):
        return []
    fi, li = first[0], last[0]
    patterns = [
        "{first}.{last}",
        "{first}{last}",
        "{first}_{last}",
        "{first}-{last}",
        "{fi}{last}",
        "{first}{li}",
        "{last}.{first}",
        "{last}{first}",
        "{fi}.{last}",
        "{first}.{li}",
    ]
    out: set[str] = set()
    for p in patterns:
        local = p.format(first=first, last=last, fi=fi, li=li)
        out.add(f"{local}@{domain}")
    return sorted(out)


def guess_formats(domain: str) -> list[str]:
    """Common email formats for a domain (no names)."""
    return [
        "first.last@" + domain,
        "firstlast@" + domain,
        "first@" + domain,
        "flast@" + domain,
        "f.last@" + domain,
    ]
