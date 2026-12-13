"""Subdomain enumeration via certificate transparency and DNS brute force."""

from __future__ import annotations

from typing import Iterable

from ..utils.http import get, make_session
from ..utils.rate_limit import RateLimiter
from .dns_resolver import resolve

CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json"


def crtsh_subdomains(domain: str, session=None, timeout: float = 15.0) -> set[str]:
    s = session or make_session()
    try:
        r = get(s, CRTSH_URL.format(domain=domain), timeout=timeout)
    except Exception:
        return set()
    if r.status_code != 200:
        return set()
    try:
        data = r.json()
    except Exception:
        return set()
    import re

    host_re = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")
    out: set[str] = set()
    for entry in data or []:
        for field in ("name_value", "common_name"):
            val = entry.get(field, "")
            for line in str(val).splitlines():
                line = line.strip().lower().lstrip("*.")
                if not line or "@" in line or " " in line:
                    continue
                if not host_re.match(line):
                    continue
                if line.endswith(domain.lower()) and line != domain.lower():
                    out.add(line)
    return out


def brute_force_subdomains(
    domain: str,
    wordlist: Iterable[str],
    limiter: RateLimiter | None = None,
    server: str = "8.8.8.8",
) -> set[str]:
    out: set[str] = set()
    for word in wordlist:
        word = word.strip().lower()
        if not word or word.startswith("#"):
            continue
        if limiter:
            limiter.wait()
        candidate = f"{word}.{domain}"
        try:
            if resolve(candidate, server=server):
                out.add(candidate)
        except Exception:  # nosec
            continue
    return out


def enumerate_subdomains(
    domain: str,
    wordlist: Iterable[str] | None = None,
    use_crtsh: bool = True,
    use_brute: bool = True,
    rate: float = 5.0,
    server: str = "8.8.8.8",
) -> dict:
    limiter = RateLimiter(rate)
    found: set[str] = set()
    sources: dict[str, list[str]] = {"crtsh": [], "brute": []}
    if use_crtsh:
        limiter.wait()
        cs = crtsh_subdomains(domain)
        found |= cs
        sources["crtsh"] = sorted(cs)
    if use_brute and wordlist:
        bs = brute_force_subdomains(domain, wordlist, limiter=limiter, server=server)
        found |= bs
        sources["brute"] = sorted(bs)
    # resolve A records for each
    records: dict[str, list[str]] = {}
    for sub in sorted(found):
        limiter.wait()
        try:
            records[sub] = resolve(sub, server=server)
        except Exception:
            records[sub] = []
    return {"domain": domain, "subdomains": sorted(found), "records": records, "sources": sources}
