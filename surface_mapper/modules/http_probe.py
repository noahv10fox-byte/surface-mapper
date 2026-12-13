"""Passive HTTP/HTTPS probing and technology fingerprinting."""

from __future__ import annotations

import re
from typing import Any

from ..utils.http import get, make_session
from ..utils.rate_limit import RateLimiter

_TECH_SIGNATURES = [
    ("Server", "nginx", "nginx"),
    ("Server", "apache", "Apache"),
    ("Server", "cloudflare", "Cloudflare"),
    ("Server", "microsoft-iis", "IIS"),
    ("Server", "openresty", "OpenResty"),
    ("X-Powered-By", "php", "PHP"),
    ("X-Powered-By", "asp.net", "ASP.NET"),
    ("X-Powered-By", "express", "Express.js"),
    ("X-Generator", "drupal", "Drupal"),
    ("X-Generator", "wordpress", "WordPress"),
]


def _fingerprint(headers: dict, body: str) -> list[str]:
    techs: set[str] = set()
    low_headers = {k.lower(): v for k, v in headers.items()}
    for hname, needle, label in _TECH_SIGNATURES:
        val = low_headers.get(hname.lower(), "")
        if needle in val.lower():
            techs.add(label)
    # cookies
    cookie = low_headers.get("set-cookie", "")
    cl = cookie.lower()
    if "phpsessid" in cl:
        techs.add("PHP")
    if "jsessionid" in cl:
        techs.add("Java")
    if "asp.net_sessionid" in cl:
        techs.add("ASP.NET")
    if "csrftoken" in cl:
        techs.add("Django")
    # body
    bl = body.lower()
    if "wp-content" in bl or "wp-includes" in bl:
        techs.add("WordPress")
    if "drupal" in bl:
        techs.add("Drupal")
    if "joomla" in bl:
        techs.add("Joomla")
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
    if m:
        techs.add(m.group(1).strip())
    return sorted(techs)


def _title(body: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1)).strip()[:200]


def probe_host(host: str, limiter: RateLimiter | None = None, timeout: float = 8.0) -> dict:
    result: dict[str, Any] = {
        "host": host,
        "https": None,
        "http": None,
        "technologies": [],
        "title": "",
        "status": None,
    }
    session = make_session()
    for scheme in ("https", "http"):
        if limiter:
            limiter.wait()
        url = f"{scheme}://{host}"
        try:
            r = get(session, url, timeout=timeout, allow_redirects=True)
            info = {
                "url": r.url,
                "status": r.status_code,
                "headers": dict(r.headers),
                "redirects": [h.url for h in r.history],
                "content_length": len(r.content),
            }
            result[scheme] = info
            if result["status"] is None:
                result["status"] = r.status_code
            if not result["title"]:
                result["title"] = _title(r.text[:5000])
            if not result["technologies"]:
                result["technologies"] = _fingerprint(dict(r.headers), r.text[:5000])
            # stop after first successful scheme
            break
        except Exception as e:
            result[scheme] = {"error": str(e)}
    return result


def probe_hosts(hosts: list[str], rate: float = 2.0, timeout: float = 8.0) -> list[dict]:
    limiter = RateLimiter(rate)
    out = []
    for h in hosts:
        limiter.wait()
        out.append(probe_host(h, limiter=limiter, timeout=timeout))
    return out
