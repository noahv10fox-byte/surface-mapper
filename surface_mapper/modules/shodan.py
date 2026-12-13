"""Optional Shodan integration (requires API key). Passive only."""

from __future__ import annotations

from ..utils.http import get, make_session


def host_info(ip: str, api_key: str, timeout: float = 10.0) -> dict:
    s = make_session()
    url = f"https://api.shodan.io/shodan/host/{ip}?key={api_key}"
    try:
        r = get(s, url, timeout=timeout)
    except Exception as e:
        return {"ip": ip, "error": str(e)}
    if r.status_code != 200:
        return {"ip": ip, "status": r.status_code, "error": r.text[:200]}
    data = r.json()
    return {
        "ip": ip,
        "org": data.get("org"),
        "isp": data.get("isp"),
        "country": data.get("country_name"),
        "ports": data.get("ports", []),
        "hostnames": data.get("hostnames", []),
        "vulns": list((data.get("vulns") or {}).keys())
        if isinstance(data.get("vulns"), dict)
        else data.get("vulns"),
        "last_update": data.get("last_update"),
        "tags": data.get("tags", []),
    }


def domain_info(domain: str, api_key: str, timeout: float = 10.0) -> dict:
    s = make_session()
    url = f"https://api.shodan.io/dns/domain/{domain}?key={api_key}"
    try:
        r = get(s, url, timeout=timeout)
    except Exception as e:
        return {"domain": domain, "error": str(e)}
    if r.status_code != 200:
        return {"domain": domain, "status": r.status_code, "error": r.text[:200]}
    data = r.json()
    return {
        "domain": domain,
        "subdomains": data.get("subdomains", []),
        "data": data.get("data", []),
    }
