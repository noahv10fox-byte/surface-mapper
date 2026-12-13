"""IP/domain geolocation via free public API (ip-api.com)."""

from __future__ import annotations

from ..utils.http import get, make_session
from .dns_resolver import resolve


def geolocate_ip(ip: str, timeout: float = 8.0) -> dict:
    session = make_session()
    try:
        r = get(
            session,
            f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,lat,lon,isp,org,as,query",
            timeout=timeout,
        )
        data = r.json()
    except Exception as e:
        return {"ip": ip, "error": str(e)}
    if data.get("status") != "success":
        return {"ip": ip, "error": data.get("message", "failed")}
    return {
        "ip": ip,
        "country": data.get("country"),
        "region": data.get("regionName"),
        "city": data.get("city"),
        "lat": data.get("lat"),
        "lon": data.get("lon"),
        "isp": data.get("isp"),
        "org": data.get("org"),
        "as": data.get("as"),
    }


def geolocate_target(target: str, timeout: float = 8.0) -> list[dict]:
    # If domain, resolve A then geolocate each IP (cap 5)
    ips = []
    try:
        # try as IP
        import ipaddress

        ipaddress.ip_address(target)
        ips = [target]
    except ValueError:
        try:
            ips = resolve(target)[:5]
        except Exception:
            ips = []
    out = []
    for ip in ips:
        out.append(geolocate_ip(ip, timeout=timeout))
    return out
