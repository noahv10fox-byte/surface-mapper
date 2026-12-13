"""Extra open sources: Wayback, HackerTarget, Shodan InternetDB, RDAP, urlscan."""

from __future__ import annotations

from typing import Any

from ..utils.http import get, make_session


def _session():
    return make_session()


def wayback(domain: str, limit: int = 15, timeout: float = 30.0) -> dict:
    url = (
        "https://web.archive.org/cdx/search/cdx"
        f"?url={domain}&output=json&limit={limit}"
        "&fl=timestamp,original,statuscode&collapse=urlkey"
    )
    try:
        r = get(_session(), url, timeout=timeout)
        rows = r.json() if r.status_code == 200 else []
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}
    if not rows:
        return {"count": 0, "first": None, "last": None, "snapshots": []}
    body = rows[1:] if rows and rows[0] and rows[0][0] == "timestamp" else rows
    snaps = [{"timestamp": ts, "url": u, "status": st} for ts, u, st in body]
    stamps = sorted(s["timestamp"] for s in snaps if s["timestamp"])
    return {
        "count": len(snaps),
        "first": stamps[0] if stamps else None,
        "last": stamps[-1] if stamps else None,
        "snapshots": snaps,
    }


def hackertarget(domain: str, timeout: float = 20.0) -> dict:
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    try:
        r = get(_session(), url, timeout=timeout)
        text = (r.text or "").strip()
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}
    if not text or text.lower().startswith(("error", "api count exceeded")):
        return {"error": text[:160] or "empty answer"}
    hosts = []
    for line in text.splitlines():
        parts = line.strip().split(",")
        if len(parts) == 2 and parts[0]:
            hosts.append({"host": parts[0], "ip": parts[1]})
    return {"count": len(hosts), "hosts": hosts}


def internetdb(ip: str, timeout: float = 10.0) -> dict:
    url = f"https://internetdb.shodan.io/{ip}"
    try:
        r = get(_session(), url, timeout=timeout)
        data = r.json()
    except Exception as e:  # noqa: BLE001
        return {"ip": ip, "error": str(e)}
    if r.status_code != 200:
        return {"ip": ip, "error": data.get("detail", "no data") if isinstance(data, dict) else "no data"}
    return {
        "ip": ip,
        "ports": data.get("ports", []),
        "hostnames": data.get("hostnames", []),
        "cpes": data.get("cpes", []),
        "vulns": data.get("vulns", []),
        "tags": data.get("tags", []),
    }


def rdap(domain: str, timeout: float = 15.0) -> dict:
    url = f"https://rdap.org/domain/{domain}"
    try:
        r = get(_session(), url, timeout=timeout, allow_redirects=True)
        data = r.json()
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}
    if not isinstance(data, dict) or "ldhName" not in data:
        return {"error": "no RDAP answer"}
    events = {}
    for ev in data.get("events", []):
        action = ev.get("eventAction")
        if action:
            events[action] = ev.get("eventDate")
    registrar = None
    for ent in data.get("entities", []):
        if "registrar" in (ent.get("roles") or []):
            for item in ent.get("vcardArray", [None, []])[1] if ent.get("vcardArray") else []:
                if item and item[0] == "fn":
                    registrar = item[3]
                    break
        if registrar:
            break
    return {
        "handle": data.get("handle"),
        "status": data.get("status", []),
        "events": events,
        "registrar": registrar,
        "nameservers": [ns.get("ldhName") for ns in data.get("nameservers", []) if ns.get("ldhName")],
    }


def urlscan(domain: str, size: int = 8, timeout: float = 20.0) -> dict:
    url = f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size={size}"
    try:
        r = get(_session(), url, timeout=timeout)
        data = r.json() if r.status_code == 200 else {}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}
    results = []
    for item in data.get("results", []) or []:
        page = (item.get("page") or {}).get("url")
        task = item.get("task") or {}
        results.append(
            {
                "url": page,
                "scan_date": task.get("time"),
                "result": item.get("result"),
            }
        )
    return {"count": len(results), "results": results}


def extra_sources(domain: str, ips: list[str]) -> dict:
    out: dict[str, Any] = {
        "wayback": wayback(domain),
        "hackertarget": hackertarget(domain),
        "rdap": rdap(domain),
        "urlscan": urlscan(domain),
        "internetdb": [],
    }
    for ip in ips[:3]:
        try:
            out["internetdb"].append(internetdb(ip))
        except Exception:  # noqa: BLE001  # nosec
            continue
    return out
