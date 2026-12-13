"""Optional HaveIBeenPwned integration (requires API key)."""

from __future__ import annotations

from ..utils.http import get, make_session


def breaches_for_domain(domain: str, api_key: str, timeout: float = 10.0) -> list[dict]:
    s = make_session()
    s.headers.update({"hibp-api-key": api_key, "user-agent": "surface-mapper"})
    url = f"https://haveibeenpwned.com/api/v3/breaches?domain={domain}"
    try:
        r = get(s, url, timeout=timeout)
    except Exception as e:
        return [{"error": str(e)}]
    if r.status_code == 404:
        return []
    if r.status_code != 200:
        return [{"status": r.status_code, "error": r.text[:200]}]
    data = r.json()
    out = []
    for b in data or []:
        out.append(
            {
                "name": b.get("Name"),
                "title": b.get("Title"),
                "domain": b.get("Domain"),
                "breach_date": b.get("BreachDate"),
                "pwn_count": b.get("PwnCount"),
                "data_classes": b.get("DataClasses", []),
                "is_verified": b.get("IsVerified"),
            }
        )
    return out


def breaches_for_account(email: str, api_key: str, timeout: float = 10.0) -> list[dict]:
    s = make_session()
    s.headers.update({"hibp-api-key": api_key, "user-agent": "surface-mapper"})
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false"
    try:
        r = get(s, url, timeout=timeout)
    except Exception as e:
        return [{"error": str(e)}]
    if r.status_code == 404:
        return []
    if r.status_code != 200:
        return [{"status": r.status_code, "error": r.text[:200]}]
    data = r.json()
    out = []
    for b in data or []:
        out.append(
            {
                "name": b.get("Name"),
                "title": b.get("Title"),
                "breach_date": b.get("BreachDate"),
                "pwn_count": b.get("PwnCount"),
                "data_classes": b.get("DataClasses", []),
            }
        )
    return out
