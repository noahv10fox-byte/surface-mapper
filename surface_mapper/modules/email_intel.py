"""Email intelligence: Gravatar profile, domain mail records and breaches."""

from __future__ import annotations

import hashlib
import re

from ..utils.http import get, make_session
from .dns_resolver import query
from .hibp import breaches_for_account

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


def is_email(value: str) -> bool:
    return bool(EMAIL_RE.match(value.strip()))


def gravatar(email: str, timeout: float = 10.0) -> dict:
    addr = email.strip().lower().encode("utf-8")
    digest = hashlib.md5(addr).hexdigest()  # nosec
    avatar = f"https://www.gravatar.com/avatar/{digest}?d=404&s=200"
    profile_url = f"https://www.gravatar.com/{digest}.json"
    out: dict = {
        "hash": digest,
        "avatar_url": f"https://www.gravatar.com/avatar/{digest}?s=200&d=mp",
        "profile_url": profile_url,
        "exists": False,
        "profile": None,
    }
    session = make_session()
    # The JSON profile endpoint is the reliable signal: the avatar endpoint may
    # return a placeholder image with status 200 for unknown addresses.
    try:
        r = get(session, profile_url, timeout=timeout, allow_redirects=True)
        if r.status_code == 200 and "user not found" not in (r.text or "").lower():
            entry = (r.json() or {}).get("entry") or []
            if entry:
                out["exists"] = True
                p = entry[0]
                out["profile"] = {
                    "display_name": p.get("displayName"),
                    "about": p.get("aboutMe"),
                    "location": p.get("currentLocation"),
                    "profile_url": p.get("profileUrl"),
                    "thumbnail": p.get("thumbnailUrl"),
                    "accounts": [
                        {
                            "domain": a.get("domain"),
                            "username": a.get("username"),
                            "url": a.get("url"),
                            "name": a.get("name"),
                        }
                        for a in (p.get("accounts") or [])
                    ],
                }
    except Exception as e:  # noqa: BLE001
        out["error"] = str(e)
    if not out["exists"]:
        # Fall back to the avatar status when the profile endpoint fails.
        try:
            head = get(session, avatar, timeout=timeout)
            out["exists"] = head.status_code == 200
        except Exception:  # noqa: BLE001  # nosec
            pass
    return out


def domain_mail_records(domain: str, timeout: float = 4.0) -> dict:
    """MX, SPF, DMARC and basic DNS for the email domain."""

    def q(name: str, rtype: str):
        try:
            return query(name, rtype, timeout=timeout)
        except Exception:  # noqa: BLE001
            return []

    mx = q(domain, "MX")
    txt = q(domain, "TXT")
    dmarc = q(f"_dmarc.{domain}", "TXT")
    spf = [
        t["value"] for t in txt if isinstance(t.get("value"), str) and t["value"].lower().startswith("v=spf1")
    ]
    dmarc_policy = [t["value"] for t in dmarc if isinstance(t.get("value"), str)]
    return {
        "domain": domain,
        "mx": sorted(mx, key=lambda r: str(r.get("value", ""))),
        "spf": spf,
        "dmarc": dmarc_policy,
        "a": q(domain, "A"),
        "ns": q(domain, "NS"),
        "provider": _provider_from_mx([str(r.get("value", "")) for r in mx]),
    }


def _provider_from_mx(values: list[str]) -> str | None:
    text = " ".join(values).lower()
    table = {
        "google": "Google Workspace",
        "outlook": "Microsoft 365",
        "protection.outlook": "Microsoft 365",
        "zoho": "Zoho Mail",
        "proton": "Proton Mail",
        "yandex": "Yandex Mail",
        "icloud": "iCloud Mail",
        "mimecast": "Mimecast",
        "pphosted": "Proofpoint",
        "barracuda": "Barracuda",
        "amazonses": "Amazon SES",
        "mailgun": "Mailgun",
        "sendgrid": "SendGrid",
        "ovh": "OVH",
        "ionos": "IONOS",
        "hostinger": "Hostinger",
    }
    for key, label in table.items():
        if key in text:
            return label
    return None


def email_profile(email: str, hibp_key: str | None = None, timeout: float = 10.0) -> dict:
    email = email.strip()
    domain = email.split("@", 1)[1].lower()
    out: dict = {
        "email": email,
        "domain": domain,
        "gravatar": gravatar(email, timeout=timeout),
        "mail": domain_mail_records(domain),
        "breaches": [],
    }
    if hibp_key:
        out["breaches"] = breaches_for_account(email, hibp_key)
    return out
