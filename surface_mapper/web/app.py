"""FastAPI web application for the surface-mapper panel."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ..core.target import parse_target
from ..modules import dns_enum, email_intel, geolocate, hibp, http_probe, shodan, sources, whois
from ..modules import emails as emails_mod
from ..modules.dns_resolver import query as dns_query
from ..modules.username_check import check_username
from ..utils.rate_limit import RateLimiter

STATIC_DIR = Path(__file__).parent / "static"

app = FastAPI(title="Ciberespai", version="1.0.0")

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class ScanRequest(BaseModel):
    target: str
    modules: list[str] = Field(default_factory=lambda: ["dns", "whois", "http"])
    i_own_it: bool = False
    shodan_key: Optional[str] = None
    hibp_key: Optional[str] = None
    rate: float = 2.0
    max_subdomains: int = 100
    wordlist: Optional[list[str]] = None
    email_name: Optional[str] = None
    server: str = "8.8.8.8"


class UsernameRequest(BaseModel):
    username: str


@app.get("/")
def index():
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        return JSONResponse({"error": "index.html missing"}, status_code=404)
    return FileResponse(str(index_file))


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/api/username")
def api_username(req: UsernameRequest):
    results = check_username(req.username)
    return {
        "username": req.username,
        "results": results,
        "found_count": len([r for r in results if r["found"]]),
    }


@app.get("/api/geolocate")
def api_geolocate(q: str):
    return {"target": q, "results": geolocate.geolocate_target(q)}


@app.post("/api/scan")
def api_scan(req: ScanRequest):
    if not req.i_own_it:
        raise HTTPException(status_code=400, detail="Authorization acknowledgement is required")

    shodan_key = req.shodan_key or os.environ.get("SHODAN_API_KEY")
    hibp_key = req.hibp_key or os.environ.get("HIBP_API_KEY")

    # Email targets take a separate path: Gravatar, mail DNS and HIBP.
    if email_intel.is_email(req.target):
        return _email_scan(req, hibp_key)

    try:
        t = parse_target(req.target)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e

    limiter = RateLimiter(req.rate)
    started = datetime.now(timezone.utc).isoformat()
    data: dict = {}
    errors: list[str] = []
    findings: list[dict] = []
    mod_list = req.modules
    is_domain = t.is_domain()

    # ---- DNS ----
    if "dns" in mod_list and is_domain:
        wl = req.wordlist or _default_wordlist()
        try:
            dns_res = dns_enum.enumerate_subdomains(
                t.value,
                wordlist=wl,
                use_crtsh=True,
                use_brute=False,
                rate=req.rate,
                server=req.server,
            )
            if len(dns_res["subdomains"]) > req.max_subdomains:
                dns_res["subdomains"] = dns_res["subdomains"][: req.max_subdomains]
            data["dns"] = dns_res
            apex: dict = {}
            for rt in ("A", "AAAA", "MX", "TXT", "NS", "SOA"):
                try:
                    apex[rt] = dns_query(t.value, rt, server=req.server)
                except Exception as e:  # noqa: BLE001
                    apex[rt] = [{"error": str(e)}]
            data["dns_records"] = {"domain": t.value, "records": apex}
        except Exception as e:  # noqa: BLE001
            errors.append(f"dns: {e}")

    # ---- WHOIS ----
    if "whois" in mod_list and is_domain:
        try:
            limiter.wait()
            data["whois"] = whois.lookup(t.value)
        except Exception as e:  # noqa: BLE001
            errors.append(f"whois: {e}")

    # ---- HTTP ----
    if "http" in mod_list:
        hosts: list[str] = [t.value]
        if is_domain and "dns" in data:
            hosts += data["dns"].get("subdomains", [])[:30]  # type: ignore[union-attr]
        seen: set[str] = set()
        uniq: list[str] = []
        for h in hosts:
            if h not in seen:
                seen.add(h)
                uniq.append(h)
        try:
            http_res: list[dict[str, Any]] = http_probe.probe_hosts(uniq, rate=req.rate)
            data["http"] = http_res
            for probe in http_res:
                if probe.get("technologies"):
                    findings.append(
                        {
                            "module": "http",
                            "kind": "technology",
                            "value": probe["host"],
                            "details": {"techs": probe["technologies"]},
                            "severity": "info",
                        }
                    )
        except Exception as e:  # noqa: BLE001
            errors.append(f"http: {e}")

    # ---- Shodan (optional) ----
    if "shodan" in mod_list and shodan_key:
        try:
            items = []
            if t.kind == "ip":
                items.append(shodan.host_info(t.value, shodan_key))
            else:
                try:
                    ips = [r["value"] for r in dns_query(t.value, "A", server=req.server)]
                except Exception:  # noqa: BLE001
                    ips = []
                for ip in ips[:5]:
                    limiter.wait()
                    items.append(shodan.host_info(ip, shodan_key))
            data["shodan"] = items
        except Exception as e:  # noqa: BLE001
            errors.append(f"shodan: {e}")

    # ---- HIBP (optional) ----
    if "hibp" in mod_list and hibp_key:
        try:
            items = []
            if is_domain:
                limiter.wait()
                items = hibp.breaches_for_domain(t.value, hibp_key)
            data["hibp"] = items
            for b in items:
                if isinstance(b, dict) and "error" not in b:
                    findings.append(
                        {
                            "module": "hibp",
                            "kind": "breach",
                            "value": b.get("name", ""),
                            "details": b,
                            "severity": "medium",
                        }
                    )
        except Exception as e:  # noqa: BLE001
            errors.append(f"hibp: {e}")

    # ---- Email permutations ----
    if "emails" in mod_list:
        email_list: list[str] = []
        if req.email_name and " " in req.email_name:
            first, last = req.email_name.split(" ", 1)
            email_list = emails_mod.permutations(first, last, t.value if is_domain else req.target)
        elif is_domain:
            email_list = emails_mod.guess_formats(t.value)
        data["emails"] = email_list

    # ---- Extra open sources ----
    if "sources" in mod_list and is_domain:
        try:
            limiter.wait()
            apex_ips = [r["value"] for r in dns_query(t.value, "A", server=req.server)]
            extra = sources.extra_sources(t.value, apex_ips)
            data["sources"] = extra
            for item in extra.get("internetdb", []):
                for vuln in item.get("vulns", []):
                    findings.append(
                        {
                            "module": "shodan-internetdb",
                            "kind": "known_vulnerability",
                            "value": f"{item['ip']}: {vuln}",
                            "details": {},
                            "severity": "high",
                        }
                    )
        except Exception as e:  # noqa: BLE001
            errors.append(f"sources: {e}")

    # ---- Geolocation ----
    if "geo" in mod_list:
        try:
            data["geo"] = geolocate.geolocate_target(t.value)
        except Exception as e:  # noqa: BLE001
            errors.append(f"geo: {e}")

    # ---- Risk findings ----
    if is_domain and "dns" in data:
        nsub = len(data["dns"].get("subdomains", []))
        if nsub > 20:
            findings.append(
                {
                    "module": "dns",
                    "kind": "large_attack_surface",
                    "value": f"{nsub} subdomains",
                    "severity": "low",
                }
            )

    finished = datetime.now(timezone.utc).isoformat()
    return {
        "target": t.value,
        "target_type": "ip" if t.kind == "ip" else "domain",
        "started_at": started,
        "finished_at": finished,
        "modules": mod_list,
        "data": data,
        "findings": findings,
        "errors": errors,
        "risk_score": _risk_score(data, findings),
    }


def _email_scan(req: ScanRequest, hibp_key: str | None) -> dict:
    started = datetime.now(timezone.utc).isoformat()
    profile = email_intel.email_profile(req.target, hibp_key=hibp_key)
    findings: list[dict] = []
    errors: list[str] = []

    grav = profile.get("gravatar") or {}
    if grav.get("exists"):
        findings.append(
            {
                "module": "gravatar",
                "kind": "profile_found",
                "value": profile["email"],
                "details": {"display_name": (grav.get("profile") or {}).get("display_name")},
                "severity": "info",
            }
        )
    if grav.get("error"):
        errors.append(f"gravatar: {grav['error']}")

    mail = profile.get("mail") or {}
    if not mail.get("mx"):
        errors.append("mail: no MX records for this domain")
    if not mail.get("spf"):
        findings.append(
            {
                "module": "mail",
                "kind": "missing_spf",
                "value": profile["domain"],
                "details": {},
                "severity": "medium",
            }
        )
    if not mail.get("dmarc"):
        findings.append(
            {
                "module": "mail",
                "kind": "missing_dmarc",
                "value": profile["domain"],
                "details": {},
                "severity": "medium",
            }
        )

    for b in profile.get("breaches") or []:
        if isinstance(b, dict) and "error" not in b:
            findings.append(
                {
                    "module": "hibp",
                    "kind": "breach",
                    "value": b.get("name", ""),
                    "details": b,
                    "severity": "high",
                }
            )

    finished = datetime.now(timezone.utc).isoformat()
    return {
        "target": req.target.strip(),
        "target_type": "email",
        "started_at": started,
        "finished_at": finished,
        "modules": req.modules,
        "data": {"email": profile},
        "findings": findings,
        "errors": errors,
        "risk_score": _risk_score({"email": profile}, findings),
    }


def _risk_score(data: dict, findings: list[dict]) -> int:
    score = 0
    score += min(40, len(data.get("hibp") or []) * 5)
    breaches = len(((data.get("email") or {}).get("breaches") or []))
    score += min(40, breaches * 5)
    mail = (data.get("email") or {}).get("mail") or {}
    if mail and not mail.get("spf"):
        score += 10
    if mail and not mail.get("dmarc"):
        score += 10
    subs = len((data.get("dns") or {}).get("subdomains") or [])
    if subs > 20:
        score += 10
    if data.get("http"):
        for h in data["http"]:
            if h.get("status") is None:
                score += 5
            if h.get("http") and not h.get("https"):
                score += 10
    for item in (data.get("sources") or {}).get("internetdb", []):
        score += min(20, len(item.get("vulns", [])) * 5)
    return min(100, score)


def _default_wordlist() -> list[str]:
    return [
        "www",
        "mail",
        "remote",
        "blog",
        "webmail",
        "server",
        "ns1",
        "ns2",
        "smtp",
        "secure",
        "vpn",
        "m",
        "shop",
        "ftp",
        "mail2",
        "test",
        "portal",
        "api",
        "dev",
        "staging",
        "admin",
        "login",
        "app",
        "beta",
        "cdn",
        "static",
        "assets",
        "img",
        "images",
        "docs",
        "support",
        "help",
        "status",
        "monitor",
        "git",
        "gitlab",
        "jenkins",
        "jira",
        "confluence",
        "wiki",
        "intranet",
        "internal",
        "corp",
        "autodiscover",
    ]
