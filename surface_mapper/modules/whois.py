"""Minimal WHOIS client over TCP (stdlib only)."""

from __future__ import annotations

import socket


def _query(server: str, query: str, timeout: float = 10.0) -> str:
    try:
        with socket.create_connection((server, 43), timeout=timeout) as s:
            s.sendall((query + "\r\n").encode("ascii", "replace"))
            chunks: list[bytes] = []
            while True:
                data = s.recv(4096)
                if not data:
                    break
                chunks.append(data)
            return b"".join(chunks).decode("utf-8", "replace")
    except Exception as e:
        return f"ERROR: {e}"


def _find_referral(text: str) -> str | None:
    for line in text.splitlines():
        low = line.lower()
        if "refer:" in low or "whois server:" in low or "registrar whois server:" in low:
            parts = line.split(":", 1)
            if len(parts) == 2:
                val = parts[1].strip()
                if val and " " not in val:
                    return val
    return None


def lookup(domain: str, timeout: float = 10.0) -> dict:
    # Step 1: IANA
    iana = _query("whois.iana.org", domain, timeout=timeout)
    server = _find_referral(iana) or "whois.iana.org"
    if server == "whois.iana.org":
        # fallback: try common gTLD server
        server = "whois.verisign-grs.com"
    detail = _query(server, domain, timeout=timeout) if server != "whois.iana.org" else iana
    # If referral present in detail too, follow one more hop
    ref2 = _find_referral(detail)
    if ref2 and ref2 != server:
        detail2 = _query(ref2, domain, timeout=timeout)
        if "ERROR" not in detail2[:20]:
            detail = detail2
            server = ref2
    # Parse a few key fields
    parsed: dict[str, str] = {}
    for line in detail.splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            k = k.strip().lower()
            v = v.strip()
            if (
                k
                in {
                    "registrar",
                    "creation date",
                    "updated date",
                    "expiry date",
                    "expiration date",
                    "registrant organization",
                    "registrant country",
                    "name server",
                    "domain status",
                    "organisation",
                    "organization",
                    "created",
                    "changed",
                    "source",
                    "domain",
                    "nserver",
                    "status",
                }
                and v
            ):
                if k in parsed:
                    parsed[k] = parsed[k] + "; " + v
                else:
                    parsed[k] = v
    return {"domain": domain, "server": server, "raw": detail, "parsed": parsed}
