"""Markdown report writer."""

from __future__ import annotations


def render(result: dict) -> str:
    lines: list[str] = []
    lines.append(f"# Attack Surface Report: {result.get('target')}")
    lines.append("")
    lines.append(f"- Modules: {', '.join(result.get('modules', []))}")
    lines.append(f"- Started: {result.get('started_at')}")
    lines.append(f"- Finished: {result.get('finished_at')}")
    lines.append("")

    data = result.get("data", {})

    # DNS
    dns = data.get("dns")
    if dns:
        lines.append("## Subdomains")
        lines.append("")
        subs = dns.get("subdomains", [])
        lines.append(f"Found **{len(subs)}** subdomains.")
        lines.append("")
        if subs:
            lines.append("| Subdomain | A records |")
            lines.append("|---|---|")
            for s in subs:
                ips = ", ".join(dns.get("records", {}).get(s, [])) or "-"
                lines.append(f"| {s} | {ips} |")
            lines.append("")

    # WHOIS
    whois = data.get("whois")
    if whois:
        lines.append("## WHOIS")
        lines.append("")
        for k, v in (whois.get("parsed") or {}).items():
            lines.append(f"- **{k}**: {v}")
        lines.append("")

    # HTTP
    http = data.get("http")
    if http:
        lines.append("## HTTP Probes")
        lines.append("")
        lines.append("| Host | Status | Title | Technologies |")
        lines.append("|---|---|---|---|")
        for h in http:
            status = h.get("status", "-")
            title = (h.get("title") or "-").replace("|", "\\|")
            techs = ", ".join(h.get("technologies", [])) or "-"
            lines.append(f"| {h.get('host')} | {status} | {title} | {techs} |")
        lines.append("")

    # Shodan
    shodan = data.get("shodan")
    if shodan:
        lines.append("## Shodan")
        lines.append("")
        for item in shodan:
            if "error" in item:
                lines.append(f"- {item.get('ip', item.get('domain'))}: {item['error']}")
                continue
            lines.append(
                f"- **{item.get('ip', item.get('domain'))}**: ports={item.get('ports')}, org={item.get('org')}, vulns={item.get('vulns')}"
            )
        lines.append("")

    # HIBP
    hibp = data.get("hibp")
    if hibp:
        lines.append("## Breaches (HIBP)")
        lines.append("")
        for item in hibp:
            if isinstance(item, dict) and "error" in item:
                lines.append(f"- error: {item['error']}")
                continue
            lines.append(
                f"- **{item.get('name')}** ({item.get('breach_date')}) — {item.get('pwn_count')} accounts — {', '.join(item.get('data_classes', []))}"
            )
        lines.append("")

    # Emails
    emails = data.get("emails")
    if emails:
        lines.append("## Email Permutations")
        lines.append("")
        for e in emails:
            lines.append(f"- {e}")
        lines.append("")

    # Errors
    if result.get("errors"):
        lines.append("## Errors")
        lines.append("")
        for e in result["errors"]:
            lines.append(f"- {e}")
        lines.append("")

    # Findings
    findings = result.get("findings", [])
    if findings:
        lines.append("## Findings")
        lines.append("")
        for f in findings:
            lines.append(
                f"- [{f.get('severity', 'info').upper()}] {f.get('module')}: {f.get('kind')} — {f.get('value')}"
            )
        lines.append("")

    return "\n".join(lines)
