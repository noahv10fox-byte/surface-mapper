"""Command-line interface for surface-mapper."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

import click
from rich.console import Console
from rich.table import Table

from . import __version__
from .core.models import Finding
from .core.scope import check_scope, load_scope
from .core.target import parse_target
from .modules import dns_enum, hibp, http_probe, shodan, whois
from .modules import emails as emails_mod
from .modules.dns_resolver import query as dns_query
from .reporting import json_report, markdown_report
from .utils.rate_limit import RateLimiter

console = Console()


def _env(name: str) -> str | None:
    return os.environ.get(name)


@click.group()
@click.version_option(__version__)
def main() -> None:
    """surface-mapper: passive OSINT and attack-surface mapping (authorized use only)."""


@main.command()
@click.argument("target")
@click.option(
    "--modules",
    "-m",
    default="dns,whois,http",
    help="Comma-separated modules: dns,whois,http,shodan,hibp,emails",
)
@click.option(
    "--scope-file",
    type=click.Path(exists=True),
    default=None,
    help="YAML file listing authorized domains/ips.",
)
@click.option(
    "--i-own-it",
    is_flag=True,
    default=False,
    help="Acknowledge you own/are authorized to map the target (skips scope file).",
)
@click.option("--output", "-o", default=None, help="Write report to file.")
@click.option("--format", "fmt", type=click.Choice(["json", "markdown", "text"]), default="text")
@click.option("--rate", default=2.0, show_default=True, help="Requests per second.")
@click.option("--max-subdomains", default=200, show_default=True)
@click.option(
    "--wordlist", type=click.Path(exists=True), default=None, help="Wordlist for subdomain brute force."
)
@click.option("--shodan-key", default=None, envvar="SHODAN_API_KEY")
@click.option("--hibp-key", default=None, envvar="HIBP_API_KEY")
@click.option("--email-name", default=None, help="Generate email permutations: 'First Last'")
@click.option("--server", default="8.8.8.8", show_default=True, help="DNS server.")
@click.option("--no-crtsh", is_flag=True, default=False)
@click.option("--no-brute", is_flag=True, default=False)
def scan(
    target,
    modules,
    scope_file,
    i_own_it,
    output,
    fmt,
    rate,
    max_subdomains,
    wordlist,
    shodan_key,
    hibp_key,
    email_name,
    server,
    no_crtsh,
    no_brute,
) -> None:
    """Map the attack surface of a target (passive OSINT)."""
    t = parse_target(target)
    scope = load_scope(scope_file) if scope_file else None
    try:
        check_scope(t, scope, i_own_it)
    except PermissionError as e:
        console.print(f"[red]{e}[/red]")
        raise SystemExit(2) from e

    mod_list = [m.strip() for m in modules.split(",") if m.strip()]
    limiter = RateLimiter(rate)
    started = datetime.now(timezone.utc).isoformat()
    data: dict = {}
    findings: list[Finding] = []
    errors: list[str] = []

    console.print(f"[bold]surface-mapper[/bold] {__version__} — target: {t.value}")

    # DNS
    if "dns" in mod_list and t.is_domain():
        console.print("[cyan]Enumerating subdomains...[/cyan]")
        wl = None
        if wordlist:
            with open(wordlist, "r", encoding="utf-8") as f:
                wl = [line.strip() for line in f if line.strip()]
        else:
            wl = _default_wordlist()
        try:
            dns_res = dns_enum.enumerate_subdomains(
                t.value,
                wordlist=wl,
                use_crtsh=not no_crtsh,
                use_brute=not no_brute,
                rate=rate,
                server=server,
            )
            # cap
            if len(dns_res["subdomains"]) > max_subdomains:
                dns_res["subdomains"] = dns_res["subdomains"][:max_subdomains]
            data["dns"] = dns_res
            console.print(f"  subdomains: {len(dns_res['subdomains'])}")
            # DNS records for apex
            try:
                limiter.wait()
                apex_records = {}
                for rt in ("A", "AAAA", "MX", "TXT", "NS", "SOA"):
                    try:
                        apex_records[rt] = dns_query(t.value, rt, server=server)
                    except Exception as e:
                        apex_records[rt] = [{"error": str(e)}]
                data["dns_records"] = {"domain": t.value, "records": apex_records}
            except Exception as e:
                errors.append(f"dns records: {e}")
        except Exception as e:
            errors.append(f"dns: {e}")
            console.print(f"[red]dns error: {e}[/red]")

    # WHOIS
    if "whois" in mod_list and t.is_domain():
        console.print("[cyan]WHOIS lookup...[/cyan]")
        try:
            limiter.wait()
            w = whois.lookup(t.value)
            data["whois"] = w
            console.print(f"  registrar: {w['parsed'].get('registrar', '-')}")
        except Exception as e:
            errors.append(f"whois: {e}")

    # HTTP
    if "http" in mod_list:
        console.print("[cyan]HTTP probing...[/cyan]")
        hosts: list[str] = [t.value]
        if t.is_domain() and "dns" in data:
            hosts += data["dns"].get("subdomains", [])[:50]  # type: ignore[union-attr]
        # dedupe preserving order
        seen: set[str] = set()
        uniq: list[str] = []
        for h in hosts:
            if h not in seen:
                seen.add(h)
                uniq.append(h)
        try:
            http_res: list[dict[str, Any]] = http_probe.probe_hosts(uniq, rate=rate)
            data["http"] = http_res
            console.print(f"  probed: {len(http_res)}")
            for probe in http_res:
                if probe.get("technologies"):
                    findings.append(
                        Finding(
                            module="http",
                            kind="technology",
                            value=probe["host"],
                            details={"techs": probe["technologies"]},
                            severity="info",
                        )
                    )
        except Exception as e:
            errors.append(f"http: {e}")

    # Shodan
    if "shodan" in mod_list:
        if not shodan_key:
            console.print("[yellow]shodan: no API key (set SHODAN_API_KEY); skipping.[/yellow]")
        else:
            console.print("[cyan]Shodan lookup...[/cyan]")
            try:
                items = []
                if t.kind == "ip":
                    items.append(shodan.host_info(t.value, shodan_key))
                else:
                    # resolve apex
                    try:
                        ips = [r["value"] for r in dns_query(t.value, "A", server=server)]
                    except Exception:
                        ips = []
                    for ip in ips[:5]:
                        limiter.wait()
                        items.append(shodan.host_info(ip, shodan_key))
                    # domain search
                    try:
                        limiter.wait()
                        items.append(shodan.domain_info(t.value, shodan_key))
                    except Exception as e:
                        errors.append(f"shodan domain: {e}")
                data["shodan"] = items
                console.print(f"  items: {len(items)}")
            except Exception as e:
                errors.append(f"shodan: {e}")

    # HIBP
    if "hibp" in mod_list:
        if not hibp_key:
            console.print("[yellow]hibp: no API key (set HIBP_API_KEY); skipping.[/yellow]")
        else:
            console.print("[cyan]HaveIBeenPwned lookup...[/cyan]")
            try:
                items = []
                if t.is_domain():
                    limiter.wait()
                    items = hibp.breaches_for_domain(t.value, hibp_key)
                data["hibp"] = items
                console.print(f"  breaches: {len(items)}")
                for b in items:
                    if isinstance(b, dict) and "error" not in b:
                        findings.append(
                            Finding(
                                module="hibp",
                                kind="breach",
                                value=b.get("name", ""),
                                details=b,
                                severity="medium",
                            )
                        )
            except Exception as e:
                errors.append(f"hibp: {e}")

    # Emails
    if "emails" in mod_list:
        console.print("[cyan]Email permutations...[/cyan]")
        email_list = []
        if email_name and " " in email_name:
            first, last = email_name.split(" ", 1)
            email_list = emails_mod.permutations(first, last, t.value if t.is_domain() else target)
        else:
            if t.is_domain():
                email_list = emails_mod.guess_formats(t.value)
        data["emails"] = email_list
        console.print(f"  permutations: {len(email_list)}")

    # Risk findings (simple)
    if t.is_domain() and "dns" in data:
        nsub = len(data["dns"].get("subdomains", []))
        if nsub > 20:
            findings.append(
                Finding(module="dns", kind="large_attack_surface", value=f"{nsub} subdomains", severity="low")
            )

    finished = datetime.now(timezone.utc).isoformat()
    result = {
        "target": t.value,
        "started_at": started,
        "finished_at": finished,
        "modules": mod_list,
        "data": data,
        "findings": [f.__dict__ for f in findings],
        "errors": errors,
    }

    # Output
    if fmt == "json":
        text = None
        import json as _j

        text = _j.dumps(result, indent=2, ensure_ascii=False, default=str)
        if output:
            json_report.write_json(output, result)
            console.print(f"[green]Wrote {output}[/green]")
        else:
            console.print(text)
    elif fmt == "markdown":
        md = markdown_report.render(result)
        if output:
            with open(output, "w", encoding="utf-8") as f:
                f.write(md)
            console.print(f"[green]Wrote {output}[/green]")
        else:
            console.print(md)
    else:
        # text summary
        _print_text_summary(result)
        if output:
            json_report.write_json(output, result)
            console.print(f"[green]Wrote {output}[/green]")


def _print_text_summary(result: dict) -> None:
    data = result.get("data", {})
    dns = data.get("dns")
    if dns:
        console.print(f"Subdomains: {len(dns.get('subdomains', []))}")
    http = data.get("http")
    if http:
        table = Table(title="HTTP probes")
        table.add_column("Host")
        table.add_column("Status")
        table.add_column("Tech")
        for h in http[:20]:
            table.add_row(
                h.get("host", ""), str(h.get("status", "-")), ", ".join(h.get("technologies", [])) or "-"
            )
        console.print(table)
    if result.get("errors"):
        console.print("[red]Errors:[/red]")
        for e in result["errors"]:
            console.print(f"  - {e}")


@main.command()
@click.option("--host", default="127.0.0.1", show_default=True, help="Bind address.")
@click.option("--port", default=8765, show_default=True, help="Port for the web panel.")
def serve(host: str, port: int) -> None:
    """Start the interactive web panel."""
    try:
        import uvicorn
    except ImportError as e:
        console.print("[red]Web extras missing. Install with: pip install 'surface-mapper[web]'[/red]")
        raise SystemExit(1) from e
    console.print(f"[bold]surface-mapper[/bold] panel: http://{host}:{port}")
    uvicorn.run("surface_mapper.web.app:app", host=host, port=port)


@main.command()
@click.argument("old_report", type=click.Path(exists=True))
@click.argument("new_report", type=click.Path(exists=True))
@click.option("-f", "--format", "fmt", type=click.Choice(["text", "json"]), default="text")
@click.option("-o", "--output", default=None)
def diff(old_report, new_report, fmt, output):
    """Compare two saved JSON reports and show what appeared or disappeared."""
    import json as _json

    def load(path):
        with open(path, "r", encoding="utf-8") as f:
            data = _json.load(f)
        if not isinstance(data, dict):
            raise ValueError("report must be a JSON object")
        return data

    try:
        old = load(old_report)
        new = load(new_report)
    except (OSError, UnicodeError, ValueError, _json.JSONDecodeError) as e:
        console.print(f"[red]Cannot read report: {e}[/red]")
        raise SystemExit(2) from e

    def subdomains(rep):
        return set((rep.get("data") or {}).get("dns", {}).get("subdomains") or [])

    def hosts(rep):
        return {
            h.get("host")
            for h in ((rep.get("data") or {}).get("http") or [])
            if isinstance(h, dict) and h.get("host")
        }

    def findings(rep):
        out = set()
        for f in rep.get("findings") or []:
            if isinstance(f, dict):
                out.add((f.get("module"), f.get("kind"), f.get("value")))
        return out

    old_subs = subdomains(old)
    new_subs = subdomains(new)
    old_hosts = hosts(old)
    new_hosts = hosts(new)
    old_find = findings(old)
    new_find = findings(new)

    added_subs = sorted(new_subs - old_subs)
    removed_subs = sorted(old_subs - new_subs)
    added_hosts = sorted(new_hosts - old_hosts)
    removed_hosts = sorted(old_hosts - new_hosts)
    added_find = sorted(new_find - old_find)
    removed_find = sorted(old_find - new_find)

    result = {
        "schema_version": "1.0",
        "old_report": old_report,
        "new_report": new_report,
        "subdomains": {"added": added_subs, "removed": removed_subs},
        "http_hosts": {"added": added_hosts, "removed": removed_hosts},
        "findings": {"added": [list(x) for x in added_find], "removed": [list(x) for x in removed_find]},
    }

    if fmt == "json":
        text = _json.dumps(result, indent=2, ensure_ascii=False)
    else:
        lines = ["surface-mapper diff", "=" * 40]
        lines.append("Subdomains added: " + (", ".join(added_subs) if added_subs else "none"))
        lines.append("Subdomains removed: " + (", ".join(removed_subs) if removed_subs else "none"))
        lines.append("HTTP hosts added: " + (", ".join(added_hosts) if added_hosts else "none"))
        lines.append("HTTP hosts removed: " + (", ".join(removed_hosts) if removed_hosts else "none"))
        lines.append("Findings added: " + (str(len(added_find)) if added_find else "none"))
        lines.append("Findings removed: " + (str(len(removed_find)) if removed_find else "none"))
        text = chr(10).join(lines) + chr(10)
    if output:
        with open(output, "w", encoding="utf-8") as f:
            f.write(text)
        console.print(f"[green]Wrote {output}[/green]")
    else:
        print(text, end="")

    drift = bool(added_subs or added_hosts or added_find)
    raise SystemExit(1 if drift else 0)


@main.command()
def selftest() -> None:
    """Run a quick offline self-test."""
    from .core.target import parse_target
    from .modules.dns_resolver import _decode_name, _encode_name
    from .modules.emails import permutations

    # target parsing
    t = parse_target("example.com")
    assert t.kind == "domain"  # nosec
    ip = parse_target("1.2.3.4")
    assert ip.kind == "ip"  # nosec
    try:
        parse_target("not a domain!")
        raise SystemExit("selftest failed: invalid domain accepted")
    except ValueError:
        pass

    # emails
    perms = permutations("John", "Doe", "example.com")
    assert any("john.doe@example.com" in p for p in perms)  # nosec

    # dns encode/decode roundtrip
    enc = _encode_name("example.com")
    name, _ = _decode_name(enc, 0)
    assert name == "example.com", name  # nosec

    console.print("[green]selftest passed[/green]")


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
        "lyncdiscover",
        "sip",
        "meet",
        "owa",
        "exchange",
        "adfs",
        "sso",
    ]
