# Ciberespai

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Passive OSINT and attack-surface mapper for authorized reconnaissance.**

Ciberespai collects publicly available information about a target:
subdomains (certificate transparency + DNS brute force), DNS records, WHOIS,
HTTP/HTTPS technology fingerprinting, email data (Gravatar, MX, SPF, DMARC),
username checks, and (optionally) Shodan and HaveIBeenPwned data. It performs
**no exploitation and no active scanning** beyond normal DNS resolution and
HTTP GETs.

The Python package keeps the old name `surface_mapper` for compatibility.

## Scope and authorization

surface-mapper is intended for **targets you own or are explicitly authorized
to assess**. Every run requires either a scope file or an explicit
`--i-own-it` acknowledgement.

- Only run against assets you own or have written authorization to test.
- Respect rate limits and the terms of service of third-party APIs.
- Do not use it to enumerate targets you do not own.

See [SECURITY.md](SECURITY.md).

## Install

```shell
pip install -e .
```

## Usage

```shell
# Map a domain you own
surface-map scan example.com --i-own-it

# With a scope file
surface-map scan example.com --scope-file scope.yaml

# Select modules
surface-map scan example.com --i-own-it --modules dns,whois,http

# Save a report
surface-map scan example.com --i-own-it -o report.json --format json
surface-map scan example.com --i-own-it -o report.md --format markdown

# Email permutations
surface-map scan example.com --i-own-it --modules emails --email-name "Jane Doe"

# Optional APIs (env vars or flags)
export SHODAN_API_KEY=...
export HIBP_API_KEY=...
surface-map scan example.com --i-own-it --modules dns,shodan,hibp

# Self-test
surface-map selftest
```

## Web panel

Start the interactive panel:

```shell
pip install -e ".[web]"
surface-map serve
# open http://127.0.0.1:8765
```

The panel has these sections:

| Section | What it shows |
|---|---|
| Overview | Risk score, target summary, counts and findings |
| Email | Gravatar profile, MX/SPF/DMARC records and email breaches |
| Registered Accounts | Username check on 8 platforms that hide missing profiles |
| Breaches | HIBP breach data (needs `HIBP_API_KEY`) |
| Open sources | Wayback, RDAP, Shodan InternetDB, HackerTarget, urlscan.io |
| Search engines | 30 normal engines, 20 device/code/archive indexes, 6 leak engines, 6 Tor entries and 37 dork presets |
| Network & Map | GeoIP map, HTTP probes, DNS and WHOIS |
| Timeline | Chronological events (breaches, domain dates, scans) |
| Export | JSON, Markdown and CSV downloads |

All panel requests need the authorization checkbox. The panel uses the same
passive modules as the CLI.

### Search engines and the Tor network

Every engine on the panel is a link. The panel sends nothing to it. It builds
the query from the target and opens the engine in a new tab. Links work only if
the target is a valid search term.

The panel counts the engines you open in this browser. Choose **Most used** in
the sort box to move the engines you use to the top. The count stays in this
browser only, like the pins and the history.

The Tor group lists engines that index `.onion` sites. A `.onion` address opens
only in Tor Browser. Use the copy button to take the address, then paste it in
Tor Browser. A page in Tor can take 10 to 60 seconds to load.

Only an address that the engine itself publishes is listed. Each Tor card has an
“official page” link to the page that states the address, and the date the
address was checked:

| Engine | Address from | Checked |
|---|---|---|
| Ahmia | ahmia.fi | 9 December 2026 |
| DuckDuckGo | Tor Project support page and DuckDuckGo help | 9 December 2026 |
| Torch | torch.cx | 9 December 2026 |
| OnionLand Search | onionland.cc | 9 December 2026 |

Haystak, Deep Search, Onion Search and OnionSeek are not listed. No page of these
engines confirms an address; only third-party link lists name them. A wrong
address is worse than no address.

Onion addresses are not stable. An engine can move its address, go offline or
be copied by a fake site. Check the address against a second source, such as the
official site of the engine, before you trust the results.
Tor engines do not filter results. Illegal and harmful pages can appear. Use
them only for lawful work.

### Email search

#### Username checks

Only platforms that hide missing profiles are checked (GitHub, GitLab, Dev.to,
Keybase, Hacker News, Steam, Bitbucket, Docker Hub). Sites that return the same
page for every name are left out, so a match means a profile exists.

#### Data flow

Ciberespai keeps no database. Each lookup goes to a public service:

| Lookup | Service |
|---|---|
| Subdomains | crt.sh |
| Email profile | gravatar.com |
| Breaches | haveibeenpwned.com (API key) |
| IP location | ip-api.com |
| Map tiles | openstreetmap.org |
| DNS / WHOIS | public resolvers and registry servers |
| HTTP probe | the target host |
| Username checks | the public profile page of each listed platform |
| Archive history | web.archive.org (CDX API) |
| More subdomains | api.hackertarget.com |
| Open ports | internetdb.shodan.io |
| Registration | rdap.org |
| Public scans | urlscan.io |

Search history is stored only in your browser (localStorage).

Type an email address as the target. Ciberespai then shows:

- the public Gravatar profile (avatar, display name, linked accounts),
- the mail records of the email domain (MX hosts, SPF, DMARC, provider),
- HaveIBeenPwned breaches for that address, when `HIBP_API_KEY` is set.

### Windows .exe

Build a single-file launcher that starts the panel and opens the browser:

```shell
pip install -e ".[web]" pyinstaller
pyinstaller --noconfirm --onefile --name Ciberespai \
  --add-data "surface_mapper/web/static;surface_mapper/web/static" \
  --collect-submodules uvicorn \
  launcher.py
```

The file is written to `dist/Ciberespai.exe`. Double-click it. Close its
window to stop the panel.

## Scope file example

```yaml
domains:
  - example.com
  - example.org
ips:
  - 203.0.113.10
note: "Authorized assessment for Acme Corp, 2026-12"
```

## Modules

| Module | What it does | Requires API key |
|---|---|---|
| dns | Subdomain enumeration (crt.sh + wordlist brute force), DNS records | no |
| whois | WHOIS lookup (TCP/43) | no |
| http | HTTP/HTTPS probing and tech fingerprinting | no |
| shodan | Host/domain info via Shodan | yes (SHODAN_API_KEY) |
| hibp | Breach data via HaveIBeenPwned | yes (HIBP_API_KEY) |
| emails | Email permutation generation | no |

## Service inventory

Normalize mixed service records (Shodan, InternetDB, HTTP probes, saved
reports) into one deduplicated list:

```python
from surface_mapper.services import normalize_services

services = normalize_services(
    [
        {"host": "example.com", "port": 443, "service": "https"},
        {"host": "example.com", "port": 443, "service": "https-alt"},  # duplicate port
        {"host": "example.com", "port": 80, "service": "http"},
        {"port": 22, "service": "ssh"},  # no host
        {"host": "example.com", "service": "no-port"},  # incomplete
        None,  # incomplete
    ]
)
print(services)
```

```text
[
  {"host": "", "port": 22, "protocol": "tcp", "service": "ssh", "banner": "", "source": ""},
  {"host": "example.com", "port": 80, "protocol": "tcp", "service": "http", "banner": "", "source": ""},
  {"host": "example.com", "port": 443, "protocol": "tcp", "service": "https", "banner": "", "source": ""}
]
```

Rules: records without a usable port are skipped, duplicate `(host, port,
protocol)` entries collapse to the first one, and weird service names are kept
as-is. An empty input returns `[]`.

Group the same inventory by host, including hosts with no open ports:

```python
from surface_mapper.services import group_services_by_host

groups = group_services_by_host(services, hosts=["example.com", "empty.example"])
print(groups)
```

```text
{
  "example.com": [
    {"host": "example.com", "port": 80, "protocol": "tcp", "service": "http", "banner": "", "source": ""},
    {"host": "example.com", "port": 443, "protocol": "tcp", "service": "https", "banner": "", "source": ""}
  ],
  "empty.example": []
}
```

Limits: grouping does not change service records; services without a host are
grouped under `"(unknown)"`; duplicate host names are kept once.

Count services per host to prioritize the busiest hosts:

```python
from surface_mapper.services import count_services_by_host

counts = count_services_by_host(services, hosts=["example.com", "empty.example"])
print(counts)
```

```text
{"empty.example": 0, "example.com": 2}
```

Limits: counts use the same deduplication as `normalize_services`; hosts with no
open ports report `0`; duplicate host names are kept once.

List, per host, the services that did not expose a version, to prioritize
follow-up on the unknown ones:

```python
from surface_mapper.services import services_with_unknown_version

unknown = services_with_unknown_version(services, hosts=["example.com", "empty.example"])
print(unknown)
```

```text
{"empty.example": [], "example.com": []}
```

Limits: only services whose `banner` is empty are listed; hosts with no open
ports are included with an empty list when `hosts` is given; duplicate host
names are kept once.

List, per host, the services whose service name is still unknown, to prioritize
follow-up on unidentified ports:

```python
from surface_mapper.services import services_with_unknown_service

unknown = services_with_unknown_service(services, hosts=["example.com", "empty.example"])
print(unknown)
```

```text
{"empty.example": [], "example.com": []}
```

Limits: only services whose `service` is `"unknown"` (or missing) are listed;
hosts with no open ports are included with an empty list when `hosts` is given;
duplicate host names are kept once.

Look at the inventory from the other side, by port, to see which hosts expose a
given port:

```python
from surface_mapper.services import hosts_by_port, services_by_port

print(hosts_by_port(services))
print(services_by_port(services))
```

```text
{22: ['(unknown)'], 80: ['example.com'], 443: ['example.com']}
{22: [{'host': '', 'port': 22, 'protocol': 'tcp', 'service': 'ssh', 'banner': '', 'source': ''}], 80: [{'host': 'example.com', 'port': 80, 'protocol': 'tcp', 'service': 'http', 'banner': '', 'source': ''}], 443: [{'host': 'example.com', 'port': 443, 'protocol': 'tcp', 'service': 'https', 'banner': '', 'source': ''}]}
```

Limits: `services_by_port` and `hosts_by_port` use the same normalization as
`normalize_services`; ports are integer keys in ascending order; services
without a host appear under `"(unknown)"` in `hosts_by_port`; a host with
several services on the same port is listed once; hosts with no open ports do
not create entries.

## Development

```shell
pip install -e ".[dev]"
ruff check .
pytest -q
```

The tests run offline. Saved answers in `tests/fixtures/` stand in for the
email, sources and username platforms, so CI never calls the live sites.

CI runs `ruff` and `pytest` on Python 3.9 and 3.12 for every push and pull
request. See `.github/workflows/ci.yml`.

## License

MIT. See [LICENSE](LICENSE).
## Example output

```text
surface-mapper 0.9.0 — target: example.com
Email permutations...
  permutations: 10
```

## Diff two scans

Compare two saved JSON reports to see what appeared or disappeared between
runs:

```shell
surface-map diff old.json new.json
```

```text
surface-mapper diff
========================================
Subdomains added: c.example.com
Subdomains removed: b.example.com
HTTP hosts added: c.example.com
HTTP hosts removed: none
Findings added: 1
Findings removed: none
```

Exit codes: `0` no change, `1` new attack surface found, `2` bad input.
JSON output (`-f json`) includes `schema_version` (currently `1.0`).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success. |
| 1 | Missing optional dependency (for example the web extras for `serve`). |
| 2 | Usage error, missing file, or scope/authorization failure. |

## Limits

- Passive reconnaissance only: DNS resolution and HTTP GETs. No exploitation or active scanning.
- Network modules (DNS, WHOIS, HTTP, Shodan, HIBP, open sources) need connectivity and may be
  rate-limited or blocked.
- Shodan and HIBP need API keys.
- Offline test coverage excludes modules that require live network calls.
- `diff` compares saved JSON reports only; it does not re-scan the target.

## Publish a version

1. Update the version in `pyproject.toml` and `surface_mapper/__init__.py`, and note it in
   `CHANGELOG.md` if present.
2. Commit and push to the default branch.
3. Create and push a tag `vX.Y.Z`. The `Release` workflow checks the version, builds the wheel
   and the sdist, and attaches them to the GitHub release.
