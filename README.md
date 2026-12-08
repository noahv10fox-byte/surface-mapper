# surface-mapper

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Passive OSINT and attack-surface mapper for authorized reconnaissance.**

surface-mapper collects publicly available information about a target domain or IP:
subdomains (certificate transparency + DNS brute force), DNS records, WHOIS,
HTTP/HTTPS technology fingerprinting, and (optionally) Shodan and
HaveIBeenPwned data. It performs **no exploitation and no active scanning**
beyond normal DNS resolution and HTTP GETs.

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

## Development

```shell
pip install -e ".[dev]"
ruff check .
pytest -q
```

## License

MIT. See [LICENSE](LICENSE).