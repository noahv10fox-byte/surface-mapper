# Security Policy

## Supported versions

Only the latest release is supported.

## Reporting a vulnerability

Please report security issues privately via GitHub Security Advisories
or email the maintainer. Do not open public issues for vulnerabilities.

## Scope and authorization

surface-mapper performs **passive reconnaissance only**: DNS resolution,
certificate-transparency lookups, WHOIS, and HTTP GETs. It does not exploit
vulnerabilities, scan ports actively, or attempt authentication.

You must only run it against targets you own or are explicitly authorized
to assess. The CLI enforces a scope file or an explicit `--i-own-it`
acknowledgement, but this is a guardrail, not a substitute for written
authorization. Misuse is the user's responsibility.

## Third-party APIs

Shodan and HaveIBeenPwned modules require user-supplied API keys and are
subject to those services' terms of use. surface-mapper does not store or
transmit keys beyond the API requests.