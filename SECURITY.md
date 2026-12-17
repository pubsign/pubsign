# Security Policy

## Reporting a Vulnerability

Report security issues in the `_pubsign` specification, conformance vectors, or reference packages privately to `security@pubsign.org`.

Do not open public GitHub issues for suspected cryptographic flaws, parser bypasses, or DNSSEC downgrade issues.

## Response Targets

- Acknowledgement within 48 hours.
- Initial assessment and remediation plan within 7 days.
- Coordinated disclosure with credit upon fix release.

## Scope

In scope:
- `SPEC.md` and `conformance/vectors.json`
- `packages/pubsign-js`
- `packages/pubsign-py`
- `https://pubsign.org` and `/.well-known/pubsign`

Out of scope:
- Third-party domain operators that publish misconfigured `_pubsign` records.
