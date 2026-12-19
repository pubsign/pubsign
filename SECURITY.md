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
- `https://docs.pubsign.org`
- `https://mcp.pubsign.org`
- `https://status.pubsign.org`

Out of scope:
- Third-party domain operators that publish misconfigured `_pubsign` records.
- Automated volumetric denial-of-service testing against public edge endpoints.

## Safe Harbor

Trooth, LLC authorizes good-faith security research conducted in accordance with this policy and our RFC 9116 disclosure file (`https://pubsign.org/.well-known/security.txt`). We will not pursue legal action against researchers who avoid accessing other users' data, avoid service disruption, and report findings promptly to `security@pubsign.org`.

## Export Classification Notice (EAR)

Public Sign (`_pubsign`) uses public-key digital signatures (Ed25519 / RFC 9421) solely for HTTP message authentication and data integrity, with zero confidentiality encryption. All reference source code is publicly available under Apache-2.0 and is not subject to the U.S. Export Administration Regulations (EAR) pursuant to 15 CFR 734.3(b)(3) and 15 CFR 742.15(b).

## Offline Root Custody & 24-Hour Revocation SLA

The `pubsign.org` root signing key (`ps-org-2026-1`) is held offline; zero private keys are stored on Cloudflare Workers edge infrastructure. In the event of suspected key compromise, replacement keys are published to `_pubsign.pubsign.org`, the compromised `kid` is added to `revoked_kids[]` within 24 hours, and a transparent postmortem is published within 72 hours. See [docs/INCIDENT-RESPONSE.md](docs/INCIDENT-RESPONSE.md) and [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## Zero-Phone-Home Network Traffic Manifest

All 6 official open-source SDKs run locally with zero telemetry and make zero outbound calls to `pubsign.org` or `trooth.co`. During live domain checks, SDKs query only the configured DNS resolver (overridable via `PUBSIGN_DOH_ENDPOINT`) and the target domain's own `https://<domain>/.well-known/pubsign` endpoint. Offline checks require zero outbound network access.

## Cryptographic Primitives (NIST FIPS Alignment)

Public Sign (`v=pubsign1`) uses NIST-standardized primitives only:
- **Digital Signatures:** Ed25519 (NIST FIPS 186-5 / RFC 8032) with post-quantum migration path to ML-DSA-65 / ML-DSA-87 (NIST FIPS 204) via `kh=` SHA-256 thumbprints.
- **Content Digests:** SHA-256 (NIST FIPS 180-4 / RFC 9530).

