# Changelog

All notable changes to the Public Sign (`_pubsign`) specification, Golden Conformance Vectors, and reference SDKs are documented in this file.

## [0.1.0] - 2026-12-16

### Added
- Normative companion specification (`SPEC.md`) aligned with IETF Independent Stream `draft-heggie-pubsign-00` and IANA ticket `#1499625`.
- Nine deterministic Golden Conformance Vectors (`conformance/vectors.json`: `POS-01..02`, `NEG-01..07`) with `conformance/SHA256SUMS`.
- Zero-dependency JavaScript/TypeScript reference package (`pubsign` on npm) including `checkLiveDomain`, `checkPubsignResponse`, Next.js Route Handler middleware, and Cloudflare Worker middleware.
- Lightweight Python reference package (`pubsign` on PyPI) implementing the full `draft-heggie-pubsign-00` profile.
- Protocol governance, security, and brand protection documentation (`GOVERNANCE.md`, `SECURITY.md`, `TRADEMARK.md`, `IMPLEMENTATIONS.md`, `CODE_OF_CONDUCT.md`, `CITATION.cff`).
- SHA-pinned least-privilege GitHub Actions conformance CI (`.github/workflows/conformance.yml`).
