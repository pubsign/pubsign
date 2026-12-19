# Changelog

All notable changes to the Public Sign (`_pubsign`) specification, Golden Conformance Vectors, and reference SDKs are documented in this file.

## [1.1.0] - 2026-12-18

### Added
- `pubsign dev` local signing sandbox, `pubsign init --provider|--kh|--ai`, `pubsign rotate --dry-run`, and `pubsign doctor --verbose` CLI commands.
- `kh=` 43-character SHA-256 post-quantum key thumbprint support (`alg=ml-dsa-65` / `alg=ml-dsa-87`) and strict duplicate DNS TXT tag rejection.
- Remote MCP server `v1.1.0` (`https://mcp.pubsign.org/mcp`) with `check_envelope` (`pubsign.envelope.v1` + RFC 9162 `witness_proof`), `pubsign://compliance/framework-map.json`, and live Claude Directory plugin (`pubsign/pubsign-plugin`).
- Governance, charter, threat model, incident response, design decisions, compatibility policy, `AGENTS.md`, and Apache-2.0 `NOTICE` attribution across all official repositories.
- Automated CI voice and terminology linter (`scripts/voice-lint.mjs`).

### Fixed
- `createPubsignSigner` (`middleware.mjs`) defaults to `failOpen: true`, enforces `Cache-Control: no-transform` + `Vary`, validates `keyId`, and defaults `trustForwardedHost: false`.
- `types/index.d.ts` exports all 12 runtime symbols cleanly with zero missing declarations.

## [0.2.1] - 2026-12-17

### Added
- `pubsign doctor <domain>` 8-point live diagnostic CLI command with CDN caching warnings and actionable fix hints.
- `pubsign --version` / `-v` CLI flag and `pubsign.__version__` in Python (`0.2.1`).
- Hardened `pubsign init <domain>` with `--dry-run`, `--force`, and Unicode IDN Punycode normalization.
- `examples/github-action-monitor.yml` for continuous 6-hour domain health checks.
- Bundled Apache-2.0 `LICENSE` inside both `packages/pubsign-js` and `packages/pubsign-py` distributions.
- Python `NEG-08` (IDNA2008 Punycode homograph) conformance test for full 10/10 parity with JavaScript.

### Fixed
- `withPubSign(fetch)` now surfaces RFC 9457 `detail` and failing check descriptions instead of `"HTTP 200"`, blocks `http://` downgrades and cross-origin redirects, and accepts `URL` objects.
- `createPubsignSigner` supports reverse-proxy `options.authority` / `X-Forwarded-Host` and defaults to `Cache-Control: no-store, no-transform`.
- Added `export const dynamic = "force-dynamic"` to Next.js Route Handler examples and upgraded `examples/github-action-oidc-kms.yml` to Node 24 SHA-pinned Actions.
- Tailored npm and PyPI package READMEs with absolute HTTPS links, 10/10 conformance counts, and Python 3.10+ metadata parity.

## [0.2.0] - 2026-12-17

### Added
- `NEG-08` IDNA2008 Punycode homograph vector (10 Golden Conformance Vectors total).
- `pubsign/fetch` (`withPubSign`) AI agent fetch wrapper and `pubsign` CLI (`init`, `check`).
- Remote stateless MCP server documentation (`https://mcp.pubsign.org/mcp`) and developer portal (`https://docs.pubsign.org`).

## [0.1.0] - 2026-12-16

### Added
- Normative companion specification (`SPEC.md`) aligned with IETF Independent Stream `draft-heggie-pubsign-00` and IANA ticket `#1499625`.
- Nine deterministic Golden Conformance Vectors (`conformance/vectors.json`: `POS-01..02`, `NEG-01..07`) with `conformance/SHA256SUMS`.
- Zero-dependency JavaScript/TypeScript reference package (`pubsign` on npm) including `checkLiveDomain`, `checkPubsignResponse`, Next.js Route Handler middleware, and Cloudflare Worker middleware.
- Lightweight Python reference package (`pubsign` on PyPI) implementing the full `draft-heggie-pubsign-00` profile.
- Protocol governance, security, and brand protection documentation (`GOVERNANCE.md`, `SECURITY.md`, `TRADEMARK.md`, `IMPLEMENTATIONS.md`, `CODE_OF_CONDUCT.md`, `CITATION.cff`).
- SHA-pinned least-privilege GitHub Actions conformance CI (`.github/workflows/conformance.yml`).
