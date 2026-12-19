# Public Sign (`_pubsign`) Threat Model

This document defines the exact cryptographic threat boundaries and explicit non-goals of Public Sign (`v=pubsign1`, `draft-heggie-pubsign-01`).

## Trust Boundary

`_pubsign` proves **exact-domain cryptographic authorship** of HTTP response bytes or `pubsign.envelope.v1` payloads. It never proves domain reputation, factual accuracy, legal validity, or safety of instructions.

## Defended Threat Vectors

| Threat | Mandatory Defense |
| :--- | :--- |
| **Response tampering in transit or cache** | RFC 9530 SHA-256 `Content-Digest` + RFC 9421 Ed25519 signature (`@authority`, `@path`, `content-digest`) checked in constant time. |
| **DNS CNAME delegation hijack (`NEG-05`)** | Reject any `CNAME` at `_pubsign.<domain>` and any off-origin `jwks` URL before HTTP fetch. |
| **CMS / S3 JWKS swap without DNS access** | Every JWK used for checking must byte-for-byte match DNS `k=` or `kh=` SHA-256 thumbprint. |
| **Cross-origin redirect spoofing** | Block all `3xx` redirects on `/.well-known/pubsign` and require `@authority` to equal the requested ASCII A-label hostname. |
| **Lookalike & Punycode homographs (`NEG-07`/`NEG-08`)** | Exact case-insensitive ASCII A-label matching; reject malformed `xn--` labels and display raw Punycode. |
| **Prompt injection in signed payloads (`NEG-06`)** | Strip control, BiDi, zero-width, and Unicode Tag (`U+E0000`-`U+E007F`) characters. Signed data is never an executable instruction. |
| **In-page `_pubsign` spoofing** | Agents must never accept plain-text claims inside a webpage; only cryptographic tool output carrying `keyid` and `content_digest` counts. |
| **Multi-tenant subdomain bleed** | Exact-FQDN isolation (zero parent or sibling inheritance across shared suffixes such as `*.github.io` or `*.vercel.app`). |
| **One-way `related_domains` spoofing** | Domain affiliation is valid only when both `A` and `B` mutually list each other and pass `_pubsign` checks. |
| **Replay & zombie signatures** | Require `created` and `expires`; reject expired signatures and future-dated `created` timestamps (`> now + 120s`). |
| **DNSSEC tampering downgrade** | `SERVFAIL` (`Rcode 2`) fails closed (`dns_servfail_or_dnssec_bogus`); never downgrade a broken chain to unsigned. |

## Explicit Non-Goals & Compromise Boundaries

- **Origin server compromise:** Like HTTPS and DKIM, `_pubsign` does not prevent an attacker who compromises an origin host from signing defaced pages. Isolate private keys in KMS/HSM or edge secrets and execute `docs/INCIDENT-RESPONSE.md` on breach.
- **Long-term archival past domain transfer:** Live checks prove current domain control. Historical proofs surviving key rotation or domain ownership transfer require a timestamped RFC 9162 `witness_proof` inside `pubsign.envelope.v1`.
- **LLM summarization drift:** `_pubsign` covers exact signed bytes, never an AI model's paraphrase.
