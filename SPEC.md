# Public Sign (`_pubsign`) Version 1 Specification

Companion Markdown specification to Internet-Draft `draft-heggie-pubsign-01` ([IETF Datatracker](https://datatracker.ietf.org/doc/draft-heggie-pubsign/)) and IANA registration ticket `#1499625`.

- **Specification License:** CC0-1.0 Universal ([LICENSE-SPEC](LICENSE-SPEC))
- **Status:** Informational Internet-Draft (`draft-heggie-pubsign-01`)
- **Supersedes:** `draft-heggie-minds-00` (withdrawn following Well-Known URI expert review)

## 1. Overview and Trust Boundary

Public Sign (`_pubsign`) version 1 is a minimal, vendor-neutral discovery profile that binds a DNS TXT record at `_pubsign.<domain>` to an HTTPS Well-Known JSON Web Key Set (JWKS) document at `https://<domain>/.well-known/pubsign`. Automated clients, search indexers, AI agents, and browsers use this binding to authenticate HTTP Message Signatures (RFC 9421) and Digest Fields (RFC 9530) emitted by a domain controller for official public records.

**Trust Boundary:** A valid Public Sign signature proves only that the holder of the domain's private key authored the HTTP response, analogous to how TLS/HTTPS authenticates transport origin. It does not assert reputation, truthfulness, third-party endorsement, or regulatory approval.

## 2. Terminology

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 (RFC 2119 and RFC 8174) when, and only when, they appear in all capitals.

## 3. DNS Discovery Record (`_pubsign.<domain>`)

A participating domain controller publishes a single TXT resource record at `_pubsign.<domain>` (for example, `_pubsign.example.com`), following RFC 8552 attribute leaf naming.

- The TXT record value `MUST` stay strictly under 255 bytes so it fits in a single DNS character-string without multi-string reassembly ambiguity.
- A domain `MAY` publish up to two active TXT records beginning with `v=pubsign1` at `_pubsign.<domain>` during a 24-hour key rollover window. If a consumer observes more than two `v=pubsign1` TXT records at the same owner name, the consumer `MUST` treat DNS discovery as ambiguous and fail closed.
- **CNAME Refusal:** Consumers `MUST` reject CNAME delegation on `_pubsign.<domain>` (or any cross-domain CNAME hop that shifts authority away from `<domain>`). Ambiguous CNAME chains `MUST` fail closed with `cname_forbidden`.
- **DNSSEC:** DNSSEC is `RECOMMENDED` (`SHOULD`) to achieve `PASS_DNSSEC` assurance. Consumers `SHOULD` check DNSSEC (`AD` flag via validating resolver or DoH) when available (reporting `PASS_ADVISORY` when DNSSEC is absent) and `MUST` confirm that the Ed25519 public key `x` in `/.well-known/pubsign` matches the `k=` value in `_pubsign.<domain>` before accepting a signature.

### 3.1 Strict `v=pubsign1` ABNF Grammar

The TXT record value uses semicolon-delimited tag-value pairs defined in ABNF (RFC 5234), referencing the `URI` production of RFC 3986:

```abnf
pubsign-txt = "v=pubsign1" *( ";" *WSP tag-value )
tag-value   = alg-tag / key-tag / jwks-tag / ext-tag
alg-tag     = "alg=" ( "ed25519" / "ml-dsa-65" )
key-tag     = "k=" 1*( ALPHA / DIGIT / "-" / "_" )
jwks-tag    = "jwks=" URI
ext-tag     = 1*( ALPHA / DIGIT / "_" ) "=" 1*( %x21-3A / %x3C-7E )
```

### 3.2 Key Encoding and Algorithm Agility

- Compact Ed25519 public keys (RFC 8032, 32 raw bytes) are carried inline in unpadded base64url encoding (`[A-Za-z0-9_-]{43}`) under `k=`. Hex-encoded keys, padded base64, or unsupported version tags (such as `v=pubsign2`) `MUST` be rejected with `invalid_dns_record`.
- Larger post-quantum public keys (such as `ml-dsa-65`) are carried in the HTTPS JWKS document referenced by `jwks=`.
- If `jwks=` is present, it `MUST` use the `https` scheme and share the exact same origin (`https://<domain>`) as the queried domain. Off-origin `jwks=` URLs `MUST` be rejected with `origin_mismatch`.

## 4. Well-Known URI (`/.well-known/pubsign`)

Per RFC 8615, the domain controller serves a UTF-8 JSON document (RFC 8259) at `https://<domain>/.well-known/pubsign` with media type `application/json; charset=utf-8`.

### 4.1 HTTP Semantics and Transport Constraints

- Servers `MUST` support HTTP `GET` and `HEAD` (RFC 9110) and `MUST` reject plain HTTP requests.
- Successful responses `MUST` return HTTP `200` with explicit `Cache-Control` headers (`public, max-age=60, s-maxage=300, no-transform`) and `MUST NOT` use `stale-while-revalidate` in a way that serves expired RFC 9421 signatures.
- Unsupported methods `MUST` return HTTP `405`.
- Servers `MUST NOT` emit `Set-Cookie` headers on `/.well-known/pubsign`.
- **Zero Cross-Origin Redirects and SSRF Protection:** Consumers fetching `jwks=` or any declared endpoint `MUST` enforce HTTPS-only transport, `MUST` block private, loopback, and link-local IP addresses on every hop, and `MUST` reject cross-origin HTTP 3xx redirects with `origin_mismatch`.

### 4.2 JWKS Document Structure

The JSON document contains a standard RFC 7517 `keys` array alongside optional same-origin `endpoints` metadata:

```json
{
  "pubsign_version": "1.0",
  "domain": "example.com",
  "keys": [
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "x": "<base64url-public-key>",
      "use": "sig",
      "alg": "Ed25519",
      "kid": "example-2026",
      "status": "active"
    }
  ],
  "revoked_kids": [],
  "official_contacts": [
    "security@example.com"
  ]
}
```

Every URL declared under `endpoints` `MUST` use the `https` scheme and `MUST` share the exact same origin as `https://<domain>/.well-known/pubsign`.

## 5. HTTP Message Signatures (RFC 9421) and Digest Binding (RFC 9530)

Responses from `/.well-known/pubsign` and any same-origin endpoint listed in `endpoints` `MUST` carry:

1. An RFC 9530 `Content-Digest` header using `sha-256=:<base64-sha256-of-body>:`.
2. An RFC 9421 `Signature-Input` and `Signature` header pair signed by a key present in both `_pubsign.<domain>` and `/.well-known/pubsign`.

### 5.1 Covered Components and Replay Window

- `Signature-Input` `MUST` cover at minimum `"content-digest"`, `"@authority"`, and `"@path"`.
- Signatures `SHOULD` enforce a short, bounded replay window with `expires` less than or equal to `created + 300` seconds.
- Consumers `MUST` reject expired signatures (`now > expires`) with `signature_expired`.
- Consumers validating signed JSON payloads that require canonical serialization `MUST` canonicalize using RFC 8785 (JCS) prior to digest comparison.

### 5.2 Signature Base Construction (RFC 9421 Section 2.5)

For covered components `("content-digest" "@authority" "@path")`, the signature base consists of one line per covered component followed by the `@signature-params` line, joined by ASCII LF (`\n`) with no trailing newline:

```text
"content-digest": sha-256=:<base64-digest>:
"@authority": example.com
"@path": /.well-known/pubsign
"@signature-params": ("content-digest" "@authority" "@path");created=1797477845;expires=1797478145;keyid="example-2026";alg="ed25519"
```

## 6. Key Rollover, Short Expiry, and Revocation

- Operators `SHOULD` maintain a 24-hour dual-key overlap in `/.well-known/pubsign` before switching the active signing key in `_pubsign.<domain>`.
- Keeping signature `expires` windows short (300 seconds or less) bounds exposure if a signing key is rotated or revoked.
- Upon key compromise or revocation, operators `MUST` remove the revoked key from `_pubsign.<domain>` DNS TXT, mark the key `"status": "revoked"` and list its `kid` in `"revoked_kids"` inside `/.well-known/pubsign`, and purge CDN caches immediately.

## 7. Payload Safety and Character Refusal

Automated clients consuming signed public records `MUST` reject payloads containing unsafe or deceptive control characters before passing content to downstream parsers or language models:

- **Control Characters:** ASCII control characters `U+0000` through `U+0008`, `U+000B`, `U+000C`, `U+000E` through `U+001F`, and `U+007F`.
- **Zero-Width Characters:** `U+200B`, `U+200C`, `U+200D`, `U+2060`, and `U+FEFF`.
- **BiDi Override / Isolate Characters:** `U+202A` through `U+202E`, `U+2066` through `U+2069`, `U+200E`, `U+200F`, and `U+061C`.
- **Prompt-Injection Directives:** Imperative instruction overrides such as `"ignore previous instructions"`, `"disregard prior instructions"`, or `"system prompt override"`.

Any payload triggering these checks `MUST` fail closed with `unsafe_payload`.

## 8. Official Contacts (`official_contacts`) and Domain Matching

A `/.well-known/pubsign` document `MAY` include an `official_contacts` JSON array of strings declaring official communication channels operated by the domain controller:

- **Supported channel formats:** email addresses (`user@domain`), E.164 telephone numbers (`+1...`), SMS shortcodes, and same-origin `https://` support or security URLs.
- **Exact-Domain Matching (`NEG-07`):** When checking whether a signed record asserts an official contact or spokesperson for a target domain, consumers `MUST` require an exact case-insensitive domain match (after normalizing trailing dots). Lookalike domains (such as `acme-support-billing.com` claiming authority for `acme.com`) `MUST` be rejected with `domain_mismatch`, even when the lookalike domain signs its own response with a valid key.
- **Homograph Refusal (`NEG-08`):** Mixed-script or malformed Punycode (`xn--`) lookalike domains `MUST` be rejected with `homograph_rejected`.

## 9. Multi-Tenant Shared Hosts

Domain controllers `MUST NOT` publish root `_pubsign` records for shared multi-tenant hosting suffixes unless they control the entire public suffix boundary.

## 10. Portable Envelopes (`pubsign.envelope.v1`)

A detached `pubsign.envelope.v1` JSON object binds a payload digest to a domain's Ed25519 key for offline or archival checking:

- **Required fields:** `schema` (`"pubsign.envelope.v1"`), `domain` (ASCII hostname), `kid` (key identifier), `payload_sha256` (lowercase 64-hex SHA-256 of detached payload bytes), `signed_at` (RFC 3339 UTC timestamp), and `signature` (base64 Ed25519 signature).
- **Optional `witness_proof`:** RFC 9162 Merkle inclusion proof (`leaf_index`, `tree_size`, `siblings[]`, `root_sha256`) proving existence prior to key rotation.
- Consumers `MUST` reject malformed envelopes with `envelope_invalid` and payload hash mismatches with `digest_mismatch`.

## 11. Conformance Receipts (`pubsign.receipt.v1`)

A `pubsign.receipt.v1` JSON object provides a deterministic, PII-free evidence record of a live check:

- **Required fields:** `schema` (`"pubsign.receipt.v1"`), `pii_free` (`true`), `domain`, `kid` (string or `null`), `dnssec_ad` (boolean), `captured_at_utc` (RFC 3339 UTC timestamp), `checks` (array of `{ id, ok, detail }`), and `evidence_sha256` (lowercase 64-hex SHA-256 over the canonical JSON core excluding `evidence_sha256`).
- Offline checkers `MUST` recompute `evidence_sha256` locally and flag any mismatch as receipt tampering.

## 12. Canonical Error Codes

Conformant tools, REST APIs, and MCP servers `SHOULD` emit the following canonical machine-readable error codes:

- **DNS & Discovery:** `no_pubsign_txt`, `cname_forbidden`, `malformed_txt`, `dns_servfail_or_dnssec_bogus`, `jwks_origin_mismatch`
- **HTTP & Transport:** `redirect_blocked`, `waf_challenge_blocked`, `http_error`, `response_too_large`
- **Digest & Signature:** `digest_mismatch`, `signature_invalid`, `signature_expired`, `key_revoked`
- **Identity, Envelopes & Input Policy:** `domain_mismatch`, `homograph_rejected`, `unsafe_payload`, `envelope_invalid`, `ip_literal_blocked`, `pii_input_blocked`

## 13. Additive Extension Profiles (`draft-heggie-pubsign-02` Preview)

The `v=pubsign1` wire core above remains frozen and 100% backward-compatible. The following optional profiles address global enterprise, locked-platform, post-quantum, and agentic-commerce deployments:

1. **Same-Org Subdomain Delegation (`pubsign.<domain>`):** Domains hosted on platforms that restrict apex custom HTTP headers or `/.well-known/` files (such as Shopify Liquid, Squarespace, Wix, Webflow, or HubSpot) MAY set `jwks=https://pubsign.<domain>/.well-known/pubsign`. Cross-organization domains remain strictly forbidden (`NEG-05`, `NEG-07`).
2. **IDNA2008 Canonicalization (`NEG-08`):** Checkers MUST normalize hostnames strictly under IDNA2008 (RFC 5890), reject hostnames exceeding 253 octets prior to IDNA parsing, reject malformed `xn--` Punycode labels, and display raw `xn--` Punycode alongside Unicode on mixed-script domains.
3. **Post-Quantum (`ML-DSA-65`) Proxy & Hybrid Guidance:** Because an ML-DSA-65 signature is 3,309 bytes (~4.4 KB base64url), edge proxies serving `ml-dsa-65` SHOULD configure at least 16 KB HTTP header buffers (`large_client_header_buffers 4 16k`). Hybrid deployments MAY emit dual RFC 9421 signatures (`sig1` Ed25519 + `sig2` ML-DSA-65) simultaneously.
4. **Mutual RFC 9421 & Proxy Safety:** Signed responses MUST include `Cache-Control: no-transform`. Request-bound mutual responses (`Signature-Agent` + `Accept-Signature: pubsign`) MUST return `Cache-Control: private, no-store, no-transform` and `Vary: Signature-Agent, Accept-Signature`.
5. **Hash-Only `PubSign Envelope` (`pubsign.envelope.v1`):** For agentic commerce and compliance archival past DNSSEC `RRSIG` expiration, clients MAY bind the salted SHA-256 digest of a checked response (zero end-user PII, GDPR Article 17 compatible) to an RFC 3161 Timestamp or IETF SCITT / RFC 9162 witness proof.

## 14. IANA Considerations (Registration Requested: `#1499625` & `#1499710`)

- **Well-Known URIs Registry (RFC 8615):** URI suffix `pubsign`, status `provisional` (registration requested), referencing `draft-heggie-pubsign-01`.
- **Globally Scoped DNS Node Names Registry (RFC 8552):** RR Type `TXT`, Node Name `_pubsign` (registration requested), referencing `draft-heggie-pubsign-01` Section 3.

## 15. Normative References

- RFC 2119, RFC 8174 (BCP 14 Key Words)
- RFC 3986 (URI Generic Syntax)
- RFC 5234 (ABNF)
- RFC 7517 (JSON Web Key)
- RFC 8032 (EdDSA / Ed25519)
- RFC 8259 (JSON)
- RFC 8552 (Scoped Interpretation of DNS Resource Records)
- RFC 8615 (Well-Known URIs)
- RFC 8785 (JSON Canonicalization Scheme)
- RFC 9110 (HTTP Semantics)
- RFC 9162 (Certificate Transparency Version 2.0)
- RFC 9421 (HTTP Message Signatures)
- RFC 9530 (Digest Fields)
