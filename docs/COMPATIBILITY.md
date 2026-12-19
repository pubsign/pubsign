# Versioning and Compatibility Policy

Stability rules for the Public Sign (`_pubsign`) wire format, JSON documents, and reference SDKs.

## Wire Format Stability (`v=pubsign1`)

- The `v=pubsign1` DNS TXT format and RFC 9421 / RFC 9530 verification rules are **frozen and non-breaking**.
- Conformant verifiers built for `v=pubsign1` will continue validating `v=pubsign1` publishers without breaking changes.
- Any incompatible wire change requires a new profile tag (`v=pubsign2`) and a new Internet-Draft revision.

## Forward-Compatible Extension Rules

- **DNS TXT (`_pubsign.<domain>`):** Duplicate tags are always rejected. Unknown optional tags MUST NOT cause a crash and are ignored unless required by a future `v=` version.
- **Discovery JSON (`/.well-known/pubsign`):** Verifiers MUST ignore unknown optional top-level JSON fields so additive profiles (such as `related_domains`, `revoked_kids`, or `pubsign.envelope.v1` pointers) roll out without breaking older checkers.
- **Hybrid Post-Quantum Signatures:** Publishers MAY emit dual RFC 9421 signatures (`sig1` Ed25519 + `sig2` ML-DSA-65) simultaneously during post-quantum transitions.

## Reference SDK Versioning

- All 6 official SDKs follow Semantic Versioning (`MAJOR.MINOR.PATCH`) and track the pinned `conformance/vectors.json` (`10/10` vectors).
