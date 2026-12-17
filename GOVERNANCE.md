# Governance

## Change Control

Public Sign (`_pubsign`) is published as an IETF Independent Stream Internet-Draft (`draft-heggie-pubsign-00`). Trooth, LLC (`standards@pubsign.org`) is the IANA Change Controller for the `_pubsign` DNS underscore label and the `pubsign` Well-Known URI.

## Versioning and Stability

- Wire-format changes require a new draft revision and an updated `v=` profile version if incompatible with `v=pubsign1`.
- Reference packages follow Semantic Versioning (`MAJOR.MINOR.PATCH`).
- Release tags (`v*`) are immutable and include SHA-256 checksums for `conformance/vectors.json`.

## Maintainers

All pull requests to `main` require review from repository owners listed in `.github/CODEOWNERS`.
