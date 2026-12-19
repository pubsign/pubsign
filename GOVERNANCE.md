# Governance

## Change Control

Public Sign (`_pubsign`) is published as an Individual Internet-Draft (`draft-heggie-pubsign-01`). Trooth, LLC (`standards@trooth.co`) is the proposed Change Controller for the `_pubsign` DNS underscore label and the `pubsign` Well-Known URI (IANA registration requested: `#1499625` and `#1499710`).

## Versioning and Stability

- Wire-format changes require a new draft revision and an updated `v=` profile version if incompatible with `v=pubsign1`.
- Reference packages follow Semantic Versioning (`MAJOR.MINOR.PATCH`).
- Release tags (`v*`) are immutable and include SHA-256 checksums for `conformance/vectors.json`.

## Maintainers

All pull requests to `main` require review from repository owners listed in `.github/CODEOWNERS`.

## Neutrality & Multi-Org Succession Commitment

Public Sign (`_pubsign`) is designed as vendor-neutral internet infrastructure (CC0-1.0 specification and vectors; Apache-2.0 reference implementations).

- **3-Seat Technical Steering Committee (TSC) Trigger:** Once at least **3 independent organizations or maintainers** publish implementations passing all Golden Conformance Vectors (`POS-01..02`, `NEG-01..08`) and register in `IMPLEMENTATIONS.md`, change governance transitions to a multi-organization TSC (maximum 1 seat per commercial entity).
- **Neutral Stewardship Path:** The protocol maintains an explicit path to neutral standards stewardship under the IETF or a neutral foundation (such as the Linux Foundation / Agentic AI Foundation) as adoption scales.
