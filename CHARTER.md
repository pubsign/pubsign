# Public Sign (`_pubsign`) Charter and Wire-Spec Pledge

Public Sign (`_pubsign`) is vendor-neutral open internet infrastructure stewarded by **Trooth, LLC** (`https://trooth.co`).

## Core Commitments (What Public Sign Will Never Do)

1. **Zero Central Gatekeeper:** Any domain controller can publish `_pubsign.<domain>` in their own DNS and sign responses without accounts, approval boards, or certificate authorities.
2. **Zero Per-Lookup Fees:** Checking or signing `_pubsign` records has zero per-lookup fees, zero API-key tolls, and zero central meter.
3. **Zero Reputation or Truth Judgments:** `_pubsign` attests strictly to exact-domain cryptographic authorship, never business reputation, factual accuracy, or editorial endorsement.
4. **Zero User Tracking:** `_pubsign` is strictly server-to-client. Reference SDKs make zero phone-home calls to `pubsign.org` or `trooth.co` and collect zero user cookies or browser fingerprints.
5. **Decentralized Non-Censorship:** Because keys live in each publisher's own DNS zone (like DKIM), Trooth, LLC has no central kill-switch and no technical ability to revoke or censor third-party domain keys.

## Royalty-Free Wire-Spec Pledge and Commercial Carve-Out

- **Open Data Plane (CC0-1.0 / Apache-2.0):** The `_pubsign` wire specification (`SPEC.md`, `draft-heggie-pubsign-01`) and Golden Conformance Vectors (`conformance/vectors.json`) are dedicated to the public domain under `CC0-1.0` and aligned with IETF RFC 8179 royalty-free principles. Reference SDKs are licensed under `Apache-2.0` with its express patent grant.
- **Proprietary Control Plane Carve-Out:** Nothing in this pledge grants rights to Trooth, LLC trademarks (`TRADEMARK.md`), copyrighted brand artwork, or proprietary Trooth commercial software, enterprise control planes, semantic-drift systems, or managed services built outside the public `pubsign` repositories.
