# Public Sign™ Trademark and Conformance Brand Policy

The Public Sign specification ([SPEC.md](SPEC.md)) and Golden Conformance Vectors ([conformance/vectors.json](conformance/vectors.json)) are dedicated to the public domain under [CC0-1.0](LICENSE-SPEC). Reference implementations are licensed under [Apache-2.0](LICENSE-CODE).

Neither CC0-1.0 nor Apache-2.0 grants trademark rights or brand artwork copyrights (Apache-2.0 Section 6).

## Protected Marks and Copyrighted Brand Artwork

The following brand identifiers and artwork are owned by **Trooth, LLC** (`https://trooth.co`, proposed Change Controller for `_pubsign`, IANA registration requested: `#1499625` & `#1499710`):

- Common-law trademarks: **Public Sign™**, **Trooth™**, and the **`_pubsign`** brand identity (do not use the registered-trademark symbol unless an official registration certificate has been issued for the relevant mark)
- Official domains: **`pubsign.org`**, **`pubsign.dev`**, **`pubsign.app`**, and **`trooth.co`**
- Copyrighted brand artwork (`Copyright 2026 Trooth, LLC`): the **Public Sign Hand Signing Emblem**, icon set, and `pubsign.org` visual design

## Permitted Fair Use and Conformance Claims

Any individual, open-source project, browser, or commercial vendor may freely implement `draft-heggie-pubsign-01` and state truthfully that their software implements or is conformant with **Public Sign (`_pubsign`) v1**, provided that:

1. **Full Conformance Required:** The implementation passes 100% of the positive and negative test vectors in [conformance/vectors.json](conformance/vectors.json) (`POS-01` through `POS-02` and `NEG-01` through `NEG-08`), including strict CNAME prohibition, redirect blocking, Unicode BiDi hygiene, exact-domain binding, and IDNA2008 Punycode checks.
2. **No Implied Endorsement, Hosted Wrapper Confusion, or Official Status:** Third-party projects, forks, packages, plugins, and commercial SaaS/hosted services must not market themselves as "Official Public Sign", "Public Sign Cloud", or "Managed Public Sign", must not use the Public Sign Hand Signing Emblem without written permission, and must not register confusingly similar package names, plugin names, or domains. Nominative use (for example, "Compatible with Public Sign™ v1") is permitted.
3. **Accurate Trust Boundary:** Any product displaying Public Sign results must preserve the protocol trust boundary: a valid signature proves exact-domain authorship only, never business reputation, truthfulness, or endorsement.

## Reporting Brand Abuse or Package Spoofing

Report typosquatted packages, spoofed plugins, or misleading conformance claims to `standards@trooth.co` or `security@trooth.co`.
