# Public Sign Trademark and Conformance Brand Policy

The Public Sign specification ([SPEC.md](SPEC.md)) and Golden Conformance Vectors ([conformance/vectors.json](conformance/vectors.json)) are dedicated to the public domain under [CC0-1.0](LICENSE-SPEC). Reference implementations are licensed under [Apache-2.0](LICENSE-CODE).

Neither CC0-1.0 nor Apache-2.0 grants trademark rights.

## Protected Marks

The following brand identifiers are owned by **Trooth, LLC** (IANA Change Controller for `_pubsign`):

- The name **"Public Sign"** and **"Public Sign Lock"**
- The domain **`pubsign.org`** (and `pubsign.dev`, `pubsign.app`)
- The **Public Sign Antique Dip Pen** emblem

## Permitted Fair Use and Conformance Claims

Any individual, open-source project, browser, or commercial vendor may freely implement `draft-heggie-pubsign-01` and state that their software implements or is conformant with **Public Sign (`_pubsign`) v1**, provided that:

1. **Full Conformance Required:** The implementation passes 100% of the positive and negative test vectors in [conformance/vectors.json](conformance/vectors.json) (`POS-01` through `POS-02` and `NEG-01` through `NEG-07`), including strict CNAME prohibition, redirect blocking, Unicode BiDi hygiene, and exact-domain binding.
2. **No Implied Endorsement or Official Status:** Third-party projects, forks, packages, and websites must not present themselves as the "Official Public Sign" specification, registry, or browser extension, and must not register confusingly similar package names or domains.
3. **Accurate Trust Boundary:** Any product displaying Public Sign results must preserve the protocol trust boundary: a valid signature proves exact-domain authorship only, never business reputation, truthfulness, or endorsement.

## Reporting Brand Abuse or Package Spoofing

Report typosquatted packages, spoofed extensions, or misleading conformance claims to `trademark@pubsign.org` or `security@pubsign.org`.
