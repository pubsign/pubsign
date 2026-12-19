# Key Rotation and Incident Response Runbook

Operational runbook for planned Ed25519 key rotation and emergency compromise recovery under `draft-heggie-pubsign-01`.

## Planned Zero-Downtime Rotation (5 Steps)

1. Lower `_pubsign.<domain>` DNS TTL to `300` seconds and wait for the prior TTL to expire.
2. Generate the replacement Ed25519 keypair locally or in KMS (`npx pubsign rotate --dry-run` to preview).
3. Publish the new key alongside the active key in both `_pubsign.<domain>` TXT and `/.well-known/pubsign` JWKS, then wait `2 x TTL` (10 minutes at `300s`).
4. Switch signing middleware to the new `kid` and confirm `8/8` live checks (`npx pubsign doctor <domain>`).
5. Wait `2 x TTL`, then remove the retired key from `_pubsign.<domain>` and mark it retired in `/.well-known/pubsign`.

## Emergency Compromise Runbook (< 5 Minutes)

1. Remove the compromised `_pubsign.<domain>` TXT record immediately and publish a fresh key.
2. Add the compromised `kid` to `revoked_kids[]` (and set `status: "revoked"`) in `/.well-known/pubsign`.
3. Purge CDN/edge caches for `/.well-known/pubsign` and signed endpoints.
4. Confirm live revocation with `npx pubsign doctor <domain>`.
5. For `pubsign.org` root-key incidents: Trooth, LLC commits to 24-hour revocation and a public postmortem within 72 hours (`security@pubsign.org` / `security@trooth.co`).
