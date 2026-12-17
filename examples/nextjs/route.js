/**
 * Copy-paste Next.js App Router Route Handler:
 *   app/.well-known/pubsign/route.js
 *
 * 1. Run `npx pubsign init example.com`
 * 2. Set PUBSIGN_PRIVATE_KEY_PEM in your environment variables
 * 3. Publish the printed `_pubsign.example.com` DNS TXT record
 */

import { createPubsignSigner } from "pubsign/middleware";

export const dynamic = "force-dynamic";

const signer = createPubsignSigner({
  privateKeyPem: process.env.PUBSIGN_PRIVATE_KEY_PEM,
  keyId: "example-2026-1",
});

export const GET = signer.withNextHandler(async () => {
  return Response.json(
    {
      pubsign_version: "1.0",
      domain: "example.com",
      dns_record: "_pubsign.example.com",
      official_contacts: ["security@example.com"],
      keys: [
        {
          kid: "example-2026-1",
          kty: "OKP",
          crv: "Ed25519",
          x: "REPLACE_WITH_BASE64URL_PUBLIC_KEY_FROM_PUBSIGN_INIT",
          use: "sig",
          alg: "Ed25519",
          status: "active",
        },
      ],
    },
    {
      headers: {
        "access-control-allow-origin": "*",
        "access-control-expose-headers": "Content-Digest, Signature-Input, Signature",
      },
    }
  );
});
