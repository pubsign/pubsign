/**
 * Copy-paste Cloudflare Worker serving a signed /.well-known/pubsign endpoint
 * using RFC 9530 Content-Digest and RFC 9421 Ed25519 HTTP Message Signatures.
 *
 * 1. Run `npx pubsign init example.com` to generate pubsign-private.pem and well-known-pubsign.json
 * 2. Store the PEM in a Worker secret: `npx wrangler secret put PUBSIGN_PRIVATE_KEY_PEM`
 * 3. Publish the printed `_pubsign.example.com` DNS TXT record
 */

import { createPubsignSigner } from "pubsign/middleware";

const WELL_KNOWN_DOC = {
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
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/.well-known/pubsign") {
      const signer = createPubsignSigner({
        privateKeyPem: env.PUBSIGN_PRIVATE_KEY_PEM,
        keyId: "example-2026-1",
      });
      const response = new Response(JSON.stringify(WELL_KNOWN_DOC, null, 2) + "\n", {
        headers: {
          "content-type": "application/json; charset=utf-8",
          "access-control-allow-origin": "*",
          "access-control-expose-headers": "Content-Digest, Signature-Input, Signature",
        },
      });
      return signer.signResponse(request, response);
    }
    return new Response("Not Found", { status: 404 });
  },
};
