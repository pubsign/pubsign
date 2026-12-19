// SPDX-License-Identifier: Apache-2.0
// Zero-origin-change Cloudflare Worker edge signer for Public Sign (_pubsign).
// Works in front of Shopify, Webflow, Squarespace, WordPress, or any legacy origin.

import { createPubsignSigner } from "pubsign/middleware";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const signer = createPubsignSigner({
      privateKey: env.PUBSIGN_PRIVATE_KEY,
      keyId: env.PUBSIGN_KEY_ID,
      authority: url.host,
      failOpen: true,
      maxSignBytes: 262144,
      onError(err) {
        console.log(JSON.stringify({ event: "pubsign_edge_skip", reason: err && err.message ? err.message : "sign_error" }));
      }
    });

    if (url.pathname === "/.well-known/pubsign" && (request.method === "GET" || request.method === "HEAD")) {
      const doc = {
        pubsign_version: "1.0",
        domain: url.host,
        dns_record: `_pubsign.${url.host}`,
        security_contact: env.PUBSIGN_SECURITY_CONTACT || `mailto:security@${url.host}`,
        keys: [
          {
            kid: env.PUBSIGN_KEY_ID,
            kty: "OKP",
            crv: "Ed25519",
            x: env.PUBSIGN_PUBLIC_KEY_X,
            use: "sig",
            alg: "Ed25519",
            status: "active"
          }
        ]
      };
      const res = new Response(JSON.stringify(doc, null, 2) + "\n", {
        status: 200,
        headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store, no-transform" }
      });
      return signer.signResponse(request, res);
    }

    const originRes = await fetch(request);
    return signer.signResponse(request, originRes);
  }
};
