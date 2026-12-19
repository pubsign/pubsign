// SPDX-License-Identifier: Apache-2.0
// 2-Way Mutual RFC 9421 Ed25519 Demo: IETF web-bot-auth (Client -> Server) + Public Sign _pubsign (Server -> Client).
// Uses separate Ed25519 keypairs for outbound agent identity and inbound origin authority.

import { createPubsignSigner } from "pubsign/middleware";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const agentSigAgent = request.headers.get("signature-agent") || null;
    const signer = createPubsignSigner({
      privateKey: env.PUBSIGN_PRIVATE_KEY,
      keyId: env.PUBSIGN_KEY_ID,
      authority: url.host,
      includeQuery: true,
      failOpen: true
    });

    const payload = {
      protocol: "mutual-rfc9421-ed25519",
      inbound_agent: agentSigAgent,
      domain: url.host,
      path: url.pathname,
      query: url.search || ""
    };

    const res = new Response(JSON.stringify(payload, null, 2) + "\n", {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store, no-transform",
        "Vary": "Accept-Signature, Accept-Encoding"
      }
    });
    return signer.signResponse(request, res);
  }
};
