# `pubsign` (JavaScript / TypeScript & CLI)

Zero-dependency reference checker, RFC 9421/9530 Ed25519 signing middleware, and CLI for **Public Sign (`_pubsign`) v1**.

Public Sign binds a single DNS TXT record at `_pubsign.<domain>` to an HTTPS JWKS document at `https://<domain>/.well-known/pubsign`, allowing automated clients, search indexers, browsers, and AI agents to authenticate HTTP Message Signatures (RFC 9421) and Content-Digest headers (RFC 9530) emitted by a domain controller.

- **Documentation:** [docs.pubsign.org](https://docs.pubsign.org/)
- **Live Checker & Conformance:** [pubsign.org](https://pubsign.org/)
- **Internet-Draft:** [`draft-heggie-pubsign-00`](https://datatracker.ietf.org/doc/draft-heggie-pubsign/)
- **Companion Specification:** [SPEC.md](https://github.com/pubsign/pubsign/blob/main/SPEC.md)
- **Conformance:** Passes all 10/10 Golden Conformance Vectors (`POS-01`..`POS-02`, `NEG-01`..`NEG-08`)
- **Dual License:** Reference code is licensed under [Apache-2.0](https://github.com/pubsign/pubsign/blob/main/LICENSE-CODE); specification and conformance vectors are dedicated to the public domain under [CC0-1.0](https://github.com/pubsign/pubsign/blob/main/LICENSE-SPEC).

## Install

```bash
npm install pubsign
```

Requires Node.js 20+ (or any WinterCG runtime such as Cloudflare Workers, Deno, or Bun).

## CLI (`npx pubsign`)

```bash
# Generate an Ed25519 keypair, _pubsign DNS TXT, and /.well-known/pubsign JSON
npx pubsign init example.com --dry-run
npx pubsign init example.com

# Run a live DNSSEC + RFC 9421/9530 check
npx pubsign check pubsign.org

# Run the full 8-point diagnostic with CDN warnings and fix hints
npx pubsign doctor pubsign.org
```

## Quick Start

### Check a Live Domain

```js
import { checkLiveDomain } from "pubsign";

const result = await checkLiveDomain("pubsign.org");
console.log(result.ok, result.domain, result.dnssecAd);
```

### Next.js Route Handler Signing Middleware

Sign any public JSON or HTML response with RFC 9530 `Content-Digest` and RFC 9421 Ed25519 `Signature` headers:

```js
import { createPubsignSigner } from "pubsign/middleware";

export const dynamic = "force-dynamic";

const signer = createPubsignSigner({
  privateKeyPem: process.env.PUBSIGN_PRIVATE_KEY_PEM,
  keyId: "example-2026",
});

export const GET = signer.withNextHandler(async () => {
  return Response.json({ domain: "example.com", contact: "security@example.com" });
});
```

### Cloudflare Worker Signing Middleware

```js
import { createPubsignSigner } from "pubsign/middleware";

export default {
  async fetch(request, env) {
    const signer = createPubsignSigner({
      privateKeyPem: env.PUBSIGN_PRIVATE_KEY_PEM,
      keyId: "example-2026",
    });
    const res = Response.json({ domain: "example.com", contact: "security@example.com" });
    return signer.signResponse(request, res);
  },
};
```

### AI Agent Fetch Wrapper (`pubsign/fetch`)

Enforce `_pubsign` checks before reading untrusted web responses, blocking `http://` downgrades and cross-origin redirects:

```js
import { withPubSign } from "pubsign/fetch";

const safeFetch = withPubSign(fetch, { verifyBeforeRead: true });
const res = await safeFetch("https://pubsign.org/.well-known/pubsign");
```

## Trust Boundary

Public Sign proves **domain authorship**, just like TLS/HTTPS proves transport origin. A valid signature confirms that the holder of the domain's private key authored the HTTP response bytes. It never asserts reputation, truthfulness, third-party endorsement, or regulatory approval.
