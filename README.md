# Public Sign (`_pubsign`)

[![Conformance Suite](https://github.com/pubsign/pubsign/actions/workflows/conformance.yml/badge.svg)](https://github.com/pubsign/pubsign/actions/workflows/conformance.yml)
[![Official MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.pubsign%2Fpubsign-297a3a)](https://registry.modelcontextprotocol.io/v0/servers?search=pubsign)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/pubsign/pubsign/badge)](https://scorecard.dev/viewer/?uri=github.com/pubsign/pubsign)
[![IETF Draft](https://img.shields.io/badge/IETF-draft--heggie--pubsign--01-141413)](https://datatracker.ietf.org/doc/draft-heggie-pubsign/)
[![Spec License: CC0-1.0](https://img.shields.io/badge/Spec-CC0--1.0-297a3a)](LICENSE-SPEC)
[![Code License: Apache-2.0](https://img.shields.io/badge/Code-Apache--2.0-297a3a)](LICENSE-CODE)

Vendor-neutral open-source reference specification, conformance test vectors, and zero-dependency libraries for **Public Sign (`_pubsign`) v1**.

Public Sign binds a single DNS TXT record at `_pubsign.<domain>` to an HTTPS JWKS document at `https://<domain>/.well-known/pubsign`, allowing automated clients, search indexers, browsers, and AI agents to authenticate HTTP Message Signatures (RFC 9421) and Content-Digest headers (RFC 9530) emitted by a domain controller.

- **Website & Documentation:** [https://pubsign.org/](https://pubsign.org/) ([Docs](https://docs.pubsign.org/), [Platforms & CMS](https://docs.pubsign.org/platforms), [Status](https://status.pubsign.org/), [JSON Schema](https://pubsign.org/schemas/pubsign-v1.json), [OpenAPI 3.1](https://pubsign.org/openapi.json), [llms-full.txt](https://docs.pubsign.org/llms-full.txt))
- **Remote MCP Server (Zero Auth, \$0):** [`https://mcp.pubsign.org/mcp`](https://mcp.pubsign.org/mcp) (7 read-only tools: `check_domain`, `get_signed_facts`, `check_official_contact`, `inspect_dns_record`, `validate_http_signature`, `run_conformance_vectors`, `check_envelope`; manifest: [`server.json`](server.json))
- **Internet-Draft:** [`draft-heggie-pubsign-01`](https://datatracker.ietf.org/doc/draft-heggie-pubsign/) (RFCXML v3 source: [`spec/draft-heggie-pubsign-01.xml`](spec/draft-heggie-pubsign-01.xml))
- **IANA Registration Tickets:** `#1499625` (RFC 8552 `_pubsign` DNS TXT) and `#1499710` (RFC 8615 `/.well-known/pubsign` Well-Known URI)
- **Companion Specification:** [SPEC.md](SPEC.md)
- **Canonical Implementations:** [IMPLEMENTATIONS.md](IMPLEMENTATIONS.md) (6 GA SDKs + [Rattle / AnTT Formal Spec (Research Preview)](https://github.com/pubsign/pubsign-rattle))
- **Security & Brand Policy:** [SECURITY.md](SECURITY.md), [CHARTER.md](CHARTER.md), [GOVERNANCE.md](GOVERNANCE.md), [TRADEMARK.md](TRADEMARK.md), [Threat Model](docs/THREAT-MODEL.md)
- **Dual License:** Reference code is licensed under [Apache-2.0](LICENSE-CODE) (with explicit patent grant); the specification and conformance vectors are dedicated to the public domain under [CC0-1.0](LICENSE-SPEC).

```bash
# Check any live domain or launch the local signing sandbox:
npx pubsign check pubsign.org
npx pubsign dev
```

## Connect via MCP (`io.github.pubsign/pubsign`)

Public Sign is published in the [Official MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=pubsign) as a zero-auth remote Streamable HTTP server (`https://mcp.pubsign.org/mcp`).

**Claude Code:**
```bash
claude mcp add --transport http pubsign https://mcp.pubsign.org/mcp
```

**Cursor (`.cursor/mcp.json`) / VS Code (`.vscode/mcp.json`):**
```json
{
  "mcpServers": {
    "pubsign": {
      "url": "https://mcp.pubsign.org/mcp"
    }
  }
}
```

## Trust Boundary

Public Sign proves **domain authorship**, just like TLS/HTTPS proves transport origin. A valid signature confirms that the holder of the domain's private key authored the HTTP response bytes. It **never** asserts reputation, truthfulness, third-party endorsement, or regulatory approval.

## Repository Layout

| Path | Description |
| :--- | :--- |
| `SPEC.md` | Markdown companion to `draft-heggie-pubsign-01` |
| `spec/draft-heggie-pubsign-01.xml` | RFCXML v3 Internet-Draft revision (`-01`) for IETF Datatracker |
| `server.json` | Official MCP Registry manifest (`io.github.pubsign/pubsign`) |
| `conformance/vectors.json` | 10 deterministic Ed25519 golden positive and negative conformance vectors (`POS-01` to `POS-02`, `NEG-01` to `NEG-08` including IDNA2008 homograph) |
| `packages/pubsign-js/` | Zero-dependency Node 20+ ESM package (`pubsign@1.1.0`), CLI (`pubsign init` / `pubsign dev` / `pubsign doctor` / `pubsign check`), signing middleware, and `withPubSign` (`pubsign/fetch`) |
| `packages/pubsign-py/` | Python 3.10+ reference checker package (`pubsign==1.1.0`) |
| `bench/` | `PubSign-Bench` reproducible benchmark CLI (95% Wilson CI, paired McNemar exact test, Clustered SE) |
| `examples/` | Copy-paste Cloudflare Worker, Next.js App Router, and SHA-pinned OIDC -> KMS GitHub Action templates |
| `LICENSE-CODE` | Apache License 2.0 (code) |
| `LICENSE-SPEC` | CC0 1.0 Universal (specification and vectors) |

## Adopt in 60 Seconds (CLI)

```bash
# 1. Generate an Ed25519 keypair, /.well-known/pubsign JSON, and DNS TXT record:
node packages/pubsign-js/bin/pubsign.mjs init example.com

# 2. Check any live domain from your terminal (or pass --json for CI/agents):
node packages/pubsign-js/bin/pubsign.mjs check pubsign.org
```

Copy-paste server handlers are ready in [`examples/cloudflare-worker/worker.js`](examples/cloudflare-worker/worker.js) and [`examples/nextjs/route.js`](examples/nextjs/route.js).

## Quick Start

### JavaScript / TypeScript (`pubsign`)

```js
import { checkLiveDomain, checkPubsignResponse } from "pubsign";

const result = await checkLiveDomain("pubsign.org");
console.log(result.ok, result.domain, result.dnssecAd);
```

### Next.js Route Handler Signing Middleware

Sign any public JSON or HTML response with RFC 9530 `Content-Digest` and RFC 9421 Ed25519 `Signature` headers in 5 lines:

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
    const response = new Response(JSON.stringify({ status: "ok" }), {
      headers: { "content-type": "application/json; charset=utf-8" },
    });
    return signer.signResponse(request, response);
  },
};
```

### Python (`pubsign`)

```python
from pubsign import check_pubsign_response

result = check_pubsign_response(
    domain="example.com",
    dns_txt=dns_txt_record,
    jwks_doc=jwks_document,
    authority="example.com",
    path="/.well-known/pubsign",
    headers=response_headers,
    body=response_body_bytes,
)
assert result["ok"] is True
```

## Conformance Test Suite

Both the JavaScript and Python implementations run against the exact same 10 golden test vectors in `conformance/vectors.json`:

- `POS-01`: Valid `_pubsign` DNS TXT, matching RFC 7517 JWK, valid RFC 9530 `Content-Digest`, valid RFC 9421 Ed25519 signature over `("content-digest" "@authority" "@path")`.
- `POS-02`: Valid `is_official_contact` check on an exact matching domain.
- `NEG-01`: Tampered body bytes (`digest_mismatch`).
- `NEG-02`: Tampered Ed25519 signature bytes (`signature_invalid`).
- `NEG-03`: Expired RFC 9421 signature (`signature_expired`).
- `NEG-04`: Malformed `_pubsign` DNS TXT record (`invalid_dns_record`).
- `NEG-05`: CNAME delegation ambiguity or off-origin `jwks` URL (`origin_mismatch`).
- `NEG-06`: Hidden Unicode smuggling or prompt-injection payload (`unsafe_payload`).
- `NEG-07`: Valid signature from a lookalike domain claiming authority for a target domain (`domain_mismatch`).
- `NEG-08`: IDNA2008 Punycode homograph (`xn--pple-43d.com`) claiming authority for a canonical domain (`domain_mismatch`).

Run both conformance suites locally:

```bash
node --test packages/pubsign-js/test/conformance.test.mjs
python3 -m unittest discover -s packages/pubsign-py/tests
```
