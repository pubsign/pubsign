import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  checkOfficialContact,
  checkPubsignResponse,
} from "../src/index.mjs";
import { createPubsignSigner } from "../src/middleware.mjs";
import { withPubSign } from "../src/with-pubsign.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsPath = path.resolve(__dirname, "../../../conformance/vectors.json");
const vectorSuite = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));

for (const vec of vectorSuite.vectors) {
  test(`conformance ${vec.id}: ${vec.description}`, () => {
    let result;
    if (vec.check_type === "official_contact") {
      result = checkOfficialContact({
        targetDomain: vec.target_domain,
        signerDomain: vec.domain,
        dnsTxt: vec.dns_txt,
        dnsCname: vec.dns_cname,
        jwksDoc: vec.jwks_doc,
        authority: vec.authority,
        path: vec.path,
        headers: vec.headers,
        body: vec.body,
        now: vec.now,
      });
    } else {
      result = checkPubsignResponse({
        domain: vec.domain,
        dnsTxt: vec.dns_txt,
        dnsCname: vec.dns_cname,
        jwksDoc: vec.jwks_doc,
        authority: vec.authority,
        path: vec.path,
        headers: vec.headers,
        body: vec.body,
        now: vec.now,
      });
    }

    assert.equal(result.ok, vec.expected_ok, `Expected ok=${vec.expected_ok}, got ${JSON.stringify(result)}`);
    if (!vec.expected_ok) {
      assert.equal(
        result.error,
        vec.expected_error,
        `Expected error=${vec.expected_error}, got ${result.error}`
      );
    }
  });
}

test("middleware round-trip: Next.js Route Handler and Cloudflare Worker signing", async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" });
  const pubJwk = publicKey.export({ format: "jwk" });

  const domain = "demo.example";
  const keyId = "demo-2026";
  const dnsTxt = `v=pubsign1; alg=ed25519; k=${pubJwk.x}; jwks=https://${domain}/.well-known/pubsign`;
  const jwksDoc = {
    version: "pubsign1",
    domain,
    keys: [
      {
        kty: "OKP",
        crv: "Ed25519",
        x: pubJwk.x,
        use: "sig",
        alg: "EdDSA",
        kid: keyId,
      },
    ],
  };

  const signer = createPubsignSigner({ privateKeyPem, keyId, ttlSeconds: 180 });

  // Next.js Route Handler round-trip
  const nextHandler = signer.withNextHandler(async () => {
    return new Response(JSON.stringify({ domain, status: "active" }), {
      status: 200,
      headers: { "content-type": "application/json; charset=utf-8" },
    });
  });

  const nextReq = new Request(`https://${domain}/.well-known/answers`);
  const nextRes = await nextHandler(nextReq, {});
  const nextBody = await nextRes.text();

  const nextCheck = checkPubsignResponse({
    domain,
    dnsTxt,
    jwksDoc,
    authority: domain,
    path: "/.well-known/answers",
    headers: nextRes.headers,
    body: nextBody,
  });
  assert.equal(nextCheck.ok, true, `Next.js middleware round-trip failed: ${JSON.stringify(nextCheck)}`);
  assert.equal(nextCheck.keyId, keyId);

  // Cloudflare Worker round-trip
  const workerFetch = signer.withWorkerFetch(async () => {
    return new Response("<html><body>Official public page</body></html>", {
      status: 200,
      headers: { "content-type": "text/html; charset=utf-8" },
    });
  });

  const workerReq = new Request(`https://${domain}/about`);
  const workerRes = await workerFetch(workerReq, {}, {});
  const workerBody = await workerRes.text();

  const workerCheck = checkPubsignResponse({
    domain,
    dnsTxt,
    jwksDoc,
    authority: domain,
    path: "/about",
    headers: workerRes.headers,
    body: workerBody,
  });
  assert.equal(workerCheck.ok, true, `Worker middleware round-trip failed: ${JSON.stringify(workerCheck)}`);
  assert.equal(workerRes.headers.get("cache-control"), "no-store, no-transform");

  // Reverse-proxy X-Forwarded-Host authority signing
  const proxyReq = new Request("http://127.0.0.1:3000/.well-known/pubsign", {
    headers: { "x-forwarded-host": domain },
  });
  // Default signer ignores spoofed X-Forwarded-Host; explicit trustForwardedHost: true honors it
  const proxySigner = createPubsignSigner({ privateKey: privateKeyPem.replace(/\n/g, "\\n"), keyId, ttlSeconds: 180, trustForwardedHost: true });
  const proxyHandler = proxySigner.withNextHandler(async () => new Response(JSON.stringify({ domain, status: "active" }), { status: 200, headers: { "content-type": "application/json; charset=utf-8" } }));
  const proxyRes = await proxyHandler(proxyReq, {});
  const proxyBody = await proxyRes.text();
  const proxyCheck = checkPubsignResponse({
    domain,
    dnsTxt,
    jwksDoc,
    authority: domain,
    path: "/.well-known/pubsign",
    headers: proxyRes.headers,
    body: proxyBody,
  });
  assert.equal(proxyCheck.ok, true, `Reverse-proxy X-Forwarded-Host signing failed: ${JSON.stringify(proxyCheck)}`);
  assert.match(proxyRes.headers.get("cache-control") || "", /no-transform/);
  assert.match(proxyRes.headers.get("vary") || "", /Accept-Encoding/);
});

test("middleware failOpen: missing key passes origin response through untouched and calls onError", async () => {
  let caught = null;
  const signer = createPubsignSigner({ privateKey: "", keyId: "", failOpen: true, onError(err) { caught = err; } });
  const res = await signer.signResponse(new Request("https://example.com/"), new Response("ok", { status: 200 }));
  assert.equal(res.status, 200);
  assert.equal(await res.text(), "ok");
  assert.ok(caught, "onError should be called on failOpen");
});

test("withPubSign(fetch): blocks http downgrade, cross-origin redirects, and supports reportOnly", async () => {
  const mockFetch = async (input) => {
    const u = typeof input === "string" ? input : (input instanceof URL ? input.href : input.url);
    if (u.includes("/api/v1/check")) {
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
    }
    const r = new Response("ok", { status: 200 });
    Object.defineProperty(r, "url", { value: "https://evil.example/phish" });
    return r;
  };
  const safeFetch = withPubSign(mockFetch, { verifyBeforeRead: true, checkEndpoint: "https://pubsign.org/api/v1/check" });
  await assert.rejects(() => safeFetch("http://example.com/"), /requires https/i);
  await assert.rejects(() => safeFetch(new URL("https://example.com/pricing")), /Cross-origin redirect blocked/i);

  const failingCheckFetch = withPubSign(async () => new Response(JSON.stringify({
    ok: false,
    checks: [{ id: "rfc9421_signature", ok: false, detail: "Signature expired" }],
  }), { status: 200, headers: { "content-type": "application/json" } }), { verifyBeforeRead: true, checkEndpoint: "https://pubsign.org/api/v1/check" });
  await assert.rejects(() => failingCheckFetch("https://example.com/"), /Signature expired/);

  let reported = null;
  const shadowFetch = withPubSign(async () => new Response(JSON.stringify({ ok: false, error: "no_pubsign_txt" }), { status: 200, headers: { "content-type": "application/json" } }), {
    checkBeforeRead: true,
    reportOnly: true,
    checkEndpoint: "https://pubsign.org/api/v1/check",
    onReport(v) { reported = v; }
  });
  const shadowRes = await shadowFetch("https://example.com/");
  assert.equal(shadowRes.status, 200);
  assert.equal(reported.ok, false);
});
