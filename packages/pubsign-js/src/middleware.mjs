// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Trooth, LLC
// Zero-dependency WebCrypto RFC 9530 / RFC 9421 Ed25519 signing middleware for Public Sign (_pubsign).
// Runs natively on Node.js 20+, Cloudflare Workers, Vercel Edge, Deno, and Bun with zero node:crypto dependency.

const PKCS8_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20
]);

const SIGNABLE_CONTENT_TYPES = [
  "application/json",
  "application/problem+json",
  "text/html",
  "text/plain",
  "text/markdown",
  "application/xml",
  "text/xml"
];

function bytesToBase64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function base64ToBytes(b64) {
  const clean = String(b64).replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function base64UrlToBytes(b64url) {
  const clean = String(b64url).trim().replace(/-/g, "+").replace(/_/g, "/");
  const pad = clean.length % 4 === 0 ? "" : "=".repeat(4 - (clean.length % 4));
  return base64ToBytes(clean + pad);
}

/**
 * Normalize private key material from 4 real-world formats into PKCS#8 DER bytes:
 * 1) Multi-line PKCS#8 PEM
 * 2) Single-line PEM with literal \n escapes
 * 3) Single-line base64-encoded PEM or PKCS#8 DER
 * 4) Raw 32-byte base64url Ed25519 seed
 */
export function normalizePrivateKeyPkcs8(rawKey) {
  if (rawKey instanceof Uint8Array) {
    if (rawKey.byteLength === 32) {
      const der = new Uint8Array(PKCS8_ED25519_PREFIX.length + 32);
      der.set(PKCS8_ED25519_PREFIX, 0);
      der.set(rawKey, PKCS8_ED25519_PREFIX.length);
      return der;
    }
    return rawKey;
  }
  let s = String(rawKey || "").trim();
  if (!s) throw new Error("Missing privateKey material.");
  if (s.includes("\\n")) s = s.replace(/\\n/g, "\n");
  if (s.includes("BEGIN PRIVATE KEY")) {
    const body = s.replace(/-----BEGIN PRIVATE KEY-----/g, "").replace(/-----END PRIVATE KEY-----/g, "").replace(/\s+/g, "");
    return base64ToBytes(body);
  }
  // Check raw 32-byte base64url seed (43 chars)
  if (/^[A-Za-z0-9_-]{43}=?$/.test(s)) {
    const seed = base64UrlToBytes(s);
    if (seed.byteLength === 32) {
      const der = new Uint8Array(PKCS8_ED25519_PREFIX.length + 32);
      der.set(PKCS8_ED25519_PREFIX, 0);
      der.set(seed, PKCS8_ED25519_PREFIX.length);
      return der;
    }
  }
  // Base64-encoded PEM or DER
  const decoded = base64ToBytes(s);
  const asText = new TextDecoder().decode(decoded);
  if (asText.includes("BEGIN PRIVATE KEY")) {
    return normalizePrivateKeyPkcs8(asText);
  }
  if (decoded.byteLength === 32) {
    const der = new Uint8Array(PKCS8_ED25519_PREFIX.length + 32);
    der.set(PKCS8_ED25519_PREFIX, 0);
    der.set(decoded, PKCS8_ED25519_PREFIX.length);
    return der;
  }
  return decoded;
}

function ensureNoTransform(ccValue) {
  const raw = String(ccValue || "").trim();
  if (!raw) return "no-store, no-transform";
  if (raw.toLowerCase().includes("no-transform")) return raw;
  return raw + ", no-transform";
}

function ensureVary(varyValue, token) {
  const raw = String(varyValue || "").trim();
  if (!raw) return token;
  const parts = raw.split(",").map((p) => p.trim().toLowerCase());
  if (parts.includes(token.toLowerCase()) || parts.includes("*")) return raw;
  return raw + ", " + token;
}

function isSignableContentType(ct) {
  const lower = String(ct || "").toLowerCase();
  if (!lower) return true;
  return SIGNABLE_CONTENT_TYPES.some((allowed) => lower.includes(allowed));
}

export function createPubsignSigner(options = {}) {
  const envKey = (typeof process !== "undefined" && process.env && (process.env.PUBSIGN_PRIVATE_KEY || process.env.PUBSIGN_PRIVATE_KEY_PEM)) || "";
  const envKid = (typeof process !== "undefined" && process.env && process.env.PUBSIGN_KEY_ID) || "";
  const rawPrivateKey = options.privateKey || options.privateKeyPem || envKey;
  const keyId = String(options.keyId || envKid || "");
  if (keyId && !/^[A-Za-z0-9._:-]{1,128}$/.test(keyId)) {
    throw new Error("createPubsignSigner keyId must match /^[A-Za-z0-9._:-]{1,128}$/.");
  }
  const failOpen = options.failOpen !== false;
  const onError = typeof options.onError === "function" ? options.onError : null;
  const ttlSeconds = typeof options.ttlSeconds === "number" ? options.ttlSeconds : 300;
  const label = options.label || "sig1";
  const fixedAuthority = typeof options.authority === "string" && options.authority.trim() ? options.authority.trim() : null;
  const trustForwardedHost = options.trustForwardedHost === true;
  const maxSignBytes = typeof options.maxSignBytes === "number" ? options.maxSignBytes : 262144;
  const signAuthenticated = options.signAuthenticated === true;

  if (!failOpen && (!rawPrivateKey || !keyId)) {
    throw new Error("createPubsignSigner requires privateKey (or PUBSIGN_PRIVATE_KEY) and keyId.");
  }

  let keyPromise = null;
  async function getCryptoKey() {
    if (!rawPrivateKey || !keyId) {
      throw new Error("Missing privateKey or keyId for Public Sign.");
    }
    if (!keyPromise) {
      const der = normalizePrivateKeyPkcs8(rawPrivateKey);
      keyPromise = globalThis.crypto.subtle.importKey("pkcs8", der, { name: "Ed25519" }, false, ["sign"]);
    }
    return keyPromise;
  }

  async function signPayload(params) {
    const authority = params.authority;
    const path = params.path;
    const bodyBytes = params.body instanceof Uint8Array
      ? params.body
      : new TextEncoder().encode(String(params.body ?? ""));

    const created = typeof params.now === "number" ? params.now : Math.floor(Date.now() / 1000);
    const expires = created + ttlSeconds;

    const digestBuf = await globalThis.crypto.subtle.digest("SHA-256", bodyBytes);
    const hashB64 = bytesToBase64(new Uint8Array(digestBuf));
    const contentDigest = `sha-256=:${hashB64}:`;
    const comps = ['"content-digest"', '"@authority"', '"@path"'];
    const baseLines = [
      `"content-digest": ${contentDigest}`,
      `"@authority": ${authority}`,
      `"@path": ${path}`
    ];
    if (typeof params.query === "string" && params.query.length > 0) {
      comps.push('"@query"');
      baseLines.push(`"@query": ${params.query}`);
    }
    const sigParams = `(${comps.join(" ")});created=${created};expires=${expires};keyid="${keyId}";alg="ed25519"`;
    baseLines.push(`"@signature-params": ${sigParams}`);
    const signatureBase = baseLines.join("\n");

    const cryptoKey = await getCryptoKey();
    const sigBuf = await globalThis.crypto.subtle.sign("Ed25519", cryptoKey, new TextEncoder().encode(signatureBase));
    const signatureInput = `${label}=${sigParams}`;
    const signature = `${label}=:${bytesToBase64(new Uint8Array(sigBuf))}:`;

    return {
      contentDigest,
      signatureInput,
      signature,
      headers: {
        "content-digest": contentDigest,
        "signature-input": signatureInput,
        signature
      }
    };
  }

  async function signResponse(request, response) {
    try {
      if (!signAuthenticated) {
        const reqAuth = request.headers && typeof request.headers.get === "function" && (request.headers.get("authorization") || request.headers.get("cookie"));
        const resPrivate = response.headers.has("set-cookie") || (response.headers.get("cache-control") || "").toLowerCase().includes("private");
        if (reqAuth || resPrivate) return response;
      }
      if (!isSignableContentType(response.headers.get("content-type"))) {
        return response;
      }
      const cl = Number(response.headers.get("content-length"));
      if (Number.isFinite(cl) && cl > maxSignBytes) return response;

      const url = new URL(request.url);
      const forwardedHost = trustForwardedHost && request.headers && typeof request.headers.get === "function"
        ? (request.headers.get("x-forwarded-host") || "").split(",")[0].trim()
        : "";
      const authority = fixedAuthority || forwardedHost || url.host;
      const bodyBytes = new Uint8Array(await response.clone().arrayBuffer());
      if (bodyBytes.byteLength > maxSignBytes) return response;

      const signed = await signPayload({
        authority,
        path: url.pathname,
        query: options.includeQuery ? (url.search || "?") : undefined,
        body: bodyBytes
      });

      const outHeaders = new Headers(response.headers);
      outHeaders.delete("content-encoding");
      outHeaders.set("content-length", String(bodyBytes.byteLength));
      outHeaders.set("content-digest", signed.contentDigest);
      outHeaders.set("signature-input", signed.signatureInput);
      outHeaders.set("signature", signed.signature);
      outHeaders.set("cache-control", ensureNoTransform(outHeaders.get("cache-control")));
      outHeaders.set("vary", ensureVary(outHeaders.get("vary"), "Accept-Encoding"));

      return new Response(bodyBytes, {
        status: response.status,
        statusText: response.statusText,
        headers: outHeaders
      });
    } catch (err) {
      if (onError) {
        try { onError(err, request); } catch {}
      }
      if (failOpen) return response;
      throw err;
    }
  }

  function withNextHandler(handler) {
    return async function pubsignNextRouteHandler(request, context) {
      const response = await handler(request, context);
      return signResponse(request, response);
    };
  }

  function withWorkerFetch(handler) {
    return async function pubsignWorkerFetch(request, env, ctx) {
      const response = await handler(request, env, ctx);
      return signResponse(request, response);
    };
  }

  return {
    signPayload,
    signResponse,
    withNextHandler,
    withWorkerFetch
  };
}
