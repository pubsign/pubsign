// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Trooth, LLC
// Zero-dependency 1-line agent middleware: const safeFetch = withPubSign(fetch);

const NEG06_BIDI = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;

export function withPubSign(baseFetch = globalThis.fetch, options = {}) {
  const checkEndpoint = options.checkEndpoint || "https://pubsign.org/api/v1/check";
  const failClosed = options.failClosed !== false;

  return async function pubsignFetch(input, init = {}) {
    const url = new URL(typeof input === "string" ? input : input.url);
    const domain = url.hostname.toLowerCase().replace(/\.$/, "");
    const headers = new Headers(init.headers || {});
    if (!headers.has("Accept-Signature")) headers.set("Accept-Signature", "pubsign");

    if (options.verifyBeforeRead) {
      const checkRes = await baseFetch(`${checkEndpoint}?domain=${encodeURIComponent(domain)}`, { signal: AbortSignal.timeout(5000) });
      const verdict = await checkRes.json();
      if (failClosed && !verdict.ok) {
        throw new Error(`Public Sign check failed for ${domain}: ${verdict.error || "unsigned"}`);
      }
    }
    const resp = await baseFetch(input, { ...init, headers });
    return resp;
  };
}

export function sanitizeUntrustedText(text) {
  return String(text || "").replace(NEG06_BIDI, "");
}
