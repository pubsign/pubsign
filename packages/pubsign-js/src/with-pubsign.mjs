// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Trooth, LLC
// Zero-dependency 1-line agent middleware: const safeFetch = withPubSign(fetch);

const NEG06_BIDI = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;

export function withPubSign(baseFetch = globalThis.fetch, options = {}) {
  const checkEndpoint = options.checkEndpoint || "https://pubsign.org/api/v1/check";
  const failClosed = options.failClosed !== false;

  return async function pubsignFetch(input, init = {}) {
    const rawUrl = typeof input === "string" ? input : (input instanceof URL ? input.href : input.url);
    const url = new URL(rawUrl);
    const domain = url.hostname.toLowerCase().replace(/\.$/, "");
    const headers = new Headers(init.headers || {});
    if (!headers.has("Accept-Signature")) headers.set("Accept-Signature", "pubsign");

    if (options.verifyBeforeRead) {
      if (failClosed && url.protocol !== "https:") {
        throw new Error(`Public Sign requires https:// (refused ${url.protocol} for ${domain})`);
      }
      const checkRes = await baseFetch(`${checkEndpoint}?domain=${encodeURIComponent(domain)}`, {
        cache: "no-store",
        signal: AbortSignal.timeout(5000)
      });
      let verdict = null;
      try { verdict = await checkRes.json(); } catch {}
      if (failClosed && (!checkRes.ok || !verdict || !verdict.ok)) {
        const failedCheck = verdict && Array.isArray(verdict.checks) ? verdict.checks.find((c) => c && !c.ok) : null;
        const reason = (verdict && (verdict.detail || verdict.error)) || (failedCheck && (failedCheck.detail || failedCheck.id)) || ("HTTP " + checkRes.status);
        throw new Error(`Public Sign check failed for ${domain}: ${reason}`);
      }
    }
    const resp = await baseFetch(input, { ...init, headers });
    if (options.verifyBeforeRead && failClosed && resp && resp.url) {
      try {
        const finalHost = new URL(resp.url).hostname.toLowerCase().replace(/\.$/, "");
        if (finalHost && finalHost !== domain) {
          throw new Error(`Cross-origin redirect blocked by Public Sign (${domain} -> ${finalHost})`);
        }
      } catch (err) {
        if (err && String(err.message || "").startsWith("Cross-origin redirect blocked")) throw err;
      }
    }
    return resp;
  };
}

export function sanitizeUntrustedText(text) {
  return String(text || "").replace(NEG06_BIDI, "");
}
