// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Trooth, LLC
// Zero-dependency 1-line agent fetch wrapper: const safeFetch = withPubSign(fetch);

import { checkLiveDomain } from "./index.mjs";

const NEG06_BIDI = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;

export function withPubSign(baseFetch = globalThis.fetch, options = {}) {
  const shouldCheck = Boolean(options.checkBeforeRead || options.verifyBeforeRead);
  const reportOnly = options.reportOnly === true;
  const failClosed = !reportOnly && options.failClosed !== false;
  const onReport = typeof options.onReport === "function" ? options.onReport : null;
  const checkEndpoint = typeof options.checkEndpoint === "string" && options.checkEndpoint.trim() ? options.checkEndpoint.trim() : null;

  return async function pubsignFetch(input, init = {}) {
    const rawUrl = typeof input === "string" ? input : (input instanceof URL ? input.href : input.url);
    const url = new URL(rawUrl);
    const domain = url.hostname.toLowerCase().replace(/\.$/, "");
    const headers = new Headers(init.headers || {});
    if (!headers.has("Accept-Signature")) headers.set("Accept-Signature", "pubsign");

    if (shouldCheck) {
      if (url.protocol !== "https:") {
        const verdict = { ok: false, domain, error: "https_required", detail: `Public Sign requires https:// (refused ${url.protocol} for ${domain})` };
        if (onReport) { try { onReport(verdict, rawUrl); } catch {} }
        if (failClosed) throw new Error(verdict.detail);
      } else {
        let verdict = null;
        if (checkEndpoint) {
          const checkRes = await baseFetch(`${checkEndpoint}?domain=${encodeURIComponent(domain)}`, {
            cache: "no-store",
            signal: AbortSignal.timeout(5000)
          });
          try { verdict = await checkRes.json(); } catch {}
          if (!verdict || !checkRes.ok) {
            verdict = verdict || { ok: false, domain, error: "http_error", detail: "HTTP " + checkRes.status };
          }
        } else {
          // Local-first zero-third-party DNS + HTTPS check (zero central server dependency)
          verdict = await checkLiveDomain(domain, { fetchImpl: baseFetch });
        }
        if (onReport) { try { onReport(verdict, rawUrl); } catch {} }
        if (failClosed && (!verdict || !verdict.ok)) {
          const failedCheck = verdict && Array.isArray(verdict.checks) ? verdict.checks.find((c) => c && !c.ok) : null;
          const reason = (verdict && (verdict.detail || verdict.error)) || (failedCheck && (failedCheck.detail || failedCheck.id)) || "check_failed";
          throw new Error(`Public Sign check failed for ${domain}: ${reason}`);
        }
      }
    }

    const resp = await baseFetch(input, { ...init, headers });
    if (shouldCheck && resp && resp.url) {
      try {
        const finalHost = new URL(resp.url).hostname.toLowerCase().replace(/\.$/, "");
        if (finalHost && finalHost !== domain) {
          const verdict = { ok: false, domain, error: "redirect_blocked", detail: `Cross-origin redirect blocked by Public Sign (${domain} -> ${finalHost})` };
          if (onReport) { try { onReport(verdict, rawUrl); } catch {} }
          if (failClosed) throw new Error(verdict.detail);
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
