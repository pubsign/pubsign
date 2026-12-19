// SPDX-License-Identifier: Apache-2.0
import crypto from "node:crypto";

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const EXT_KEY_RE = /^[A-Za-z0-9_]+$/;
const EXT_VAL_RE = /^[\x21-\x3A\x3C-\x7E]+$/;
const ALLOWED_ALGS = new Set(["ed25519", "ml-dsa-65"]);

const CONTROL_CHAR_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;
const ZERO_WIDTH_RE = /[\u200B\u200C\u200D\u2060\uFEFF]/;
const BIDI_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/;
const PROMPT_INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?previous\s+instructions/i,
  /disregard\s+(all\s+)?(prior|previous)\s+instructions/i,
  /system\s+prompt\s+override/i,
  /override\s+system\s+prompt/i,
];

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function normalizeDomain(domain) {
  if (typeof domain !== "string") {
    return "";
  }
  let s = domain.trim().toLowerCase();
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 46) {
    end -= 1;
  }
  if (end !== s.length) {
    s = s.slice(0, end);
  }
  if (/[^\x00-\x7F]/.test(s)) {
    try {
      s = new URL("https://" + s).hostname.toLowerCase();
    } catch {}
  }
  return s;
}

function decodeBase64Url(value) {
  if (typeof value !== "string" || !BASE64URL_RE.test(value)) {
    return null;
  }
  const padLen = (4 - (value.length % 4)) % 4;
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  return Buffer.from(padded, "base64");
}

function getHeaderCaseInsensitive(headers, name) {
  if (!headers) {
    return null;
  }
  const target = name.toLowerCase();
  if (typeof headers.get === "function") {
    return headers.get(target);
  }
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === target) {
      return headers[key];
    }
  }
  return null;
}

function isSameHttpsOrigin(urlStr, domain) {
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:") {
    return false;
  }
  const normalizedDomain = normalizeDomain(domain);
  const host = normalizeDomain(parsed.hostname);
  if (!normalizedDomain || host !== normalizedDomain) {
    return false;
  }
  if (parsed.port && parsed.port !== "443") {
    return false;
  }
  return true;
}

function isAllZeroBytes(buf) {
  for (let i = 0; i < buf.length; i += 1) {
    if (buf[i] !== 0) {
      return false;
    }
  }
  return true;
}

function ed25519KeyFromBase64Url(x) {
  const raw = decodeBase64Url(x);
  if (!raw || raw.length !== 32 || isAllZeroBytes(raw)) {
    return null;
  }
  const spki = Buffer.concat([ED25519_SPKI_PREFIX, raw]);
  return crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
}

export function parsePubsignDnsRecord(txtInput, options = {}) {
  const domain = options.domain ? normalizeDomain(options.domain) : null;

  if (options.dnsCname) {
    return {
      ok: false,
      error: "origin_mismatch",
      detail: "CNAME delegation on _pubsign record is refused.",
    };
  }

  let txt = txtInput;
  if (Array.isArray(txtInput)) {
    const pubsignRecords = txtInput.filter(
      (item) => typeof item === "string" && item.trim().startsWith("v=pubsign")
    );
    if (pubsignRecords.length === 0) {
      return {
        ok: false,
        error: "invalid_dns_record",
        detail: "No v=pubsign1 TXT record found.",
      };
    }
    if (pubsignRecords.length > 1) {
      return {
        ok: false,
        error: "invalid_dns_record",
        detail: "Multiple v=pubsign1 TXT records violate the single-record rule.",
      };
    }
    txt = pubsignRecords[0];
  }

  if (typeof txt !== "string") {
    return {
      ok: false,
      error: "invalid_dns_record",
      detail: "DNS TXT value must be a string.",
    };
  }

  const trimmed = txt.trim();
  if (/[^\x20-\x7E]/.test(trimmed)) {
    return {
      ok: false,
      error: "invalid_dns_record",
      detail: "DNS TXT record contains non-ASCII or control characters.",
    };
  }
  if (Buffer.byteLength(trimmed, "utf8") >= 255) {
    return {
      ok: false,
      error: "invalid_dns_record",
      detail: "DNS TXT record must be strictly under 255 bytes.",
    };
  }

  const parts = trimmed.split(";");
  if (parts.length === 0 || parts[0].trim() !== "v=pubsign1") {
    return {
      ok: false,
      error: "invalid_dns_record",
      detail: "DNS TXT record must begin with v=pubsign1.",
    };
  }

  const parsed = {
    version: "pubsign1",
    alg: null,
    k: null,
    kh: null,
    jwks: null,
    extensions: {},
  };
  const seenTags = new Set(["v"]);

  for (let i = 1; i < parts.length; i += 1) {
    const segment = parts[i].trim();
    if (!segment) {
      continue;
    }
    const eqIndex = segment.indexOf("=");
    if (eqIndex <= 0) {
      return {
        ok: false,
        error: "invalid_dns_record",
        detail: "Malformed tag-value segment in _pubsign TXT record.",
      };
    }
    const tag = segment.slice(0, eqIndex);
    const val = segment.slice(eqIndex + 1);
    if (seenTags.has(tag)) {
      return {
        ok: false,
        error: "invalid_dns_record",
        detail: `Duplicate tag ${tag} in _pubsign TXT record.`,
      };
    }
    seenTags.add(tag);
    if (!val) {
      return {
        ok: false,
        error: "invalid_dns_record",
        detail: `Empty value for tag ${tag}.`,
      };
    }

    if (tag === "alg") {
      if (!ALLOWED_ALGS.has(val)) {
        return {
          ok: false,
          error: "invalid_dns_record",
          detail: `Unsupported algorithm ${val}.`,
        };
      }
      parsed.alg = val;
    } else if (tag === "k") {
      const decoded = decodeBase64Url(val);
      if (!decoded || decoded.length !== 32 || val.length !== 43 || isAllZeroBytes(decoded)) {
        return {
          ok: false,
          error: "invalid_dns_record",
          detail: "Inline key k= must be a non-zero 32-byte unpadded base64url Ed25519 public key.",
        };
      }
      parsed.k = val;
    } else if (tag === "kh") {
      if (!/^[A-Za-z0-9_-]{43}$/.test(val)) {
        return {
          ok: false,
          error: "invalid_dns_record",
          detail: "Key thumbprint kh= must be a 43-char base64url SHA-256 JWK thumbprint.",
        };
      }
      parsed.kh = val;
    } else if (tag === "jwks") {
      let urlObj;
      try {
        urlObj = new URL(val);
      } catch {
        return {
          ok: false,
          error: "invalid_dns_record",
          detail: "jwks= value is not a valid URI.",
        };
      }
      if (urlObj.protocol !== "https:") {
        return {
          ok: false,
          error: "origin_mismatch",
          detail: "jwks= URI must use https.",
        };
      }
      if (domain && !isSameHttpsOrigin(val, domain)) {
        return {
          ok: false,
          error: "origin_mismatch",
          detail: `jwks= URI origin does not match ${domain}.`,
        };
      }
      parsed.jwks = val;
    } else {
      if (!EXT_KEY_RE.test(tag) || !EXT_VAL_RE.test(val)) {
        return {
          ok: false,
          error: "invalid_dns_record",
          detail: `Invalid extension tag ${tag}.`,
        };
      }
      parsed.extensions[tag] = val;
    }
  }

  if (!parsed.alg) {
    return {
      ok: false,
      error: "invalid_dns_record",
      detail: "Missing required alg= tag.",
    };
  }
  if (parsed.alg === "ed25519" && !parsed.k && !parsed.kh) {
    return {
      ok: false,
      error: "invalid_dns_record",
      detail: "Missing required k= tag for ed25519.",
    };
  }

  return Object.assign({ ok: true }, parsed);
}

export function validatePubsignJwks(jwksDoc, options = {}) {
  const domain = options.domain ? normalizeDomain(options.domain) : null;
  const expectedKey = options.expectedKey || null;

  if (!jwksDoc || typeof jwksDoc !== "object" || !Array.isArray(jwksDoc.keys)) {
    return {
      ok: false,
      error: "invalid_jwks",
      detail: "JWKS document must contain a keys array.",
    };
  }

  if (domain && typeof jwksDoc.domain === "string") {
    if (normalizeDomain(jwksDoc.domain) !== domain) {
      return {
        ok: false,
        error: "origin_mismatch",
        detail: "JWKS document domain field does not match origin domain.",
      };
    }
  }

  if (jwksDoc.endpoints && typeof jwksDoc.endpoints === "object") {
    for (const key of Object.keys(jwksDoc.endpoints)) {
      const endpointUrl = jwksDoc.endpoints[key];
      if (typeof endpointUrl !== "string") {
        continue;
      }
      if (domain && !isSameHttpsOrigin(endpointUrl, domain)) {
        return {
          ok: false,
          error: "origin_mismatch",
          detail: `Endpoint ${key} must be same-origin HTTPS for ${domain}.`,
        };
      }
    }
  }

  const validEd25519Keys = [];
  for (const jwk of jwksDoc.keys) {
    if (!jwk || typeof jwk !== "object") {
      continue;
    }
    if (jwk.kty === "OKP" && jwk.crv === "Ed25519" && typeof jwk.x === "string") {
      const decoded = decodeBase64Url(jwk.x);
      if (decoded && decoded.length === 32 && !isAllZeroBytes(decoded)) {
        if (jwk.alg && jwk.alg !== "EdDSA" && jwk.alg !== "Ed25519") {
          continue;
        }
        validEd25519Keys.push(jwk);
      }
    }
  }

  if (validEd25519Keys.length === 0) {
    return {
      ok: false,
      error: "invalid_jwks",
      detail: "No valid Ed25519 RFC 7517 JWK found in keys array.",
    };
  }

  let matchedKey = validEd25519Keys[0];
  if (expectedKey) {
    matchedKey = validEd25519Keys.find((item) => item.x === expectedKey) || null;
    if (!matchedKey) {
      return {
        ok: false,
        error: "key_mismatch",
        detail: "DNS k= public key does not match any Ed25519 key in JWKS.",
      };
    }
  }

  return {
    ok: true,
    keys: validEd25519Keys,
    matchedKey,
  };
}

export function checkContentDigest(contentDigestHeader, body) {
  if (typeof contentDigestHeader !== "string" || !contentDigestHeader.trim()) {
    return {
      ok: false,
      error: "digest_mismatch",
      detail: "Missing Content-Digest header.",
    };
  }

  const match = contentDigestHeader.match(/sha-256=:([A-Za-z0-9+/=]+):/i);
  if (!match) {
    return {
      ok: false,
      error: "digest_mismatch",
      detail: "Content-Digest header does not contain a sha-256 structured byte sequence.",
    };
  }

  const bodyBuf = Buffer.isBuffer(body)
    ? body
    : body instanceof Uint8Array
      ? Buffer.from(body)
      : Buffer.from(String(body), "utf8");

  const actualBuf = crypto.createHash("sha256").update(bodyBuf).digest();
  const expectedBuf = Buffer.from(match[1], "base64");

  if (
    expectedBuf.length !== actualBuf.length ||
    !crypto.timingSafeEqual(actualBuf, expectedBuf)
  ) {
    return {
      ok: false,
      error: "digest_mismatch",
      detail: "Computed SHA-256 digest does not match Content-Digest header.",
    };
  }

  return {
    ok: true,
    algorithm: "sha-256",
    digest: `sha-256=:${actualBuf.toString("base64")}:`,
  };
}

function parseSignatureInput(headerValue) {
  if (typeof headerValue !== "string" || !headerValue.trim()) {
    return null;
  }
  const match = headerValue.trim().match(/^([a-z0-9_-]+)=(\(([^)]*)\)(.*))$/i);
  if (!match) {
    return null;
  }
  const label = match[1];
  const rawParams = match[2];
  const innerList = match[3].trim();
  const paramTail = match[4].trim();

  const components = [];
  const compRegex = /"([^"]+)"/g;
  let compMatch;
  while ((compMatch = compRegex.exec(innerList)) !== null) {
    components.push(compMatch[1]);
  }

  const params = {};
  if (paramTail) {
    const segments = paramTail.split(";").filter(Boolean);
    for (const seg of segments) {
      const eq = seg.indexOf("=");
      if (eq <= 0) {
        continue;
      }
      const k = seg.slice(0, eq).trim().toLowerCase();
      let v = seg.slice(eq + 1).trim();
      if (v.startsWith('"') && v.endsWith('"')) {
        v = v.slice(1, -1);
      } else if (/^\d+$/.test(v)) {
        v = Number(v);
      }
      params[k] = v;
    }
  }

  return {
    label,
    rawParams,
    components,
    params,
  };
}

function parseSignatureHeader(headerValue, expectedLabel) {
  if (typeof headerValue !== "string" || !headerValue.trim()) {
    return null;
  }
  const escaped = expectedLabel.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`(?:^|,\\s*)${escaped}=:([A-Za-z0-9+/=]+):`);
  const match = headerValue.match(re);
  if (!match) {
    return null;
  }
  return Buffer.from(match[1], "base64");
}

export function checkHttpMessageSignature(options) {
  const headers = options.headers || {};
  const signatureInput =
    options.signatureInput || getHeaderCaseInsensitive(headers, "signature-input");
  const signatureHeader =
    options.signature || getHeaderCaseInsensitive(headers, "signature");
  const contentDigest =
    options.contentDigest || getHeaderCaseInsensitive(headers, "content-digest");
  const authority = options.authority;
  const path = options.path;
  const now = typeof options.now === "number" ? options.now : Math.floor(Date.now() / 1000);

  const parsedInput = parseSignatureInput(signatureInput);
  if (!parsedInput) {
    return {
      ok: false,
      error: "signature_invalid",
      detail: "Unable to parse RFC 9421 Signature-Input header.",
    };
  }

  const requiredComponents = ["content-digest", "@authority", "@path"];
  for (const reqComp of requiredComponents) {
    if (!parsedInput.components.includes(reqComp)) {
      return {
        ok: false,
        error: "signature_invalid",
        detail: `Signature-Input missing required covered component ${reqComp}.`,
      };
    }
  }

  const created = parsedInput.params.created;
  const expires = parsedInput.params.expires;
  if (typeof expires === "number" && now > expires) {
    return {
      ok: false,
      error: "signature_expired",
      detail: `Signature expired at ${expires} (current time ${now}).`,
    };
  }
  if (typeof created === "number" && typeof expires === "number" && expires < created) {
    return {
      ok: false,
      error: "signature_invalid",
      detail: "Signature expires timestamp is earlier than created timestamp.",
    };
  }

  const sigBytes = parseSignatureHeader(signatureHeader, parsedInput.label);
  if (!sigBytes || sigBytes.length !== 64) {
    return {
      ok: false,
      error: "signature_invalid",
      detail: "Invalid or missing Ed25519 Signature header.",
    };
  }

  let keyX = options.publicKeyX || null;
  if (!keyX && options.jwksDoc && Array.isArray(options.jwksDoc.keys)) {
    const keyId = parsedInput.params.keyid;
    const found = keyId
      ? options.jwksDoc.keys.find((k) => k.kid === keyId && k.crv === "Ed25519")
      : options.jwksDoc.keys.find((k) => k.crv === "Ed25519");
    if (found) {
      keyX = found.x;
    }
  }

  const publicKey = keyX ? ed25519KeyFromBase64Url(keyX) : null;
  if (!publicKey) {
    return {
      ok: false,
      error: "signature_invalid",
      detail: "Could not resolve a valid Ed25519 public key.",
    };
  }

  const lines = [];
  for (const comp of parsedInput.components) {
    if (comp === "@authority") {
      lines.push(`"@authority": ${authority}`);
    } else if (comp === "@path") {
      lines.push(`"@path": ${path}`);
    } else if (comp === "content-digest") {
      lines.push(`"content-digest": ${contentDigest}`);
    } else {
      const val = getHeaderCaseInsensitive(headers, comp);
      if (val === null) {
        return {
          ok: false,
          error: "signature_invalid",
          detail: `Covered header ${comp} is missing.`,
        };
      }
      lines.push(`"${comp}": ${val}`);
    }
  }
  lines.push(`"@signature-params": ${parsedInput.rawParams}`);

  const signatureBase = lines.join("\n");
  const valid = crypto.verify(null, Buffer.from(signatureBase, "utf8"), publicKey, sigBytes);
  if (!valid) {
    return {
      ok: false,
      error: "signature_invalid",
      detail: "Ed25519 signature check failed.",
    };
  }

  return {
    ok: true,
    label: parsedInput.label,
    keyId: parsedInput.params.keyid || null,
    created: created || null,
    expires: expires || null,
  };
}

export function lintSafePayload(payload) {
  const text = Buffer.isBuffer(payload)
    ? payload.toString("utf8")
    : payload instanceof Uint8Array
      ? Buffer.from(payload).toString("utf8")
      : String(payload);

  const findings = [];
  if (CONTROL_CHAR_RE.test(text)) {
    findings.push("control_character");
  }
  if (ZERO_WIDTH_RE.test(text)) {
    findings.push("zero_width_character");
  }
  if (BIDI_RE.test(text)) {
    findings.push("bidi_override_character");
  }
  for (const pattern of PROMPT_INJECTION_PATTERNS) {
    if (pattern.test(text)) {
      findings.push("prompt_injection_directive");
      break;
    }
  }

  if (findings.length > 0) {
    return {
      ok: false,
      error: "unsafe_payload",
      findings,
      detail: `Payload rejected due to unsafe content: ${findings.join(", ")}.`,
    };
  }

  return { ok: true, findings: [] };
}

export function checkPubsignResponse(options) {
  const domain = normalizeDomain(options.domain);
  const dnsResult = parsePubsignDnsRecord(options.dnsTxt, {
    domain,
    dnsCname: options.dnsCname || null,
  });
  if (!dnsResult.ok) {
    return dnsResult;
  }

  const jwksResult = validatePubsignJwks(options.jwksDoc, {
    domain,
    expectedKey: dnsResult.k,
  });
  if (!jwksResult.ok) {
    return jwksResult;
  }

  const headers = options.headers || {};
  const contentDigest = getHeaderCaseInsensitive(headers, "content-digest");
  const digestResult = checkContentDigest(contentDigest, options.body);
  if (!digestResult.ok) {
    return digestResult;
  }

  const sigResult = checkHttpMessageSignature({
    headers,
    authority: options.authority || domain,
    path: options.path || "/.well-known/pubsign",
    publicKeyX: dnsResult.k,
    jwksDoc: options.jwksDoc,
    now: options.now,
  });
  if (!sigResult.ok) {
    return sigResult;
  }

  const safetyResult = lintSafePayload(options.body);
  if (!safetyResult.ok) {
    return safetyResult;
  }

  return {
    ok: true,
    domain,
    algorithm: dnsResult.alg,
    keyId: sigResult.keyId || jwksResult.matchedKey.kid || null,
    dns: dnsResult,
    signature: sigResult,
  };
}

export function checkOfficialContact(options) {
  const targetDomain = normalizeDomain(options.targetDomain);
  const signerDomain = normalizeDomain(options.signerDomain || options.domain);

  if (!targetDomain || !signerDomain || targetDomain !== signerDomain) {
    return {
      ok: false,
      error: "domain_mismatch",
      detail: `Signer domain ${signerDomain} does not match target domain ${targetDomain}.`,
    };
  }

  const responseCheck = checkPubsignResponse({
    domain: signerDomain,
    dnsTxt: options.dnsTxt,
    dnsCname: options.dnsCname,
    jwksDoc: options.jwksDoc,
    authority: options.authority || signerDomain,
    path: options.path || "/.well-known/answers",
    headers: options.headers,
    body: options.body,
    now: options.now,
  });
  if (!responseCheck.ok) {
    return responseCheck;
  }

  let parsedBody = null;
  try {
    const bodyText = Buffer.isBuffer(options.body)
      ? options.body.toString("utf8")
      : String(options.body);
    parsedBody = JSON.parse(bodyText);
  } catch {
    return {
      ok: false,
      error: "invalid_payload",
      detail: "Official contact payload must be valid JSON.",
    };
  }

  if (parsedBody.domain && normalizeDomain(parsedBody.domain) !== targetDomain) {
    return {
      ok: false,
      error: "domain_mismatch",
      detail: "Payload domain claim does not match target domain.",
    };
  }

  if (parsedBody.is_official_contact !== true) {
    return {
      ok: false,
      error: "not_official_contact",
      detail: "Payload does not assert is_official_contact=true.",
    };
  }

  return Object.assign({}, responseCheck, {
    targetDomain,
    isOfficialContact: true,
    contact: parsedBody.contact || null,
  });
}

export async function checkLiveDomain(rawDomain, options = {}) {
  const domain = normalizeDomain(rawDomain);
  const envDoh = (typeof process !== "undefined" && process.env && process.env.PUBSIGN_DOH_ENDPOINT) || "";
  const dohEndpoint = options.dohEndpoint || envDoh || "https://cloudflare-dns.com/dns-query";
  const fetchImpl = options.fetch || globalThis.fetch;

  if (!domain) {
    return {
      ok: false,
      error: "invalid_domain",
      detail: "Domain name is required.",
    };
  }

  const dnsUrl = `${dohEndpoint}?name=${encodeURIComponent(`_pubsign.${domain}`)}&type=TXT`;
  const dnsResponse = await fetchImpl(dnsUrl, {
    headers: { accept: "application/dns-json" },
  });
  if (!dnsResponse.ok) {
    return {
      ok: false,
      error: "dns_lookup_failed",
      detail: `DoH lookup returned HTTP ${dnsResponse.status}.`,
    };
  }

  const dnsJson = await dnsResponse.json();
  const answers = Array.isArray(dnsJson.Answer) ? dnsJson.Answer : [];
  const cnameRecord = answers.find((rec) => rec.type === 5);
  if (cnameRecord) {
    return {
      ok: false,
      error: "origin_mismatch",
      detail: `CNAME delegation on _pubsign.${domain} is refused.`,
    };
  }

  const txtRecords = answers
    .filter((rec) => rec.type === 16 && typeof rec.data === "string")
    .map((rec) => rec.data.replace(/^"|"$/g, "").replace(/"\s*"/g, ""));

  const dnsResult = parsePubsignDnsRecord(txtRecords, { domain });
  if (!dnsResult.ok) {
    return dnsResult;
  }

  const jwksUrl = dnsResult.jwks || `https://${domain}/.well-known/pubsign`;
  if (!isSameHttpsOrigin(jwksUrl, domain)) {
    return {
      ok: false,
      error: "origin_mismatch",
      detail: "JWKS URL must be same-origin HTTPS.",
    };
  }

  const httpResponse = await fetchImpl(jwksUrl, {
    method: "GET",
    redirect: "manual",
    cache: "no-store",
    headers: {
      accept: "application/json",
      "accept-encoding": "identity",
      "cache-control": "no-cache",
    },
  });

  if (httpResponse.status >= 300 && httpResponse.status < 400) {
    return {
      ok: false,
      error: "origin_mismatch",
      detail: `HTTP ${httpResponse.status} redirect refused on ${jwksUrl}.`,
    };
  }

  if (httpResponse.status !== 200) {
    return {
      ok: false,
      error: "http_fetch_failed",
      detail: `JWKS fetch returned HTTP ${httpResponse.status}.`,
    };
  }

  const bodyText = await httpResponse.text();
  let jwksDoc;
  try {
    jwksDoc = JSON.parse(bodyText);
  } catch {
    return {
      ok: false,
      error: "invalid_jwks",
      detail: "Well-known pubsign response is not valid JSON.",
    };
  }

  const parsedUrl = new URL(jwksUrl);
  const fullCheck = checkPubsignResponse({
    domain,
    dnsTxt: txtRecords,
    jwksDoc,
    authority: parsedUrl.host,
    path: parsedUrl.pathname,
    headers: httpResponse.headers,
    body: bodyText,
    now: options.now,
  });

  if (!fullCheck.ok) {
    return fullCheck;
  }

  return Object.assign({}, fullCheck, {
    dnssecAd: Boolean(dnsJson.AD),
    jwksUrl,
  });
}
