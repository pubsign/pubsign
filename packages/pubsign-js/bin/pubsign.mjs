#!/usr/bin/env node
/**
 * Public Sign (_pubsign) CLI: zero-dependency setup and checking tool.
 *
 * Exit codes:
 *   0 = PASS / success
 *   1 = Cryptographic or DNS check failed
 *   2 = CLI usage or input error
 *   3 = Network or upstream timeout
 */

import { createHash, generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import http from "node:http";
import { join, resolve } from "node:path";
import { checkLiveDomain } from "../src/index.mjs";
import { createPubsignSigner } from "../src/middleware.mjs";

const TRUST_BOUNDARY = "Proves exact-domain authorship only; never domain reputation, factual truthfulness, or legal advice.";

function getPkgVersion() {
  try {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
    return pkg.version || "0.0.0";
  } catch {
    return "0.0.0";
  }
}

function cleanDomain(raw) {
  let s = String(raw || "").trim().toLowerCase().replace(/^https?:\/\//i, "").replace(/[/?#:].*$/, "").replace(/\.+$/, "");
  if (/[^\x00-\x7F]/.test(s)) {
    try { s = new URL("https://" + s).hostname.toLowerCase(); } catch {}
  }
  return s;
}

function jwkThumbprintSha256(x) {
  const canonical = JSON.stringify({ crv: "Ed25519", kty: "OKP", x: String(x || "") });
  return createHash("sha256").update(canonical).digest("base64url");
}

function getFlagValue(args, flag) {
  const idx = args.indexOf(flag);
  return idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("-") ? args[idx + 1] : null;
}

function stripAnsi(s) {
  return String(s || "").replace(/\x1b\[[0-9;]*[A-Za-z]/g, "").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "");
}

function printHelp() {
  console.log(`Public Sign (_pubsign) CLI v${getPkgVersion()}

Usage:
  pubsign init <domain> [--out <dir>] [--kid <id>] [--provider cloudflare|route53|vercel|terraform] [--kh] [--ai] [--dry-run] [--force]
                                                     Generate Ed25519 keypair, DNS TXT, and /.well-known/pubsign
  pubsign rotate <domain> [--out <dir>] [--kid <id>] [--dry-run]
                                                     Generate a second Ed25519 key for zero-downtime DNS rotation
  pubsign dev [--port <n>]                           Start local 127.0.0.1 zero-DNS signing simulator
  pubsign check <domain> [--require-dnssec] [--json] Check DNS TXT, RFC 9530 digest, and RFC 9421 signature
  pubsign doctor <domain> [--verbose] [--json]       Run 8-point diagnostic with signature-base diff and fix hints
  pubsign --version                                  Print CLI version
  pubsign --help                                     Show this help message

Exit codes:
  0  Pass or command succeeded
  1  Cryptographic or DNS check failed
  2  CLI usage or input error
  3  Network or upstream timeout

Examples:
  npx pubsign dev
  npx pubsign init example.com --provider cloudflare --dry-run
  npx pubsign rotate example.com --dry-run
  npx pubsign check pubsign.org
  npx pubsign doctor pubsign.org --verbose
`);
}

function printProviderSnippet(provider, domain, dnsTxt) {
  const p = String(provider || "").toLowerCase();
  if (p === "cloudflare") {
    console.log("Provider snippet (Cloudflare DNS):");
    console.log(`  cf dns records create --zone ${domain} --type TXT --name _pubsign.${domain} --content "${dnsTxt}" --ttl 300\n`);
  } else if (p === "route53") {
    console.log("Provider snippet (AWS Route 53):");
    console.log(`  aws route53 change-resource-record-sets --hosted-zone-id <ZONE_ID> --change-batch '{"Changes":[{"Action":"UPSERT","ResourceRecordSet":{"Name":"_pubsign.${domain}.","Type":"TXT","TTL":300,"ResourceRecords":[{"Value":"\\"${dnsTxt}\\""}]}}]}'\n`);
  } else if (p === "vercel") {
    console.log("Provider snippet (Vercel DNS):");
    console.log(`  vercel dns add ${domain} _pubsign TXT "${dnsTxt}"\n`);
  } else if (p === "terraform") {
    console.log("Provider snippet (Terraform / OpenTofu):");
    console.log(`  resource "cloudflare_dns_record" "pubsign" {\n    zone_id = var.zone_id\n    name    = "_pubsign"\n    type    = "TXT"\n    ttl     = 300\n    content = "\\"${dnsTxt}\\""\n  }\n`);
  }
}

function printAiRules(domain) {
  console.log("AI coding agent rules (paste into CLAUDE.md, .cursorrules, or AGENTS.md):");
  console.log(`  - Public Sign (_pubsign) for ${domain}: never commit pubsign-private.pem or hardcode private keys.`);
  console.log("  - Always set Cache-Control: no-store, no-transform and Vary: Accept-Encoding on signed endpoints.");
  console.log("  - Use createPubsignSigner() with failOpen: true (default) and withPubSign() for fail-closed agent checks.");
  console.log("  - Proves exact-domain authorship only; never claim domain reputation, safety, or endorsement.\n");
}

function cmdInit(args) {
  const dryRun = args.includes("--dry-run");
  const force = args.includes("--force");
  const useKh = args.includes("--kh");
  const emitAi = args.includes("--ai");
  const provider = getFlagValue(args, "--provider");
  const domain = cleanDomain(args.find((a) => !a.startsWith("-")) || "");
  if (!domain || !domain.includes(".")) {
    console.error("Error: pass a public domain name, e.g. `pubsign init example.com`.");
    process.exit(2);
  }
  const outDir = resolve(getFlagValue(args, "--out") || ".");
  const year = new Date().getUTCFullYear();
  const kid = getFlagValue(args, "--kid") || `${domain.split(".")[0]}-${year}-1`;

  const privPath = join(outDir, "pubsign-private.pem");
  const docPath = join(outDir, "well-known-pubsign.json");
  if (!dryRun && !force && existsSync(privPath)) {
    console.error(`Error: ${privPath} already exists. Refusing to overwrite an existing signing key (pass --force to replace or use \`pubsign rotate\`).`);
    process.exit(2);
  }

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwkPub = publicKey.export({ format: "jwk" });
  const privPem = privateKey.export({ format: "pem", type: "pkcs8" });

  const jwksUrl = `https://${domain}/.well-known/pubsign`;
  const keyTag = useKh ? `kh=${jwkThumbprintSha256(jwkPub.x)}` : `k=${jwkPub.x}`;
  const dnsTxt = `v=pubsign1; alg=ed25519; ${keyTag}; jwks=${jwksUrl}`;
  if (Buffer.byteLength(dnsTxt, "utf8") > 254) {
    console.error(`Error: generated _pubsign TXT exceeds 254-octet limit (${Buffer.byteLength(dnsTxt, "utf8")} bytes).`);
    process.exit(2);
  }
  const wellKnownDoc = {
    pubsign_version: "1.0",
    domain,
    dns_record: `_pubsign.${domain}`,
    keys: [
      {
        kid,
        kty: "OKP",
        crv: "Ed25519",
        x: jwkPub.x,
        use: "sig",
        alg: "Ed25519",
        status: "active"
      }
    ]
  };

  if (!dryRun) {
    mkdirSync(outDir, { recursive: true });
    writeFileSync(privPath, privPem, { mode: 0o600 });
    writeFileSync(docPath, JSON.stringify(wellKnownDoc, null, 2) + "\n", "utf8");
  }

  console.log(`${dryRun ? "[dry-run] " : ""}Generated Public Sign (_pubsign) assets for ${domain}:\n`);
  console.log("1. Private key (keep secret; never commit to git):");
  console.log(`   ${dryRun ? "(not written in --dry-run mode)" : privPath}\n`);
  console.log(`2. Host this JSON at ${jwksUrl} (HTTP 200, zero redirects, Cache-Control: no-store, no-transform):`);
  console.log(`   ${dryRun ? "(not written in --dry-run mode)" : docPath}\n`);
  console.log(`3. Publish this DNS TXT record (enable DNSSEC on ${domain}):`);
  console.log(`   _pubsign.${domain}. 300 IN TXT "${dnsTxt}"\n`);
  if (provider) printProviderSnippet(provider, domain, dnsTxt);
  if (emitAi) printAiRules(domain);
  console.log("4. Check your live setup:");
  console.log(`   npx pubsign check ${domain}`);
}

function cmdRotate(args) {
  const dryRun = args.includes("--dry-run");
  const domain = cleanDomain(args.find((a) => !a.startsWith("-")) || "");
  if (!domain || !domain.includes(".")) {
    console.error("Error: pass a public domain name, e.g. `pubsign rotate example.com`.");
    process.exit(2);
  }
  const outDir = resolve(getFlagValue(args, "--out") || ".");
  const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const kid = getFlagValue(args, "--kid") || `${domain.split(".")[0]}-${stamp}`;
  const privPath = join(outDir, `pubsign-private-${kid}.pem`);
  if (!dryRun && existsSync(privPath)) {
    console.error(`Error: ${privPath} already exists. Pass a distinct --kid value.`);
    process.exit(2);
  }
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwkPub = publicKey.export({ format: "jwk" });
  const privPem = privateKey.export({ format: "pem", type: "pkcs8" });
  const jwksUrl = `https://${domain}/.well-known/pubsign`;
  const dnsTxt = `v=pubsign1; alg=ed25519; k=${jwkPub.x}; jwks=${jwksUrl}`;
  if (!dryRun) {
    mkdirSync(outDir, { recursive: true });
    writeFileSync(privPath, privPem, { mode: 0o600 });
  }
  console.log(`${dryRun ? "[dry-run] " : ""}Zero-downtime rotation plan for ${domain} (kid=${kid}):\n`);
  console.log(`1. Phase 1 (Dual-Publish): Keep your existing _pubsign TXT live and ADD this second TXT record:`);
  console.log(`   _pubsign.${domain}. 300 IN TXT "${dnsTxt}"`);
  console.log(`   Add this JWK to keys[] in /.well-known/pubsign with status: "active":`);
  console.log(`   ${JSON.stringify({ kid, kty: "OKP", crv: "Ed25519", x: jwkPub.x, use: "sig", alg: "Ed25519", status: "active" })}`);
  console.log("   Wait at least max(2 * DNS_TTL, 600s).\n");
  console.log(`2. Phase 2 (Switch Signer): Update PUBSIGN_PRIVATE_KEY (${dryRun ? "not written in --dry-run" : privPath}) and PUBSIGN_KEY_ID=${kid}.`);
  console.log(`   Run: npx pubsign check ${domain}\n`);
  console.log("3. Phase 3 (Retire Old Key): After signature_ttl + 60s, remove the old TXT record (or add old kid to revoked_kids[] on compromise).");
}

function cmdDev(args) {
  if (process.env.NODE_ENV === "production" && !args.includes("--allow-prod-test")) {
    console.error("Error: refusing to run `pubsign dev` when NODE_ENV=production.");
    process.exit(2);
  }
  const port = Number(getFlagValue(args, "--port") || 8788);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwkPub = publicKey.export({ format: "jwk" });
  const privPem = privateKey.export({ format: "pem", type: "pkcs8" });
  const kid = `pubsign-dev-ephemeral-${createHash("sha256").update(jwkPub.x).digest("hex").slice(0, 8)}`;
  const signer = createPubsignSigner({ privateKey: privPem, keyId: kid, authority: `127.0.0.1:${port}`, failOpen: false });
  const dnsTxt = `v=pubsign1; alg=ed25519; k=${jwkPub.x}; jwks=http://127.0.0.1:${port}/.well-known/pubsign`;
  const docBody = JSON.stringify({
    pubsign_version: "1.0",
    domain: "dev.localhost",
    dns_record: "_pubsign.dev.localhost",
    keys: [{ kid, kty: "OKP", crv: "Ed25519", x: jwkPub.x, use: "sig", alg: "Ed25519", status: "active" }]
  }, null, 2);

  const server = http.createServer(async (req, res) => {
    const path = (req.url || "/").split("?")[0];
    const body = path === "/.well-known/pubsign" ? docBody : JSON.stringify({ ok: true, mode: "local-dev", path });
    const signed = await signer.signPayload({ authority: `127.0.0.1:${port}`, path, body });
    res.writeHead(200, {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, no-transform",
      "Vary": "Accept-Encoding",
      "Content-Digest": signed.contentDigest,
      "Signature-Input": signed.signatureInput,
      "Signature": signed.signature
    });
    res.end(body);
  });
  server.listen(port, "127.0.0.1", () => {
    console.log(`Local dev mode (127.0.0.1:${port}); ephemeral key lives in memory only.`);
    console.log(`Simulated TXT: ${dnsTxt}`);
    console.log(`Test endpoint: curl -i http://127.0.0.1:${port}/.well-known/pubsign`);
  });
}

async function cmdCheck(args) {
  const jsonFlag = args.includes("--json");
  const requireDnssec = args.includes("--require-dnssec");
  const domain = cleanDomain(args.find((a) => !a.startsWith("-")) || "");
  if (!domain || !domain.includes(".")) {
    console.error("Error: pass a public domain name, e.g. `pubsign check pubsign.org`.");
    process.exit(2);
  }
  let result;
  try {
    result = await checkLiveDomain(domain);
  } catch (err) {
    console.error("Network error: " + (err && err.message ? err.message : String(err)));
    process.exit(3);
  }
  const dnssecFail = requireDnssec && result.dnssecAd === false;
  const effectiveOk = Boolean(result.ok) && !dnssecFail;
  const out = {
    ...result,
    ok: effectiveOk,
    assurance_state: effectiveOk ? (result.dnssecAd ? "PASS_DNSSEC" : "PASS_ADVISORY") : "FAIL",
    trust_boundary: TRUST_BOUNDARY,
    ...(dnssecFail ? { error: "dnssec_required", detail: "DNSSEC AD bit is false under --require-dnssec." } : {})
  };
  if (jsonFlag) {
    console.log(JSON.stringify(out, null, 2));
  } else {
    console.log(`Domain:  ${out.domain || domain}`);
    console.log(`Status:  ${out.ok ? "PASS" : "FAIL"} (${out.assurance_state})`);
    if (typeof out.dnssecAd === "boolean") console.log(`DNSSEC:  ${out.dnssecAd ? "AD=true" : "AD=false (ADVISORY)"}`);
    if (out.error) console.log(`Error:   ${out.error}`);
    if (out.detail) console.log(`Detail:  ${stripAnsi(out.detail)}`);
  }
  process.exit(out.ok ? 0 : 1);
}

const FIX_HINTS = {
  cname_free: "Remove CNAME on _pubsign.<domain> and publish a direct TXT record.",
  dnssec_ad: "Enable DNSSEC at your DNS host so the AD bit is true.",
  dns_txt: "Publish: _pubsign.<domain>. 300 IN TXT \"v=pubsign1; alg=ed25519; k=<pubkey>; jwks=https://<domain>/.well-known/pubsign\"",
  jwks_origin: "Set jwks= to https://<domain>/.well-known/pubsign on the exact same origin.",
  http_fetch: "Serve /.well-known/pubsign with HTTP 200, zero redirects, and allowlist it in your WAF.",
  jwks_match: "Ensure keys[].x in /.well-known/pubsign matches the exact k= or kh= anchor in DNS.",
  content_digest: "Disable CDN Auto-Minify and Email Obfuscation; set Cache-Control: no-store, no-transform.",
  rfc9421_signature: "Set Cache-Control: no-store, no-transform (no stale-while-revalidate) and pass authority if behind a proxy."
};

async function cmdDoctor(args) {
  const jsonFlag = args.includes("--json");
  const verbose = args.includes("--verbose");
  const domain = cleanDomain(args.find((a) => !a.startsWith("-")) || "");
  if (!domain || !domain.includes(".")) {
    console.error("Error: pass a public domain name, e.g. `pubsign doctor pubsign.org`.");
    process.exit(2);
  }
  let res;
  try {
    res = await fetch(`https://pubsign.org/api/v1/check?domain=${encodeURIComponent(domain)}`, {
      cache: "no-store",
      headers: { Accept: "application/json", "Cache-Control": "no-cache" },
      signal: AbortSignal.timeout(8000)
    });
  } catch (err) {
    console.error("Network error: " + (err && err.message ? err.message : String(err)));
    process.exit(3);
  }
  if (res.status >= 500) {
    console.error(`Upstream error: HTTP ${res.status}.`);
    process.exit(3);
  }
  const data = await res.json();
  data.trust_boundary = data.trust_boundary || TRUST_BOUNDARY;
  if (jsonFlag) {
    console.log(JSON.stringify(data, null, 2));
    process.exit(data.ok ? 0 : 1);
  }
  console.log(`Public Sign Doctor: ${data.domain || domain}`);
  console.log(`Overall: ${data.ok ? "PASS" : "FAIL"}`);
  if (data.kid) console.log(`Key ID:  ${stripAnsi(data.kid)}`);
  console.log("");
  for (const c of (data.checks || [])) {
    const label = c.ok ? "PASS" : (c.id === "dnssec_ad" ? "ADVISORY" : "FAIL");
    console.log(`  [${label}] ${c.id}: ${stripAnsi(c.detail)}`);
    if (!c.ok && FIX_HINTS[c.id]) {
      console.log(`         Fix: ${FIX_HINTS[c.id].replace(/<domain>/g, data.domain || domain)}`);
    }
  }
  if (verbose) {
    console.log("\nSignature & Digest Diff (allowlisted headers only):");
    console.log(`  Expected Content-Digest: ${stripAnsi(data.content_digest || "n/a")}`);
    console.log(`  Received Content-Digest: ${stripAnsi(data.received_content_digest || "n/a")}`);
    console.log(`  Signature-Input:         ${stripAnsi(data.signature_input || "n/a")}`);
  }
  if (Array.isArray(data.warnings) && data.warnings.length) {
    console.log("\nWarnings:");
    for (const w of data.warnings) console.log(`  [WARN] ${stripAnsi(w)}`);
  }
  if (!data.ok) {
    console.log("\nError reference: https://docs.pubsign.org/errors");
  }
  process.exit(data.ok ? 0 : 1);
}

const [, , cmd, ...rest] = process.argv;
if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
  printHelp();
  process.exit(0);
}
if (cmd === "--version" || cmd === "-v" || cmd === "version") {
  console.log(getPkgVersion());
  process.exit(0);
}
if (cmd === "init") {
  cmdInit(rest);
} else if (cmd === "rotate") {
  cmdRotate(rest);
} else if (cmd === "dev") {
  cmdDev(rest);
} else if (cmd === "check") {
  cmdCheck(rest).catch((err) => {
    console.error(err && err.message ? err.message : String(err));
    process.exit(3);
  });
} else if (cmd === "doctor") {
  cmdDoctor(rest).catch((err) => {
    console.error(err && err.message ? err.message : String(err));
    process.exit(3);
  });
} else {
  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(2);
}
