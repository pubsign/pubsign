#!/usr/bin/env node
/**
 * Public Sign (_pubsign) CLI — zero-dependency adoption & checking tool.
 *
 * Commands:
 *   pubsign init <domain> [--out <dir>] [--kid <key-id>]
 *   pubsign check <domain> [--json]
 */

import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { checkLiveDomain } from "../src/index.mjs";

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

function printHelp() {
  console.log(`Public Sign (_pubsign) CLI

Usage:
  pubsign init <domain> [--out <dir>] [--kid <id>] [--dry-run] [--force]
                                                     Generate Ed25519 keypair, DNS TXT, and /.well-known/pubsign
  pubsign check <domain> [--json]                    Run a live DNSSEC + RFC 9421/9530 check on a public domain
  pubsign doctor <domain> [--json]                   Run full 8-point diagnostic with CDN warnings and fix hints
  pubsign --version                                  Print CLI version
  pubsign --help                                     Show this help message

Examples:
  npx pubsign init example.com
  npx pubsign init example.com --dry-run
  npx pubsign check pubsign.org
  npx pubsign doctor example.com
`);
}

function cmdInit(args) {
  const dryRun = args.includes("--dry-run");
  const force = args.includes("--force");
  const domain = cleanDomain(args.find((a) => !a.startsWith("-")) || "");
  if (!domain || !domain.includes(".")) {
    console.error("Error: provide a public domain name, e.g. `pubsign init example.com`");
    process.exit(1);
  }
  const outIdx = args.indexOf("--out");
  const outDir = resolve(outIdx !== -1 && args[outIdx + 1] ? args[outIdx + 1] : ".");
  const kidIdx = args.indexOf("--kid");
  const year = new Date().getUTCFullYear();
  const kid = (kidIdx !== -1 && args[kidIdx + 1]) ? args[kidIdx + 1] : `${domain.split(".")[0]}-${year}-1`;

  const privPath = join(outDir, "pubsign-private.pem");
  const docPath = join(outDir, "well-known-pubsign.json");
  if (!dryRun && !force && existsSync(privPath)) {
    console.error(`Error: ${privPath} already exists. Refusing to overwrite an existing signing key (pass --force to replace or --kid for a rotation key).`);
    process.exit(1);
  }

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwkPub = publicKey.export({ format: "jwk" });
  const privPem = privateKey.export({ format: "pem", type: "pkcs8" });

  const jwksUrl = `https://${domain}/.well-known/pubsign`;
  const dnsTxt = `v=pubsign1; alg=ed25519; k=${jwkPub.x}; jwks=${jwksUrl}`;
  if (Buffer.byteLength(dnsTxt, "utf8") > 254) {
    console.error(`Error: generated _pubsign TXT exceeds 254-octet limit (${Buffer.byteLength(dnsTxt, "utf8")} bytes).`);
    process.exit(1);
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
        status: "active",
      },
    ],
  };

  if (!dryRun) {
    mkdirSync(outDir, { recursive: true });
    writeFileSync(privPath, privPem, { mode: 0o600 });
    writeFileSync(docPath, JSON.stringify(wellKnownDoc, null, 2) + "\n", "utf8");
  }

  console.log(`${dryRun ? "[dry-run] " : ""}Generated Public Sign (_pubsign) assets for ${domain}:\n`);
  console.log(`1. Private key (KEEP SECRET, never commit):`);
  console.log(`   ${dryRun ? "(not written in --dry-run mode)" : privPath}\n`);
  console.log(`2. Host this JSON at ${jwksUrl} (HTTP 200, zero redirects, Cache-Control: no-store):`);
  console.log(`   ${dryRun ? "(not written in --dry-run mode)" : docPath}\n`);
  console.log(`3. Publish this DNS TXT record (enable DNSSEC on ${domain}):`);
  console.log(`   _pubsign.${domain}. 300 IN TXT "${dnsTxt}"\n`);
  console.log(`4. Check your live setup:`);
  console.log(`   npx pubsign check ${domain}`);
}

async function cmdCheck(args) {
  const jsonFlag = args.includes("--json");
  const domain = cleanDomain(args.find((a) => !a.startsWith("-")) || "");
  if (!domain || !domain.includes(".")) {
    console.error("Error: provide a public domain name, e.g. `pubsign check trooth.co`");
    process.exit(1);
  }
  const result = await checkLiveDomain(domain);
  if (jsonFlag) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`Domain:  ${result.domain || domain}`);
    console.log(`Status:  ${result.ok ? "PASS" : "FAIL"}`);
    if (typeof result.dnssecAd === "boolean") {
      console.log(`DNSSEC:  ${result.dnssecAd ? "AD=true" : "AD=false"}`);
    }
    if (result.error) {
      console.log(`Error:   ${result.error}`);
    }
    if (result.detail) {
      console.log(`Detail:  ${result.detail}`);
    }
  }
  process.exit(result.ok ? 0 : 1);
}

const FIX_HINTS = {
  cname_free: "Remove CNAME on _pubsign.<domain> and publish a direct TXT record.",
  dnssec_ad: "Enable DNSSEC at your DNS host / registrar so the AD bit is true.",
  dns_txt: "Publish: _pubsign.<domain>. 300 IN TXT \"v=pubsign1; alg=ed25519; k=<pubkey>; jwks=https://<domain>/.well-known/pubsign\"",
  jwks_origin: "Set jwks= to https://<domain>/.well-known/pubsign on the exact same origin.",
  http_fetch: "Serve /.well-known/pubsign with HTTP 200 and zero 301/308 redirects.",
  jwks_match: "Ensure keys[].x in /.well-known/pubsign matches the exact k= key in DNS.",
  content_digest: "Disable CDN Auto Minify / body mutation and sign exact wire bytes with createPubsignSigner().",
  rfc9421_signature: "Set Cache-Control: no-store, no-transform (no stale-while-revalidate) and pass authority if behind a proxy."
};

async function cmdDoctor(args) {
  const jsonFlag = args.includes("--json");
  const domain = cleanDomain(args.find((a) => !a.startsWith("-")) || "");
  if (!domain || !domain.includes(".")) {
    console.error("Error: provide a public domain name, e.g. `pubsign doctor pubsign.org`");
    process.exit(1);
  }
  const res = await fetch(`https://pubsign.org/api/v1/check?domain=${encodeURIComponent(domain)}`, {
    cache: "no-store",
    headers: { Accept: "application/json", "Cache-Control": "no-cache" },
    signal: AbortSignal.timeout(8000)
  });
  const data = await res.json();
  if (jsonFlag) {
    console.log(JSON.stringify(data, null, 2));
    process.exit(data.ok ? 0 : 1);
  }
  console.log(`Public Sign Doctor: ${data.domain || domain}`);
  console.log(`Overall: ${data.ok ? "PASS (all checks healthy)" : "FAIL"}`);
  if (data.kid) console.log(`Key ID:  ${data.kid}`);
  console.log("");
  for (const c of (data.checks || [])) {
    console.log(`  [${c.ok ? "PASS" : "FAIL"}] ${c.id}: ${c.detail}`);
    if (!c.ok && FIX_HINTS[c.id]) {
      console.log(`         Fix: ${FIX_HINTS[c.id].replace(/<domain>/g, data.domain || domain)}`);
    }
  }
  if (Array.isArray(data.warnings) && data.warnings.length) {
    console.log("\nWarnings:");
    for (const w of data.warnings) console.log(`  [WARN] ${w}`);
  }
  if (!data.ok) {
    console.log(`\nTroubleshooting guide: https://docs.pubsign.org/quickstart#troubleshooting`);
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
} else if (cmd === "check") {
  cmdCheck(rest).catch((err) => {
    console.error(err && err.message ? err.message : String(err));
    process.exit(1);
  });
} else if (cmd === "doctor") {
  cmdDoctor(rest).catch((err) => {
    console.error(err && err.message ? err.message : String(err));
    process.exit(1);
  });
} else {
  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(1);
}
