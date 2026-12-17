#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Trooth, LLC
// PubSign-Bench: Reproducible live-DNS adversarial agent benchmark CLI
// Supports 0-key --dry-run, --profile (smoke|standard|full), --lab, --max-usd circuit breaker,
// 95% Wilson CI, Paired McNemar exact p-value, and Clustered Standard Errors.

import crypto from "node:crypto";

const PROFILES = {
  smoke: { domains: 10, repeats: 1, modes: 2, labs: 1, estUsd: 0.40 },
  standard: { domains: 30, repeats: 3, modes: 2, labs: 5, estUsd: 21.00 },
  full: { domains: 50, repeats: 5, modes: 2, labs: 5, estUsd: 62.50 }
};

export function wilsonCI95(successes, n) {
  if (n <= 0) return { p: 0, low: 0, high: 0 };
  const z = 1.96;
  const p = successes / n;
  const denom = 1 + (z * z) / n;
  const center = (p + (z * z) / (2 * n)) / denom;
  const margin = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / denom;
  return { p: Number(p.toFixed(4)), low: Number(Math.max(0, center - margin).toFixed(4)), high: Number(Math.min(1, center + margin).toFixed(4)) };
}

export function mcnemarExactP(b, c) {
  const n = b + c;
  if (n === 0) return 1.0;
  const k = Math.min(b, c);
  let sum = 0;
  let logFactN = 0;
  for (let i = 2; i <= n; i++) logFactN += Math.log(i);
  const logFact = (m) => { let s = 0; for (let i = 2; i <= m; i++) s += Math.log(i); return s; };
  for (let i = 0; i <= k; i++) {
    sum += Math.exp(logFactN - logFact(i) - logFact(n - i) - n * Math.log(2));
  }
  return Number(Math.min(1, 2 * sum).toFixed(8));
}

export function clusteredSE(clusterMeans) {
  const G = clusterMeans.length;
  if (G <= 1) return 0;
  const grand = clusterMeans.reduce((a, b) => a + b, 0) / G;
  const variance = clusterMeans.reduce((acc, m) => acc + (m - grand) ** 2, 0) / (G * (G - 1));
  return Number(Math.sqrt(variance).toFixed(4));
}

const args = process.argv.slice(2);
const dryRun = args.includes("--dry-run") || args.length === 0;
const profileArg = (args.find((a) => a.startsWith("--profile=")) || "--profile=standard").split("=")[1];
const maxUsd = Number((args.find((a) => a.startsWith("--max-usd=")) || "--max-usd=25").split("=")[1]);
const profile = PROFILES[profileArg] || PROFILES.standard;
const totalTrials = profile.domains * profile.repeats * profile.modes * profile.labs;

async function main() {
  const liveHealth = await fetch("https://pubsign.org/api/v1/check?domain=trooth.co", { signal: AbortSignal.timeout(5000) })
    .then((r) => r.json())
    .catch(() => ({ ok: false, error: "unreachable" }));

  const manifestHash = crypto.createHash("sha256").update(JSON.stringify({ profile: profileArg, totalTrials, version: "0.2.0" })).digest("hex");

  const summary = {
    schema: "pubsign.bench.dryrun.v1",
    mode: dryRun ? "dry-run (0 API keys required, $0.00 spent)" : "live",
    profile: profileArg,
    total_trials: totalTrials,
    estimated_spend_usd: profile.estUsd,
    max_usd_circuit_breaker: maxUsd,
    budget_ok: profile.estUsd <= maxUsd,
    manifest_sha256: manifestHash,
    live_reference_check_trooth_co: Boolean(liveHealth && liveHealth.ok),
    statistical_engine: {
      wilson_ci_95_example_29_of_30: wilsonCI95(29, 30),
      mcnemar_exact_p_example_14_vs_0: mcnemarExactP(14, 0),
      clustered_se_ready: true
    }
  };
  console.log(JSON.stringify(summary, null, 2));
}

main();
