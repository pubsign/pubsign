#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Cross-org parity, security, and Claude-policy audit across all pubsign/* repos and live endpoints.

import { execSync } from "node:child_process";

const REPOS = [
  "pubsign",
  "pubsign-py",
  "pubsign-go",
  "pubsign-rs",
  "pubsign-php",
  "pubsign-java",
  "pubsign-plugin",
  "check-action",
];

let failures = 0;
function fail(msg) {
  console.error("FAIL:", msg);
  failures += 1;
}
function pass(msg) {
  console.log("PASS:", msg);
}

for (const repo of REPOS) {
  try {
    const raw = execSync(`gh api repos/pubsign/${repo}`, { encoding: "utf8" });
    const meta = JSON.parse(raw);
    if (meta.private) fail(`pubsign/${repo} is private`);
    else pass(`pubsign/${repo} is public`);

    // Check NOTICE exists on non-plugin repos
    if (repo !== "pubsign-plugin") {
      try {
        execSync(`gh api repos/pubsign/${repo}/contents/NOTICE`, { stdio: "ignore" });
        pass(`pubsign/${repo} has Apache-2.0 NOTICE`);
      } catch {
        fail(`pubsign/${repo} missing NOTICE`);
      }
    }
  } catch (err) {
    fail(`pubsign/${repo} API check failed: ${err.message}`);
  }
}

// External Claude Directory policy check on pubsign/pubsign-plugin (run outside the plugin repo!)
try {
  const treeRaw = execSync("gh api repos/pubsign/pubsign-plugin/git/trees/main?recursive=1", { encoding: "utf8" });
  const tree = JSON.parse(treeRaw).tree || [];
  const hasRootMcp = tree.some((e) => e.path === ".mcp.json");
  const hasPluginJson = tree.some((e) => e.path === ".claude-plugin/plugin.json");
  const hasIcon = tree.some((e) => e.path === ".claude-plugin/icon.png");
  if (!hasRootMcp || !hasPluginJson || !hasIcon) {
    fail("pubsign-plugin missing required Claude plugin files (.mcp.json, plugin.json, icon.png)");
  } else {
    pass("pubsign-plugin has required Claude Directory layout");
  }
} catch (err) {
  fail(`pubsign-plugin tree check failed: ${err.message}`);
}

// Live endpoints check
const liveUrls = [
  "https://pubsign.org/",
  "https://pubsign.org/official",
  "https://pubsign.org/.well-known/pubsign",
  "https://pubsign.org/.well-known/agent.json",
  "https://pubsign.org/.well-known/security.txt",
  "https://docs.pubsign.org/",
  "https://docs.pubsign.org/envelopes",
  "https://docs.pubsign.org/comparisons",
  "https://docs.pubsign.org/compliance",
  "https://docs.pubsign.org/errors",
  "https://mcp.pubsign.org/health",
  "https://mcp.pubsign.org/.well-known/mcp/server-card.json",
  "https://status.pubsign.org/",
  "https://pass-test.pubsign.org/.well-known/pubsign",
];

for (const u of liveUrls) {
  const r = await fetch(u);
  if (r.status !== 200) fail(`${u} returned HTTP ${r.status}`);
  else pass(`${u} HTTP 200`);
}

if (failures > 0) {
  console.error(`\norg-parity-audit: FAILED (${failures} issue(s))`);
  process.exit(1);
}
console.log("\norg-parity-audit: PASS (0 failures)");
