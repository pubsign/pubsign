#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Zero-dependency CI voice, banned-word, and directory-safety linter for Public Sign (_pubsign).

import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join } from "node:path";

const BANNED_WORDS = /\b(verified|verification|certified|score|tier|instant|go\s+live|in\s+flight|handoff|forever|trusted|guaranteed|unhackable|seamless|effortless)\b/i;
const IGNORE_LINE = /(voice-lint-ignore|crypto\.subtle\.verify|behavior:\s*"instant"|safe-area-inset|never\s+(safe|trusted|verified|endorsed)|not\s+(safe|trusted|verified|endorsed)|does\s+not\s+mean|instead\s+of|avoid\b|ban(ned)?\b|verifyBeforeRead|verifiedBy|OpenSSF\s+Scorecard|scorecard\.yml)/i;
const CLAUDE_PASS_TRAP = /\bpass\s+status\b/i;
const EXTENSIONS = new Set([".md", ".mjs", ".json", ".yml", ".yaml"]);
const SKIP_DIRS = new Set([".git", "node_modules", "conformance", "spec"]);

function walk(dir, files = []) {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) walk(full, files);
    else if (EXTENSIONS.has(extname(name))) files.push(full);
  }
  return files;
}

const roots = process.argv.slice(2);
const targets = roots.length ? roots : [process.cwd()];
const errors = [];

for (const root of targets) {
  for (const file of walk(root)) {
    if (file.endsWith("voice-lint.mjs") || file.endsWith("CHANGELOG.md") || file.endsWith("CODE_OF_CONDUCT.md")) continue;
    const lines = readFileSync(file, "utf8").split(/\r?\n/);
    let inFence = false;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.trim().startsWith("```")) { inFence = !inFence; continue; }
      if (inFence) continue;
      if (IGNORE_LINE.test(line)) continue;
      if (CLAUDE_PASS_TRAP.test(line)) {
        errors.push(`${file}:${i + 1}: avoid "pass status" (triggers Claude Directory static scanner)`);
      }
      if (line.includes("\u00AE")) {
        errors.push(`${file}:${i + 1}: banned registered-trademark symbol`);
      }
      if (line.includes("\u2014") && (file.endsWith(".md") || file.includes("bin/pubsign.mjs"))) {
        errors.push(`${file}:${i + 1}: banned em-dash character`);
      }
      if (file.includes("bin/pubsign.mjs") || file.includes("server.json") || file.includes("plugin.json")) {
        const m = line.match(BANNED_WORDS);
        if (m) errors.push(`${file}:${i + 1}: banned word "${m[1]}"`);
      }
    }
  }
}

if (errors.length) {
  console.error("voice-lint failed:\n" + errors.join("\n"));
  process.exit(1);
}
console.log("voice-lint: PASS (0 violations)");
