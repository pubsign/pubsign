# AGENTS.md (Public Sign `_pubsign`)

Guidance for coding agents (Claude Code, Cursor, Codex, Windsurf, Antigravity) working in this repository.

## Quick Commands

- Run JS conformance suite: `node --test packages/pubsign-js/test/conformance.test.mjs`
- Run Python conformance suite: `python3 -m unittest discover -s packages/pubsign-py/tests -v`
- Run voice and terminology lint: `node scripts/voice-lint.mjs`
- Check live domain via CLI: `npx pubsign check pubsign.org`
- Start local signing sandbox: `npx pubsign dev`

## Non-Negotiable Rules

1. **Zero Runtime Dependencies:** Keep `packages/pubsign-js` at zero runtime third-party dependencies.
2. **Frozen Conformance Vectors:** Never alter `conformance/vectors.json` without updating `conformance/SHA256SUMS` and all 6 language SDKs in lockstep.
3. **Authorship-Only Voice:** Pass `node scripts/voice-lint.mjs` on every edit. Never claim reputation, truthfulness, or endorsement.
4. **DCO Required:** Sign off every commit with `git commit -s` (`Signed-off-by:`).
5. **Zero Proprietary Leakage:** Keep private Trooth commercial modules out of public `pubsign` repositories.
