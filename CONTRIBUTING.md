# Contributing to Public Sign (`_pubsign`)

Contributions to the specification, Golden Conformance Vectors, and reference packages are welcome.

## Licensing and DCO

- Code in `packages/` is licensed under Apache-2.0 (`LICENSE`).
- Specification text (`SPEC.md`) and test vectors (`conformance/vectors.json`) are dedicated to the public domain under CC0-1.0 (`LICENSE-SPEC`).
- Every commit must include a Developer Certificate of Origin sign-off (`git commit -s`):

```text
Signed-off-by: Your Name <your.email@example.com>
```

## Requirements for Pull Requests

1. Run both reference test suites before opening a pull request:
   - `node --test packages/pubsign-js/test/pubsign.test.mjs`
   - `python3 -m unittest discover -s packages/pubsign-py/tests -v`
2. Any change to `SPEC.md` that affects wire parsing or failure modes must include corresponding positive and negative test vectors in `conformance/vectors.json` and matching assertions in both JS and Python packages.
3. Keep `packages/pubsign-js` free of runtime third-party dependencies.
