# Canonical Public Sign (`_pubsign`) Implementations

This file lists the canonical reference implementations, endpoints, and tools maintained under the Public Sign organization to prevent package typosquatting and copycat confusion.

## Protocol & Live Conformance Surfaces

| Surface | Canonical URL |
| :--- | :--- |
| Protocol Home | [https://pubsign.org/](https://pubsign.org/) |
| Live Conformance Suite | [https://pubsign.org/conformance](https://pubsign.org/conformance) |
| Developer Portal & API Docs | [https://pubsign.org/developers](https://pubsign.org/developers) |
| Live Edge Checker API (v1) | `GET https://pubsign.org/api/v1/check?domain=<domain>` |
| OpenAPI 3.1 Schema | [https://pubsign.org/openapi.json](https://pubsign.org/openapi.json) |
| Golden Conformance Vectors | [https://pubsign.org/vectors.json](https://pubsign.org/vectors.json) |
| IETF Internet-Draft | [https://datatracker.ietf.org/doc/draft-heggie-pubsign/](https://datatracker.ietf.org/doc/draft-heggie-pubsign/) |
| Agent Guide (`llms.txt`) | [https://pubsign.org/llms.txt](https://pubsign.org/llms.txt) |

## Official SDKs

| Language | Registry | Install | License |
| :--- | :--- | :--- | :--- |
| JavaScript / TypeScript | [npm (`pubsign`)](https://www.npmjs.com/package/pubsign) | `npm install pubsign` | Apache-2.0 |
| Python | [PyPI (`pubsign`)](https://pypi.org/project/pubsign/) | `pip install pubsign` | Apache-2.0 |

## Official Browser Extensions (Public Sign Lock)

Manifest V3 local checkers with zero chat exfiltration:
- **Google Chrome:** Chrome Web Store (`gbbckijfjbnhkblnldehbiibnpicmcgf`)
- **Mozilla Firefox:** Mozilla Add-ons (`signed-lock@pubsign.org`)
- **Microsoft Edge:** Edge Add-ons (`aa18e230-c7c7-4dab-9678-0b8c6113f163`)

## Adding a Conformant Implementation

Third-party implementations that pass 100% of `conformance/vectors.json` may open a Pull Request adding their repository and language to this file.
