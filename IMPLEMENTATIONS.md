# Canonical Public Sign (`_pubsign`) Implementations and Adopters

This file lists the canonical reference implementations, AI integrations, endpoints, and live adopters maintained under the Public Sign organization to prevent package typosquatting and copycat confusion.

## Protocol & Live Conformance Surfaces

| Surface | Canonical URL |
| :--- | :--- |
| Protocol Home | [https://pubsign.org/](https://pubsign.org/) |
| Live Conformance Suite | [https://pubsign.org/conformance](https://pubsign.org/conformance) |
| Developer Portal & API Docs | [https://docs.pubsign.org/](https://docs.pubsign.org/) |
| Remote MCP Server (Zero Auth) | `https://mcp.pubsign.org/mcp` (`v1.1.0`) |
| Official Claude Directory Plugin | `pubsign/pubsign-plugin` (Live in Claude Code, Cowork, Claude apps) |
| Live Edge Checker API (v1) | `GET https://pubsign.org/api/v1/check?domain=<domain>` |
| OpenAPI 3.1 Schema | [https://pubsign.org/openapi.json](https://pubsign.org/openapi.json) |
| JSON Schema (Draft 2020-12) | [https://pubsign.org/schemas/pubsign-v1.json](https://pubsign.org/schemas/pubsign-v1.json) |
| Golden Conformance Vectors | [https://pubsign.org/vectors.json](https://pubsign.org/vectors.json) |
| IETF Internet-Draft | [https://datatracker.ietf.org/doc/draft-heggie-pubsign/01/](https://datatracker.ietf.org/doc/draft-heggie-pubsign/01/) |
| Agent Guide (`llms.txt`) | [https://pubsign.org/llms.txt](https://pubsign.org/llms.txt) |

## Official SDKs (`v1.1.0`, 10/10 Conformance Vectors)

| Language | Repository | Registry | License |
| :--- | :--- | :--- | :--- |
| JavaScript / TypeScript | [pubsign/pubsign](https://github.com/pubsign/pubsign) | [npm (`pubsign`)](https://www.npmjs.com/package/pubsign) | Apache-2.0 |
| Python | [pubsign/pubsign-py](https://github.com/pubsign/pubsign-py) | [PyPI (`pubsign`)](https://pypi.org/project/pubsign/) | Apache-2.0 |
| Go | [pubsign/pubsign-go](https://github.com/pubsign/pubsign-go) | [pkg.go.dev](https://pkg.go.dev/github.com/pubsign/pubsign-go) | Apache-2.0 |
| Rust | [pubsign/pubsign-rs](https://github.com/pubsign/pubsign-rs) | [crates.io (`pubsign-rs`)](https://crates.io/crates/pubsign-rs) | Apache-2.0 |
| PHP 8.1+ | [pubsign/pubsign-php](https://github.com/pubsign/pubsign-php) | [Packagist (`pubsign/pubsign`)](https://packagist.org/packages/pubsign/pubsign) | Apache-2.0 |
| Java 17+ | [pubsign/pubsign-java](https://github.com/pubsign/pubsign-java) | [Maven Central (`org.pubsign:pubsign`)](https://central.sonatype.com/artifact/org.pubsign/pubsign) | Apache-2.0 |

## Contract Stubs (Research Preview)

| Language / Proof Assistant | Repository | Status | License |
| :--- | :--- | :--- | :--- |
| Rattle / AnTT (Anthropic) | [pubsign/pubsign-rattle](https://github.com/pubsign/pubsign-rattle) | Research Preview (Contract Stubs, non-production; not an independent third-party audit) | Apache-2.0 |

## Reference Deployments (Maintainer-Operated, `8/8 PASS_DNSSEC`)

The following two domains are operated by the protocol maintainer (Trooth, LLC) as live reference deployments. Independent third-party production deployments are welcome via Pull Request below.

| Domain | Role | DNS Anchor |
| :--- | :--- | :--- |
| `pubsign.org` | Protocol home and reference discovery anchor (maintainer-operated) | `_pubsign.pubsign.org` |
| `trooth.co` | Protocol steward (Trooth, LLC, maintainer-operated) | `_pubsign.trooth.co` |

## Adding a Conformant Implementation or Adopter

Third-party implementations passing 100% of `conformance/vectors.json` (`POS-01..02`, `NEG-01..08`) and production domains passing live `_pubsign` checks may open a Pull Request adding their entry to this file.
