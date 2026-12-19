# Public Sign (`_pubsign`) Design Decisions

Rationale for the core technical trade-offs in `v=pubsign1` (`draft-heggie-pubsign-01`).

| Decision | Why We Chose It |
| :--- | :--- |
| **DNSSEC `_pubsign` TXT instead of X.509 CAs** | Zero CA fees, zero central gatekeepers, and direct domain-controller sovereignty using existing DNS infrastructure. |
| **RFC 9421 + RFC 9530 instead of custom headers** | Reuses finalized IETF HTTP Message Signatures and Content-Digest standards, sharing primitives directly with IETF `web-bot-auth`. |
| **Ed25519 (FIPS 186-5) + `kh=` ML-DSA-65 (FIPS 204)** | Compact 32-byte keys fit inside a single 254-octet DNS TXT string today, while `kh=` (43-char SHA-256 thumbprint) enables post-quantum ML-DSA keys without bloating DNS. |
| **Strict `<= 254` octet TXT cap** | Avoids multi-string DNS TXT splitting quirks and UDP fragmentation across global registrars and resolvers. |
| **Zero CNAME at `_pubsign.<domain>` (`NEG-05`)** | Eliminates dangling-CNAME subdomain takeovers and cross-organization delegation ambiguity. |
| **Zero blockchain / zero tokens** | Pure IETF DNS + HTTP standards deploy in 60 seconds with zero wallets, gas fees, or consensus latency. |
| **Authorship only (zero reputation system)** | Keeps the protocol neutral, non-censoring, and aligned with IETF scope boundaries. |
| **Default `failOpen: true` in signing middleware** | Ensures a KMS or signing hiccup never causes an HTTP `500` outage on publisher traffic. |
