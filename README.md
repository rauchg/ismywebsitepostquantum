# Is my website post-quantum?

Live TLS 1.3 handshake probe and X.509 certificate chain inspector that scores any public website on post-quantum readiness: **[ismywebsitepostquantum.vercel.app](https://ismywebsitepostquantum.vercel.app)**.

This check is open source and based solely on observable network checks, derived from the best available public cryptographic guidance (NIST FIPS 203/204/205, IETF RFC 10024, and the December 2026 ONCD/NSA/CISA post-quantum transition advisories). MIT licensed and contributions are welcome.

---

## Scoring Algorithm (100 points)

TLS does two independent jobs: **scrambling traffic** (key exchange and protocol settings) and **proving website identity** (certificate authentication). Every domain is scored strictly on observable wire-level facts from a live TLS handshake and X.509 certificate chain inspection.

The total score is the sum of two pillars:

```text
Total Score (0–100) = Traffic Encryption (0–60) + Certificates (0–40)
```

Implementation: [`src/lib/scoring.ts`](./src/lib/scoring.ts) · Wire probe: [`src/lib/tls-probe.ts`](./src/lib/tls-probe.ts) · ASN.1 DER parser: [`src/lib/asn1.ts`](./src/lib/asn1.ts).

> **Note on public WebPKI certificates:** Post-quantum certificates are not yet available for public websites. Chrome has no immediate plan to add standalone ML-DSA X.509 roots to its main root store and instead targets **Merkle Tree Certificates** in a separate root store starting around Q3 2027. Because of this, **A+** (`97–100`) is reserved for full post-quantum certificates and is not reachable on the public web today. **A** (`88–96`) is the highest grade achievable for public websites right now.

### 1. Traffic Encryption (60 points)

Evaluated by sending a real raw TLS 1.3 `ClientHello` on port `443` containing a genuine `X25519MLKEM768` (`0x11ec`) key share (generated with `@noble/post-quantum` ML-KEM-768 + X25519) alongside `X25519` fallback, and advertising `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, pure `MLKEM1024`/`768`/`512`, `X25519Kyber768Draft00`, `X25519`, `P-256`, `P-384`, and `P-521`. Both `ServerHello` and `HelloRetryRequest` are parsed directly from the wire.

In parallel, separate raw `ClientHello` probes test:
- Whether deprecated `TLSv1.0` (`0x0301`) or `TLSv1.1` (`0x0302`) are accepted, and whether `TLSv1.2` (`0x0303`) is supported, to determine the server's minimum TLS version (`inconclusive` if a probe times out rather than assuming disabled).
- Whether non-forward-secret static RSA key exchange (`TLS_RSA_WITH_*`) is accepted on `TLSv1.2`.
- Whether `TLSv1.2` accepts disallowed `TLS_DHE_DSS_*` (DSA) or `TLS_DHE_RSA_*` (finite-field Diffie-Hellman), parsing `ServerKeyExchange` DH parameters to verify prime bit length (`>= 2048` bits) and safe-prime status (`p = 2q + 1`, flagging FIPS 186-type non-safe-prime subgroups).

#### Key Exchange (45 points)

| Negotiated Group | Wire ID | Points | Rationale |
| --- | --- | ---: | --- |
| `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`/`768`/`512` | `0x11ec`, `0x11eb`, `0x11ed`, `0x0200–0x0202` | 45 | Standardized NIST ML-KEM hybrid (RFC 10024) or pure ML-KEM. [NIST's Dec 30, 2026 schedule](https://csrc.nist.gov/projects/crypto-transitions) explicitly continues to allow 256-bit curves inside ML-KEM hybrids |
| `X25519Kyber768Draft00` | `0x6399` | 30 | Pre-standard Kyber draft, should be updated to standardized ML-KEM |
| `secp384r1` (`P-384`), `secp521r1` (`P-521`) | `0x0018`, `0x0019` | 18 | Larger classical curves (NIST acceptable through 2028, deprecated after Dec 31, 2028, disallowed after Dec 31, 2032), not yet PQ |
| `X25519`, `secp256r1` (`P-256`) | `0x001d`, `0x0017` | 0 | Standalone <384-bit ECC deprecated now and disallowed after Dec 31, 2027 per the [Dec 30, 2026 USG Joint Statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) and [NIST transition schedule](https://csrc.nist.gov/projects/crypto-transitions) |
| Other classical / non-PFS | n/a | 0 | No post-quantum or strong interim key exchange |

#### Protocol, Minimum Version & Forward Secrecy (15 points)

| Negotiated Protocol & Minimum Version | Points | Rationale |
| --- | ---: | --- |
| `TLSv1.3` with `TLSv1.2+` minimum (`TLSv1.0`/`TLSv1.1` disabled) | 15 | Modern TLS with mandatory forward secrecy and deprecated protocols (RFC 8996) disabled |
| `TLSv1.3`, with deprecated `TLSv1.0` or `TLSv1.1` still accepted | 5 | Deducts 10 pts until minimum TLS version is raised to `TLSv1.2+` |
| `TLSv1.2` with `ECDHE` forward secrecy (`TLSv1.2` min) | 8 | Classical forward secrecy, but cannot negotiate ML-KEM hybrids (`0` pts if `TLSv1.0`/`1.1` enabled) |
| Older TLS (`TLSv1.0`/`TLSv1.1` only) or non-PFS cipher suites | 0 | Deprecated protocol or lacks forward secrecy |

---

### 2. Certificates (Authentication Chain, 40 points)

Evaluated by inspecting the full presented X.509 DER certificate chain (leaf, intermediates, and root) and parsing exact `SubjectPublicKeyInfo` and `signatureAlgorithm` OIDs.

#### Algorithm Strength & Chrome / Apple CA Trust (28 points)

Authentication is only as strong as the weakest key in the chain. In addition, both [Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) (announced December 3, 2026) and [Apple Root Program Policy v2.1 (Section 1.7.1)](https://github.com/apple/apple-root-program/commit/cd39a393402bfaab4c14a982fffab7a03e223b62) (effective December 10, 2026) **stop trusting Certification Authority (CA) keys using ECDSA P-256 (`secp256r1`) starting March 15, 2027**. Under Apple's policy, for every Trust Purpose:
- Effective **December 10, 2026**, a CA owner must not sign a Subordinate CA certificate that has an ECDSA P-256 key (including cross-certificates).
- Effective **January 15, 2027**, a CA owner must not use an ECDSA P-256 key to sign a Subscriber certificate or a precertificate.
- On **March 15, 2027**, Apple blocks all CA certificates currently in the Apple Root Program that have an ECDSA P-256 key (regardless of the key in a Subscriber certificate), matching Chrome's distrust cutoff. Apple also encourages CA owners to immediately stop issuing Subscriber certificates that have or are signed with an ECDSA P-256 key.

Any site chaining to an ECDSA P-256 intermediate or terminating root CA receives **0 / 40** on Certificates (no lifetime bonus), and is capped at **F** on and after March 15, 2027. Chains with an ECDSA P-256 subordinate CA signed on or after December 10, 2026 or a leaf signed by an ECDSA P-256 CA on or after January 15, 2027 are also flagged with an Apple Root Program Policy v2.1 issuance-violation check (revocation risk ahead of March 15).

| Certificate Chain Posture | Points | Rationale |
| --- | ---: | --- |
| Full post-quantum chain (`ML-DSA` / `SLH-DSA`) | 28 | Standardized NIST post-quantum signatures across leaf and intermediates |
| Strong classical interim (`P-384`, `P-521`, `RSA-3072+`) | 24 | Aligns with NSA interim PKI guidance while public browsers prepare Merkle Tree Certificates |
| Classical `RSA-2048` | 18 | Most common classical certificate today (NSA guidance prefers `RSA-3072`/`P-384` and allows `RSA-2048` only for legacy roots, serving as a practical stopgap on the public web) |
| Non-CNSA ECC / EdDSA leaf under non-P-256 CA (`ECDSA P-256`/`P-224`, `Ed25519`, `Ed448`) | 2 | Under NIST's Dec 30, 2026 schedule, <384-bit curves (`P-256`, `P-224`, `Ed25519`) are deprecated now and disallowed after Dec 31, 2027 (`Ed448` remains NIST-acceptable through 2028 but is excluded from CNSA 1.0) |
| Chains to an `ECDSA P-256` CA (intermediate or terminating root) | 0 | Chrome stops trusting and Apple blocks P-256 CA keys on March 15, 2027 (Apple bans P-256 CA subscriber signing Jan 15, 2027). Also forfeits the 12-point lifetime bonus (`0 / 40` total) and caps overall grade at `F` on/after March 15, 2027 |
| Weak or disallowed (`DSA` keys/signatures, `RSA < 2048`, `SHA-1`/`MD5` on leaf or intermediate), expired, or untrusted chain | 0–4 | Fails baseline trust or uses NIST-disallowed cryptography (`DSA` is flagged for immediate mitigation in the Dec 30, 2026 USG Joint Statement, `0` if expired/untrusted with no lifetime bonus) |

#### Certificate Lifetime: Rotation Agility Proxy (12 points)

Certificate lifetime is largely set by the CA and serves as a proxy for automated issuance and rotation readiness. The CA/Browser Forum maximum lifetime is **200 days** in 2026 (dropping to **100 days** in March 2027 and **47 days** in 2029). Awarded only when the chain is valid, non-weak, and does not chain to a P-256 CA:

| Leaf Certificate Lifetime | Points |
| --- | ---: |
| `≤ 100` days (ready for the March 2027 CA/B Forum limit) | 12 |
| `101–200` days (within the current 200-day CA/B Forum limit) | 8 |
| `201–400` days | 4 |
| `> 400` days, P-256 CA chain, or invalid/expired chain | 0 |

---

### Letter Grades

| Grade | Score Range | What It Means |
| --- | --- | --- |
| **A+** | `97–100` | Full `ML-KEM` traffic + post-quantum certificate chain (not yet reachable on the public WebPKI) |
| **A** | `88–96` | `ML-KEM` traffic active (`TLSv1.2+` min) + strong interim (`P-384`/`RSA-3072+`) or short-lived `RSA-2048` chain |
| **A-** | `82–87` | `ML-KEM` traffic active + longer-lived `RSA-2048` chain |
| **B+** | `75–81` | `ML-KEM` traffic active + `RSA-2048` with `TLSv1.0`/`1.1` still enabled |
| **B** | `65–74` | Partial post-quantum adoption (e.g. legacy Kyber draft, or `ML-KEM` + `P-256` leaf under a non-P-256 CA) |
| **C** | `50–64` | `ML-KEM` traffic + `P-256` CA losing Chrome and Apple trust on March 15, 2027, or classical TLS with stronger interim curves |
| **D** | `35–49` | Classical TLS only (e.g. `X25519` + `RSA-2048` cert) |
| **F** | `0–34` | Pure 256-bit ECC end-to-end (`X25519`/`P-256` key exchange + `P-256` chain), broken/legacy TLS, or any `P-256` CA chain on/after March 15, 2027 |

### Reference Benchmarks

| Example Posture | Traffic | Certificates | Total | Grade |
| --- | ---: | ---: | ---: | --- |
| `X25519MLKEM768` + `ML-DSA` chain (90d) | 60 / 60 | 40 / 40 | 100 | **A+** |
| `X25519MLKEM768` + `P-384` / `RSA-3072` chain (90d) | 60 / 60 | 36 / 40 | 96 | **A** |
| `X25519MLKEM768` + `RSA-2048` chain (90d) | 60 / 60 | 30 / 40 | 90 | **A** |
| `X25519MLKEM768` (`TLSv1.0` min) + `RSA-2048` (90d) | 50 / 60 | 30 / 40 | 80 | **B+** |
| `X25519MLKEM768` + `ECDSA P-256` leaf under non-P-256 CA (90d) | 60 / 60 | 14 / 40 | 74 | **B** |
| `X25519MLKEM768` + `ECDSA P-256` CA in chain (before Mar 15, 2027) | 60 / 60 | 0 / 40 | 60 | **C** |
| `X25519MLKEM768` + `ECDSA P-256` CA in chain (on/after Mar 15, 2027) | 60 / 60 | 0 / 40 | 60 (capped) | **F** |
| `X25519` + `RSA-2048` (200d) | 15 / 60 | 26 / 40 | 41 | **D** |
| `X25519` + `ECDSA P-256` CA in chain | 15 / 60 | 0 / 40 | 15 | **F** |

---

## Changelog

- **2026-12-30:** Updated guidance for the [Dec 30, 2026 USG Follow-Up Joint Statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) and [NIST Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions) (P-256/Ed25519 deprecated now and disallowed after 2027, RSA/P-384 deprecated after 2028 and disallowed after 2032), added full `DSA` and `P-224` X.509 ASN.1 detection, and shipped a parallel TLS 1.2 DHE/DSA safe-prime probe.
- **2026-12-10:** Added [Apple Root Program Policy v2.1 (Section 1.7.1)](https://github.com/apple/apple-root-program/commit/cd39a393402bfaab4c14a982fffab7a03e223b62) ECDSA P-256 CA deprecation milestones (immediate ban on signing P-256 subordinate CAs, January 15, 2027 ban on P-256 CA signing of subscriber certificates, and March 15, 2027 block of all P-256 CAs alongside Chrome) and policy-violation checks flagging P-256 sub-CAs or subscriber certificates issued on or after those dates.
- **2026-12-04:** Shipped the public Streamable HTTP MCP server (`/mcp`), versioned REST API (`/api/v1/check`), OpenAPI 3.1 contract (`/openapi.json`), RFC 9727 API catalog, MCP discovery metadata (`/.well-known/ai-catalog.json`, `/mcp/server-card`, `/server.json`), agent skills index, and Markdown content negotiation (`Accept: text/markdown`).
- **2026-12-04:** Penalized ECDSA P-256 CAs (intermediate or terminating root) to `0 / 40` certificate points with a live countdown to [Chrome's March 15, 2027 P-256 CA distrust deadline](https://blog.google/security/keeping-https-connections-safe-in-chrome/) (and `F` grade cap on/after March 15, 2027), and tightened P-256 leaf key scoring (`2` pts, down from `6`).
- **2026-12-03:** Launched live TLS 1.3 `X25519MLKEM768` handshake probe and X.509 certificate chain inspector.

---

## MCP Server, Caching, Abuse Protection, and JSON API

- **Streamable HTTP MCP server (`/mcp`):** Public, read-only, no credentials required. Exposes `check_domain`, `get_scoring_methodology`, and `get_developer_docs` with full `inputSchema`, `outputSchema`, `structuredContent`, and read-only tool annotations, plus `mcp://server-card.json`, `is-postquantum://methodology`, and `is-postquantum://docs` resources. Discovery metadata is served at `/.well-known/ai-catalog.json`, `/mcp/server-card`, `/.well-known/mcp/server-card.json`, `/server.json`, and `/.well-known/agent-skills/index.json`.
- **Versioned public REST API (`GET /api/v1/check?domain=vercel.com`):** Runs live or cached checks with IETF `RateLimit-Policy`/`RateLimit` headers, RFC 9457 `application/problem+json` errors, OpenAPI 3.1 at `/openapi.json`, and RFC 9727 API catalog at `/.well-known/api-catalog`.
- **Markdown content negotiation:** Public pages (`/`, `/docs`, `/methodology`, `/about`, `/contact`, `/privacy`) and 404 errors honor `Accept: text/markdown` with `Vary: Accept`.
- **Vercel Runtime Cache (`@vercel/functions`):** Complete scan results are cached regionally for 5 minutes per normalized domain so repeated checks do not hammer target origins. Inconclusive or partial probes are not cached.
- **Vercel BotID (`botid`):** Interactive browser submissions (`POST /api/check`) are verified with `checkBotId()`, failing closed in production.
- **SSRF protection:** The probe resolves DNS once, rejects private, loopback, link-local, NAT64 (`64:ff9b::/96`), documentation/test, and reserved IP ranges, and pins all outbound sockets to the validated IP.
- **Legacy JSON view:** Recently scanned domains can still be read directly via `GET /api/check?domain=vercel.com` from Runtime Cache.

## Local Development

```bash
pnpm install
pnpm dev
```

Open `http://localhost:3000`.

## Contributing

Issues and pull requests are welcome, especially around:
- New post-quantum TLS named groups or certificate OIDs (e.g. Merkle Tree Certificates, Composite signatures, `ML-DSA` variants)
- Edge CDN / provider detection accuracy (outermost TLS-terminating CDN headers must always take precedence over forwarded origin headers)
- Scoring rubric refinements as NIST, IETF, CA/Browser Forum, and browser WebPKI timelines evolve

## License

[MIT](./LICENSE)
