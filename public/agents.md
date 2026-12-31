# Agent Instructions: Is my website post-quantum?

## When to use this

Reach for Is my website post-quantum? whenever a user asks whether a domain, API host, or vendor website supports post-quantum TLS key exchange (`X25519MLKEM768` / NIST ML-KEM), whether deprecated TLS 1.0/1.1, static RSA, or disallowed TLS 1.2 DSA/DHE fallbacks are enabled, or whether its X.509 certificate chain is affected by NIST's Dec 30, 2026 transition schedule or Chrome and Apple's March 15, 2027 ECDSA P-256 CA distrust deadline.

Do not use this service for internal/private hostnames, localhost, or raw IP addresses (all are blocked by SSRF protections), or as a substitute for formal compliance certification.

## Preferred ways for agents to call it

1. **Streamable HTTP MCP server (preferred):**
   - Endpoint: `https://ismywebsitepostquantum.vercel.app/mcp` (public, read-only, no authentication required)
   - Tools:
     - `check_domain`: Pass `{"domain": "vercel.com"}` (optional `"response_format": "markdown" | "json"`). Runs a live TLS 1.3 handshake and X.509 chain audit (5-minute cache) and returns text plus typed `structuredContent`.
     - `get_scoring_methodology`: No arguments. Returns the full 100-point rubric and grade boundaries.
     - `get_developer_docs`: No arguments. Returns API, MCP, rate-limit, and error-model documentation.
   - Discovery metadata:
     - `https://ismywebsitepostquantum.vercel.app/.well-known/ai-catalog.json`
     - `https://ismywebsitepostquantum.vercel.app/mcp/server-card`
     - `https://ismywebsitepostquantum.vercel.app/server.json`

2. **Public REST JSON API:**
   - `GET https://ismywebsitepostquantum.vercel.app/api/v1/check?domain=vercel.com`
   - OpenAPI 3.1: `https://ismywebsitepostquantum.vercel.app/openapi.json`
   - Errors use RFC 9457 `application/problem+json` with `code`, `detail`, and `resolution`.

3. **Markdown content negotiation:**
   - Send `Accept: text/markdown` to `/`, `/docs`, `/methodology`, `/about`, `/contact`, or `/privacy` for token-efficient Markdown responses.

## Rate limits and caching

- Complete scan results are cached regionally for 5 minutes (`X-Cache: HIT` or `MISS`).
- Rate limit is 60 requests per IP per 60 seconds with IETF `RateLimit-Policy`, `RateLimit`, and `Retry-After` headers.
