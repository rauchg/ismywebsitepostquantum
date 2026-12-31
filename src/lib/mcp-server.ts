import { createMcpHandler } from "mcp-handler";
import { z } from "zod";
import { buildMcpServerCard } from "@/lib/discovery";
import { runPublicScan, ScanDomainError } from "@/lib/scan-service";
import {
  DOCS_MARKDOWN,
  formatReportMarkdown,
  MCP_SERVER_NAME,
  MCP_SERVER_VERSION,
  METHODOLOGY_MARKDOWN,
  SITE_URL,
} from "@/lib/site-content";

const pillarCheckSchema = z.object({
  label: z.string(),
  value: z.string(),
  status: z.enum(["pass", "info", "warn", "fail"]),
});

const pillarSchema = z.object({
  score: z.number().int(),
  max_score: z.number().int(),
  status: z.enum(["post-quantum", "interim", "classical", "weak"]),
  label: z.string(),
  headline: z.string(),
  summary: z.string(),
  checks: z.array(pillarCheckSchema),
});

const certChainItemSchema = z.object({
  role: z.enum(["leaf", "intermediate", "root"]),
  subject: z.string(),
  issuer: z.string(),
  public_key_label: z.string(),
  public_key_type: z.string(),
  public_key_bits: z.number().int().nullable(),
  curve: z.string().nullable(),
  signature_algorithm: z.string(),
  is_key_post_quantum: z.boolean(),
  is_signature_post_quantum: z.boolean(),
  is_signature_weak: z.boolean(),
  valid_from: z.string(),
  valid_to: z.string(),
  lifetime_days: z.number().int(),
  days_remaining: z.number().int(),
  is_expired: z.boolean(),
});

const checkDomainInputSchema = z.object({
  domain: z
    .string()
    .trim()
    .min(1)
    .max(253)
    .describe(
      "Public domain name or URL to test (for example 'vercel.com' or 'https://example.com'). Private IPs and internal hostnames are rejected."
    ),
  response_format: z
    .enum(["markdown", "json"])
    .default("markdown")
    .describe("How to format the text content returned alongside structuredContent."),
});

const checkDomainOutputSchema = z.object({
  domain: z.string(),
  report_url: z.string().url(),
  resolved_ip: z.string(),
  scanned_at: z.string(),
  duration_ms: z.number().int(),
  cached: z.boolean(),
  overall_score: z.number().int().min(0).max(100),
  grade: z.enum(["A+", "A", "A-", "B+", "B", "C", "D", "F"]),
  verdict: z.string(),
  summary: z.string(),
  no_action_needed: z.boolean(),
  provider: z
    .object({
      id: z.string(),
      name: z.string(),
    })
    .nullable(),
  traffic: pillarSchema,
  certificates: pillarSchema,
  chrome_p256_ca_deprecation: z
    .object({
      affected: z.boolean(),
      cutoff_date: z.string(),
      days_until_cutoff: z.number().int(),
      cutoff_passed: z.boolean(),
      ca_subject: z.string(),
      ca_role: z.enum(["intermediate", "root"]),
    })
    .nullable(),
  chain: z.array(certChainItemSchema),
  recommendations: z.array(
    z.object({
      priority: z.enum(["now", "next", "good"]),
      title: z.string(),
      detail: z.string(),
    })
  ),
  raw: z.object({
    tls_version: z.string(),
    min_tls_version: z.enum(["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3", "inconclusive"]),
    accepts_rsa_key_exchange: z.enum(["accepted", "rejected", "inconclusive"]),
    rsa_key_exchange_cipher: z.string().nullable(),
    accepts_dhe_key_exchange: z.enum(["accepted", "rejected", "inconclusive"]),
    dhe_cipher: z.string().nullable(),
    dhe_uses_dsa: z.boolean(),
    dhe_prime_bits: z.number().int().nullable(),
    dhe_group_status: z
      .enum(["safe-prime", "weak-bits", "non-safe-prime", "unknown"])
      .nullable(),
    dhe_observations: z.array(
      z.object({
        cipher: z.string(),
        uses_dsa: z.boolean(),
        prime_bits: z.number().int().nullable(),
        group_status: z.enum(["safe-prime", "weak-bits", "non-safe-prime", "unknown"]),
      })
    ),
    cipher_suite: z.string(),
    key_exchange_group: z.string().nullable(),
    key_exchange_hex: z.string().nullable(),
    hello_retry_request: z.boolean(),
    forward_secrecy: z.boolean(),
    authorized: z.boolean(),
    authorization_error: z.string().nullable(),
    certificates_available: z.boolean(),
    probe_method: z.string(),
  }),
});

const emptyInputSchema = z.object({}).strict();

const docOutputSchema = z.object({
  title: z.string(),
  canonical_url: z.string().url(),
  content_type: z.literal("text/markdown"),
  content: z.string(),
});

export const mcpHandler = createMcpHandler(
  (server) => {
    server.registerTool(
      "check_domain",
      {
        title: "Check website post-quantum TLS readiness",
        description:
          "Run a live wire-level TLS 1.3 handshake offering X25519MLKEM768 and inspect the presented X.509 certificate chain for one public domain. Returns a 0-100 score, A+ to F grade, negotiated key exchange group, minimum TLS version, static RSA fallback check, Chrome and Apple March 15, 2027 ECDSA P-256 CA distrust check, certificate chain details, and prioritized recommendations. Complete results are cached for 5 minutes. Private IPs and localhost are rejected.",
        inputSchema: checkDomainInputSchema,
        outputSchema: checkDomainOutputSchema,
        annotations: {
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: true,
        },
      },
      async ({ domain, response_format }) => {
        try {
          const { report, cached } = await runPublicScan(domain);
          const structured = {
            domain: report.domain,
            report_url: `${SITE_URL}/${encodeURIComponent(report.domain)}`,
            resolved_ip: report.resolvedIp,
            scanned_at: report.scannedAt,
            duration_ms: report.durationMs,
            cached,
            overall_score: report.overallScore,
            grade: report.grade,
            verdict: report.verdict,
            summary: report.summary,
            no_action_needed: report.noActionNeeded,
            provider: report.provider
              ? { id: report.provider.id, name: report.provider.name }
              : null,
            traffic: {
              score: report.traffic.score,
              max_score: report.traffic.maxScore,
              status: report.traffic.status,
              label: report.traffic.label,
              headline: report.traffic.headline,
              summary: report.traffic.summary,
              checks: report.traffic.checks.map((c) => ({
                label: c.label,
                value: c.value,
                status: c.status,
              })),
            },
            certificates: {
              score: report.certificates.score,
              max_score: report.certificates.maxScore,
              status: report.certificates.status,
              label: report.certificates.label,
              headline: report.certificates.headline,
              summary: report.certificates.summary,
              checks: report.certificates.checks.map((c) => ({
                label: c.label,
                value: c.value,
                status: c.status,
              })),
            },
            chrome_p256_ca_deprecation: report.chromeP256CaDeprecation
              ? {
                  affected: report.chromeP256CaDeprecation.affected,
                  cutoff_date: report.chromeP256CaDeprecation.cutoffDate,
                  days_until_cutoff: report.chromeP256CaDeprecation.daysUntilCutoff,
                  cutoff_passed: report.chromeP256CaDeprecation.cutoffPassed,
                  ca_subject: report.chromeP256CaDeprecation.caSubject,
                  ca_role: report.chromeP256CaDeprecation.caRole,
                }
              : null,
            chain: report.chain.map((cert) => ({
              role: cert.role,
              subject: cert.subject,
              issuer: cert.issuer,
              public_key_label: cert.crypto.publicKeyLabel,
              public_key_type: cert.crypto.publicKeyType,
              public_key_bits: cert.crypto.publicKeyBits,
              curve: cert.crypto.curve,
              signature_algorithm: cert.crypto.signatureAlgorithm,
              is_key_post_quantum: cert.crypto.isKeyPostQuantum,
              is_signature_post_quantum: cert.crypto.isSignaturePostQuantum,
              is_signature_weak: cert.crypto.isSignatureWeak,
              valid_from: cert.validFrom,
              valid_to: cert.validTo,
              lifetime_days: cert.lifetimeDays,
              days_remaining: cert.daysRemaining,
              is_expired: cert.isExpired,
            })),
            recommendations: report.recommendations.map((rec) => ({
              priority: rec.priority,
              title: rec.title,
              detail: rec.detail,
            })),
            raw: {
              tls_version: report.raw.tlsVersion,
              min_tls_version: report.raw.minTlsVersion,
              accepts_rsa_key_exchange: report.raw.acceptsRsaKeyExchange,
              rsa_key_exchange_cipher: report.raw.rsaKeyExchangeCipher,
              accepts_dhe_key_exchange: report.raw.acceptsDheKeyExchange,
              dhe_cipher: report.raw.dheCipher,
              dhe_uses_dsa: report.raw.dheUsesDsa,
              dhe_prime_bits: report.raw.dhePrimeBits,
              dhe_group_status: report.raw.dheGroupStatus,
              dhe_observations: (report.raw.dheObservations ?? []).map((obs) => ({
                cipher: obs.cipher,
                uses_dsa: obs.usesDsa,
                prime_bits: obs.primeBits,
                group_status: obs.groupStatus,
              })),
              cipher_suite: report.raw.cipherSuite,
              key_exchange_group: report.raw.keyExchangeGroup,
              key_exchange_hex: report.raw.keyExchangeHex,
              hello_retry_request: report.raw.helloRetryRequest,
              forward_secrecy: report.raw.forwardSecrecy,
              authorized: report.raw.authorized,
              authorization_error: report.raw.authorizationError,
              certificates_available: report.raw.certificatesAvailable,
              probe_method: report.raw.probeMethod,
            },
          };

          const text =
            response_format === "json"
              ? JSON.stringify(structured, null, 2)
              : formatReportMarkdown(report, cached);

          return {
            content: [{ type: "text", text }],
            structuredContent: structured,
          };
        } catch (err) {
          const message =
            err instanceof ScanDomainError
              ? `${err.message} ${err.resolution}`
              : err instanceof Error
                ? err.message
                : "Failed to inspect domain.";
          return {
            isError: true,
            content: [{ type: "text", text: message }],
          };
        }
      }
    );

    server.registerTool(
      "get_scoring_methodology",
      {
        title: "Get post-quantum scoring methodology",
        description:
          "Retrieve the complete 100-point scoring rubric, letter grade thresholds, NIST/IETF/NSA/CA-B Forum references, and Chrome and Apple March 15, 2027 ECDSA P-256 CA distrust rules used by Is my website post-quantum?. Performs no network scan and requires no arguments.",
        inputSchema: emptyInputSchema,
        outputSchema: docOutputSchema,
        annotations: {
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        },
      },
      async () => {
        const structured = {
          title: "Is my website post-quantum? scoring methodology",
          canonical_url: `${SITE_URL}/methodology`,
          content_type: "text/markdown" as const,
          content: METHODOLOGY_MARKDOWN,
        };
        return {
          content: [{ type: "text", text: METHODOLOGY_MARKDOWN }],
          structuredContent: structured,
        };
      }
    );

    server.registerTool(
      "get_developer_docs",
      {
        title: "Get API and MCP developer documentation",
        description:
          "Retrieve integration guidance for the Is my website post-quantum? Streamable HTTP MCP server, versioned REST JSON API, OpenAPI contract, RFC 9457 error model, rate limits, SSRF boundaries, and Markdown content negotiation. Performs no network scan and requires no arguments.",
        inputSchema: emptyInputSchema,
        outputSchema: docOutputSchema,
        annotations: {
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        },
      },
      async () => {
        const structured = {
          title: "Is my website post-quantum? developer documentation",
          canonical_url: `${SITE_URL}/docs`,
          content_type: "text/markdown" as const,
          content: DOCS_MARKDOWN,
        };
        return {
          content: [{ type: "text", text: DOCS_MARKDOWN }],
          structuredContent: structured,
        };
      }
    );

    server.registerResource(
      "is-postquantum-server-card",
      "mcp://server-card.json",
      {
        title: "Is my website post-quantum? MCP server card",
        description: "Remote connection metadata for the Is my website post-quantum? MCP server.",
        mimeType: "application/mcp-server-card+json",
      },
      async (uri) => ({
        contents: [
          {
            uri: uri.href,
            mimeType: "application/mcp-server-card+json",
            text: JSON.stringify(buildMcpServerCard(), null, 2),
          },
        ],
      })
    );

    server.registerResource(
      "is-postquantum-methodology",
      "is-postquantum://methodology",
      {
        title: "Post-quantum TLS scoring methodology",
        description:
          "Complete 100-point scoring rubric, grade thresholds, and Chrome and Apple P-256 CA cutoff rules.",
        mimeType: "text/markdown",
      },
      async (uri) => ({
        contents: [
          {
            uri: uri.href,
            mimeType: "text/markdown",
            text: METHODOLOGY_MARKDOWN,
          },
        ],
      })
    );

    server.registerResource(
      "is-postquantum-docs",
      "is-postquantum://docs",
      {
        title: "Developer documentation",
        description: "Streamable HTTP MCP server, REST API, OpenAPI, and Markdown negotiation docs.",
        mimeType: "text/markdown",
      },
      async (uri) => ({
        contents: [
          {
            uri: uri.href,
            mimeType: "text/markdown",
            text: DOCS_MARKDOWN,
          },
        ],
      })
    );
  },
  {
    serverInfo: {
      name: MCP_SERVER_NAME,
      version: MCP_SERVER_VERSION,
    },
    instructions:
      "Use check_domain to run a live post-quantum TLS 1.3 handshake probe (X25519MLKEM768) and X.509 certificate chain audit for any public website. Use get_scoring_methodology to explain the 100-point rubric and Chrome and Apple March 15, 2027 ECDSA P-256 CA distrust rules, and get_developer_docs for API, MCP, and rate-limit documentation. All tools are public and read-only.",
    telemetry: false,
  }
);
