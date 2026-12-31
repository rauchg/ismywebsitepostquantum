import type {
  CertChainItem,
  DhGroupStatus,
  DheSuiteObservation,
  FullTlsProbeResult,
  TriState,
} from "./tls-probe";
import type { ProviderInfo } from "@/components/provider-logo";

export type PillarStatus = "post-quantum" | "interim" | "classical" | "weak";

export interface PillarEvaluation {
  score: number;
  maxScore: number;
  status: PillarStatus;
  label: string;
  headline: string;
  summary: string;
  checks: {
    label: string;
    value: string;
    mono?: boolean;
    status: "pass" | "info" | "warn" | "fail";
  }[];
}

export const CHROME_P256_CA_CUTOFF_DATE = "2027-03-15";
export const APPLE_P256_SUBCA_CUTOFF_DATE = "2026-12-10";
export const APPLE_P256_CA_SIGNING_CUTOFF_DATE = "2027-01-15";
const CHROME_P256_CA_CUTOFF_UTC_MS = Date.UTC(2027, 2, 15);
const APPLE_P256_SUBCA_CUTOFF_UTC_MS = Date.UTC(2026, 11, 10);
const APPLE_P256_CA_SIGNING_CUTOFF_UTC_MS = Date.UTC(2027, 0, 15);
const MS_PER_DAY = 86_400_000;

export function getDaysUntilChromeP256Cutoff(now: Date = new Date()): number {
  const todayUtcMs = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return Math.round((CHROME_P256_CA_CUTOFF_UTC_MS - todayUtcMs) / MS_PER_DAY);
}

export function formatChromeP256Countdown(daysUntil: number): string {
  if (daysUntil > 1) return `in ${daysUntil} days`;
  if (daysUntil === 1) return "tomorrow";
  if (daysUntil === 0) return "today";
  const daysPast = Math.abs(daysUntil);
  return daysPast === 1 ? "1 day ago" : `${daysPast} days ago`;
}

export interface ChromeP256CaDeprecation {
  affected: boolean;
  cutoffDate: string;
  daysUntilCutoff: number;
  cutoffPassed: boolean;
  caSubject: string;
  caRole: "intermediate" | "root";
  caFingerprints: string[];
}

export interface SiteScoreReport {
  domain: string;
  resolvedIp: string;
  scannedAt: string;
  durationMs: number;
  provider: ProviderInfo | null;
  noActionNeeded: boolean;
  overallScore: number;
  grade: "A+" | "A" | "A-" | "B+" | "B" | "C" | "D" | "F";
  verdict: string;
  summary: string;
  traffic: PillarEvaluation;
  certificates: PillarEvaluation;
  chain: CertChainItem[];
  chromeP256CaDeprecation: ChromeP256CaDeprecation | null;
  recommendations: {
    priority: "now" | "next" | "good";
    title: string;
    detail: string;
  }[];
  raw: {
    tlsVersion: string;
    minTlsVersion: "TLSv1.0" | "TLSv1.1" | "TLSv1.2" | "TLSv1.3" | "inconclusive";
    acceptsRsaKeyExchange: TriState;
    rsaKeyExchangeCipher: string | null;
    acceptsDheKeyExchange: TriState;
    dheCipher: string | null;
    dheUsesDsa: boolean;
    dhePrimeBits: number | null;
    dheGroupStatus: DhGroupStatus | null;
    dheObservations: DheSuiteObservation[];
    cipherSuite: string;
    keyExchangeGroup: string | null;
    keyExchangeHex: string | null;
    helloRetryRequest: boolean;
    forwardSecrecy: boolean;
    authorized: boolean;
    authorizationError: string | null;
    certificatesAvailable: boolean;
    serverHeader: string | null;
    probeMethod: string;
  };
}

type CertTier = "post-quantum" | "interim" | "rsa-2048" | "non-cnsa-ecc" | "weak";

const TIER_RANK: Record<CertTier, number> = {
  weak: 0,
  "non-cnsa-ecc": 1,
  "rsa-2048": 2,
  interim: 3,
  "post-quantum": 4,
};

function classifyCertKey(cert: CertChainItem): CertTier {
  const { publicKeyType, publicKeyBits, curve, isKeyPostQuantum, isSignatureWeak } = cert.crypto;

  if (isSignatureWeak) return "weak";
  if (publicKeyType === "DSA") return "weak";
  if (isKeyPostQuantum) return "post-quantum";

  // CNSA 1.0 / NSA interim list accepts P-384, P-521, and RSA-3072+.
  // Under NIST's Dec 30, 2026 transition schedule, <384-bit curves (P-224, P-256, Ed25519)
  // are deprecated now and disallowed after Dec 31, 2027. Ed448 remains NIST-acceptable
  // through 2028 but is excluded from CNSA 1.0.
  if (publicKeyType === "ECDSA") {
    if (curve === "P-384" || curve === "P-521") return "interim";
    if (curve === "P-256" || curve === "P-224" || curve === "secp256k1") return "non-cnsa-ecc";
  }
  if (publicKeyType === "Ed25519" || publicKeyType === "Ed448") {
    return "non-cnsa-ecc";
  }

  if (publicKeyType === "RSA") {
    if ((publicKeyBits ?? 0) >= 3072) return "interim";
    if ((publicKeyBits ?? 0) >= 2048) return "rsa-2048";
    return "weak";
  }

  return "weak";
}

function isEcP256(cert: CertChainItem): boolean {
  return cert.crypto.publicKeyType === "ECDSA" && cert.crypto.curve === "P-256";
}

function isNistDeprecatedSmallCurve(cert: CertChainItem): boolean {
  if (cert.crypto.publicKeyType === "Ed25519") return true;
  return (
    cert.crypto.publicKeyType === "ECDSA" &&
    (cert.crypto.curve === "P-256" || cert.crypto.curve === "P-224")
  );
}

function isDsaCert(cert: CertChainItem): boolean {
  return (
    cert.crypto.publicKeyType === "DSA" || cert.crypto.signatureAlgorithm.startsWith("DSA")
  );
}

function weakestTier(tiers: CertTier[]): CertTier {
  return tiers.reduce((worst, current) => (TIER_RANK[current] < TIER_RANK[worst] ? current : worst));
}

export function scoreProbeResult(
  probe: FullTlsProbeResult,
  now: Date = new Date()
): SiteScoreReport {
  const kx = probe.keyExchange;
  const certs = probe.certificates;
  const leaf = certs.chain[0];
  const intermediates = certs.chain.filter((c) => c.role === "intermediate");
  const terminatingRoot = certs.chain.find((c) => c.role === "root") ?? null;
  const caCertsInPath = [...intermediates, ...(terminatingRoot ? [terminatingRoot] : [])];
  const p256CaCerts = caCertsInPath.filter(isEcP256);
  const p256Ca = p256CaCerts[0] ?? null;
  const leafIssuer = certs.chain[1] ?? null;
  const leafValidFromMs = leaf ? Date.parse(leaf.validFrom) : Number.NaN;
  const appleP256LeafSigningViolation = Boolean(
    certs.available &&
      leaf &&
      leafIssuer &&
      isEcP256(leafIssuer) &&
      !Number.isNaN(leafValidFromMs) &&
      leafValidFromMs >= APPLE_P256_CA_SIGNING_CUTOFF_UTC_MS
  );
  const appleP256SubCaViolationCert = certs.available
    ? (caCertsInPath.find((c) => {
        if (!isEcP256(c)) return false;
        if (c.role === "root" && c.subject === c.issuer) return false;
        const ms = Date.parse(c.validFrom);
        return !Number.isNaN(ms) && ms >= APPLE_P256_SUBCA_CUTOFF_UTC_MS;
      }) ?? null)
    : null;
  const applePolicyViolationNote =
    appleP256LeafSigningViolation && leaf
      ? ` Additionally, this leaf certificate was issued on ${leaf.validFrom.slice(0, 10)} using an ECDSA P-256 CA key, violating Apple Root Program Policy v2.1 (effective January 15, 2027) and risking revocation before March 15.`
      : appleP256SubCaViolationCert
        ? ` Additionally, the ECDSA P-256 subordinate CA (${appleP256SubCaViolationCert.subject}) was signed on ${appleP256SubCaViolationCert.validFrom.slice(0, 10)}, violating Apple Root Program Policy v2.1 (effective December 10, 2026) and risking revocation before March 15.`
        : "";
  const daysUntilChromeP256Cutoff = getDaysUntilChromeP256Cutoff(now);
  const chromeP256CutoffPassed = daysUntilChromeP256Cutoff <= 0;
  const chromeP256Countdown = formatChromeP256Countdown(daysUntilChromeP256Cutoff);

  // --- PILLAR 1: TRAFFIC ENCRYPTION (60 pts) ---
  let kxScore = 0;
  let trafficStatus: PillarStatus = "weak";
  let trafficLabel = "Legacy";
  let trafficHeadline = "Classical key exchange";
  let trafficSummary = "";

  const group = kx.keyExchangeGroup;
  if (group?.category === "pq-hybrid" || group?.category === "pq-pure") {
    kxScore = 45;
    trafficStatus = "post-quantum";
    trafficLabel = "Post-quantum active";
    trafficHeadline =
      group.category === "pq-pure"
        ? `${group.name} post-quantum key exchange`
        : `${group.name} hybrid key exchange`;
    trafficSummary =
      group.category === "pq-hybrid"
        ? `Browsers that support ${group.name} (current Chrome, Edge, Firefox, and Safari) get post-quantum hybrid key exchange here, protecting recorded traffic from future decryption. NIST's transition schedule explicitly continues to allow ML-KEM hybrids even when paired with a 256-bit classical curve.`
        : `Browsers that support ${group.name} get standardized post-quantum key exchange here, protecting recorded traffic from future decryption.`;
  } else if (group?.category === "pq-legacy-draft") {
    kxScore = 30;
    trafficStatus = "interim";
    trafficLabel = "Legacy PQ draft";
    trafficHeadline = `${group.name} (pre-standard draft)`;
    trafficSummary =
      "Negotiates the pre-standard Kyber draft rather than standardized ML-KEM (X25519MLKEM768). Update your TLS stack to the final NIST standard.";
  } else if (group?.category === "classical-interim") {
    kxScore = 18;
    trafficStatus = "interim";
    trafficLabel = "Classical interim";
    trafficHeadline = `Classical ${group.name} key exchange`;
    trafficSummary = `Uses classical ${group.name} key exchange with no ML-KEM, so traffic recorded today could be decrypted later. Under NIST's transition schedule, P-384 and P-521 remain acceptable through 2028 (deprecated after Dec 31, 2028), but enabling X25519MLKEM768 now is the highest-impact fix.`;
  } else if (group?.category === "classical-256-ecc") {
    kxScore = 0;
    trafficStatus = "classical";
    trafficLabel = "Classical 256-bit ECC";
    trafficHeadline = `Classical ${group.name} key exchange`;
    trafficSummary = `Uses standalone classical ${group.name} key exchange with no ML-KEM. Under the Dec 30, 2026 USG Joint Statement and NIST's transition schedule, standalone 256-bit elliptic-curve key exchange is deprecated now and disallowed after December 31, 2027. Enable X25519MLKEM768 at your CDN, load balancer, or TLS library.`;
  } else if (kx.forwardSecrecy) {
    kxScore = 0;
    trafficStatus = "classical";
    trafficLabel = "Classical key exchange";
    trafficHeadline = "Classical ephemeral key exchange";
    trafficSummary =
      "Provides classical forward secrecy, with no post-quantum key exchange negotiated.";
  } else {
    kxScore = 0;
    trafficStatus = "weak";
    trafficLabel = "No forward secrecy";
    trafficHeadline = "Legacy key exchange";
    trafficSummary =
      "Connection lacks forward secrecy and post-quantum key exchange. Upgrade to TLS 1.3 with ML-KEM hybrid key exchange.";
  }

  const legacyTlsEnabled = probe.minTlsVersion === "TLSv1.0" || probe.minTlsVersion === "TLSv1.1";

  let protoScore = 0;
  if (kx.tlsVersion === "TLSv1.3") {
    protoScore = legacyTlsEnabled ? 5 : 15;
  } else if (kx.tlsVersion === "TLSv1.2" && kx.forwardSecrecy) {
    protoScore = legacyTlsEnabled ? 0 : 8;
  } else {
    protoScore = 0;
  }

  const trafficScore = kxScore + protoScore;
  const trafficChecks: PillarEvaluation["checks"] = [
    {
      label: "Key exchange",
      value: group ? `${group.name} (${group.hex})` : "Classical",
      mono: true,
      status:
        group?.category === "pq-hybrid" || group?.category === "pq-pure"
          ? "pass"
          : group?.category === "pq-legacy-draft" || group?.category === "classical-interim"
            ? "warn"
            : "fail",
    },
    {
      label: "Protocol",
      value: kx.tlsVersion,
      mono: true,
      status: kx.tlsVersion === "TLSv1.3" ? "pass" : kx.tlsVersion === "TLSv1.2" ? "warn" : "fail",
    },
    {
      label: "Min TLS version",
      value:
        probe.minTlsVersion === "inconclusive"
          ? "Inconclusive (probe timed out)"
          : legacyTlsEnabled
            ? `${probe.minTlsVersion} (deprecated)`
            : probe.minTlsVersion,
      mono: probe.minTlsVersion !== "inconclusive",
      status:
        probe.minTlsVersion === "inconclusive" ? "info" : legacyTlsEnabled ? "fail" : "pass",
    },
    {
      label: "Symmetric cipher",
      value: `${kx.symmetricAlgorithm} (${kx.symmetricBits}-bit)`,
      mono: true,
      status: kx.symmetricBits >= 256 ? "pass" : kx.symmetricBits >= 128 ? "info" : "fail",
    },
    {
      label: "Forward secrecy",
      value: kx.forwardSecrecy ? "Enabled" : "Not enabled",
      status: kx.forwardSecrecy ? "pass" : "fail",
    },
    {
      label: "TLS 1.2 RSA key exchange",
      value:
        probe.acceptsRsaKeyExchange === "accepted"
          ? "Accepted (non-PFS)"
          : probe.acceptsRsaKeyExchange === "rejected"
            ? "Disabled"
            : "Inconclusive",
      status:
        probe.acceptsRsaKeyExchange === "accepted"
          ? "warn"
          : probe.acceptsRsaKeyExchange === "rejected"
            ? "pass"
            : "info",
    },
    {
      label: "TLS 1.2 DHE / DSA",
      value: (() => {
        if (probe.acceptsDheKeyExchange === "rejected") return "Disabled";
        if (probe.acceptsDheKeyExchange === "inconclusive") return "Inconclusive";
        const obs: DheSuiteObservation[] =
          probe.dheObservations && probe.dheObservations.length > 0
            ? probe.dheObservations
            : [
                {
                  cipher: probe.dheCipher || "TLS_DHE_*",
                  usesDsa: probe.dheUsesDsa,
                  primeBits: probe.dhePrimeBits,
                  groupStatus: probe.dheGroupStatus ?? "unknown",
                },
              ];
        const parts = obs.map((o) => {
          const family = o.usesDsa ? "DSA" : "DHE-RSA";
          if (o.groupStatus === "weak-bits") {
            return `${family} (${o.primeBits}-bit DH, disallowed)`;
          }
          if (o.groupStatus === "non-safe-prime") {
            return `${family} (${o.primeBits}-bit non-safe-prime DH, disallowed)`;
          }
          if (o.usesDsa) {
            return `DSA (${o.primeBits ? `${o.primeBits}-bit DH` : "DHE-DSS"}, disallowed)`;
          }
          if (o.groupStatus === "safe-prime") {
            return `${o.primeBits}-bit safe-prime DH`;
          }
          return `${o.primeBits ? `${o.primeBits}-bit ` : ""}DHE`;
        });
        return `Accepted: ${parts.join(", ")}`;
      })(),
      status: (() => {
        if (probe.acceptsDheKeyExchange === "rejected") return "pass" as const;
        if (probe.acceptsDheKeyExchange === "inconclusive") return "info" as const;
        const obs: DheSuiteObservation[] =
          probe.dheObservations && probe.dheObservations.length > 0
            ? probe.dheObservations
            : [
                {
                  cipher: probe.dheCipher || "TLS_DHE_*",
                  usesDsa: probe.dheUsesDsa,
                  primeBits: probe.dhePrimeBits,
                  groupStatus: probe.dheGroupStatus ?? "unknown",
                },
              ];
        if (
          obs.some(
            (o) =>
              o.usesDsa || o.groupStatus === "weak-bits" || o.groupStatus === "non-safe-prime"
          )
        ) {
          return "fail" as const;
        }
        if (obs.every((o) => o.groupStatus === "safe-prime")) {
          return "info" as const;
        }
        return "warn" as const;
      })(),
    },
  ];

  // --- PILLAR 2: CERTIFICATES / AUTHENTICATION (40 pts) ---
  let certKeyScore = 0;
  let certHygieneScore = 0;
  let certStatus: PillarStatus = "weak";
  let certLabel = "Unavailable";
  let certHeadline = "Certificate inspection unavailable";
  let certSummary = "";
  let weakLinkIntermediate: CertChainItem | null = null;
  let effectiveChainTier: CertTier = "weak";

  if (!certs.available) {
    certStatus = "weak";
    certLabel = "Inspection failed";
    certHeadline = "Could not inspect certificate chain";
    certSummary =
      certs.error ||
      "The standard TLS certificate handshake did not complete (for example, on a server restricted to legacy TLS 1.0/1.1 or non-standard groups).";
  } else if (leaf) {
    // Authentication is only as strong as the weakest non-root certificate in the chain.
    const nonRootCerts = [leaf, ...intermediates];
    const tiers = nonRootCerts.map(classifyCertKey);
    const leafTier = tiers[0];
    const chainTier = weakestTier(tiers);
    effectiveChainTier = chainTier;

    if (intermediates.length > 0 && TIER_RANK[chainTier] < TIER_RANK[leafTier]) {
      weakLinkIntermediate =
        intermediates.find((c) => classifyCertKey(c) === chainTier) ?? null;
    }

    const allPQ =
      chainTier === "post-quantum" &&
      nonRootCerts.every((c) => c.crypto.isKeyPostQuantum && c.crypto.isSignaturePostQuantum);

    const anyWeak = chainTier === "weak" || leaf.isExpired || !certs.authorized;
    const anyDsaInChain = nonRootCerts.some(isDsaCert);
    const hasP256Ca = p256Ca !== null;

    if (anyWeak) {
      certKeyScore = certs.authorized && !leaf.isExpired ? 4 : 0;
      certHygieneScore = 0;
      certStatus = "weak";
      certLabel = !certs.authorized
        ? "Untrusted chain"
        : leaf.isExpired
          ? "Expired"
          : anyDsaInChain
            ? "Disallowed DSA"
            : "Weak cryptography";
      certHeadline = `${leaf.crypto.publicKeyLabel} (${certLabel})`;
      certSummary = !certs.authorized
        ? `Certificate chain failed validation (${certs.authorizationError || "untrusted"}).`
        : leaf.isExpired
          ? "The server certificate is expired."
          : anyDsaInChain
            ? "Certificate chain uses DSA, which NIST's transition schedule disallows and the Dec 30, 2026 USG Joint Statement flags for immediate mitigation. Replace it immediately with a P-384 or RSA-3072+ certificate."
            : "Certificate chain uses weak or deprecated cryptographic parameters (such as RSA < 2048 or SHA-1).";
    } else if (hasP256Ca) {
      certKeyScore = 0;
      certHygieneScore = 0;
      certStatus = "weak";
      certLabel = !chromeP256CutoffPassed
        ? `Chrome & Apple distrust P-256 CA ${chromeP256Countdown}`
        : daysUntilChromeP256Cutoff === 0
          ? "Chrome & Apple distrust P-256 CA today"
          : "Untrusted in Chrome & Apple (P-256 CA)";
      certHeadline = `${leaf.crypto.publicKeyLabel} leaf under P-256 ${p256Ca.role} CA`;
      certSummary = (!chromeP256CutoffPassed
        ? `This certificate chains to an ECDSA P-256 ${p256Ca.role} CA (${p256Ca.subject}). Chrome stops trusting and Apple blocks P-256 CA keys on March 15, 2027 (${chromeP256Countdown}), after Apple bans P-256 CA subscriber signing on January 15, 2027. Replace it with a certificate from a CNSA 1.0 compliant CA (P-384 or RSA-3072+).`
        : `This certificate chains to an ECDSA P-256 ${p256Ca.role} CA (${p256Ca.subject}). Chrome stopped trusting and Apple blocked P-256 CA keys on March 15, 2027 (${daysUntilChromeP256Cutoff === 0 ? "today" : chromeP256Countdown}), causing browsers to reject connections. Replace it immediately with a certificate from a CNSA 1.0 compliant CA (P-384 or RSA-3072+).`) +
        applePolicyViolationNote;
    } else if (allPQ) {
      certKeyScore = 28;
      certHygieneScore = 12;
      certStatus = "post-quantum";
      certLabel = "Post-quantum certified";
      certHeadline = `${leaf.crypto.publicKeyLabel} certificate chain`;
      certSummary =
        "The full presented certificate chain uses standardized post-quantum signatures (ML-DSA or SLH-DSA).";
    } else {
      if (chainTier === "interim") {
        certKeyScore = 24;
        certStatus = "interim";
        certLabel =
          leafTier === "post-quantum"
            ? "PQ leaf / interim intermediate"
            : "Strong classical interim";
        certHeadline =
          leafTier === "post-quantum"
            ? `${leaf.crypto.publicKeyLabel} leaf under ${weakLinkIntermediate?.crypto.publicKeyLabel ?? "classical"} CA`
            : `${leaf.crypto.publicKeyLabel} certificate chain`;
        certSummary =
          "Uses P-384, P-521, or RSA-3072+ across the leaf and intermediate chain, aligning with NSA interim guidance and NIST's transition schedule (acceptable through 2028, deprecated after Dec 31, 2028) while public WebPKI prepares Merkle Tree Certificates.";
      } else if (chainTier === "rsa-2048") {
        certKeyScore = 18;
        certStatus = "interim";
        certLabel =
          leafTier === "post-quantum" ? "PQ leaf / RSA-2048 CA" : "Classical RSA-2048";
        certHeadline = weakLinkIntermediate
          ? `${leaf.crypto.publicKeyLabel} leaf under RSA-2048 intermediate`
          : "RSA-2048 leaf certificate";
        certSummary =
          "RSA-2048 remains acceptable through 2028 under NIST's transition schedule (deprecated after Dec 31, 2028, disallowed after Dec 31, 2032). NSA guidance prefers RSA-3072 or P-384 and allows 2048-bit only for legacy roots.";
      } else {
        // non-cnsa-ecc without a P-256 CA: e.g. P-256/P-224/Ed25519 (NIST-deprecated now) or Ed448/secp256k1
        certKeyScore = 2;
        certStatus = "classical";
        certLabel = weakLinkIntermediate
          ? `Weakest link: ${weakLinkIntermediate.crypto.publicKeyLabel} intermediate`
          : `Classical ${leaf.crypto.publicKeyLabel}`;
        certHeadline = weakLinkIntermediate
          ? `${leaf.crypto.publicKeyLabel} leaf under ${weakLinkIntermediate.crypto.publicKeyLabel} intermediate`
          : `${leaf.crypto.publicKeyLabel} leaf certificate`;
        certSummary = weakLinkIntermediate
          ? `Although the leaf uses ${leaf.crypto.publicKeyLabel}, its intermediate (${weakLinkIntermediate.subject}) uses ${weakLinkIntermediate.crypto.publicKeyLabel}. Authentication is only as strong as the weakest key in the chain.`
          : isEcP256(leaf)
            ? "This server certificate uses an ECDSA P-256 leaf key under a non-P-256 CA. While Chrome's March 15, 2027 distrust deadline and Apple's P-256 CA block specifically target P-256 CAs, the Dec 30, 2026 USG Joint Statement and NIST's transition schedule now deprecate ECDSA P-256 (disallowed after December 31, 2027). Migrate server leaf keys to P-384 or RSA-3072+."
            : isNistDeprecatedSmallCurve(leaf)
              ? `This server certificate uses ${leaf.crypto.publicKeyLabel}. Under the Dec 30, 2026 USG Joint Statement and NIST's transition schedule, elliptic curves smaller than 384 bits (including P-256, P-224, and Ed25519) are deprecated now and disallowed after December 31, 2027. Reissue with P-384 or RSA-3072+.`
              : leaf.crypto.publicKeyType === "Ed448"
                ? "Ed448 remains acceptable through 2028 under NIST's transition schedule, but is excluded from NSA CNSA 1.0 interim guidance (which specifies P-384 or RSA-3072+)."
                : "The NSA advisory and Dec 30, 2026 USG Joint Statement ask organizations to replace prime-field elliptic curves other than P-384 and P-521. Issue P-384 or RSA-3072+ certificates.";
      }

      // CA/Browser Forum maximum lifetime is 200 days in 2026 (100d in March 2027, 47d in 2029).
      // Lifetime is used as a proxy for automated rotation readiness.
      if (leaf.lifetimeDays <= 100) {
        certHygieneScore = 12;
      } else if (leaf.lifetimeDays <= 200) {
        certHygieneScore = 8;
      } else if (leaf.lifetimeDays <= 400) {
        certHygieneScore = 4;
      } else {
        certHygieneScore = 0;
      }
    }
  }

  const chromeP256CaDeprecation: ChromeP256CaDeprecation | null =
    certs.available && leaf && p256Ca
      ? {
          affected: true,
          cutoffDate: CHROME_P256_CA_CUTOFF_DATE,
          daysUntilCutoff: daysUntilChromeP256Cutoff,
          cutoffPassed: chromeP256CutoffPassed,
          caSubject: p256Ca.subject,
          caRole: p256Ca.role === "root" ? "root" : "intermediate",
          caFingerprints: p256CaCerts.map((c) => c.fingerprint256).filter(Boolean),
        }
      : null;

  const certScore = certKeyScore + certHygieneScore;
  const certChecks: PillarEvaluation["checks"] = !certs.available
    ? [
        {
          label: "Certificate probe",
          value: "Could not complete handshake",
          status: "fail",
        },
      ]
    : leaf
      ? [
          {
            label: "Leaf public key",
            value: leaf.crypto.publicKeyLabel,
            mono: true,
            status:
              leaf.crypto.isKeyPostQuantum || classifyCertKey(leaf) === "interim"
                ? "pass"
                : classifyCertKey(leaf) === "weak"
                  ? "fail"
                  : "warn",
          },
          ...(chromeP256CaDeprecation
            ? [
                {
                  label:
                    chromeP256CaDeprecation.caRole === "root"
                      ? "P-256 root CA"
                      : "P-256 intermediate",
                  value: "ECDSA P-256",
                  mono: true,
                  status: "fail" as const,
                },
                {
                  label: "Chrome & Apple CA trust",
                  value: !chromeP256CutoffPassed
                    ? `Ends Mar 15, 2027 (${chromeP256Countdown})`
                    : daysUntilChromeP256Cutoff === 0
                      ? "Ends today (Mar 15, 2027)"
                      : `Ended Mar 15, 2027 (${chromeP256Countdown})`,
                  status: "fail" as const,
                },
                ...(appleP256LeafSigningViolation
                  ? [
                      {
                        label: "Apple P-256 signing policy",
                        value: `Violated (leaf issued ${leaf.validFrom.slice(0, 10)}, after Jan 15, 2027)`,
                        status: "fail" as const,
                      },
                    ]
                  : []),
                ...(appleP256SubCaViolationCert
                  ? [
                      {
                        label: "Apple P-256 sub-CA policy",
                        value: `Violated (CA issued ${appleP256SubCaViolationCert.validFrom.slice(0, 10)}, after Dec 10, 2026)`,
                        status: "fail" as const,
                      },
                    ]
                  : []),
              ]
            : weakLinkIntermediate
              ? [
                  {
                    label: "Weakest intermediate",
                    value: `${weakLinkIntermediate.crypto.publicKeyLabel}`,
                    mono: true,
                    status: "warn" as const,
                  },
                ]
              : []),
          {
            label: "Leaf signature",
            value: leaf.crypto.signatureAlgorithm,
            mono: true,
            status: leaf.crypto.isSignaturePostQuantum
              ? "pass"
              : leaf.crypto.isSignatureWeak
                ? "fail"
                : "info",
          },
          {
            label: "Validity (rotation proxy)",
            value: `${leaf.lifetimeDays} days (${leaf.daysRemaining}d remaining)`,
            status: leaf.isExpired
              ? "fail"
              : leaf.lifetimeDays <= 100
                ? "pass"
                : leaf.lifetimeDays <= 200
                  ? "info"
                  : "warn",
          },
          {
            label: "Chain trust",
            value: certs.authorized
              ? `Valid (${certs.chain.length} certificates)`
              : `Untrusted (${certs.authorizationError || "error"})`,
            status: certs.authorized ? "pass" : "fail",
          },
        ]
      : [
          {
            label: "Certificate",
            value: "None presented",
            status: "fail",
          },
        ];

  // --- OVERALL SCORE & GRADE ---
  const overallScore = Math.max(0, Math.min(100, trafficScore + certScore));

  let grade: SiteScoreReport["grade"];
  if (overallScore >= 97) grade = "A+";
  else if (overallScore >= 88) grade = "A";
  else if (overallScore >= 82) grade = "A-";
  else if (overallScore >= 75) grade = "B+";
  else if (overallScore >= 65) grade = "B";
  else if (overallScore >= 50) grade = "C";
  else if (overallScore >= 35) grade = "D";
  else grade = "F";

  // Once Chrome and Apple's March 15, 2027 cutoff passes, P-256 CA chains trigger full-page browser warnings.
  if (chromeP256CaDeprecation && chromeP256CutoffPassed) {
    grade = "F";
  }

  let verdict: string;
  let summary: string;
  let noActionNeeded = false;

  if (trafficStatus === "post-quantum" && certStatus === "post-quantum") {
    verdict = "Fully post-quantum";
    summary =
      "Both traffic encryption and certificate authentication use standardized post-quantum cryptography.";
    noActionNeeded = true;
  } else if (trafficStatus === "post-quantum" && chromeP256CaDeprecation) {
    verdict = !chromeP256CutoffPassed
      ? "Post-quantum traffic, P-256 CA losing Chrome & Apple trust"
      : "Post-quantum traffic, P-256 CA untrusted in Chrome & Apple";
    summary = !chromeP256CutoffPassed
      ? `Traffic encryption is post-quantum, but this certificate chains to an ECDSA P-256 CA (${chromeP256CaDeprecation.caSubject}). Chrome stops trusting and Apple blocks P-256 CAs on March 15, 2027 (${chromeP256Countdown}) and visitors will see a full-page warning. See the steps below to replace it.`
      : `Traffic encryption is post-quantum, but this certificate chains to an ECDSA P-256 CA (${chromeP256CaDeprecation.caSubject}). Chrome stopped trusting and Apple blocked P-256 CAs on March 15, 2027 (${daysUntilChromeP256Cutoff === 0 ? "today" : chromeP256Countdown}) and visitors see a full-page warning. See the steps below to replace it.`;
  } else if (trafficStatus === "post-quantum") {
    verdict = "Post-quantum traffic, classical certificates";
    summary =
      "Browsers that support post-quantum key exchange are protected here, which is the most important step you can take on the open web today. Public WebPKI post-quantum certificates are not available yet. Browsers are targeting Merkle Tree Certificates around 2027. Until then, the steps below can strengthen your current certificate setup.";
  } else if (trafficStatus === "interim" && group?.category === "pq-legacy-draft") {
    verdict = "Legacy post-quantum draft";
    summary =
      "This site negotiates the pre-standard Kyber draft instead of standardized ML-KEM (X25519MLKEM768). Update your TLS termination stack to match current browsers.";
  } else if (kx.tlsVersion === "TLSv1.3") {
    verdict = "Classical TLS only (not yet post-quantum)";
    summary =
      "Connections use valid TLS 1.3, but still rely on classical key exchange without ML-KEM. Enabling X25519MLKEM768 at your CDN, load balancer, or TLS library is the primary action to take.";
  } else {
    verdict = "Legacy TLS stack";
    summary =
      "This site does not negotiate TLS 1.3 or post-quantum key exchange. Upgrading the TLS termination layer should be prioritized.";
  }

  if (trafficStatus !== "post-quantum" && chromeP256CaDeprecation) {
    summary += !chromeP256CutoffPassed
      ? ` In addition, this certificate chains to an ECDSA P-256 CA (${chromeP256CaDeprecation.caSubject}), which Chrome stops trusting and Apple blocks on March 15, 2027 (${chromeP256Countdown}).`
      : ` In addition, this certificate chains to an ECDSA P-256 CA (${chromeP256CaDeprecation.caSubject}), which Chrome stopped trusting and Apple blocked on March 15, 2027 (${daysUntilChromeP256Cutoff === 0 ? "today" : chromeP256Countdown}).`;
  }

  // --- TAILORED RECOMMENDATIONS ---
  const recommendations: SiteScoreReport["recommendations"] = [];

  // Order matters: TLS 1.3 is a prerequisite for X25519MLKEM768
  if (kx.tlsVersion !== "TLSv1.3") {
    recommendations.push({
      priority: "now",
      title: "Upgrade to TLS 1.3",
      detail: `Negotiated ${kx.tlsVersion}. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.`,
    });
  }

  if (trafficStatus !== "post-quantum") {
    recommendations.push({
      priority: "now",
      title: "Enable X25519MLKEM768 hybrid key exchange",
      detail:
        "Turn on standardized ML-KEM hybrid TLS 1.3 key exchange (RFC 10024) at your CDN, reverse proxy, or load balancer so browsers that support it get post-quantum key exchange. OpenSSL 3.5+ and Go 1.24+ enable it by default.",
    });
  } else {
    recommendations.push({
      priority: "good",
      title: "Traffic encryption is post-quantum ready",
      detail: `Current browsers send ${group?.name} by default, so their connections here are post-quantum.`,
    });
  }

  if (probe.acceptsRsaKeyExchange === "accepted") {
    recommendations.push({
      priority: "next",
      title: "Disable non-forward-secret RSA key exchange on TLS 1.2",
      detail: `This server still accepts static RSA key exchange (${probe.rsaKeyExchangeCipher || "TLS_RSA_WITH_*"}). Older TLS 1.2 clients that negotiate it lack forward secrecy, leaving recorded traffic decryptable if the server key is ever compromised.`,
    });
  }

  if (probe.acceptsDheKeyExchange === "accepted") {
    const dheObs: DheSuiteObservation[] =
      probe.dheObservations && probe.dheObservations.length > 0
        ? probe.dheObservations
        : [
            {
              cipher: probe.dheCipher || "TLS_DHE_*",
              usesDsa: probe.dheUsesDsa,
              primeBits: probe.dhePrimeBits,
              groupStatus: probe.dheGroupStatus ?? "unknown",
            },
          ];

    for (const obs of dheObs) {
      if (obs.usesDsa) {
        const ownBadDh =
          obs.groupStatus === "weak-bits"
            ? ` That negotiation also served a weak ${obs.primeBits}-bit DH prime (< 2048 bits), which NIST disallows.`
            : obs.groupStatus === "non-safe-prime"
              ? ` That negotiation also served a ${obs.primeBits}-bit non-safe-prime DH group (such as FIPS 186-type subgroup parameters), which NIST disallows.`
              : "";
        recommendations.push({
          priority: "now",
          title: "Disable disallowed TLS 1.2 DSA (DHE-DSS) cipher suites",
          detail: `This server accepted ${obs.cipher} on TLS 1.2. DSA is disallowed under NIST's transition schedule and flagged for immediate mitigation in the Dec 30, 2026 USG Joint Statement.${ownBadDh} Disable all DHE-DSS cipher suites immediately.`,
        });
      } else if (obs.groupStatus === "weak-bits") {
        recommendations.push({
          priority: "now",
          title: `Disable weak ${obs.primeBits}-bit TLS 1.2 Diffie-Hellman (DHE-RSA)`,
          detail: `This server accepted ${obs.cipher} with a ${obs.primeBits}-bit finite-field Diffie-Hellman prime (< 2048 bits). NIST's transition schedule disallows sub-2048-bit DH, and the Dec 30, 2026 USG Joint Statement flags deprecated DH groups for immediate mitigation. Disable TLS 1.2 DHE-RSA or switch to ECDHE / TLS 1.3 ML-KEM.`,
        });
      } else if (obs.groupStatus === "non-safe-prime") {
        recommendations.push({
          priority: "now",
          title: `Disable non-safe-prime TLS 1.2 Diffie-Hellman (${obs.primeBits}-bit DHE-RSA)`,
          detail: `This server accepted ${obs.cipher} with a ${obs.primeBits}-bit non-safe-prime Diffie-Hellman group (where (p-1)/2 is composite, such as FIPS 186-type subgroup parameters). NIST's transition schedule disallows non-safe-prime FFDH and the Dec 30, 2026 USG Joint Statement flags deprecated DH groups for immediate mitigation. Disable TLS 1.2 DHE-RSA or use RFC 7919 safe-prime groups.`,
        });
      }
    }
  }

  if (certs.available && leaf) {
    if (!certs.authorized) {
      recommendations.push({
        priority: "now",
        title: "Fix certificate chain trust",
        detail: `The certificate chain failed validation (${certs.authorizationError || "untrusted"}). Serve a complete, valid certificate chain from a trusted CA.`,
      });
    } else if (leaf.isExpired) {
      recommendations.push({
        priority: "now",
        title: "Renew expired certificate",
        detail: "The server leaf certificate is expired and will be rejected by browsers.",
      });
    } else if (effectiveChainTier === "weak") {
      const hasDsa = [leaf, ...intermediates].some(isDsaCert);
      recommendations.push({
        priority: "now",
        title: hasDsa
          ? "Replace disallowed DSA certificate immediately"
          : "Replace weak certificate cryptography",
        detail: hasDsa
          ? "A certificate in the chain uses DSA, which is disallowed under NIST's transition schedule and flagged for immediate mitigation in the Dec 30, 2026 USG Joint Statement. Reissue immediately with P-384 or RSA-3072+."
          : "A certificate in the chain uses weak parameters (such as RSA < 2048 or SHA-1). Reissue with P-384 or RSA-3072+.",
      });
    } else if (chromeP256CaDeprecation) {
      const leafAlsoP256 = isEcP256(leaf);
      recommendations.push({
        priority: "now",
        title: !chromeP256CutoffPassed
          ? `Replace P-256 CA certificate before March 15, 2027 (${chromeP256Countdown})`
          : "Replace distrusted P-256 CA certificate immediately",
        detail:
          (!chromeP256CutoffPassed
            ? `Your certificate chains to ECDSA P-256 ${chromeP256CaDeprecation.caRole} CA "${chromeP256CaDeprecation.caSubject}". Chrome stops trusting and Apple blocks P-256 CA keys on March 15, 2027 (${chromeP256Countdown}), and Apple prohibits CAs from using P-256 keys to sign subscriber certificates starting January 15, 2027. Work with your CA or hosting provider to reissue under a CNSA 1.0 compliant CA (P-384 or RSA-3072+)${leafAlsoP256 ? ", and migrate your server leaf key off P-256 as well" : ""}.`
            : `Your certificate chains to ECDSA P-256 ${chromeP256CaDeprecation.caRole} CA "${chromeP256CaDeprecation.caSubject}". Chrome stopped trusting and Apple blocked P-256 CA keys on March 15, 2027 (${daysUntilChromeP256Cutoff === 0 ? "today" : chromeP256Countdown}), triggering browser trust errors for visitors. Reissue immediately under a CNSA 1.0 compliant CA (P-384 or RSA-3072+)${leafAlsoP256 ? ", and migrate your server leaf key off P-256 as well" : ""}.`) +
          applePolicyViolationNote,
      });
    } else if (effectiveChainTier === "non-cnsa-ecc") {
      recommendations.push({
        priority: "next",
        title: isEcP256(leaf)
          ? "Move server certificate key off P-256 to P-384 or RSA-3072"
          : `Move server certificate key off ${leaf.crypto.publicKeyLabel} to P-384 or RSA-3072`,
        detail: weakLinkIntermediate
          ? `Your leaf is ${leaf.crypto.publicKeyLabel}, but intermediate "${weakLinkIntermediate.subject}" uses ${weakLinkIntermediate.crypto.publicKeyLabel}. Choose a CA chain whose intermediate is also P-384 or RSA-3072+, and keep issuance automated for Merkle Tree Certificates (Chrome targets 2027).`
          : isEcP256(leaf)
            ? "While Chrome's March 15, 2027 distrust deadline and Apple's P-256 CA block specifically target P-256 CAs, the Dec 30, 2026 USG Joint Statement and NIST's transition schedule now deprecate ECDSA P-256 (disallowed after December 31, 2027). Migrate server leaf keys to P-384 or RSA-3072+, and keep issuance automated for Merkle Tree Certificates (Chrome targets 2027)."
            : isNistDeprecatedSmallCurve(leaf)
              ? `Under the Dec 30, 2026 USG Joint Statement and NIST's transition schedule, ${leaf.crypto.publicKeyLabel} is deprecated now and disallowed after December 31, 2027. Reissue with P-384 or RSA-3072+, and keep issuance automated for Merkle Tree Certificates.`
              : "Switch to P-384 or RSA-3072+ to align with NSA CNSA 1.0 interim guidance, and keep issuance automated for Merkle Tree Certificates (Chrome targets 2027).",
      });
    } else if (effectiveChainTier === "rsa-2048") {
      recommendations.push({
        priority: "next",
        title: "Consider RSA-3072 or P-384 certificates",
        detail:
          "Keep issuance automated so you can switch to Merkle Tree Certificates when browsers support them (Chrome targets 2027).",
      });
    } else if (effectiveChainTier === "interim") {
      recommendations.push({
        priority: "good",
        title: "Strong interim certificate posture",
        detail:
          "Your leaf and intermediate chain align with NSA interim PKI guidance while browsers prepare Merkle Tree Certificates (targeting 2027).",
      });
    }

    if (certs.authorized && !leaf.isExpired && leaf.lifetimeDays > 200) {
      recommendations.push({
        priority: "next",
        title: "Shorten certificate lifetime to 100 days or less",
        detail: `Current certificate validity is ${leaf.lifetimeDays} days. The CA/Browser Forum maximum is 200 days today and drops to 100 days in March 2027. Automated short-lived certs make algorithm transitions fast.`,
      });
    }
  }

  if (legacyTlsEnabled) {
    recommendations.push({
      priority: "now",
      title: `Disable deprecated ${probe.minTlsVersion} (enforce TLS 1.2 minimum)`,
      detail:
        "TLS 1.0 and 1.1 are deprecated (RFC 8996), and NSA guidance requires TLS 1.3, or TLS 1.2 configured to CNSA 1.0. Old clients that use them get weak, non-post-quantum encryption.",
    });
  }

  const priorityOrder = { now: 0, next: 1, good: 2 } as const;
  recommendations.sort((a, b) => priorityOrder[a.priority] - priorityOrder[b.priority]);

  return {
    domain: probe.domain,
    resolvedIp: probe.resolvedIp,
    scannedAt: probe.scannedAt,
    durationMs: probe.durationMs,
    provider: probe.hosting.provider,
    noActionNeeded,
    overallScore,
    grade,
    verdict,
    summary,
    traffic: {
      score: trafficScore,
      maxScore: 60,
      status: trafficStatus,
      label: trafficLabel,
      headline: trafficHeadline,
      summary: trafficSummary,
      checks: trafficChecks,
    },
    certificates: {
      score: certScore,
      maxScore: 40,
      status: certStatus,
      label: certLabel,
      headline: certHeadline,
      summary: certSummary,
      checks: certChecks,
    },
    chain: certs.chain,
    chromeP256CaDeprecation,
    recommendations,
    raw: {
      tlsVersion: kx.tlsVersion,
      minTlsVersion: probe.minTlsVersion,
      acceptsRsaKeyExchange: probe.acceptsRsaKeyExchange,
      rsaKeyExchangeCipher: probe.rsaKeyExchangeCipher,
      acceptsDheKeyExchange: probe.acceptsDheKeyExchange,
      dheCipher: probe.dheCipher,
      dheUsesDsa: probe.dheUsesDsa,
      dhePrimeBits: probe.dhePrimeBits,
      dheGroupStatus: probe.dheGroupStatus,
      dheObservations: probe.dheObservations ?? [],
      cipherSuite: kx.cipherSuite,
      keyExchangeGroup: group?.name ?? null,
      keyExchangeHex: group?.hex ?? null,
      helloRetryRequest: kx.helloRetryRequest,
      forwardSecrecy: kx.forwardSecrecy,
      authorized: certs.authorized,
      authorizationError: certs.authorizationError,
      certificatesAvailable: certs.available,
      serverHeader: probe.hosting.serverHeader,
      probeMethod: kx.probeMethod,
    },
  };
}
