import { getCache } from "@vercel/functions";
import type { SiteScoreReport } from "@/lib/scoring";

export const CACHE_NAMESPACE = "pq-scan-v10";
export const CACHE_TTL_SECONDS = 300; // 5 minutes per region to avoid hammering target origins

export async function getCachedReport(domain: string): Promise<SiteScoreReport | null> {
  try {
    const cache = getCache({ namespace: CACHE_NAMESPACE });
    const cached = await cache.get(domain);
    if (cached && typeof cached === "object" && "domain" in cached) {
      return cached as SiteScoreReport;
    }
  } catch {
    // Graceful fallback when running outside Vercel Runtime Cache context
  }
  return null;
}

export async function setCachedReport(domain: string, report: SiteScoreReport): Promise<void> {
  try {
    const cache = getCache({ namespace: CACHE_NAMESPACE });
    await cache.set(domain, report, {
      ttl: CACHE_TTL_SECONDS,
      tags: ["pq-scan", `domain:${domain}`],
      name: domain,
    });
  } catch {
    // Non-fatal if cache write fails
  }
}
