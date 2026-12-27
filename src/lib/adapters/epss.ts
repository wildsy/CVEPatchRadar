export interface EpssEntry {
  cve: string;
  epss: number;
  percentile: number;
}

const EPSS_API_BASE = "https://api.first.org/data/v1/epss";

export async function fetchEpssScores(cves: string[]): Promise<Map<string, EpssEntry>> {
  const unique = Array.from(
    new Set(
      cves
        .map((c) => c.trim().toUpperCase())
        .filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c))
    )
  );
  const result = new Map<string, EpssEntry>();
  if (unique.length === 0) return result;

  // FIRST API supports comma-separated batches safely up to ~100 CVEs
  const chunkSize = 80;
  for (let i = 0; i < unique.length; i += chunkSize) {
    const chunk = unique.slice(i, i + chunkSize);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    try {
      const url = `${EPSS_API_BASE}?cve=${encodeURIComponent(chunk.join(","))}`;
      const res = await fetch(url, {
        signal: controller.signal,
        headers: { "User-Agent": "CVEPatchRadar/1.0" },
        cache: "no-store",
      });
      if (!res.ok) continue;
      const body = (await res.json()) as {
        data?: Array<{ cve: string; epss: string; percentile: string }>;
      };
      for (const row of body.data ?? []) {
        const epss = Number.parseFloat(row.epss);
        const percentile = Number.parseFloat(row.percentile);
        if (row.cve && !Number.isNaN(epss)) {
          result.set(row.cve.toUpperCase(), {
            cve: row.cve.toUpperCase(),
            epss,
            percentile: Number.isNaN(percentile) ? 0 : percentile,
          });
        }
      }
    } catch {
      // Non-fatal: continue with remaining chunks
    } finally {
      clearTimeout(timer);
    }
  }
  return result;
}
