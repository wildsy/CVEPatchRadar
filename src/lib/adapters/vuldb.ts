export interface VulDbEnrichment {
  cveId: string;
  vuldbId: string;
  title: string | null;
  riskValue: number | null;
  riskName: string | null;
}

interface VulDbResponse {
  result?: Array<{
    entry?: {
      id?: string;
      title?: string;
    };
    vulnerability?: {
      risk?: {
        value?: string | number;
        name?: string;
      };
    };
  }>;
}

/**
 * Optional VulDB enrichment. Strictly requires VULDB_API_KEY; without it,
 * skips cleanly and reports once that VulDB was not asked.
 */
export async function fetchVulDbEnrichment(cveIds: string[]): Promise<{
  skipped: boolean;
  message: string;
  map: Map<string, VulDbEnrichment>;
}> {
  const apiKey = process.env.VULDB_API_KEY?.trim();
  if (!apiKey) {
    return {
      skipped: true,
      message: "VulDB was not asked (VULDB_API_KEY is not configured).",
      map: new Map(),
    };
  }

  const unique = Array.from(
    new Set(
      cveIds
        .map((c) => c.trim().toUpperCase())
        .filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c))
    )
  ).slice(0, 10);

  const map = new Map<string, VulDbEnrichment>();
  for (const cveId of unique) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 8000);
    try {
      const body = new URLSearchParams({
        apikey: apiKey,
        search: cveId,
        limit: "1",
      });
      const res = await fetch("https://vuldb.com/?api", {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          "User-Agent": "CVEPatchRadar/1.0",
        },
        body: body.toString(),
        signal: ctrl.signal,
        cache: "no-store",
      });
      if (!res.ok) continue;
      const data = (await res.json()) as VulDbResponse;
      const entry = data.result?.[0];
      if (!entry?.entry?.id) continue;
      map.set(cveId, {
        cveId,
        vuldbId: String(entry.entry.id),
        title: entry.entry.title ?? null,
        riskValue:
          entry.vulnerability?.risk?.value !== undefined
            ? Number(entry.vulnerability.risk.value)
            : null,
        riskName: entry.vulnerability?.risk?.name ?? null,
      });
    } catch {
      // Non-fatal
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    skipped: false,
    message: `Queried VulDB API for ${unique.length} priority CVEs; enriched ${map.size}.`,
    map,
  };
}
