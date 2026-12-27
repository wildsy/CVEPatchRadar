import { normalizeSeverity } from "@/lib/utils";
import type { Severity } from "@/lib/types";

export interface NvdEnrichment {
  cveId: string;
  vulnStatus: string | null;
  published: string | null;
  cwes: string[];
  cvssScore: number | null;
  cvssVector: string | null;
  severity: Severity | null;
  cpeCount: number;
  analyzed: boolean;
}

interface NvdResponse {
  vulnerabilities?: Array<{
    cve?: {
      id?: string;
      published?: string;
      vulnStatus?: string;
      weaknesses?: Array<{
        description?: Array<{ lang?: string; value?: string }>;
      }>;
      metrics?: {
        cvssMetricV40?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string; vectorString?: string } }>;
        cvssMetricV31?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string; vectorString?: string } }>;
        cvssMetricV30?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string; vectorString?: string } }>;
      };
      configurations?: Array<{
        nodes?: Array<{
          cpeMatch?: Array<{ criteria?: string; vulnerable?: boolean }>;
        }>;
      }>;
    };
  }>;
}

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Queries official NIST NVD CVE API v2.0 for priority CVEs.
 * Uses NVD_API_KEY when present (50 req / 30s), or safely throttles public access (5 req / 30s).
 */
export async function fetchNvdEnrichment(
  cveIds: string[]
): Promise<{
  map: Map<string, NvdEnrichment>;
  hasApiKey: boolean;
  unanalyzed: string[];
  fetchedCount: number;
}> {
  const apiKey = process.env.NVD_API_KEY?.trim() || "";
  const hasApiKey = apiKey.length > 0;
  const maxCves = hasApiKey ? 30 : 5;
  const delayMs = hasApiKey ? 650 : 6100;

  const unique = Array.from(
    new Set(
      cveIds
        .map((c) => c.trim().toUpperCase())
        .filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c))
    )
  ).slice(0, maxCves);

  const map = new Map<string, NvdEnrichment>();
  const unanalyzed: string[] = [];

  for (let i = 0; i < unique.length; i++) {
    const cveId = unique[i];
    if (i > 0) await sleep(delayMs);

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 10000);
    try {
      const headers: Record<string, string> = {
        "User-Agent": "CVEPatchRadar/1.0",
        Accept: "application/json",
      };
      if (hasApiKey) headers.apiKey = apiKey;

      const res = await fetch(
        `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`,
        { signal: ctrl.signal, headers, cache: "no-store" }
      );
      if (!res.ok) {
        if (res.status === 429) break;
        unanalyzed.push(cveId);
        continue;
      }

      const data = (await res.json()) as NvdResponse;
      const cve = data.vulnerabilities?.[0]?.cve;
      if (!cve) {
        unanalyzed.push(cveId);
        continue;
      }

      const vulnStatus = cve.vulnStatus ?? null;
      const analyzed =
        Boolean(vulnStatus) &&
        !/awaiting analysis|received|reserved/i.test(vulnStatus ?? "");
      if (!analyzed) unanalyzed.push(cveId);

      const cwes = Array.from(
        new Set(
          (cve.weaknesses ?? [])
            .flatMap((w) => w.description ?? [])
            .map((d) => d.value?.trim() || "")
            .filter((v) => /^CWE-\d+$/i.test(v))
        )
      ).slice(0, 6);

      const v3Metric =
        cve.metrics?.cvssMetricV31?.[0]?.cvssData ??
        cve.metrics?.cvssMetricV30?.[0]?.cvssData ??
        null;
      const metric = v3Metric ?? cve.metrics?.cvssMetricV40?.[0]?.cvssData ?? null;
      const cvssScore =
        typeof metric?.baseScore === "number" ? metric.baseScore : null;
      const cvssVector = v3Metric?.vectorString?.trim() ?? null;
      const severity = metric?.baseSeverity
        ? normalizeSeverity(metric.baseSeverity, cvssScore)
        : cvssScore !== null
        ? normalizeSeverity(null, cvssScore)
        : null;

      let cpeCount = 0;
      for (const cfg of cve.configurations ?? []) {
        for (const node of cfg.nodes ?? []) {
          cpeCount += (node.cpeMatch ?? []).length;
        }
      }

      map.set(cveId, {
        cveId,
        vulnStatus,
        published: cve.published ? new Date(cve.published).toISOString() : null,
        cwes,
        cvssScore,
        cvssVector,
        severity,
        cpeCount,
        analyzed,
      });
    } catch {
      unanalyzed.push(cveId);
    } finally {
      clearTimeout(timer);
    }
  }

  return { map, hasApiKey, unanalyzed, fetchedCount: map.size };
}
