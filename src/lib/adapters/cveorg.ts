export interface CveOrgEnrichment {
  cveId: string;
  state: string | null;
  datePublished: string | null;
  cvssScore: number | null;
  cvssVector: string | null;
  cwes: string[];
  affectedSummary: string[];
  hasVersionOrCpe: boolean;
}

interface CveOrgRecord {
  cveMetadata?: {
    cveId?: string;
    state?: string;
    datePublished?: string;
  };
  containers?: {
    cna?: {
      metrics?: Array<{
        cvssV4_0?: { baseScore?: number; vectorString?: string };
        cvssV3_1?: { baseScore?: number; vectorString?: string };
        cvssV3_0?: { baseScore?: number; vectorString?: string };
      }>;
      problemTypes?: Array<{
        descriptions?: Array<{ cweId?: string; description?: string }>;
      }>;
      affected?: Array<{
        vendor?: string;
        product?: string;
        cpes?: string[];
        versions?: Array<{ version?: string; status?: string; lessThan?: string }>;
      }>;
    };
  };
}

/**
 * Fetches official CVE.org (CNA) records for CVEs that NVD has not analyzed yet
 * or that carry affected version / CPE ranges directly from the CNA.
 */
export async function fetchCveOrgRecords(
  cveIds: string[]
): Promise<Map<string, CveOrgEnrichment>> {
  const unique = Array.from(
    new Set(
      cveIds
        .map((c) => c.trim().toUpperCase())
        .filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c))
    )
  ).slice(0, 15);

  const map = new Map<string, CveOrgEnrichment>();
  const concurrency = 3;

  for (let i = 0; i < unique.length; i += concurrency) {
    const batch = unique.slice(i, i + concurrency);
    await Promise.all(
      batch.map(async (cveId) => {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 8000);
        try {
          const res = await fetch(
            `https://cveawg.mitre.org/api/cve/${encodeURIComponent(cveId)}`,
            {
              signal: ctrl.signal,
              headers: {
                "User-Agent": "CVEPatchRadar/1.0",
                Accept: "application/json",
              },
              cache: "no-store",
            }
          );
          if (!res.ok) return;
          const data = (await res.json()) as CveOrgRecord;
          const cna = data.containers?.cna;
          if (!cna) return;

          const affectedList = cna.affected ?? [];
          const hasVersionOrCpe = affectedList.some(
            (a) =>
              (a.cpes && a.cpes.length > 0) ||
              (a.versions && a.versions.some((v) => Boolean(v.version || v.lessThan)))
          );

          const affectedSummary = Array.from(
            new Set(
              affectedList
                .slice(0, 6)
                .map((a) => {
                  const name = [a.vendor, a.product].filter(Boolean).join(" ").trim();
                  const ver = a.versions?.[0]?.version || a.versions?.[0]?.lessThan || "";
                  return name ? (ver ? `${name} (${ver})` : name) : "";
                })
                .filter(Boolean)
            )
          );

          const metric = cna.metrics?.[0];
          const cvssScore =
            metric?.cvssV3_1?.baseScore ??
            metric?.cvssV3_0?.baseScore ??
            metric?.cvssV4_0?.baseScore ??
            null;
          const cvssVector =
            metric?.cvssV3_1?.vectorString?.trim() ??
            metric?.cvssV3_0?.vectorString?.trim() ??
            null;

          const cwes = Array.from(
            new Set(
              (cna.problemTypes ?? [])
                .flatMap((p) => p.descriptions ?? [])
                .map((d) => d.cweId || "")
                .filter((id) => /^CWE-\d+$/i.test(id))
            )
          ).slice(0, 6);

          map.set(cveId, {
            cveId,
            state: data.cveMetadata?.state ?? null,
            datePublished: data.cveMetadata?.datePublished
              ? new Date(data.cveMetadata.datePublished).toISOString()
              : null,
            cvssScore: typeof cvssScore === "number" ? cvssScore : null,
            cvssVector,
            cwes,
            affectedSummary,
            hasVersionOrCpe,
          });
        } catch {
          // Non-fatal fallback
        } finally {
          clearTimeout(timer);
        }
      })
    );
  }

  return map;
}
