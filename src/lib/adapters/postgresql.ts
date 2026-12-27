import { normalizeSeverity, buildTenableLookupUrl } from "@/lib/utils";
import { extractCvesFromText } from "./tenable";
import type { RawFetchedAdvisory } from "./msrc";

const PG_SECURITY_URL = "https://www.postgresql.org/support/security/";

/**
 * Fetches official PostgreSQL security advisories (PG 15/16/17/18).
 * Tracks upstream PostgreSQL CVEs that directly inform EDB Postgres patching.
 */
export async function fetchPostgreSqlAdvisories(
  _windowDays: number
): Promise<RawFetchedAdvisory[]> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  let html = "";
  try {
    const res = await fetch(PG_SECURITY_URL, {
      signal: controller.signal,
      headers: {
        "User-Agent": "CVEPatchRadar/1.0",
        Accept: "text/html,application/xhtml+xml",
      },
      cache: "no-store",
    });
    if (!res.ok) {
      throw new Error(`PostgreSQL security page returned HTTP ${res.status}`);
    }
    html = await res.text();
  } finally {
    clearTimeout(timer);
  }

  // Parse table rows from postgresql.org/support/security/
  const rowRe = /<tr[^>]*>([\s\S]*?)<\/tr>/gi;
  const cellRe = /<td[^>]*>([\s\S]*?)<\/td>/gi;
  const results: RawFetchedAdvisory[] = [];

  let rowMatch: RegExpExecArray | null;
  while ((rowMatch = rowRe.exec(html)) !== null) {
    const rowHtml = rowMatch[1];
    const cells: string[] = [];
    let cMatch: RegExpExecArray | null;
    while ((cMatch = cellRe.exec(rowHtml)) !== null) {
      cells.push(cMatch[1]);
    }
    if (cells.length < 4) continue;

    const strip = (s: string) =>
      s.replace(/<[^>]+>/g, " ").replace(/&amp;/g, "&").replace(/\s+/g, " ").trim();

    const refCell = strip(cells[0]);
    const cves = extractCvesFromText(refCell);
    if (cves.length === 0) continue;
    const cve = cves[0];

    const affected = strip(cells[1]);
    const fixed = strip(cells[2]);
    const cvssStr = strip(cells[3]);
    const cvssMatch = cvssStr.match(/\b(\d+\.\d)\b/);
    const cvss = cvssMatch ? Number.parseFloat(cvssMatch[1]) : null;
    const desc = cells[4] ? strip(cells[4]) : `PostgreSQL security fix (${cve})`;

    const hrefMatch = cells[0].match(/href=["']([^"']+)["']/i);
    const sourceUrl = hrefMatch
      ? hrefMatch[1].startsWith("http")
        ? hrefMatch[1]
        : `https://www.postgresql.org${hrefMatch[1]}`
      : `https://www.postgresql.org/support/security/${cve}/`;

    results.push({
      externalId: `PG-${cve}`,
      vendor: "edb",
      customVendorName: "PostgreSQL / EDB",
      title: `PostgreSQL Security: ${desc.slice(0, 120)} (${cve})`,
      summary: `${desc} — Upstream PostgreSQL advisory applicable to PostgreSQL / EDB Postgres clusters. Affected: ${affected || "see advisory"}. Fixed: ${fixed || "see advisory"}.`,
      severity: normalizeSeverity(undefined, cvss),
      cvssScore: cvss !== null && !Number.isNaN(cvss) ? cvss : null,
      cves: [cve],
      affectedProducts: affected
        ? affected.split(",").map((s) => `PostgreSQL ${s.trim()}`).slice(0, 6)
        : ["PostgreSQL 15/16/17/18"],
      affectedPackages: ["postgresql-server", "edb-as-server"],
      kbId: cve,
      patchVersion: fixed || null,
      rebootRequired: false,
      publishedAt: new Date().toISOString(),
      sourceUrl,
      sourceType: "live",
      tenableUrl: buildTenableLookupUrl(cve),
    });

    if (results.length >= 30) break;
  }

  return results;
}
