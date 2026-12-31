import { normalizeSeverity, buildTenableLookupUrl } from "@/lib/utils";
import { extractCvesFromText } from "./tenable";
import type { RawFetchedAdvisory } from "./msrc";

const PG_SECURITY_URL = "https://www.postgresql.org/support/security/";

async function fetchPgReleaseDate(url: string): Promise<string | null> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      headers: { "User-Agent": "CVEPatchRadar/1.0", Accept: "text/html" },
      cache: "no-store",
    });
    if (!res.ok) return null;
    const html = await res.text();
    // Match ISO date (2026-11-12) or month name date (November 19, 2026) inside main content
    const mainIdx = html.search(/<div[^>]+id=["']pgContentWrap["']/i);
    const body = mainIdx >= 0 ? html.slice(mainIdx, mainIdx + 6000) : html;
    const isoDates = body.match(/\b(20\d{2}-\d{2}-\d{2})\b/g) ?? [];
    if (isoDates.length > 0) {
      const earliest = [...isoDates].sort()[0];
      const dt = new Date(`${earliest}T00:00:00.000Z`);
      if (!Number.isNaN(dt.getTime())) return dt.toISOString();
    }
    const textDate = body.match(
      /\b(January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{1,2},?\s+20\d{2}\b/i
    );
    if (textDate) {
      const dt = new Date(textDate[0]);
      if (!Number.isNaN(dt.getTime())) return dt.toISOString();
    }
    return null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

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
  const drafts: Array<{
    cve: string;
    affected: string;
    fixed: string;
    cvss: number | null;
    desc: string;
    sourceUrl: string;
  }> = [];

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

    drafts.push({ cve, affected, fixed, cvss, desc, sourceUrl });
    if (drafts.length >= 30) break;
  }

  // Fetch authoritative release dates from each PostgreSQL security advisory page
  const results: RawFetchedAdvisory[] = [];
  const concurrency = 5;
  for (let i = 0; i < drafts.length; i += concurrency) {
    const batch = drafts.slice(i, i + concurrency);
    const dates = await Promise.all(
      batch.map((d) => fetchPgReleaseDate(d.sourceUrl))
    );
    batch.forEach((d, idx) => {
      const realDate = dates[idx];
      if (!realDate) return; // Never fabricate publish dates with new Date()
      results.push({
        externalId: `PG-${d.cve}`,
        vendor: "edb",
        customVendorName: "PostgreSQL / EDB",
        title: `PostgreSQL Security: ${d.desc.slice(0, 120)} (${d.cve})`,
        summary: `${d.desc} — Upstream PostgreSQL advisory applicable to PostgreSQL / EDB Postgres clusters. Affected: ${d.affected || "see advisory"}. Fixed: ${d.fixed || "see advisory"}.`,
        severity: normalizeSeverity(undefined, d.cvss),
        cvssScore: d.cvss !== null && !Number.isNaN(d.cvss) ? d.cvss : null,
        cves: [d.cve],
        affectedProducts: d.affected
          ? d.affected.split(",").map((s) => `PostgreSQL ${s.trim()}`).slice(0, 6)
          : ["PostgreSQL 15/16/17/18"],
        affectedPackages: ["postgresql-server", "edb-as-server"],
        kbId: d.cve,
        patchVersion: d.fixed || null,
        rebootRequired: false,
        publishedAt: realDate,
        // PostgreSQL advisory release date is the patch date; CVE.org / NVD fills cvePublishedAt
        cvePublishedAt: null,
        patchPublishedAt: realDate,
        sourceUrl: d.sourceUrl,
        sourceType: "live",
        tenableUrl: buildTenableLookupUrl(d.cve),
      });
    });
  }

  return results;
}
