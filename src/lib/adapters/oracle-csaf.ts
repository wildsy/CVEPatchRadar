import { normalizeSeverity, buildTenableLookupUrl } from "@/lib/utils";
import { extractCvesFromText } from "./tenable";
import type { RawFetchedAdvisory } from "./msrc";

const ORACLE_ALERTS_URL = "https://www.oracle.com/security-alerts/";
const ORACLE_SOLARIS_BLOG_RSS = "https://blogs.oracle.com/solaris/rss";

function decodeEntities(s: string): string {
  return s
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&#8217;|&#x2019;/g, "'")
    .replace(/&#8211;|&#8212;/g, "—")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
}

function getXmlTag(block: string, tag: string): string {
  const m = block.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)</${tag}>`, "i"));
  return m ? decodeEntities(m[1]).trim() : "";
}

function stripHtml(s: string): string {
  return decodeEntities(s.replace(/<[^>]+>/g, " "))
    .replace(/&nbsp;/gi, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function parseOracleDate(raw: string): string | null {
  // Handles "2026-December-08", "2026-October-25", "2026-12-08", "2026-10-25T17:31:12Z"
  const iso = raw.trim();
  if (/^\d{4}-\d{2}-\d{2}(?:T|$)/.test(iso)) {
    const dtIso = new Date(iso);
    if (!Number.isNaN(dtIso.getTime())) return dtIso.toISOString();
  }
  const normalized = iso.replace(/-/g, " ").trim();
  const dt = new Date(`${normalized} UTC`);
  if (!Number.isNaN(dt.getTime())) return dt.toISOString();
  const fallback = new Date(iso);
  return Number.isNaN(fallback.getTime()) ? null : fallback.toISOString();
}

/**
 * Parses an Oracle Security Alert or CPU advisory page to extract authoritative dates:
 * - Rev 1 Initial Release date from the Modification table (fallback: meta Updated Date)
 * - Latest Revision date
 * - Affected product names listed in the alert table (for richer summary/products)
 */
async function fetchOracleAlertMeta(url: string): Promise<{
  initialReleaseDate: string | null;
  latestRevisionDate: string | null;
  affectedProducts: string[];
  summary: string | null;
}> {
  const empty = {
    initialReleaseDate: null,
    latestRevisionDate: null,
    affectedProducts: [],
    summary: null,
  };
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 12000);
  let html = "";
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      headers: {
        "User-Agent": "CVEPatchRadar/1.0",
        Accept: "text/html,application/xhtml+xml",
      },
      cache: "no-store",
    });
    if (!res.ok) return empty;
    html = await res.text();
  } catch {
    return empty;
  } finally {
    clearTimeout(timer);
  }

  // Modification table rows: <td>2026-October-25</td><td>Rev 1. Initial Release</td>
  const modRows: Array<{ date: string; note: string; isInitial: boolean }> = [];
  const modRe = /<td[^>]*>\s*(20\d{2}-[A-Za-z]+-\d{1,2})\s*<\/td>\s*<td[^>]*>([\s\S]*?)<\/td>/gi;
  let mm: RegExpExecArray | null;
  while ((mm = modRe.exec(html)) !== null) {
    const parsed = parseOracleDate(mm[1]);
    if (!parsed) continue;
    const note = stripHtml(mm[2]);
    modRows.push({
      date: parsed,
      note,
      isInitial: /\bRev\s*1\b|Initial Release/i.test(note),
    });
  }

  // Earliest date / Rev 1 is the true initial release date of the Oracle advisory/patch
  let initialReleaseDate: string | null =
    modRows.find((r) => r.isInitial)?.date ?? null;
  if (!initialReleaseDate && modRows.length > 0) {
    initialReleaseDate = [...modRows].sort(
      (a, b) => new Date(a.date).getTime() - new Date(b.date).getTime()
    )[0].date;
  }
  const latestRevisionDate =
    modRows.length > 0
      ? [...modRows].sort(
          (a, b) => new Date(b.date).getTime() - new Date(a.date).getTime()
        )[0].date
      : null;

  // Fallback to HTML meta Updated Date if no Modification table exists
  if (!initialReleaseDate) {
    const metaMatch = html.match(
      /<meta[^>]+name=["']Updated Date["'][^>]+content=["']([^"']+)["']/i
    );
    if (metaMatch?.[1]) {
      initialReleaseDate = parseOracleDate(metaMatch[1]);
    }
  }

  // Extract concise affected product list from the alert's "Affected Products and Versions" table
  const prodSet = new Set<string>();
  const affIdx = html.search(/Affected Products and Versions/i);
  if (affIdx >= 0) {
    const tableSlice = html.slice(affIdx, affIdx + 12000);
    const endIdx = tableSlice.search(/<\/table>/i);
    const body = endIdx > 0 ? tableSlice.slice(0, endIdx) : tableSlice;
    const trRe = /<tr[^>]*>([\s\S]*?)<\/tr>/gi;
    let trm: RegExpExecArray | null;
    while ((trm = trRe.exec(body)) !== null) {
      const cells = (trm[1].match(/<(?:th|td)[^>]*>([\s\S]*?)<\/(?:th|td)>/gi) ?? []).map(stripHtml);
      const prod = cells[0]?.trim();
      if (
        prod &&
        prod.length > 3 &&
        prod.length < 110 &&
        !/^Affected Products/i.test(prod)
      ) {
        prodSet.add(prod);
      }
      if (prodSet.size >= 8) break;
    }
  }

  // Optional description paragraph under <h3>Description</h3>
  let summary: string | null = null;
  const descMatch = html.match(/<h3[^>]*>\s*Description\s*<\/h3>\s*<p[^>]*>([\s\S]*?)<\/p>/i);
  if (descMatch?.[1]) {
    const cleaned = stripHtml(descMatch[1]);
    if (cleaned.length >= 20) summary = cleaned.slice(0, 700);
  }

  return {
    initialReleaseDate,
    latestRevisionDate,
    affectedProducts: Array.from(prodSet),
    summary,
  };
}

/** Looks up the official CNA published date on CVE.org (fast, no API key required). */
async function fetchCveOrgPublishedDate(cveId: string): Promise<{
  datePublished: string | null;
  cvssScore: number | null;
  cvssVector: string | null;
}> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetch(
      `https://cveawg.mitre.org/api/cve/${encodeURIComponent(cveId)}`,
      {
        signal: ctrl.signal,
        headers: { "User-Agent": "CVEPatchRadar/1.0", Accept: "application/json" },
        cache: "no-store",
      }
    );
    if (!res.ok) return { datePublished: null, cvssScore: null, cvssVector: null };
    const data = (await res.json()) as {
      cveMetadata?: { datePublished?: string };
      containers?: {
        cna?: {
          metrics?: Array<{
            cvssV3_1?: { baseScore?: number; vectorString?: string };
            cvssV3_0?: { baseScore?: number; vectorString?: string };
            cvssV4_0?: { baseScore?: number; vectorString?: string };
          }>;
        };
      };
    };
    const datePublished = data.cveMetadata?.datePublished
      ? parseOracleDate(data.cveMetadata.datePublished)
      : null;
    const m = data.containers?.cna?.metrics?.[0];
    const score =
      m?.cvssV3_1?.baseScore ?? m?.cvssV3_0?.baseScore ?? m?.cvssV4_0?.baseScore ?? null;
    const vector = m?.cvssV3_1?.vectorString ?? m?.cvssV3_0?.vectorString ?? null;
    return {
      datePublished,
      cvssScore: typeof score === "number" ? score : null,
      cvssVector: vector ?? null,
    };
  } catch {
    return { datePublished: null, cvssScore: null, cvssVector: null };
  } finally {
    clearTimeout(timer);
  }
}

function severityFromCvss(score: number | null, fallback = "Important") {
  if (score === null) return normalizeSeverity(fallback);
  if (score >= 9.0) return normalizeSeverity("Critical");
  if (score >= 7.0) return normalizeSeverity("High");
  if (score >= 4.0) return normalizeSeverity("Medium");
  return normalizeSeverity("Low");
}

function parseSolarisBulletin(
  html: string,
  bulletinUrl: string,
  bulletinSlug: string,
  bulletinLabel: string
): RawFetchedAdvisory[] {
  const out: RawFetchedAdvisory[] = [];

  // 1. Parse modification table to map Revision N -> { date, sruNum, note }
  const modRows: Array<{ dateRaw: string; note: string; revNum: number | null; sruNum: string | null }> = [];
  const modRe = /<td>\s*(20\d{2}-[A-Za-z]+-\d{2})\s*<\/td>\s*<td>([\s\S]*?)<\/td>/gi;
  let modMatch: RegExpExecArray | null;
  while ((modMatch = modRe.exec(html)) !== null) {
    const dateRaw = modMatch[1].trim();
    const note = stripHtml(modMatch[2]);
    const revMatch = note.match(/\bRev(?:ision)?\s*(\d+)\b/i);
    const sruMatch = note.match(/SRU\s*(\d{2,3})/i);
    modRows.push({
      dateRaw,
      note,
      revNum: revMatch ? Number(revMatch[1]) : null,
      sruNum: sruMatch ? sruMatch[1] : null,
    });
  }
  const revMeta = new Map<number, { publishedAt: string; sruNum: string | null; note: string }>();
  modRows.forEach((row, idx) => {
    const inferredRev = row.revNum ?? modRows.length - idx;
    const parsedDate = parseOracleDate(row.dateRaw);
    if (!revMeta.has(inferredRev) && parsedDate) {
      revMeta.set(inferredRev, {
        publishedAt: parsedDate,
        sruNum: row.sruNum,
        note: row.note,
      });
    }
  });

  // Extract optional MOS KB reference (e.g. KB161496)
  const mosKbMatch = html.match(/documentId=(KB\d+)/i);
  const mosKbRef = mosKbMatch ? mosKbMatch[1].toUpperCase() : null;

  // 2. Split bulletin HTML by <h4>Revision N: Published on YYYY-MM-DD</h4>
  const revHeadingRe = /<h4[^>]*>\s*Revision\s*(\d+)\s*:\s*Published on\s*(20\d{2}-\d{2}-\d{2})[\s\S]*?<\/h4>/gi;
  const headings: Array<{ revNum: number; dateStr: string; startIdx: number; endIdx: number }> = [];
  let hMatch: RegExpExecArray | null;
  while ((hMatch = revHeadingRe.exec(html)) !== null) {
    headings.push({
      revNum: Number(hMatch[1]),
      dateStr: hMatch[2],
      startIdx: hMatch.index,
      endIdx: hMatch.index + hMatch[0].length,
    });
  }

  for (let i = 0; i < headings.length; i++) {
    const h = headings[i];
    const nextStart = i + 1 < headings.length ? headings[i + 1].startIdx : html.length;
    const sectionHtml = html.slice(h.endIdx, nextStart);
    const meta = revMeta.get(h.revNum);
    const publishedAt = meta?.publishedAt || parseOracleDate(h.dateStr);
    if (!publishedAt) continue;
    const sruNum = meta?.sruNum ?? null;

    // Parse CVE rows in this revision section
    const rowRe = /<tr[^>]*>[\s\S]*?<\/tr>/gi;
    const cveSet = new Set<string>();
    const componentSet = new Set<string>();
    let maxCvss: number | null = null;
    let rMatch: RegExpExecArray | null;
    while ((rMatch = rowRe.exec(sectionHtml)) !== null) {
      const tr = rMatch[0];
      if (!/CVE-20\d{2}-\d+/i.test(tr)) continue;
      const cells = (tr.match(/<(?:th|td)[^>]*>[\s\S]*?<\/(?:th|td)>/gi) ?? []).map(stripHtml);
      const cveMatch = (cells[0] ?? "").match(/CVE-20\d{2}-\d+/i);
      if (!cveMatch) continue;
      cveSet.add(cveMatch[0].toUpperCase());
      const component = cells[2];
      if (component && component.length < 60 && !/^Oracle Solaris/i.test(component)) {
        componentSet.add(component);
      }
      // CVSS Base Score sits in column 5 on Oracle Solaris Third Party Bulletins
      const scoreVal = Number.parseFloat(cells[5] ?? "");
      if (!Number.isNaN(scoreVal) && scoreVal >= 0 && scoreVal <= 10) {
        maxCvss = maxCvss === null ? scoreVal : Math.max(maxCvss, scoreVal);
      }
    }

    const cves = Array.from(cveSet);
    const components = Array.from(componentSet).slice(0, 12);
    const externalId = sruNum
      ? `SRU-11.4.${sruNum}`
      : `SOLARIS-${bulletinSlug.toUpperCase()}-REV${h.revNum}`;
    const title = sruNum
      ? `Oracle Solaris 11.4 SRU ${sruNum} — ${bulletinLabel} (Rev ${h.revNum})`
      : `Oracle Solaris 11.4 — ${bulletinLabel} (Rev ${h.revNum})`;
    const summaryParts = [
      `Official Oracle Solaris Third Party Bulletin (${bulletinSlug.toUpperCase()} Revision ${h.revNum}).`,
      cves.length > 0 ? `Addresses ${cves.length} CVE(s)` : "Check official bulletin for affected packages",
      components.length > 0 ? `across ${components.join(", ")}.` : ".",
      mosKbRef ? `MOS Reference: ${mosKbRef}.` : "",
    ];
    const pkgTarget = sruNum
      ? `pkg://solaris/entire@11.4-11.4.${sruNum}`
      : "pkg://solaris/entire@11.4";
    const remediations = sruNum
      ? [
          {
            product: "Oracle Solaris 11.4 SPARC",
            kbOrAdvisory: `SRU ${sruNum}`,
            fixedBuild: `11.4.${sruNum}`,
            restartRequired: "Yes",
            publishedDate: publishedAt,
            url: bulletinUrl,
          },
          {
            product: "Oracle Solaris 11.4 x86_64",
            kbOrAdvisory: `SRU ${sruNum}`,
            fixedBuild: `11.4.${sruNum}`,
            restartRequired: "Yes",
            publishedDate: publishedAt,
            url: bulletinUrl,
          },
        ]
      : [
          {
            product: "Oracle Solaris 11.4",
            kbOrAdvisory: `${bulletinSlug.toUpperCase()} Rev ${h.revNum}`,
            fixedBuild: mosKbRef || "See bulletin",
            restartRequired: "Yes",
            publishedDate: publishedAt,
            url: bulletinUrl,
          },
        ];

    out.push({
      externalId,
      vendor: "oracle_solaris",
      customVendorName: null,
      title,
      summary: summaryParts.filter(Boolean).join(" ").replace(" .", ".").slice(0, 700),
      severity: severityFromCvss(maxCvss, "Important"),
      cvssScore: maxCvss,
      cves,
      affectedProducts: ["Oracle Solaris 11.4 SPARC", "Oracle Solaris 11.4 x86_64"],
      affectedPackages: [pkgTarget],
      remediations,
      kbId: sruNum ? `SRU ${sruNum}` : `${bulletinSlug.toUpperCase()} Rev ${h.revNum}`,
      patchVersion: sruNum ? `11.4.${sruNum}` : bulletinSlug.toUpperCase(),
      rebootRequired: true,
      publishedAt,
      // Solaris Third Party Bulletin date is the SRU/patch release date (not individual CVE publish date)
      cvePublishedAt: null,
      patchPublishedAt: publishedAt,
      sourceUrl: bulletinUrl,
      sourceType: "live",
      tenableUrl: cves[0] ? buildTenableLookupUrl(cves[0]) : null,
    });
  }

  return out;
}

/**
 * Fetches:
 * 1) Oracle Security Alerts index (Database, WebLogic, Java SE, Solaris CPUs)
 * 2) Official Oracle Solaris Third Party Bulletins (real SRU numbers, CVEs, CVSS v3.1, release dates)
 * 3) Oracle Solaris official blog RSS (optional enrichment when not blocked by Oracle WAF)
 */
export async function fetchOracleCsafAdvisories(
  windowDays: number
): Promise<RawFetchedAdvisory[]> {
  const byId = new Map<string, RawFetchedAdvisory>();
  const cutoff = Date.now() - Math.max(windowDays, 180) * 86400000;
  const bulletinLinks: Array<{ url: string; slug: string; label: string }> = [];

  // --- 1. Oracle Security Alerts (CPUs & Out-of-Band Alerts) ---
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    let html = "";
    try {
      const res = await fetch(ORACLE_ALERTS_URL, {
        signal: controller.signal,
        headers: {
          "User-Agent": "CVEPatchRadar/1.0",
          Accept: "text/html,application/xhtml+xml,application/json",
        },
        cache: "no-store",
      });
      if (res.ok) html = await res.text();
    } finally {
      clearTimeout(timer);
    }

    // Collect latest 4 Solaris Third Party Bulletin URLs from the same index response
    const bulRe =
      /<a[^>]+href=["']([^"']*\/security-alerts\/(bulletin(?:jan|apr|jul|oct)\d{4})\.html)["'][^>]*>([\s\S]*?)<\/a>/gi;
    const seenBul = new Set<string>();
    let bm: RegExpExecArray | null;
    while ((bm = bulRe.exec(html)) !== null) {
      const slug = bm[2].toLowerCase();
      if (seenBul.has(slug)) continue;
      seenBul.add(slug);
      const rawHref = bm[1];
      const url = rawHref.startsWith("http")
        ? rawHref
        : `https://www.oracle.com${rawHref.startsWith("/") ? "" : "/"}${rawHref}`;
      const label = stripHtml(bm[3]) || `Solaris Third Party Bulletin (${slug.toUpperCase()})`;
      bulletinLinks.push({ url, slug, label });
      if (bulletinLinks.length >= 4) break;
    }

    const linkRe =
      /<a[^>]+href=["']([^"']*\/security-alerts\/(cpu|alert-)[^"']+\.html)["'][^>]*>([\s\S]*?)<\/a>/gi;
    const seen = new Set<string>();
    const cpuItems: Array<{
      slug: string;
      url: string;
      cleanText: string;
      cves: string[];
      isAlert: boolean;
    }> = [];
    const alertItems: typeof cpuItems = [];
    let m: RegExpExecArray | null;
    while ((m = linkRe.exec(html)) !== null) {
      const rawHref = m[1];
      const cleanText = stripHtml(m[3]);
      if (!cleanText || cleanText.length < 6) continue;
      const slugMatch = rawHref.match(/((?:cpu[a-z]{3}\d{4}|alert-cve-\d{4}-\d+))/i);
      if (!slugMatch) continue;
      const slug = slugMatch[1].toUpperCase();
      if (seen.has(slug)) continue;
      seen.add(slug);

      const url = rawHref.startsWith("http")
        ? rawHref
        : `https://www.oracle.com${rawHref.startsWith("/") ? "" : "/"}${rawHref}`;
      const cves = extractCvesFromText(`${slug} ${cleanText}`);
      const isAlert = slug.startsWith("ALERT-");
      if (isAlert && alertItems.length < 12) {
        alertItems.push({ slug, url, cleanText, cves, isAlert: true });
      } else if (!isAlert && cpuItems.length < 12) {
        cpuItems.push({ slug, url, cleanText, cves, isAlert: false });
      }
      if (cpuItems.length >= 12 && alertItems.length >= 12) break;
    }
    const alertCandidates = [...alertItems, ...cpuItems];

    // Fetch authoritative release dates & product metadata from each Oracle Alert/CPU page
    // (never fabricate publish dates with new Date() or hardcoded day 17!)
    const concurrency = 4;
    for (let i = 0; i < alertCandidates.length; i += concurrency) {
      const batch = alertCandidates.slice(i, i + concurrency);
      await Promise.all(
        batch.map(async (item) => {
          const [alertMeta, cveOrgMeta] = await Promise.all([
            fetchOracleAlertMeta(item.url),
            item.isAlert && item.cves.length === 1
              ? fetchCveOrgPublishedDate(item.cves[0])
              : Promise.resolve({ datePublished: null, cvssScore: null, cvssVector: null }),
          ]);

          const oracleReleaseDate = alertMeta.initialReleaseDate;
          // If neither Oracle nor CVE.org returned a real date, skip fabricating a fake today date
          if (!oracleReleaseDate && !cveOrgMeta.datePublished) return;

          const effectivePublishedAt =
            item.isAlert && cveOrgMeta.datePublished
              ? cveOrgMeta.datePublished
              : oracleReleaseDate ?? cveOrgMeta.datePublished!;

          // Note: keep all capped 12 CPUs + 12 Alerts so older stored ORACLE-CPU* rows
          // always refresh their real Rev 1 release date instead of keeping stale dates.

          const lower = item.cleanText.toLowerCase();
          const products: string[] =
            alertMeta.affectedProducts.length > 0 ? alertMeta.affectedProducts : [];
          if (products.length === 0) {
            if (lower.includes("database")) products.push("Oracle Database");
            if (lower.includes("weblogic")) products.push("Oracle WebLogic Server");
            if (lower.includes("java")) products.push("Oracle Java SE");
            if (lower.includes("solaris")) products.push("Oracle Solaris 11.4");
          }
          if (products.length === 0) {
            products.push(
              item.isAlert
                ? "Oracle Security Alert"
                : "Oracle Database / WebLogic / Java SE / Solaris"
            );
          }

          const externalId = `ORACLE-${item.slug}`;
          const sevFromScore = cveOrgMeta.cvssScore !== null
            ? severityFromCvss(cveOrgMeta.cvssScore, item.isAlert ? "Critical" : "Important")
            : normalizeSeverity(item.isAlert ? "Critical" : "Important");

          byId.set(externalId, {
            externalId,
            vendor: lower.includes("solaris") ? "oracle_solaris" : "custom",
            customVendorName: lower.includes("solaris") ? null : "Oracle Security Alerts",
            title: item.cleanText.startsWith("Oracle")
              ? item.cleanText
              : `Oracle ${item.isAlert ? "Security Alert" : "Critical Patch Update"} — ${item.cleanText}`,
            summary:
              alertMeta.summary ||
              `Official Oracle Security Alert advisory (${item.slug}). Covers ${products.join(", ")}.`,
            severity: sevFromScore,
            cvssScore: cveOrgMeta.cvssScore,
            cves: item.cves,
            affectedProducts: products,
            affectedPackages: [],
            kbId: item.slug,
            patchVersion: item.slug,
            rebootRequired: lower.includes("solaris"),
            publishedAt: effectivePublishedAt,
            cvePublishedAt: cveOrgMeta.datePublished ?? null,
            patchPublishedAt: oracleReleaseDate,
            sourceUrl: item.url,
            sourceType: "live",
            tenableUrl: item.cves[0] ? buildTenableLookupUrl(item.cves[0]) : null,
            enrichment:
              cveOrgMeta.datePublished || cveOrgMeta.cvssVector
                ? {
                    ...(cveOrgMeta.datePublished
                      ? { cveOrgPublished: cveOrgMeta.datePublished }
                      : {}),
                    ...(cveOrgMeta.cvssVector
                      ? { cvssVector: cveOrgMeta.cvssVector }
                      : {}),
                  }
                : undefined,
          });
        })
      );
    }
  } catch {
    // Non-fatal: continue to Solaris bulletins & RSS
  }

  // --- 2. Official Oracle Solaris Third Party Bulletins (real SRUs, CVEs & CVSS v3.1) ---
  for (const bul of bulletinLinks) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 15000);
      let bulHtml = "";
      try {
        const res = await fetch(bul.url, {
          signal: controller.signal,
          headers: {
            "User-Agent": "CVEPatchRadar/1.0",
            Accept: "text/html,application/xhtml+xml",
          },
          cache: "no-store",
        });
        if (res.ok) bulHtml = await res.text();
      } finally {
        clearTimeout(timer);
      }
      if (!bulHtml) continue;
      for (const item of parseSolarisBulletin(bulHtml, bul.url, bul.slug, bul.label)) {
        if (!byId.has(item.externalId)) {
          byId.set(item.externalId, item);
        }
      }
    } catch {
      // Non-fatal: continue to remaining bulletins
    }
  }

  // --- 3. Oracle Solaris 11.4 SRU Blog RSS (optional fallback/enrichment when reachable) ---
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    let rss = "";
    try {
      const res = await fetch(ORACLE_SOLARIS_BLOG_RSS, {
        signal: controller.signal,
        headers: {
          "User-Agent": "CVEPatchRadar/1.0",
          Accept: "application/rss+xml, application/xml, text/xml",
        },
        cache: "no-store",
      });
      if (res.ok) rss = await res.text();
    } finally {
      clearTimeout(timer);
    }

    const items = rss.match(/<item[\s\S]*?<\/item>/gi) ?? [];
    const seenSru = new Set<string>();
    for (const rawItem of items) {
      const title = getXmlTag(rawItem, "title");
      const sruMatch = title.match(/SRU\s*(\d{2,3})/i);
      if (!sruMatch) continue;
      const sruNum = sruMatch[1];
      const externalId = `SRU-11.4.${sruNum}`;
      if (seenSru.has(externalId)) continue;
      seenSru.add(externalId);
      // Prefer richer Third Party Bulletin entry (with CVEs + CVSS) if already fetched
      if (byId.has(externalId)) continue;

      const link = getXmlTag(rawItem, "link");
      const pubDateStr = getXmlTag(rawItem, "pubDate");
      if (!pubDateStr) continue;
      const pubDate = new Date(pubDateStr);
      if (Number.isNaN(pubDate.getTime())) continue;
      const publishedAt = pubDate.toISOString();
      const desc = stripHtml(getXmlTag(rawItem, "description"));
      const cves = extractCvesFromText(`${title} ${desc}`);
      const isCpu = title.toLowerCase().includes("cpu");

      byId.set(externalId, {
        externalId,
        vendor: "oracle_solaris",
        customVendorName: null,
        title: `Oracle Solaris 11.4 SRU ${sruNum}${isCpu ? " (CPU)" : ""} — ${title}`,
        summary: desc.slice(0, 700) || `Official Oracle Solaris 11.4 SRU ${sruNum} release announcement.`,
        severity: isCpu ? "Critical" : "Important",
        cvssScore: null,
        cves,
        affectedProducts: ["Oracle Solaris 11.4 SPARC", "Oracle Solaris 11.4 x86_64"],
        affectedPackages: [`pkg://solaris/entire@11.4-11.4.${sruNum}`],
        kbId: `SRU ${sruNum}`,
        patchVersion: `11.4.${sruNum}`,
        rebootRequired: true,
        publishedAt,
        // Blog RSS date is the SRU release date, not individual CVE publish date
        cvePublishedAt: null,
        patchPublishedAt: publishedAt,
        sourceUrl: link || "https://blogs.oracle.com/solaris/",
        sourceType: "live",
        tenableUrl: cves[0] ? buildTenableLookupUrl(cves[0]) : null,
      });

      if (seenSru.size >= 8) break;
    }
  } catch {
    // Oracle blogs.oracle.com occasionally returns WAF 403; Third Party Bulletins above remain authoritative.
  }

  return Array.from(byId.values());
}
