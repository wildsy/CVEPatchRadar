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

function parseOracleDate(raw: string): string {
  // Handles "2026-December-08" and "2026-12-08"
  const normalized = raw.replace(/-/g, " ").trim();
  const dt = new Date(`${normalized} UTC`);
  if (!Number.isNaN(dt.getTime())) return dt.toISOString();
  const fallback = new Date(raw);
  return Number.isNaN(fallback.getTime())
    ? new Date().toISOString()
    : fallback.toISOString();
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
    if (!revMeta.has(inferredRev)) {
      revMeta.set(inferredRev, {
        publishedAt: parseOracleDate(row.dateRaw),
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
      cvePublishedAt: publishedAt,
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

      let publishedAt = new Date().toISOString();
      const cpuMatch = slug.match(/CPU([A-Z]{3})(\d{4})/);
      if (cpuMatch) {
        const monthMap: Record<string, string> = {
          JAN: "01",
          APR: "04",
          JUL: "07",
          OCT: "10",
        };
        const mm = monthMap[cpuMatch[1]];
        if (mm) {
          const dt = new Date(`${cpuMatch[2]}-${mm}-17T00:00:00.000Z`);
          if (!Number.isNaN(dt.getTime())) publishedAt = dt.toISOString();
        }
      }
      if (new Date(publishedAt).getTime() < cutoff && byId.size >= 10) continue;

      const isAlert = slug.startsWith("ALERT-");
      const lower = cleanText.toLowerCase();
      const products: string[] = [];
      if (lower.includes("database")) products.push("Oracle Database");
      if (lower.includes("weblogic")) products.push("Oracle WebLogic Server");
      if (lower.includes("java")) products.push("Oracle Java SE");
      if (lower.includes("solaris")) products.push("Oracle Solaris 11.4");
      if (products.length === 0) {
        products.push(
          isAlert
            ? "Oracle Security Alert"
            : "Oracle Database / WebLogic / Java SE / Solaris"
        );
      }

      const externalId = `ORACLE-${slug}`;
      byId.set(externalId, {
        externalId,
        vendor: lower.includes("solaris") ? "oracle_solaris" : "custom",
        customVendorName: lower.includes("solaris") ? null : "Oracle Security Alerts",
        title: cleanText.startsWith("Oracle")
          ? cleanText
          : `Oracle ${isAlert ? "Security Alert" : "Critical Patch Update"} — ${cleanText}`,
        summary: `Official Oracle Security Alert / CSAF advisory reference (${slug}). Covers ${products.join(", ")}.`,
        severity: normalizeSeverity(isAlert ? "Critical" : "Important"),
        cvssScore: null,
        cves,
        affectedProducts: products,
        affectedPackages: [],
        kbId: slug,
        patchVersion: slug,
        rebootRequired: lower.includes("solaris"),
        publishedAt,
        sourceUrl: url,
        sourceType: "live",
        tenableUrl: cves[0] ? buildTenableLookupUrl(cves[0]) : null,
      });

      if (byId.size >= 12) break;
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
      const pubDate = pubDateStr ? new Date(pubDateStr) : new Date();
      const publishedAt = Number.isNaN(pubDate.getTime())
        ? new Date().toISOString()
        : pubDate.toISOString();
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
