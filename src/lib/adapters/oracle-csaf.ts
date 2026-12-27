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

/**
 * Fetches:
 * 1) Oracle Security Alerts index (Database, WebLogic, Java SE, Solaris CPUs)
 * 2) Oracle Solaris official blog RSS (monthly SRU releases e.g. SRU 97, SRU 96 CPU, SRU 95)
 */
export async function fetchOracleCsafAdvisories(
  windowDays: number
): Promise<RawFetchedAdvisory[]> {
  const results: RawFetchedAdvisory[] = [];
  const cutoff = Date.now() - Math.max(windowDays, 180) * 86400000;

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

    const linkRe =
      /<a[^>]+href=["']([^"']*\/security-alerts\/(cpu|alert-)[^"']+\.html)["'][^>]*>([\s\S]*?)<\/a>/gi;
    const seen = new Set<string>();
    let m: RegExpExecArray | null;
    while ((m = linkRe.exec(html)) !== null) {
      const rawHref = m[1];
      const cleanText = m[3].replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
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
      if (new Date(publishedAt).getTime() < cutoff && results.length >= 10) continue;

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

      results.push({
        externalId: `ORACLE-${slug}`,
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

      if (results.length >= 20) break;
    }
  } catch {
    // Non-fatal: continue to Solaris RSS
  }

  // --- 2. Oracle Solaris 11.4 SRU Releases (official blogs.oracle.com/solaris/rss) ---
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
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
      // Prefer "Announcing..." or "What's New..."
      seenSru.add(externalId);

      const link = getXmlTag(rawItem, "link");
      const pubDateStr = getXmlTag(rawItem, "pubDate");
      const pubDate = pubDateStr ? new Date(pubDateStr) : new Date();
      const publishedAt = Number.isNaN(pubDate.getTime())
        ? new Date().toISOString()
        : pubDate.toISOString();
      const desc = getXmlTag(rawItem, "description")
        .replace(/<[^>]+>/g, " ")
        .replace(/\s+/g, " ")
        .trim();
      const cves = extractCvesFromText(`${title} ${desc}`);
      const isCpu = title.toLowerCase().includes("cpu");

      results.push({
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
    // Non-fatal
  }

  return results;
}
