import { normalizeSeverity } from "@/lib/utils";
import { extractCvesFromText } from "./tenable";
import type { RawFetchedAdvisory } from "./msrc";

function decodeXml(s: string): string {
  return s
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
}

function stripTags(s: string): string {
  return s.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
}

/**
 * Fetches official Debian Security Advisories (DSA) from Debian's RDF/RSS feed.
 * Lightweight (~32 KB) vs. the full multi-dozen-MB JSON tracker dump.
 */
export async function fetchDebianAdvisories(
  windowDays: number
): Promise<RawFetchedAdvisory[]> {
  const url = "https://www.debian.org/security/dsa-long";
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 15000);
  let xml = "";
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      headers: {
        "User-Agent": "CVEPatchRadar/1.0",
        Accept: "application/rss+xml, application/rdf+xml, application/xml, text/xml",
      },
      cache: "no-store",
    });
    if (!res.ok) {
      throw new Error(`Debian DSA feed returned HTTP ${res.status}`);
    }
    xml = await res.text();
  } finally {
    clearTimeout(timer);
  }

  const cutoff = Date.now() - windowDays * 86400000;
  const itemRe = /<item\b[\s\S]*?<\/item>/gi;
  const results: RawFetchedAdvisory[] = [];
  const seen = new Set<string>();

  let m: RegExpExecArray | null;
  while ((m = itemRe.exec(xml)) !== null) {
    const block = m[0];
    const titleRaw = block.match(/<title>([\s\S]*?)<\/title>/i)?.[1] ?? "";
    const title = decodeXml(titleRaw).trim();
    const dsaMatch = title.match(/(DSA-\d{3,6}-\d+)/i);
    if (!dsaMatch) continue;
    const externalId = dsaMatch[1].toUpperCase();
    if (seen.has(externalId)) continue;
    seen.add(externalId);

    const dateStr = block.match(/<dc:date>([\s\S]*?)<\/dc:date>/i)?.[1]?.trim();
    const parsedDate = dateStr ? new Date(dateStr) : new Date();
    const publishedAt = Number.isNaN(parsedDate.getTime())
      ? new Date().toISOString()
      : parsedDate.toISOString();
    if (new Date(publishedAt).getTime() < cutoff) continue;

    const descRaw = block.match(/<description>([\s\S]*?)<\/description>/i)?.[1] ?? "";
    const descDecoded = decodeXml(descRaw);
    const summary = stripTags(descDecoded).slice(0, 600) || title;

    const pkgMatch = title.match(/DSA-\d{3,6}-\d+\s+([^\s]+)\s*-/i);
    const pkg = pkgMatch?.[1]?.trim() || null;
    const cves = extractCvesFromText(`${title} ${summary}`);
    const trackerUrl = `https://security-tracker.debian.org/tracker/${externalId}`;
    const linkRaw = block.match(/<link>([\s\S]*?)<\/link>/i)?.[1]?.trim();
    const sevHint = /remote code execution|arbitrary code|critical/i.test(summary)
      ? "Critical"
      : /privilege escalation|bypass|injection|denial of service/i.test(summary)
      ? "Important"
      : "Moderate";

    results.push({
      externalId,
      vendor: "custom",
      customVendorName: "Debian Security",
      title,
      summary,
      severity: normalizeSeverity(sevHint),
      cvssScore: null,
      cves,
      affectedProducts: [pkg ? `Debian Linux (${pkg})` : "Debian Linux"],
      affectedPackages: pkg ? [pkg] : [],
      remediations: [
        {
          product: pkg ? `Debian Linux — ${pkg}` : "Debian Linux",
          kbOrAdvisory: externalId,
          fixedBuild: null,
          restartRequired: "Check service / reboot if kernel",
          publishedDate: publishedAt,
          releaseType: null,
          url: trackerUrl,
        },
      ],
      kbId: externalId,
      patchVersion: pkg ? `${pkg} (apt upgrade)` : null,
      rebootRequired: pkg ? /^linux|kernel|glibc/i.test(pkg) : false,
      publishedAt,
      // Debian <dc:date> is the DSA patch release date, NOT the CVE publish date
      cvePublishedAt: null,
      patchPublishedAt: publishedAt,
      sourceUrl: trackerUrl || linkRaw || null,
      sourceType: "live",
      tenableUrl: cves[0]
        ? `https://www.tenable.com/cve/${encodeURIComponent(cves[0])}`
        : null,
    });
  }

  return results.slice(0, 60);
}
