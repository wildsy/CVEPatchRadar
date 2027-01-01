import { spawn } from "child_process";
import * as seekBzip from "seek-bzip";
import { normalizeSeverity, buildTenableLookupUrl } from "@/lib/utils";
import { extractCvesFromText } from "./tenable";
import type { RawFetchedAdvisory } from "./msrc";

function decompressBzip2Native(buf: Buffer): Promise<string> {
  return new Promise((resolve, reject) => {
    const proc = spawn("bzip2", ["-dc"]);
    const chunks: Buffer[] = [];
    let stderr = "";
    proc.stdout.on("data", (d: Buffer) => chunks.push(d));
    proc.stderr.on("data", (d: Buffer) => {
      stderr += d.toString();
    });
    proc.on("error", (err) => reject(err));
    proc.on("close", (code) => {
      if (code === 0) {
        resolve(Buffer.concat(chunks).toString("utf8"));
      } else {
        reject(new Error(`bzip2 exited with code ${code}: ${stderr.trim()}`));
      }
    });
    proc.stdin.end(buf);
  });
}

function decompressBzip2PureJs(buf: Buffer): string {
  const mod = seekBzip as unknown as {
    decode?: (input: Uint8Array | Buffer) => Uint8Array;
    default?: { decode?: (input: Uint8Array | Buffer) => Uint8Array };
  };
  const decodeFn = mod.decode ?? mod.default?.decode;
  if (typeof decodeFn !== "function") {
    throw new Error("seek-bzip decode function unavailable");
  }
  const out = decodeFn(buf);
  return Buffer.from(out).toString("utf8");
}

async function decompressBzip2(buf: Buffer): Promise<string> {
  try {
    return await decompressBzip2Native(buf);
  } catch {
    // Vercel serverless has no bzip2 binary; fall back to pure-JS seek-bzip (~1.9s on 4MB OVAL).
    return decompressBzip2PureJs(buf);
  }
}

function decodeXml(s: string): string {
  return s
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
}

/**
 * Fetches official Oracle Linux OVAL security definitions:
 * https://linux.oracle.com/security/oval/com.oracle.elsa-<year>.xml.bz2
 * (Replaces deprecated/404 linux.oracle.com/rss/errata.rss)
 */
export async function fetchOracleElsaAdvisories(
  windowDays: number
): Promise<RawFetchedAdvisory[]> {
  const currentYear = new Date().getUTCFullYear();
  const yearsToTry = [currentYear, currentYear - 1];

  let rawBuf: Buffer | null = null;
  let lastStatus = 0;
  for (const year of yearsToTry) {
    const url = `https://linux.oracle.com/security/oval/com.oracle.elsa-${year}.xml.bz2`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30000);
    try {
      const res = await fetch(url, {
        signal: controller.signal,
        headers: {
          "User-Agent": "CVEPatchRadar/1.0",
          Accept: "*/*",
        },
        cache: "no-store",
      });
      if (res.status === 404 && year === currentYear) {
        // Early January rollover: fall back to prior year's OVAL bundle if new year isn't published yet
        lastStatus = 404;
        continue;
      }
      if (!res.ok) {
        throw new Error(`Oracle Linux OVAL (${year}) returned HTTP ${res.status}`);
      }
      const ab = await res.arrayBuffer();
      rawBuf = Buffer.from(ab);
      break;
    } finally {
      clearTimeout(timer);
    }
  }
  if (!rawBuf) {
    throw new Error(`Oracle Linux OVAL (${currentYear}) returned HTTP ${lastStatus || 404}`);
  }

  const xml = await decompressBzip2(rawBuf);
  const cutoff = Date.now() - windowDays * 86400000;

  const defRe = /<definition\b[\s\S]*?<\/definition>/gi;
  const parsed: RawFetchedAdvisory[] = [];

  let defMatch: RegExpExecArray | null;
  while ((defMatch = defRe.exec(xml)) !== null) {
    const block = defMatch[0];
    const titleMatch = block.match(/<title>([\s\S]*?)<\/title>/i);
    if (!titleMatch) continue;
    const title = decodeXml(titleMatch[1]).trim();
    const elsaMatch = title.match(/ELSA-\d{4}-\d+/i);
    if (!elsaMatch) continue;
    const externalId = elsaMatch[0].toUpperCase();

    const issuedMatch = block.match(/<issued\s+date=["']([^"']+)["']/i);
    const issuedStr = issuedMatch?.[1];
    const pubDate = issuedStr ? new Date(issuedStr) : new Date();
    const publishedAt = Number.isNaN(pubDate.getTime())
      ? new Date().toISOString()
      : pubDate.toISOString();
    if (new Date(publishedAt).getTime() < cutoff) continue;

    const descMatch = block.match(/<description>([\s\S]*?)<\/description>/i);
    const summary = descMatch
      ? decodeXml(descMatch[1]).replace(/\s+/g, " ").trim().slice(0, 700)
      : title;

    const sevMatch = block.match(/<severity>([\s\S]*?)<\/severity>/i);
    const severity = normalizeSeverity(sevMatch?.[1] || title);

    const refMatch = block.match(
      /ref_url=["'](https?:\/\/linux\.oracle\.com\/errata\/[^"']+)["']/i
    );
    const sourceUrl =
      refMatch?.[1] || `https://linux.oracle.com/errata/${externalId}.html`;

    const cves = extractCvesFromText(block);
    const products = Array.from(
      new Set(
        (block.match(/<platform>([^<]+)<\/platform>/gi) ?? []).map((p) =>
          p.replace(/<\/?platform>/gi, "").trim()
        )
      )
    );
    const affectedProducts = products.length > 0 ? products.slice(0, 6) : ["Oracle Linux"];
    const remediations = affectedProducts.map((prod) => ({
      product: prod,
      kbOrAdvisory: externalId,
      fixedBuild: `dnf update --advisory=${externalId}`,
      restartRequired: `${title} ${summary}`.toLowerCase().includes("kernel") ? "Yes" : null,
      publishedDate: publishedAt,
      url: sourceUrl,
    }));
    const isKernel = `${title} ${summary}`.toLowerCase().includes("kernel");

    parsed.push({
      externalId,
      vendor: "oracle_elsa",
      title,
      summary,
      severity,
      cvssScore: null,
      cves,
      affectedProducts,
      affectedPackages: [externalId],
      remediations,
      kbId: externalId,
      patchVersion: externalId,
      rebootRequired: isKernel,
      publishedAt,
      // OVAL <issued> date is the ELSA patch release date, NOT the CVE publish date
      cvePublishedAt: null,
      patchPublishedAt: publishedAt,
      sourceUrl,
      sourceType: "live",
      tenableUrl: cves[0] ? buildTenableLookupUrl(cves[0]) : null,
    });
  }

  // Sort newest first and cap to 100 latest advisories
  parsed.sort(
    (a, b) => new Date(b.publishedAt).getTime() - new Date(a.publishedAt).getTime()
  );

  // Deduplicate by externalId
  const map = new Map<string, RawFetchedAdvisory>();
  for (const r of parsed) {
    if (!map.has(r.externalId)) {
      map.set(r.externalId, r);
    }
    if (map.size >= 100) break;
  }
  return Array.from(map.values());
}
