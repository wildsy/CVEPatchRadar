import { normalizeSeverity, buildTenableLookupUrl } from "@/lib/utils";
import type { AdvisoryEnrichment, ProductRemediation, Severity, VendorKey } from "@/lib/types";

export interface RawFetchedAdvisory {
  externalId: string;
  vendor: VendorKey;
  customVendorName?: string | null;
  title: string;
  summary: string;
  severity: Severity;
  cvssScore: number | null;
  cves: string[];
  affectedProducts: string[];
  affectedPackages: string[];
  remediations?: ProductRemediation[];
  kbId: string | null;
  patchVersion: string | null;
  rebootRequired: boolean;
  publishedAt: string;
  cvePublishedAt?: string | null;
  patchPublishedAt?: string | null;
  sourceUrl: string | null;
  sourceType: "live";
  tenableUrl: string | null;
  enrichment?: AdvisoryEnrichment;
}

const MSRC_UPDATES_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates";

interface MsrcUpdateSummary {
  ID: string;
  Alias: string;
  DocumentTitle: string;
  InitialReleaseDate: string;
  CurrentReleaseDate: string;
  CvrfUrl: string;
}

interface MsrcCvrfDoc {
  ProductTree?: {
    FullProductName?: Array<{ ProductID: string; Value: string }>;
  };
  Vulnerability?: Array<{
    CVE?: string;
    Title?: { Value?: string };
    Notes?: Array<{ Type?: number; Value?: string }>;
    Threats?: Array<{ Type?: number; Description?: { Value?: string } }>;
    RevisionHistory?: Array<{ Number?: string; Date?: string; Description?: { Value?: string } }>;
    CVSSScoreSets?: Array<{
      BaseScore?: number;
      TemporalScore?: number;
      EnvironmentalScore?: number;
      Vector?: string;
    }>;
    Remediations?: Array<{
      Type?: number;
      Date?: string;
      Description?: { Value?: string };
      URL?: string;
      ProductID?: string[];
      RestartRequired?: { Value?: string };
      FixedBuild?: string;
    }>;
  }>;
}

/** Lightly checks Microsoft Support KB page title to capture exact KB publish date & Out-of-band tag */
async function lookupMsSupportKbMeta(
  kbNum: string,
  cache: Map<string, { publishedDate: string | null; releaseType: string | null }>
): Promise<{ publishedDate: string | null; releaseType: string | null }> {
  if (cache.has(kbNum)) return cache.get(kbNum)!;
  const fallback = { publishedDate: null, releaseType: null };
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 5000);
  try {
    const res = await fetch(`https://support.microsoft.com/help/${kbNum}`, {
      signal: ctrl.signal,
      headers: { "User-Agent": "CVEPatchRadar/1.0" },
      redirect: "follow",
      cache: "no-store",
    });
    if (!res.ok) {
      cache.set(kbNum, fallback);
      return fallback;
    }
    const html = await res.text();
    const title = html.match(/<title>([\s\S]*?)<\/title>/i)?.[1] ?? "";
    const dateMatch = title.match(
      /(January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{1,2},\s+\d{4}/i
    );
    const parsedDate = dateMatch ? new Date(dateMatch[0]) : null;
    const publishedDate =
      parsedDate && !Number.isNaN(parsedDate.getTime())
        ? parsedDate.toISOString()
        : null;
    const releaseType = /out[- ]of[- ]band/i.test(title)
      ? "Out-of-band"
      : /preview/i.test(title)
      ? "Preview"
      : /hotpatch/i.test(title)
      ? "Hotpatch"
      : null;
    const meta = { publishedDate, releaseType };
    cache.set(kbNum, meta);
    return meta;
  } catch {
    cache.set(kbNum, fallback);
    return fallback;
  } finally {
    clearTimeout(timer);
  }
}

function isValidMsrcDate(raw?: string | null): boolean {
  if (!raw) return false;
  if (raw.startsWith("0001-01-01")) return false;
  const d = new Date(raw);
  return !Number.isNaN(d.getTime()) && d.getUTCFullYear() >= 2000;
}

export async function fetchMsrcAdvisories(
  windowDays: number,
  options?: { kevSet?: Set<string>; sqlOnly?: boolean }
): Promise<RawFetchedAdvisory[]> {
  const kevSet = options?.kevSet ?? new Set<string>();
  const sqlOnly = Boolean(options?.sqlOnly);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  let updates: MsrcUpdateSummary[] = [];
  try {
    const res = await fetch(MSRC_UPDATES_URL, {
      signal: controller.signal,
      headers: {
        Accept: "application/json",
        "User-Agent": "CVEPatchRadar/1.0",
      },
      cache: "no-store",
    });
    if (!res.ok) throw new Error(`MSRC updates API returned HTTP ${res.status}`);
    const body = (await res.json()) as { value?: MsrcUpdateSummary[] };
    updates = body.value ?? [];
  } finally {
    clearTimeout(timer);
  }

  const cutoff = Date.now() - windowDays * 86400000;
  // Include ALL CVRF bundles within window (including out-of-band releases like "Dec-2026")
  const recent = updates
    .filter((u) => new Date(u.InitialReleaseDate).getTime() >= cutoff)
    .sort(
      (a, b) =>
        new Date(b.CurrentReleaseDate || b.InitialReleaseDate).getTime() -
        new Date(a.CurrentReleaseDate || a.InitialReleaseDate).getTime()
    )
    .slice(0, 6);

  const results: RawFetchedAdvisory[] = [];
  const kbMetaCache = new Map<string, { publishedDate: string | null; releaseType: string | null }>();

  for (const upd of recent) {
    const c = new AbortController();
    const t = setTimeout(() => c.abort(), 25000);
    try {
      const res = await fetch(upd.CvrfUrl, {
        signal: c.signal,
        headers: {
          Accept: "application/json",
          "User-Agent": "CVEPatchRadar/1.0",
        },
        cache: "no-store",
      });
      if (!res.ok) continue;
      const doc = (await res.json()) as MsrcCvrfDoc;
      const productMap = new Map<string, string>();
      for (const p of doc.ProductTree?.FullProductName ?? []) {
        productMap.set(p.ProductID, p.Value);
      }

      const rawVulns = (doc.Vulnerability ?? []).map((v) => {
        const cve = (v.CVE ?? "").trim().toUpperCase();
        const cvss = v.CVSSScoreSets?.[0]?.BaseScore ?? null;
        const sevThreat = v.Threats?.find((th) => th.Type === 3)?.Description?.Value;
        const severity = normalizeSeverity(sevThreat, cvss);
        const titleVal = v.Title?.Value?.trim() || "";
        const prodNames = Array.from(
          new Set(
            (v.Remediations ?? [])
              .flatMap((r) => r.ProductID ?? [])
              .map((pid) => productMap.get(pid) ?? "")
              .filter(Boolean)
          )
        );
        const isSql =
          titleVal.toLowerCase().includes("sql server") ||
          prodNames.some((p) => p.toLowerCase().includes("sql server"));
        const isDotNet =
          titleVal.toLowerCase().includes(".net") ||
          titleVal.toLowerCase().includes("asp.net") ||
          prodNames.some((p) => p.toLowerCase().includes(".net framework"));
        const isIis =
          titleVal.toLowerCase().includes("internet information services") ||
          /\biis\b/i.test(titleVal) ||
          titleVal.toLowerCase().includes("http.sys") ||
          titleVal.toLowerCase().includes("http protocol stack");
        const isKev = kevSet.has(cve);
        return { v, cve, cvss, severity, titleVal, prodNames, isSql, isDotNet, isIis, isKev };
      });

      // Guarantee inclusion of:
      // 1) ALL CISA KEV CVEs (e.g., CVE-2026-142748 NemesIIS)
      // 2) ALL IIS / HTTP.sys / ASP.NET CVEs (e.g., CVE-2026-105519 Dec 10, 2026 OOB)
      // 3) ALL .NET / .NET Framework Security Patches
      // 4) Up to 40 SQL Server CVEs per release
      // 5) Highest-CVSS Critical/Important Windows CVEs (up to 60 more)
      const selected: typeof rawVulns = [];
      const picked = new Set<string>();

      const push = (item: (typeof rawVulns)[number]) => {
        if (!item.cve || picked.has(item.cve)) return;
        picked.add(item.cve);
        selected.push(item);
      };

      if (sqlOnly) {
        rawVulns
          .filter((x) => x.isSql)
          .sort((a, b) => (b.cvss ?? 0) - (a.cvss ?? 0))
          .slice(0, 50)
          .forEach(push);
      } else {
        // 1. All KEV matches first
        rawVulns.filter((x) => x.isKev).forEach(push);
        // 2. All IIS / HTTP.sys / Dec 10 OOB related CVEs
        rawVulns.filter((x) => x.isIis).forEach(push);
        // 3. All .NET / .NET Framework CVEs
        rawVulns.filter((x) => x.isDotNet).forEach(push);
        // 4. All SQL Server top CVEs
        rawVulns
          .filter((x) => x.isSql)
          .sort((a, b) => (b.cvss ?? 0) - (a.cvss ?? 0))
          .slice(0, 40)
          .forEach(push);
        // 5. Remaining highest-CVSS Critical/Important CVEs
        rawVulns
          .filter((x) => !picked.has(x.cve))
          .sort((a, b) => (b.cvss ?? 0) - (a.cvss ?? 0))
          .slice(0, 60)
          .forEach(push);
      }

      const isOob = !/^\d{4}-[A-Za-z]{3}$/.test(upd.ID);

      for (const { v, cve, cvss, severity, titleVal, prodNames, isSql, isDotNet, isIis, isKev } of selected) {
        const summary =
          v.Notes?.find((n) => n.Type === 1 || n.Type === 2)
            ?.Value?.replace(/<[^>]+>/g, " ")
            .trim()
            .slice(0, 700) || upd.DocumentTitle;

        // Extract exact per-CVE published date from RevisionHistory (prefer Number === "1.0" or earliest)
        const revDates = (v.RevisionHistory ?? [])
          .filter((rev) => isValidMsrcDate(rev.Date))
          .map((rev) => ({
            num: rev.Number ?? "",
            date: new Date(rev.Date as string).toISOString(),
          }))
          .sort((a, b) => new Date(a.date).getTime() - new Date(b.date).getTime());
        const v1 = revDates.find((r) => r.num === "1.0");
        const cvePublishedAt = v1?.date ?? revDates[0]?.date ?? upd.InitialReleaseDate;

        const rem =
          v.Remediations?.find((r) => r.Type === 2 || r.Type === 5) ??
          v.Remediations?.[0];
        // Build structured per-product KB / FixedBuild / Catalog URL mapping
        const prodRemMap = new Map<string, ProductRemediation>();
        const allKbsSet = new Set<string>();
        const kbNumsForLookup = new Set<string>();
        for (const r of (v.Remediations ?? []).filter((x) => x.Type === 2 || x.Type === 5)) {
          const raw = `${r.Description?.Value ?? ""} ${r.URL ?? ""}`;
          const m =
            raw.match(/\bKB(\d{6,8})\b/i) ||
            (r.Description?.Value ?? "").match(/^\s*(\d{7})\s*$/);
          const kb = m ? `KB${m[1]}` : r.Description?.Value?.trim() || "";
          if (kb.startsWith("KB")) {
            allKbsSet.add(kb);
            if (isKev || isIis || isOob) kbNumsForLookup.add(kb.replace(/^KB/i, ""));
          }
          if (!kb || kb.toLowerCase() === "release notes") continue;
          const rProds = (r.ProductID ?? [])
            .map((pid) => productMap.get(pid) ?? "")
            .filter(Boolean);
          const cleanProds = Array.from(
            new Set(
              rProds.map((p) =>
                p
                  .replace(/\s*\(Server Core installation\)/i, "")
                  .replace(/\s*for (x64|ARM64|32-bit)(-based)? Systems/i, "")
                  .trim()
              )
            )
          ).sort((a, b) => {
            const aSrv = a.includes("Windows Server") || a.includes("SQL Server") ? 0 : 1;
            const bSrv = b.includes("Windows Server") || b.includes("SQL Server") ? 0 : 1;
            return aSrv - bSrv || a.localeCompare(b);
          });
          const label = cleanProds.slice(0, 2).join(" / ") || upd.DocumentTitle;
          const key = `${label}|${kb}`;
          if (!prodRemMap.has(key)) {
            prodRemMap.set(key, {
              product: label,
              kbOrAdvisory: kb,
              fixedBuild: r.FixedBuild ?? null,
              restartRequired: r.RestartRequired?.Value ?? null,
              publishedDate: isValidMsrcDate(r.Date)
                ? new Date(r.Date as string).toISOString()
                : cvePublishedAt,
              releaseType: isOob ? "Out-of-band" : null,
              url:
                r.URL ||
                (kb.startsWith("KB")
                  ? `https://catalog.update.microsoft.com/v7/site/Search.aspx?q=${kb}`
                  : null),
            });
          }
        }

        // Enrich KB publish date + Out-of-band badge from Microsoft Support for priority KEV / IIS / OOB CVEs
        if (kbNumsForLookup.size > 0 && kbMetaCache.size < 60) {
          const kbList = Array.from(kbNumsForLookup).slice(0, 10);
          await Promise.all(
            kbList.map(async (kbNum) => {
              const meta = await lookupMsSupportKbMeta(kbNum, kbMetaCache);
              const kbCode = `KB${kbNum}`;
              for (const item of prodRemMap.values()) {
                if (item.kbOrAdvisory === kbCode) {
                  if (meta.publishedDate) item.publishedDate = meta.publishedDate;
                  if (meta.releaseType) item.releaseType = meta.releaseType;
                }
              }
            })
          );
        }

        // Sort Windows Server entries to the top so ops teams see Server KBs immediately
        const remediations = Array.from(prodRemMap.values())
          .sort((a, b) => {
            const aSrv = a.product.includes("Windows Server") || a.product.includes("SQL Server") ? 0 : 1;
            const bSrv = b.product.includes("Windows Server") || b.product.includes("SQL Server") ? 0 : 1;
            return aSrv - bSrv || a.product.localeCompare(b.product);
          })
          .slice(0, 24);

        const remDates = remediations
          .map((r) => r.publishedDate)
          .filter((d): d is string => Boolean(d))
          .sort((a, b) => new Date(a).getTime() - new Date(b).getTime());
        const patchPublishedAt = remDates[0] ?? (remediations.length > 0 ? cvePublishedAt : null);

        const allKbs = Array.from(allKbsSet);
        const kbId = allKbs[0] ?? null;
        const rebootRequired = (rem?.RestartRequired?.Value ?? "")
          .toLowerCase()
          .includes("yes");

        const affectedProducts =
          prodNames.length > 0 ? prodNames.slice(0, 12) : [upd.DocumentTitle];

        const hasOobRem = remediations.some((r) => r.releaseType === "Out-of-band");
        const customVendorName = isSql
          ? "Microsoft SQL Server"
          : isDotNet
          ? ".NET Framework"
          : isOob || hasOobRem
          ? "Windows OOB"
          : isIis
          ? "Windows IIS / OOB"
          : null;

        const scoreSet = v.CVSSScoreSets?.[0];
        const enrichment: AdvisoryEnrichment = {
          cvssVector: scoreSet?.Vector?.trim() || null,
          cvssTemporalScore:
            typeof scoreSet?.TemporalScore === "number" && scoreSet.TemporalScore > 0
              ? scoreSet.TemporalScore
              : null,
          cvssEnvironmentalScore:
            typeof scoreSet?.EnvironmentalScore === "number" &&
            scoreSet.EnvironmentalScore > 0
              ? scoreSet.EnvironmentalScore
              : null,
        };

        results.push({
          externalId: `MSRC-${cve}`,
          vendor: "msrc",
          customVendorName,
          title: titleVal || `${cve} — ${upd.DocumentTitle}`,
          summary,
          severity,
          cvssScore: cvss,
          cves: [cve],
          affectedProducts,
          affectedPackages: allKbs.slice(0, 16),
          remediations,
          kbId,
          patchVersion: rem?.FixedBuild ?? null,
          rebootRequired,
          publishedAt: cvePublishedAt,
          cvePublishedAt,
          patchPublishedAt,
          sourceUrl: `https://msrc.microsoft.com/update-guide/vulnerability/${cve}`,
          sourceType: "live",
          tenableUrl: buildTenableLookupUrl(cve),
          enrichment: enrichment.cvssVector ? enrichment : undefined,
        });
      }
    } catch {
      // Skip failing month gracefully
    } finally {
      clearTimeout(t);
    }
  }

  return results;
}
