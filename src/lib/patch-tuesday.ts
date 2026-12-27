import { desc } from "drizzle-orm";
import { getDb } from "@/db";
import { patchTuesdayReports } from "@/db/schema";
import { fetchKevCatalog } from "./adapters/kev";
import { normalizeSeverity } from "./utils";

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
    Threats?: Array<{ Type?: number; Description?: { Value?: string } }>;
    RevisionHistory?: Array<{ Number?: string; Date?: string }>;
    CVSSScoreSets?: Array<{ BaseScore?: number; Vector?: string }>;
    Remediations?: Array<{
      Type?: number;
      Description?: { Value?: string };
      URL?: string;
      ProductID?: string[];
      RestartRequired?: { Value?: string };
      FixedBuild?: string;
    }>;
  }>;
}

export interface PatchTuesdayKbItem {
  kb: string;
  products: string[];
  fixedBuilds: string[];
  cveCount: number;
  maxCvss: number | null;
  hasKev: boolean;
  isOob: boolean;
  rebootRequired: boolean;
  sampleCves: string[];
}

export interface PatchTuesdaySummary {
  totalCves: number;
  severityCounts: {
    Critical: number;
    Important: number;
    Moderate: number;
    Low: number;
    Unknown: number;
  };
  kevCount: number;
  oobCveCount: number;
  uniqueKbCount: number;
  rebootRequiredCves: number;
  productGroups: Array<{ group: string; cveCount: number }>;
  highlights: Array<{
    cve: string;
    title: string;
    severity: string;
    cvss: number | null;
    isKev: boolean;
    isOob: boolean;
    publishedDate: string;
  }>;
}

export interface PatchTuesdayReportDTO {
  id: string;
  cycleLabel: string;
  windowStart: string;
  windowEnd: string;
  summary: PatchTuesdaySummary;
  kbs: PatchTuesdayKbItem[];
  sourceDocs: Array<{ id: string; title: string; initialReleaseDate: string }>;
  generatedAt: string;
  createdAt: string;
}

/** 2nd Tuesday of a given UTC month (0-indexed month) */
export function getSecondTuesdayUtc(year: number, month: number): Date {
  const first = new Date(Date.UTC(year, month, 1));
  const offset = (2 - first.getUTCDay() + 7) % 7;
  return new Date(Date.UTC(year, month, 1 + offset + 7));
}

/**
 * Computes the latest completed Patch Tuesday cycle window:
 * [previous Patch Tuesday, latest Patch Tuesday] (e.g., Nov 10 -> Dec 8, next Dec 8 -> Jan 12).
 */
export function getCurrentPatchTuesdayWindow(now = new Date()): {
  id: string;
  cycleLabel: string;
  windowStart: Date;
  windowEnd: Date;
} {
  const y = now.getUTCFullYear();
  const m = now.getUTCMonth();
  const thisMonthPt = getSecondTuesdayUtc(y, m);
  const todayUtc = Date.UTC(y, m, now.getUTCDate());

  // Latest Patch Tuesday that has already occurred
  const latest =
    thisMonthPt.getTime() <= todayUtc
      ? thisMonthPt
      : getSecondTuesdayUtc(m === 0 ? y - 1 : y, m === 0 ? 11 : m - 1);

  const ly = latest.getUTCFullYear();
  const lm = latest.getUTCMonth();
  const prev = getSecondTuesdayUtc(lm === 0 ? ly - 1 : ly, lm === 0 ? 11 : lm - 1);

  const monthName = latest.toLocaleDateString("en-US", {
    month: "long",
    year: "numeric",
    timeZone: "UTC",
  });
  const id = `pt-${ly}-${String(lm + 1).padStart(2, "0")}`;

  return {
    id,
    cycleLabel: `${monthName} Patch Tuesday`,
    windowStart: prev,
    windowEnd: latest,
  };
}

function isValidDate(raw?: string | null): boolean {
  if (!raw || raw.startsWith("0001-01-01")) return false;
  const d = new Date(raw);
  return !Number.isNaN(d.getTime()) && d.getUTCFullYear() >= 2000;
}

function classifyProductGroup(prods: string[], title: string): string {
  const h = `${title} ${prods.join(" ")}`.toLowerCase();
  if (h.includes("sql server")) return "Microsoft SQL Server";
  if (h.includes(".net") || h.includes("asp.net")) return ".NET Framework / Runtime";
  if (h.includes("internet information services") || /\biis\b/.test(h) || h.includes("http.sys")) {
    return "IIS / HTTP.sys";
  }
  if (h.includes("exchange server")) return "Exchange Server";
  if (h.includes("windows server")) return "Windows Server";
  if (h.includes("azure")) return "Azure / Cloud";
  if (h.includes("windows 10") || h.includes("windows 11")) return "Windows Client";
  if (h.includes("office") || h.includes("sharepoint") || h.includes("edge")) {
    return "Office / Edge / Apps";
  }
  return "Other Microsoft Products";
}

function cleanProductLabel(raw: string): string {
  return raw
    .replace(/\s+for\s+(x64|ARM64|32-bit)(-based)?\s+Systems/gi, "")
    .replace(/\s*\(Server Core installation\)/gi, "")
    .trim();
}

/**
 * Fetches all MSRC CVRF documents intersecting [prevPatchTuesday, latestPatchTuesday]
 * (including OOB releases), filters CVEs published inside the cycle window, and saves
 * a compact rollup into `patch_tuesday_reports`.
 */
export async function generatePatchTuesdayReport(
  options?: { referenceDate?: Date; kevPrimary?: "github" | "cisa" }
): Promise<{ report: PatchTuesdayReportDTO; isNewCycle: boolean }> {
  const window = getCurrentPatchTuesdayWindow(options?.referenceDate ?? new Date());
  // Pad end by +2 days so late UTC-timezone Patch Tuesday releases & same-week OOB fixes are captured cleanly
  const startMs = window.windowStart.getTime();
  const endMs = window.windowEnd.getTime() + 2 * 86400000;

  let kevSet = new Set<string>();
  try {
    const { map } = await fetchKevCatalog(options?.kevPrimary ?? "github");
    kevSet = new Set(map.keys());
  } catch {
    // Non-fatal
  }

  const updatesRes = await fetch(MSRC_UPDATES_URL, {
    headers: { Accept: "application/json", "User-Agent": "CVEPatchRadar" },
    cache: "no-store",
  });
  if (!updatesRes.ok) {
    throw new Error(`MSRC updates API returned HTTP ${updatesRes.status}`);
  }
  const updatesJson = (await updatesRes.json()) as { value?: MsrcUpdateSummary[] };
  const allUpdates = updatesJson.value ?? [];

  // Select docs whose InitialReleaseDate falls between (prevPT - 5d) and (latestPT + 3d)
  const relevantDocs = allUpdates.filter((u) => {
    const rel = new Date(u.InitialReleaseDate).getTime();
    if (Number.isNaN(rel)) return false;
    return rel >= startMs - 5 * 86400000 && rel <= endMs + 86400000;
  });

  // Ensure the exact latest monthly doc (e.g., 2026-Dec) is included even if date skewed slightly
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const targetMonthlyId = `${window.windowEnd.getUTCFullYear()}-${months[window.windowEnd.getUTCMonth()]}`;
  const prevMonthlyId = `${window.windowStart.getUTCFullYear()}-${months[window.windowStart.getUTCMonth()]}`;
  for (const u of allUpdates) {
    if ((u.ID === targetMonthlyId || u.ID === prevMonthlyId) && !relevantDocs.some((d) => d.ID === u.ID)) {
      relevantDocs.push(u);
    }
  }

  const docsToFetch = relevantDocs.slice(0, 6);
  const seenCves = new Map<
    string,
    {
      cve: string;
      title: string;
      severity: "Critical" | "Important" | "Moderate" | "Low" | "Unknown";
      cvss: number | null;
      isKev: boolean;
      isOob: boolean;
      rebootRequired: boolean;
      group: string;
      publishedDate: string;
    }
  >();
  const kbMap = new Map<
    string,
    {
      kb: string;
      products: Set<string>;
      fixedBuilds: Set<string>;
      cves: Set<string>;
      maxCvss: number | null;
      hasKev: boolean;
      isOob: boolean;
      rebootRequired: boolean;
    }
  >();
  const sourceDocs: Array<{ id: string; title: string; initialReleaseDate: string }> = [];

  for (const docMeta of docsToFetch) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 25000);
    try {
      const res = await fetch(docMeta.CvrfUrl, {
        signal: ctrl.signal,
        headers: { Accept: "application/json", "User-Agent": "CVEPatchRadar" },
        cache: "no-store",
      });
      if (!res.ok) continue;
      const doc = (await res.json()) as MsrcCvrfDoc;
      sourceDocs.push({
        id: docMeta.ID,
        title: docMeta.DocumentTitle,
        initialReleaseDate: docMeta.InitialReleaseDate,
      });

      const isOobDoc = !/^\d{4}-[A-Za-z]{3}$/.test(docMeta.ID);
      const productMap = new Map<string, string>();
      for (const p of doc.ProductTree?.FullProductName ?? []) {
        productMap.set(p.ProductID, cleanProductLabel(p.Value));
      }

      for (const v of doc.Vulnerability ?? []) {
        const cve = (v.CVE ?? "").trim().toUpperCase();
        if (!cve) continue;

        const revDates = (v.RevisionHistory ?? [])
          .filter((r) => isValidDate(r.Date))
          .map((r) => ({ num: r.Number ?? "", iso: new Date(r.Date as string).toISOString() }))
          .sort((a, b) => new Date(a.iso).getTime() - new Date(b.iso).getTime());
        const pubIso =
          revDates.find((r) => r.num === "1.0")?.iso ??
          revDates[0]?.iso ??
          (isValidDate(docMeta.InitialReleaseDate)
            ? new Date(docMeta.InitialReleaseDate).toISOString()
            : window.windowEnd.toISOString());
        const pubMs = new Date(pubIso).getTime();

        // Include CVEs published inside (prevPatchTuesday, latestPatchTuesday + 2d]
        // (For the target monthly doc, always include even if pre-published a day earlier)
        if (docMeta.ID !== targetMonthlyId && (pubMs <= startMs || pubMs > endMs)) {
          continue;
        }
        if (docMeta.ID === targetMonthlyId && pubMs <= startMs - 7 * 86400000) {
          continue;
        }

        const cvss = v.CVSSScoreSets?.[0]?.BaseScore ?? null;
        const sevRaw = v.Threats?.find((t) => t.Type === 3)?.Description?.Value;
        const severity = normalizeSeverity(sevRaw, cvss);
        const title = v.Title?.Value?.trim() || cve;
        const isKev = kevSet.has(cve);
        const prodNames = Array.from(
          new Set(
            (v.Remediations ?? [])
              .flatMap((r) => r.ProductID ?? [])
              .map((pid) => productMap.get(pid) ?? "")
              .filter(Boolean)
          )
        );
        const group = classifyProductGroup(prodNames, title);
        const rebootRequired = (v.Remediations ?? []).some((r) =>
          (r.RestartRequired?.Value ?? "").toLowerCase().includes("yes")
        );

        const existing = seenCves.get(cve);
        if (!existing || isOobDoc) {
          seenCves.set(cve, {
            cve,
            title,
            severity,
            cvss,
            isKev,
            isOob: isOobDoc || existing?.isOob || false,
            rebootRequired: rebootRequired || existing?.rebootRequired || false,
            group,
            publishedDate: pubIso,
          });
        }

        // Capture server / SQL / .NET / IIS / priority KBs cleanly
        const isPriorityGroup =
          isKev ||
          isOobDoc ||
          severity === "Critical" ||
          ["Microsoft SQL Server", ".NET Framework / Runtime", "IIS / HTTP.sys", "Windows Server"].includes(group);

        if (isPriorityGroup) {
          for (const rem of v.Remediations ?? []) {
            if (rem.Type !== 2 && rem.Type !== 5) continue;
            const rawKb = rem.Description?.Value?.trim() ?? "";
            const kbMatch = rawKb.match(/\b(\d{7})\b/);
            if (!kbMatch) continue;
            const kb = `KB${kbMatch[1]}`;
            const cur = kbMap.get(kb) ?? {
              kb,
              products: new Set<string>(),
              fixedBuilds: new Set<string>(),
              cves: new Set<string>(),
              maxCvss: null,
              hasKev: false,
              isOob: false,
              rebootRequired: false,
            };
            cur.cves.add(cve);
            if (cvss !== null && (cur.maxCvss === null || cvss > cur.maxCvss)) cur.maxCvss = cvss;
            if (isKev) cur.hasKev = true;
            if (isOobDoc) cur.isOob = true;
            if ((rem.RestartRequired?.Value ?? "").toLowerCase().includes("yes")) {
              cur.rebootRequired = true;
            }
            if (rem.FixedBuild) cur.fixedBuilds.add(rem.FixedBuild);
            for (const pid of (rem.ProductID ?? []).slice(0, 6)) {
              const pname = productMap.get(pid);
              if (pname) cur.products.add(pname);
            }
            kbMap.set(kb, cur);
          }
        }
      }
    } catch {
      // Skip transient failing doc
    } finally {
      clearTimeout(timer);
    }
  }

  const allCveArr = Array.from(seenCves.values());
  const sevCounts = { Critical: 0, Important: 0, Moderate: 0, Low: 0, Unknown: 0 };
  const groupCounts = new Map<string, number>();
  for (const c of allCveArr) {
    sevCounts[c.severity]++;
    groupCounts.set(c.group, (groupCounts.get(c.group) ?? 0) + 1);
  }

  const kbs: PatchTuesdayKbItem[] = Array.from(kbMap.values())
    .map((k) => ({
      kb: k.kb,
      products: Array.from(k.products)
        .sort((a, b) => {
          const score = (s: string) =>
            s.includes("Windows Server") || s.includes("SQL Server") ? 0 : 1;
          return score(a) - score(b) || a.localeCompare(b);
        })
        .slice(0, 6),
      fixedBuilds: Array.from(k.fixedBuilds).slice(0, 4),
      cveCount: k.cves.size,
      maxCvss: k.maxCvss,
      hasKev: k.hasKev,
      isOob: k.isOob,
      rebootRequired: k.rebootRequired,
      sampleCves: Array.from(k.cves).slice(0, 8),
    }))
    .sort(
      (a, b) =>
        (b.hasKev ? 1 : 0) - (a.hasKev ? 1 : 0) ||
        (b.isOob ? 1 : 0) - (a.isOob ? 1 : 0) ||
        (b.maxCvss ?? 0) - (a.maxCvss ?? 0) ||
        b.cveCount - a.cveCount
    )
    .slice(0, 40);

  const highlights = [...allCveArr]
    .sort(
      (a, b) =>
        (b.isKev ? 1 : 0) - (a.isKev ? 1 : 0) ||
        (b.isOob ? 1 : 0) - (a.isOob ? 1 : 0) ||
        (b.cvss ?? 0) - (a.cvss ?? 0)
    )
    .slice(0, 15)
    .map((c) => ({
      cve: c.cve,
      title: c.title,
      severity: c.severity,
      cvss: c.cvss,
      isKev: c.isKev,
      isOob: c.isOob,
      publishedDate: c.publishedDate,
    }));

  const summary: PatchTuesdaySummary = {
    totalCves: allCveArr.length,
    severityCounts: sevCounts,
    kevCount: allCveArr.filter((c) => c.isKev).length,
    oobCveCount: allCveArr.filter((c) => c.isOob).length,
    uniqueKbCount: kbMap.size,
    rebootRequiredCves: allCveArr.filter((c) => c.rebootRequired).length,
    productGroups: Array.from(groupCounts.entries())
      .map(([group, cveCount]) => ({ group, cveCount }))
      .sort((a, b) => b.cveCount - a.cveCount),
    highlights,
  };

  const now = new Date().toISOString();
  const db = await getDb();
  const existing = await db
    .select({ id: patchTuesdayReports.id })
    .from(patchTuesdayReports)
    .orderBy(desc(patchTuesdayReports.windowEnd));
  const isNewCycle = !existing.some((e) => e.id === window.id);

  await db
    .insert(patchTuesdayReports)
    .values({
      id: window.id,
      cycleLabel: window.cycleLabel,
      windowStart: window.windowStart.toISOString(),
      windowEnd: window.windowEnd.toISOString(),
      summaryJson: JSON.stringify(summary),
      kbsJson: JSON.stringify(kbs),
      sourceDocsJson: JSON.stringify(sourceDocs),
      generatedAt: now,
      createdAt: now,
    })
    .onConflictDoUpdate({
      target: patchTuesdayReports.id,
      set: {
        cycleLabel: window.cycleLabel,
        windowStart: window.windowStart.toISOString(),
        windowEnd: window.windowEnd.toISOString(),
        summaryJson: JSON.stringify(summary),
        kbsJson: JSON.stringify(kbs),
        sourceDocsJson: JSON.stringify(sourceDocs),
        generatedAt: now,
      },
    });

  return {
    isNewCycle,
    report: {
      id: window.id,
      cycleLabel: window.cycleLabel,
      windowStart: window.windowStart.toISOString(),
      windowEnd: window.windowEnd.toISOString(),
      summary,
      kbs,
      sourceDocs,
      generatedAt: now,
      createdAt: now,
    },
  };
}

export function mapRowToPatchTuesdayReport(
  row: typeof patchTuesdayReports.$inferSelect
): PatchTuesdayReportDTO {
  return {
    id: row.id,
    cycleLabel: row.cycleLabel,
    windowStart: row.windowStart,
    windowEnd: row.windowEnd,
    summary: JSON.parse(row.summaryJson || "{}") as PatchTuesdaySummary,
    kbs: JSON.parse(row.kbsJson || "[]") as PatchTuesdayKbItem[],
    sourceDocs: JSON.parse(row.sourceDocsJson || "[]") as Array<{
      id: string;
      title: string;
      initialReleaseDate: string;
    }>,
    generatedAt: row.generatedAt,
    createdAt: row.createdAt,
  };
}
