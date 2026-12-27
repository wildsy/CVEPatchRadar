import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import type { AdvisoryDTO, AdvisoryEnrichment, AppSettingsDTO, ProductRemediation, Severity, VendorKey, TriageStatus, SourceType } from "./types";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString("en-US", {
    year: "numeric",
    month: "short",
    day: "numeric",
    timeZone: "UTC",
  });
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("en-US", {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function daysUntil(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const target = new Date(iso).getTime();
  if (Number.isNaN(target)) return null;
  const now = Date.now();
  return Math.ceil((target - now) / (1000 * 60 * 60 * 24));
}

export function addDaysIso(baseIso: string, days: number): string {
  const d = new Date(baseIso);
  if (Number.isNaN(d.getTime())) return new Date(Date.now() + days * 86400000).toISOString();
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString();
}

export function computeSlaDueDate(
  publishedAt: string,
  severity: Severity,
  cfg?: Pick<AppSettingsDTO, "slaCriticalDays" | "slaImportantDays" | "slaModerateDays" | "slaLowDays">
): string {
  const critical = cfg?.slaCriticalDays ?? 7;
  const important = cfg?.slaImportantDays ?? 30;
  const moderate = cfg?.slaModerateDays ?? 60;
  const low = cfg?.slaLowDays ?? 90;
  const days =
    severity === "Critical"
      ? critical
      : severity === "Important"
      ? important
      : severity === "Moderate"
      ? moderate
      : low;
  return addDaysIso(publishedAt, days);
}

/** Next Microsoft Patch Tuesday (2nd Tuesday of the month) */
export function getNextPatchTuesday(from = new Date()): Date {
  const findSecondTuesday = (year: number, month: number) => {
    const first = new Date(Date.UTC(year, month, 1));
    const dayOfWeek = first.getUTCDay(); // 0=Sun, 2=Tue
    const offset = (2 - dayOfWeek + 7) % 7;
    return new Date(Date.UTC(year, month, 1 + offset + 7));
  };
  let candidate = findSecondTuesday(from.getUTCFullYear(), from.getUTCMonth());
  const todayUtc = Date.UTC(from.getUTCFullYear(), from.getUTCMonth(), from.getUTCDate());
  if (candidate.getTime() < todayUtc) {
    candidate = findSecondTuesday(from.getUTCFullYear(), from.getUTCMonth() + 1);
  }
  return candidate;
}

/** Next Oracle Critical Patch Update (Tuesday closest to Jan/Apr/Jul/Oct 17) */
export function getNextOracleCpu(from = new Date()): Date {
  const cpuMonths = [0, 3, 6, 9];
  const findCpu = (year: number, month: number) => {
    const seventeenth = new Date(Date.UTC(year, month, 17));
    const dow = seventeenth.getUTCDay(); // 2=Tue
    let diff = 2 - dow;
    if (diff > 3) diff -= 7;
    if (diff < -3) diff += 7;
    return new Date(Date.UTC(year, month, 17 + diff));
  };
  const todayUtc = Date.UTC(from.getUTCFullYear(), from.getUTCMonth(), from.getUTCDate());
  for (let y = from.getUTCFullYear(); y <= from.getUTCFullYear() + 1; y++) {
    for (const m of cpuMonths) {
      const d = findCpu(y, m);
      if (d.getTime() >= todayUtc) return d;
    }
  }
  return findCpu(from.getUTCFullYear() + 1, 0);
}

export function normalizeSeverity(raw: string | null | undefined, cvss?: number | null): Severity {
  const s = (raw ?? "").trim().toLowerCase();
  if (s.includes("crit")) return "Critical";
  if (s.includes("high") || s.includes("important")) return "Important";
  if (s.includes("mod") || s.includes("med")) return "Moderate";
  if (s.includes("low")) return "Low";
  if (typeof cvss === "number" && !Number.isNaN(cvss)) {
    if (cvss >= 9.0) return "Critical";
    if (cvss >= 7.0) return "Important";
    if (cvss >= 4.0) return "Moderate";
    if (cvss > 0) return "Low";
  }
  return "Unknown";
}

export function buildTenableLookupUrl(cve: string): string {
  const clean = encodeURIComponent(cve.trim().toUpperCase());
  return `https://www.tenable.com/cve/${clean}`;
}

export function csvEscape(value: unknown): string {
  let str = value === null || value === undefined ? "" : String(value);
  // Neutralize spreadsheet formula injection (CSV/Excel DDE attacks)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function mapRowToAdvisory(row: Record<string, unknown>): AdvisoryDTO {
  const cves = safeJsonParse<string[]>(row.cvesJson as string, []);
  const primaryCve = cves[0];
  return {
    id: String(row.id),
    externalId: String(row.externalId),
    vendor: String(row.vendor) as VendorKey,
    customVendorName: (row.customVendorName as string) ?? null,
    title: String(row.title),
    summary: String(row.summary ?? ""),
    severity: String(row.severity) as Severity,
    cvssScore: typeof row.cvssScore === "number" ? row.cvssScore : null,
    epssScore: typeof row.epssScore === "number" ? row.epssScore : null,
    epssPercentile: typeof row.epssPercentile === "number" ? row.epssPercentile : null,
    cves,
    affectedProducts: safeJsonParse<string[]>(row.affectedProductsJson as string, []),
    affectedPackages: safeJsonParse<string[]>(row.affectedPackagesJson as string, []),
    remediations: safeJsonParse<ProductRemediation[]>(row.remediationsJson as string, []),
    kbId: (row.kbId as string) ?? null,
    patchVersion: (row.patchVersion as string) ?? null,
    rebootRequired: Boolean(row.rebootRequired),
    publishedAt: String(row.publishedAt),
    cvePublishedAt: (row.cvePublishedAt as string) ?? (String(row.publishedAt) || null),
    patchPublishedAt: (row.patchPublishedAt as string) ?? null,
    updatedAt: String(row.updatedAt),
    sourceUrl: (row.sourceUrl as string) ?? null,
    sourceType: (String(row.sourceType) || "sample") as SourceType,
    isKev: Boolean(row.isKev),
    kevDateAdded: (row.kevDateAdded as string) ?? null,
    kevDueDate: (row.kevDueDate as string) ?? null,
    kevRansomware: (row.kevRansomware as string) ?? null,
    tenablePluginId: (row.tenablePluginId as string) ?? null,
    tenablePluginName: (row.tenablePluginName as string) ?? null,
    tenableFamily: (row.tenableFamily as string) ?? null,
    tenableSeverity: (row.tenableSeverity as string) ?? null,
    tenableUrl:
      (row.tenableUrl as string) ?? (primaryCve ? buildTenableLookupUrl(primaryCve) : null),
    triageStatus: (String(row.triageStatus) || "New") as TriageStatus,
    assignee: (row.assignee as string) ?? null,
    slaDueDate: (row.slaDueDate as string) ?? null,
    plannedDate: (row.plannedDate as string) ?? null,
    patchedAt: (row.patchedAt as string) ?? null,
    environmentTags: safeJsonParse<string[]>(row.environmentTagsJson as string, []),
    enrichment: safeJsonParse<AdvisoryEnrichment>(row.enrichmentJson as string, {}),
    createdAt: String(row.createdAt),
  };
}

export function slugId(prefix: string): string {
  return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
}
