import { NextResponse } from "next/server";
import { getDb, getAppSettings } from "@/db";
import { advisories, syncLogs } from "@/db/schema";
import { desc } from "drizzle-orm";
import {
  mapRowToAdvisory,
  getNextPatchTuesday,
  getNextOracleCpu,
  daysUntil,
} from "@/lib/utils";
import { CORE_VENDORS } from "@/lib/types";
import { getCurrentUser, isPublicReadOnlyMode } from "@/lib/auth";

export async function GET() {
  const user = await getCurrentUser();
  if (!isPublicReadOnlyMode() && !user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const db = await getDb();
  const cfg = await getAppSettings();
  const rawRows = await db
    .select()
    .from(advisories)
    .orderBy(desc(advisories.publishedAt));
  const items = rawRows.map((r) => {
    const dto = mapRowToAdvisory(r as unknown as Record<string, unknown>);
    if (!user) dto.assignee = null;
    return dto;
  });

  const total = items.length;
  const criticalCount = items.filter((a) => a.severity === "Critical").length;
  const importantCount = items.filter((a) => a.severity === "Important").length;
  const moderateCount = items.filter((a) => a.severity === "Moderate").length;
  const lowCount = items.filter((a) => a.severity === "Low").length;
  const kevCount = items.filter((a) => a.isKev).length;
  const patchedCount = items.filter((a) => a.triageStatus === "Patched").length;
  const openCount = items.filter(
    (a) => !["Patched", "Risk Accepted", "Deferred"].includes(a.triageStatus)
  ).length;
  const overdueCount = items.filter((a) => {
    if (["Patched", "Risk Accepted"].includes(a.triageStatus)) return false;
    const d = daysUntil(a.slaDueDate);
    return d !== null && d < 0;
  }).length;
  const rebootCount = items.filter(
    (a) => a.rebootRequired && a.triageStatus !== "Patched"
  ).length;

  const byVendor = CORE_VENDORS.map((v) => {
    const subset = items.filter((a) => a.vendor === v.key);
    return {
      vendor: v.key,
      label: v.shortLabel,
      fullLabel: v.label,
      color: v.color,
      total: subset.length,
      critical: subset.filter((a) => a.severity === "Critical").length,
      kev: subset.filter((a) => a.isKev).length,
      open: subset.filter((a) => a.triageStatus !== "Patched").length,
    };
  });

  const bySeverity = [
    { name: "Critical", value: criticalCount, color: "#ef4444" },
    { name: "Important", value: importantCount, color: "#f97316" },
    { name: "Moderate", value: moderateCount, color: "#eab308" },
    { name: "Low", value: lowCount, color: "#3b82f6" },
  ];

  // Weekly publication buckets for last 8 weeks
  const now = Date.now();
  const trend: Array<{ week: string; total: number; critical: number; kev: number }> = [];
  for (let i = 7; i >= 0; i--) {
    const start = now - (i + 1) * 7 * 86400000;
    const end = now - i * 7 * 86400000;
    const d = new Date(end);
    const label = d.toLocaleDateString("en-US", {
      month: "short",
      day: "numeric",
      timeZone: "UTC",
    });
    const slice = items.filter((a) => {
      const t = new Date(a.publishedAt).getTime();
      return t >= start && t < end;
    });
    trend.push({
      week: label,
      total: slice.length,
      critical: slice.filter((a) => a.severity === "Critical").length,
      kev: slice.filter((a) => a.isKev).length,
    });
  }

  const kevHighlights = items.filter((a) => a.isKev).slice(0, 6);
  const topEpss = [...items]
    .filter((a) => typeof a.epssScore === "number")
    .sort((a, b) => (b.epssScore ?? 0) - (a.epssScore ?? 0))
    .slice(0, 6);

  const recentSyncsRaw = await db
    .select()
    .from(syncLogs)
    .orderBy(desc(syncLogs.finishedAt))
    .limit(5);
  const recentSyncs = user
    ? recentSyncsRaw
    : recentSyncsRaw.map((l) => ({
        ...l,
        message: l.status === "error" ? "Sync error (sign in for details)" : l.message,
      }));

  const patchTuesday = getNextPatchTuesday();
  const oracleCpu = getNextOracleCpu();

  return NextResponse.json({
    kpis: {
      total,
      openCount,
      patchedCount,
      criticalCount,
      kevCount,
      overdueCount,
      rebootCount,
    },
    byVendor,
    bySeverity,
    trend,
    kevHighlights,
    topEpss,
    recentAdvisories: items.slice(0, 8),
    recentSyncs,
    schedule: {
      nextPatchTuesday: patchTuesday.toISOString(),
      daysToPatchTuesday: daysUntil(patchTuesday.toISOString()),
      nextOracleCpu: oracleCpu.toISOString(),
      daysToOracleCpu: daysUntil(oracleCpu.toISOString()),
    },
    sourceBreakdown: {
      live: items.filter((a) => a.sourceType === "live").length,
      imported: items.filter((a) => a.sourceType === "imported").length,
      sample: items.filter((a) => a.sourceType === "sample").length,
    },
    syncWindowDays: cfg.syncWindowDays,
  });
}
