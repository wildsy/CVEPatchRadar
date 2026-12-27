import { NextRequest, NextResponse } from "next/server";
import { desc } from "drizzle-orm";
import { z } from "zod";
import { getDb, getAppSettings } from "@/db";
import { advisories, syncLogs } from "@/db/schema";
import { runHybridSync } from "@/lib/adapters/sync";
import {
  getCurrentUser,
  isPublicReadOnlyMode,
  requireAuthenticated,
} from "@/lib/auth";
import { safeJsonParse } from "@/lib/utils";
import { safeErrorMessage } from "@/lib/security";

export const maxDuration = 60;

const SyncRequestSchema = z.object({
  sources: z
    .array(
      z.enum([
        "kev",
        "cisa_kev",
        "msrc",
        "mssql",
        "redhat",
        "oracle_elsa",
        "oracle_csaf",
        "postgresql",
        "debian",
        "epss",
        "nvd",
        "cveorg",
        "vuldb",
        "patch_tuesday",
      ])
    )
    .optional(),
  windowDays: z
    .union([z.literal(30), z.literal(90), z.literal(180), z.literal(365)])
    .optional(),
});

export async function GET() {
  const user = await getCurrentUser();
  if (!isPublicReadOnlyMode() && !user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const db = await getDb();
  const cfg = await getAppSettings();
  const logsRaw = await db
    .select()
    .from(syncLogs)
    .orderBy(desc(syncLogs.finishedAt))
    .limit(60);

  const logs = user
    ? logsRaw
    : logsRaw.map((l) => ({
        ...l,
        message:
          l.status === "error"
            ? "Feed error (sign in as admin for diagnostics)"
            : l.message,
      }));

  const allAdvisories = await db.select().from(advisories);

  const latestBySource = new Map<
    string,
    {
      status: string;
      itemsFetched: number;
      latencyMs: number | null;
      finishedAt: string;
    }
  >();
  for (const log of logsRaw) {
    if (latestBySource.has(log.source)) continue;
    const msMatch = log.message.match(/\((\d+)\s*ms\)/);
    latestBySource.set(log.source, {
      status: log.status,
      itemsFetched: log.itemsFetched,
      latencyMs: msMatch ? Number(msMatch[1]) : null,
      finishedAt: log.finishedAt,
    });
  }

  const countMatch = (predicate: (a: (typeof allAdvisories)[number]) => boolean) =>
    allAdvisories.filter(predicate).length;

  const stackCounts = {
    rhel: countMatch((a) => a.vendor === "redhat"),
    windows: countMatch(
      (a) =>
        a.vendor === "msrc" &&
        !(a.customVendorName ?? "").toLowerCase().includes("sql")
    ),
    mssql: countMatch(
      (a) =>
        (a.customVendorName ?? "").toLowerCase().includes("sql") ||
        `${a.title} ${safeJsonParse<string[]>(a.affectedProductsJson, []).join(" ")}`
          .toLowerCase()
          .includes("sql server")
    ),
    solaris: countMatch((a) => a.vendor === "oracle_solaris"),
    oracle_linux: countMatch((a) => a.vendor === "oracle_elsa"),
    oracle_db: countMatch((a) =>
      `${a.title} ${a.affectedProductsJson}`.toLowerCase().includes("oracle database")
    ),
    postgresql: countMatch(
      (a) =>
        a.vendor === "edb" ||
        `${a.title} ${a.affectedProductsJson}`.toLowerCase().includes("postgres")
    ),
    weblogic: countMatch((a) =>
      `${a.title} ${a.affectedProductsJson}`.toLowerCase().includes("weblogic")
    ),
    java_jdk: countMatch(
      (a) =>
        `${a.title} ${a.affectedProductsJson}`
          .toLowerCase()
          .match(/\b(java|jdk|openjdk)\b/) !== null
    ),
    kev: countMatch((a) => a.isKev),
    oracle_alerts: countMatch(
      (a) =>
        a.externalId.startsWith("ORACLE-") ||
        a.vendor === "oracle_solaris" ||
        (a.customVendorName ?? "").toLowerCase().includes("oracle")
    ),
    dotnet: countMatch((a) =>
      `${a.title} ${a.affectedProductsJson} ${a.customVendorName ?? ""}`
        .toLowerCase()
        .includes(".net")
    ),
    iis_oob: countMatch((a) => {
      const h = `${a.title} ${a.customVendorName ?? ""} ${a.externalId}`.toLowerCase();
      return (
        h.includes("internet information services") ||
        /\biis\b/.test(h) ||
        h.includes("http.sys") ||
        h.includes("oob")
      );
    }),
    uek: countMatch((a) =>
      `${a.title} ${a.summary} ${a.affectedPackagesJson}`
        .toLowerCase()
        .includes("uek")
    ),
    as400: countMatch((a) => {
      const h = `${a.title} ${a.customVendorName ?? ""} ${a.affectedProductsJson}`.toLowerCase();
      return h.includes("as400") || h.includes("as/400") || h.includes("ibm i");
    }),
    tandem: countMatch((a) => {
      const h = `${a.title} ${a.customVendorName ?? ""} ${a.affectedProductsJson}`.toLowerCase();
      return (
        h.includes("tandem") ||
        h.includes("guardian") ||
        h.includes("nonstop") ||
        h.includes("l24.08")
      );
    }),
    mysql: countMatch((a) =>
      `${a.title} ${a.summary} ${a.affectedProductsJson}`
        .toLowerCase()
        .includes("mysql")
    ),
    debian: countMatch(
      (a) =>
        a.externalId.startsWith("DSA-") ||
        (a.customVendorName ?? "").toLowerCase().includes("debian")
    ),
    nvd_enriched: countMatch((a) => {
      const e = safeJsonParse<{ nvdStatus?: string }>(a.enrichmentJson, {});
      return Boolean(e.nvdStatus);
    }),
    cveorg_enriched: countMatch((a) => {
      const e = safeJsonParse<{ cveOrgState?: string }>(a.enrichmentJson, {});
      return Boolean(e.cveOrgState);
    }),
    vuldb_enriched: countMatch((a) => {
      const e = safeJsonParse<{ vuldbId?: string }>(a.enrichmentJson, {});
      return Boolean(e.vuldbId);
    }),
  };

  return NextResponse.json({
    logs,
    sourceStats: Object.fromEntries(latestBySource.entries()),
    stackCounts,
    syncWindowDays: cfg.syncWindowDays,
    autoSyncIntervalHours: cfg.autoSyncIntervalHours,
    kevSourcePrimary: cfg.kevSourcePrimary,
  });
}

export async function POST(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  try {
    let rawBody: unknown = {};
    try {
      rawBody = await request.json();
    } catch {
      rawBody = {};
    }
    const parsed = SyncRequestSchema.parse(rawBody ?? {});
    const results = await runHybridSync({
      sources: parsed.sources,
      windowDays: parsed.windowDays,
    });
    return NextResponse.json({
      ok: true,
      results,
      completedAt: new Date().toISOString(),
    });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Sync failed") },
      { status: 500 }
    );
  }
}
