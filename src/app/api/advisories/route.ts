import { NextRequest, NextResponse } from "next/server";
import { desc } from "drizzle-orm";
import { z } from "zod";
import { getDb, getAppSettings } from "@/db";
import { advisories } from "@/db/schema";
import {
  mapRowToAdvisory,
  slugId,
  computeSlaDueDate,
  buildTenableLookupUrl,
} from "@/lib/utils";
import { SEVERITY_ORDER } from "@/lib/types";
import {
  getCurrentUser,
  isPublicReadOnlyMode,
  requireAuthenticated,
} from "@/lib/auth";
import { sanitizeUrl, safeErrorMessage } from "@/lib/security";

const CreateAdvisorySchema = z.object({
  externalId: z.string().min(2).max(120),
  vendor: z.enum([
    "msrc",
    "redhat",
    "oracle_elsa",
    "oracle_solaris",
    "edb",
    "custom",
  ]),
  customVendorName: z.string().max(120).optional().nullable(),
  title: z.string().min(3).max(400),
  summary: z.string().max(4000).optional().default(""),
  severity: z
    .enum(["Critical", "Important", "Moderate", "Low", "Unknown"])
    .default("Important"),
  cvssScore: z.number().min(0).max(10).optional().nullable(),
  cves: z.array(z.string().max(32)).max(100).optional().default([]),
  affectedProducts: z.array(z.string().max(240)).max(200).optional().default([]),
  affectedPackages: z.array(z.string().max(240)).max(200).optional().default([]),
  kbId: z.string().max(64).optional().nullable(),
  patchVersion: z.string().max(128).optional().nullable(),
  rebootRequired: z.boolean().optional().default(false),
  publishedAt: z.string().optional(),
  sourceUrl: z.string().max(500).optional().nullable(),
  isKev: z.boolean().optional().default(false),
  tenablePluginId: z.string().max(32).optional().nullable(),
  tenablePluginName: z.string().max(256).optional().nullable(),
  tenableFamily: z.string().max(128).optional().nullable(),
  tenableSeverity: z.string().max(32).optional().nullable(),
  environmentTags: z.array(z.string().max(32)).max(20).optional().default([]),
});

export async function GET(request: NextRequest) {
  const user = await getCurrentUser();
  if (!isPublicReadOnlyMode() && !user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { searchParams } = new URL(request.url);
  const q = (searchParams.get("q") ?? "").trim().toLowerCase().slice(0, 120);
  const vendor = (searchParams.get("vendor") ?? "").trim();
  const platform = (searchParams.get("platform") ?? "").trim().toLowerCase();
  const severity = (searchParams.get("severity") ?? "").trim();
  const status = (searchParams.get("status") ?? "").trim();
  const sourceType = (searchParams.get("sourceType") ?? "").trim();
  const kev = searchParams.get("kev");
  const reboot = searchParams.get("reboot");
  const env = (searchParams.get("env") ?? "").trim();
  const sort = searchParams.get("sort") ?? "published_desc";

  const db = await getDb();
  const rows = await db
    .select()
    .from(advisories)
    .orderBy(desc(advisories.publishedAt));
  let items = rows.map((r) => {
    const dto = mapRowToAdvisory(r as unknown as Record<string, unknown>);
    if (!user) {
      dto.assignee = null;
    }
    return dto;
  });

  if (vendor && vendor !== "all") {
    items = items.filter((a) => a.vendor === vendor);
  }
  if (platform && platform !== "all") {
    items = items.filter((a) => {
      const hay = [
        a.externalId,
        a.title,
        a.summary,
        a.customVendorName ?? "",
        a.patchVersion ?? "",
        ...a.affectedProducts,
        ...a.affectedPackages,
        ...(a.remediations ?? []).map((r) => `${r.product} ${r.kbOrAdvisory}`),
      ]
        .join(" ")
        .toLowerCase();
      switch (platform) {
        case "ws2016":
          return a.vendor === "msrc" && hay.includes("server 2016");
        case "ws2019":
          return a.vendor === "msrc" && hay.includes("server 2019");
        case "ws2022":
          return a.vendor === "msrc" && hay.includes("server 2022");
        case "ws2025":
          return a.vendor === "msrc" && hay.includes("server 2025");
        case "dotnet":
          return hay.includes(".net") || hay.includes("asp.net");
        case "iis_oob":
          return (
            hay.includes("internet information services") ||
            /\biis\b/.test(hay) ||
            hay.includes("http.sys") ||
            hay.includes("oob") ||
            a.externalId === "MSRC-CVE-2026-105519"
          );
        case "mssql":
          return hay.includes("sql server");
        case "mssql_2016":
          return hay.includes("sql server 2016");
        case "mssql_2017":
          return hay.includes("sql server 2017");
        case "mssql_2019":
          return hay.includes("sql server 2019");
        case "mssql_2022":
          return hay.includes("sql server 2022");
        case "mssql_2025":
          return hay.includes("sql server 2025");
        case "rhel7":
          return a.vendor === "redhat" && (hay.includes("rhel 7") || hay.includes(".el7") || hay.includes("enterprise linux 7"));
        case "rhel8":
          return a.vendor === "redhat" && (hay.includes("rhel 8") || hay.includes(".el8") || hay.includes("enterprise linux 8"));
        case "rhel9":
          return a.vendor === "redhat" && (hay.includes("rhel 9") || hay.includes(".el9") || hay.includes("enterprise linux 9"));
        case "rhel10":
          return a.vendor === "redhat" && (hay.includes("rhel 10") || hay.includes(".el10") || hay.includes("enterprise linux 10"));
        case "ol7":
          return a.vendor === "oracle_elsa" && (hay.includes("ol7") || hay.includes("oracle linux 7") || hay.includes(".el7"));
        case "ol8":
          return a.vendor === "oracle_elsa" && (hay.includes("ol8") || hay.includes("oracle linux 8") || hay.includes(".el8"));
        case "ol9":
          return a.vendor === "oracle_elsa" && (hay.includes("ol9") || hay.includes("oracle linux 9") || hay.includes(".el9"));
        case "ol10":
          return a.vendor === "oracle_elsa" && (hay.includes("ol10") || hay.includes("oracle linux 10") || hay.includes(".el10"));
        case "uek6":
          return hay.includes("uek") && (hay.includes("uek6") || hay.includes("uekr6") || hay.includes("5.4."));
        case "uek7":
          return hay.includes("uek") && (hay.includes("uek7") || hay.includes("uekr7") || hay.includes("5.15."));
        case "uek8":
          return hay.includes("uek") && (hay.includes("uek8") || hay.includes("uekr8") || hay.includes("6.12."));
        case "solaris114":
          return a.vendor === "oracle_solaris" || hay.includes("solaris 11.4");
        case "as400":
          return hay.includes("as400") || hay.includes("as/400") || hay.includes("ibm i");
        case "tandem":
          return hay.includes("tandem") || hay.includes("guardian") || hay.includes("nonstop") || hay.includes("l24.08");
        case "mysql":
          return hay.includes("mysql");
        case "oracle_db":
          return hay.includes("oracle database") || hay.includes("cspu") || hay.includes("cpu");
        case "postgresql":
          return a.vendor === "edb" || hay.includes("postgres");
        case "debian":
          return a.externalId.startsWith("DSA-") || hay.includes("debian");
        case "weblogic":
          return hay.includes("weblogic");
        case "java_jdk":
          return /\b(java|jdk|openjdk)\b/.test(hay);
        default:
          return hay.includes(platform);
      }
    });
  }
  if (severity && severity !== "all") {
    items = items.filter((a) => a.severity === severity);
  }
  if (status && status !== "all") {
    items = items.filter((a) => a.triageStatus === status);
  }
  if (sourceType && sourceType !== "all") {
    items = items.filter((a) => a.sourceType === sourceType);
  }
  if (kev === "true") {
    items = items.filter((a) => a.isKev);
  }
  if (reboot === "true") {
    items = items.filter((a) => a.rebootRequired);
  }
  if (env && env !== "all") {
    items = items.filter((a) => a.environmentTags.includes(env));
  }
  if (q) {
    items = items.filter((a) => {
      const hay = [
        a.externalId,
        a.title,
        a.summary,
        a.kbId ?? "",
        a.patchVersion ?? "",
        a.customVendorName ?? "",
        a.tenablePluginId ?? "",
        a.tenablePluginName ?? "",
        ...a.cves,
        ...a.affectedProducts,
        ...a.affectedPackages,
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }

  switch (sort) {
    case "cvss_desc":
      items.sort((a, b) => (b.cvssScore ?? -1) - (a.cvssScore ?? -1));
      break;
    case "epss_desc":
      items.sort((a, b) => (b.epssScore ?? -1) - (a.epssScore ?? -1));
      break;
    case "severity_desc":
      items.sort(
        (a, b) =>
          (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0) ||
          (b.cvssScore ?? 0) - (a.cvssScore ?? 0)
      );
      break;
    case "sla_asc":
      items.sort((a, b) => {
        const ta = a.slaDueDate ? new Date(a.slaDueDate).getTime() : Number.MAX_SAFE_INTEGER;
        const tb = b.slaDueDate ? new Date(b.slaDueDate).getTime() : Number.MAX_SAFE_INTEGER;
        return ta - tb;
      });
      break;
    case "published_asc":
      items.sort((a, b) => new Date(a.publishedAt).getTime() - new Date(b.publishedAt).getTime());
      break;
    default:
      items.sort((a, b) => new Date(b.publishedAt).getTime() - new Date(a.publishedAt).getTime());
      break;
  }

  return NextResponse.json({
    items,
    total: items.length,
  });
}

export async function POST(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  try {
    const body = await request.json();
    const parsed = CreateAdvisorySchema.parse(body);
    const db = await getDb();
    const cfg = await getAppSettings();
    const now = new Date().toISOString();
    const publishedAt =
      parsed.publishedAt && !Number.isNaN(new Date(parsed.publishedAt).getTime())
        ? new Date(parsed.publishedAt).toISOString()
        : now;
    const id = slugId("adv");
    const primaryCve = parsed.cves[0];
    const cleanPluginId =
      parsed.tenablePluginId && /^\d+$/.test(parsed.tenablePluginId.trim())
        ? parsed.tenablePluginId.trim()
        : null;

    await db.insert(advisories).values({
      id,
      externalId: parsed.externalId.trim(),
      vendor: parsed.vendor,
      customVendorName: parsed.customVendorName ?? null,
      title: parsed.title.trim(),
      summary: parsed.summary,
      severity: parsed.severity,
      cvssScore: parsed.cvssScore ?? null,
      epssScore: null,
      epssPercentile: null,
      cvesJson: JSON.stringify(parsed.cves.map((c) => c.trim().toUpperCase())),
      affectedProductsJson: JSON.stringify(parsed.affectedProducts),
      affectedPackagesJson: JSON.stringify(parsed.affectedPackages),
      remediationsJson: "[]",
      kbId: parsed.kbId ?? null,
      patchVersion: parsed.patchVersion ?? null,
      rebootRequired: parsed.rebootRequired,
      publishedAt,
      cvePublishedAt: publishedAt,
      patchPublishedAt: null,
      updatedAt: now,
      sourceUrl: sanitizeUrl(parsed.sourceUrl),
      sourceType: "imported",
      isKev: parsed.isKev,
      kevDateAdded: parsed.isKev ? now : null,
      kevDueDate: null,
      kevRansomware: null,
      tenablePluginId: cleanPluginId,
      tenablePluginName: parsed.tenablePluginName ?? null,
      tenableFamily: parsed.tenableFamily ?? null,
      tenableSeverity: parsed.tenableSeverity ?? null,
      tenableUrl: cleanPluginId
        ? `https://www.tenable.com/plugins/nessus/${cleanPluginId}`
        : primaryCve
        ? buildTenableLookupUrl(primaryCve)
        : null,
      triageStatus: "New",
      assignee: null,
      slaDueDate: computeSlaDueDate(publishedAt, parsed.severity, cfg),
      plannedDate: null,
      patchedAt: null,
      environmentTagsJson: JSON.stringify(parsed.environmentTags),
      createdAt: now,
    });

    return NextResponse.json({ id, ok: true }, { status: 201 });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Failed to create advisory") },
      { status: 400 }
    );
  }
}
