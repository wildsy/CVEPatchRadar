import { NextRequest, NextResponse } from "next/server";
import { desc } from "drizzle-orm";
import { getDb } from "@/db";
import { advisories } from "@/db/schema";
import { mapRowToAdvisory, csvEscape } from "@/lib/utils";
import { getCurrentUser, isPublicReadOnlyMode } from "@/lib/auth";
import { getClientIpHash, checkRateLimit } from "@/lib/security";

export async function GET(request: NextRequest) {
  const user = await getCurrentUser();
  if (!isPublicReadOnlyMode() && !user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  if (!user) {
    const ipHash = getClientIpHash(request);
    const rl = await checkRateLimit({
      key: `export:bulk:${ipHash}`,
      maxRequests: 10,
      windowMs: 60 * 1000,
    });
    if (!rl.allowed) {
      return NextResponse.json(
        { error: "Rate limit exceeded. Retry shortly." },
        { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
      );
    }
  }

  const { searchParams } = new URL(request.url);
  const format = searchParams.get("format") === "json" ? "json" : "csv";
  const vendor = (searchParams.get("vendor") ?? "").trim();
  const severity = (searchParams.get("severity") ?? "").trim();
  const status = (searchParams.get("status") ?? "").trim();
  const kev = searchParams.get("kev");

  const db = await getDb();
  const rows = await db
    .select()
    .from(advisories)
    .orderBy(desc(advisories.publishedAt));
  let items = rows.map((r) => {
    const dto = mapRowToAdvisory(r as unknown as Record<string, unknown>);
    if (!user) dto.assignee = null;
    return dto;
  });

  if (vendor && vendor !== "all") items = items.filter((a) => a.vendor === vendor);
  if (severity && severity !== "all") items = items.filter((a) => a.severity === severity);
  if (status && status !== "all") items = items.filter((a) => a.triageStatus === status);
  if (kev === "true") items = items.filter((a) => a.isKev);

  const headers = {
    "X-Content-Type-Options": "nosniff",
  };

  if (format === "json") {
    return new NextResponse(JSON.stringify(items, null, 2), {
      headers: {
        ...headers,
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": 'attachment; filename="cve-patch-advisories.json"',
      },
    });
  }

  const csvHeaders = [
    "externalId",
    "vendor",
    "customVendorName",
    "title",
    "severity",
    "cvssScore",
    "epssScore",
    "isKev",
    "cves",
    "kbId",
    "patchVersion",
    "rebootRequired",
    "triageStatus",
    ...(user ? ["assignee"] : []),
    "slaDueDate",
    "cvePublishedAt",
    "patchPublishedAt",
    "sourceType",
    "tenablePluginId",
    "tenableUrl",
    "sourceUrl",
  ];

  const lines = [
    csvHeaders.join(","),
    ...items.map((a) =>
      [
        a.externalId,
        a.vendor,
        a.customVendorName ?? "",
        a.title,
        a.severity,
        a.cvssScore ?? "",
        a.epssScore ?? "",
        a.isKev ? "true" : "false",
        a.cves.join("; "),
        a.kbId ?? "",
        a.patchVersion ?? "",
        a.rebootRequired ? "true" : "false",
        a.triageStatus,
        ...(user ? [a.assignee ?? ""] : []),
        a.slaDueDate ?? "",
        a.cvePublishedAt ?? a.publishedAt,
        a.patchPublishedAt ?? "",
        a.sourceType,
        a.tenablePluginId ?? "",
        a.tenableUrl ?? "",
        a.sourceUrl ?? "",
      ]
        .map(csvEscape)
        .join(",")
    ),
  ];

  return new NextResponse(lines.join("\n"), {
    headers: {
      ...headers,
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": 'attachment; filename="cve-patch-advisories.csv"',
    },
  });
}
