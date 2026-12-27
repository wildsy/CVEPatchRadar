import { NextRequest, NextResponse } from "next/server";
import { eq, desc } from "drizzle-orm";
import { getDb } from "@/db";
import { advisories, advisoryNotes, advisoryAssets, assets } from "@/db/schema";
import { mapRowToAdvisory } from "@/lib/utils";
import { getCurrentUser, isPublicReadOnlyMode } from "@/lib/auth";
import {
  getClientIpHash,
  checkRateLimit,
  sanitizeUrl,
} from "@/lib/security";
import { buildAssessmentBundle } from "@/lib/export/assessment";
import {
  renderMarkdownAssessment,
  renderJsonAssessment,
} from "@/lib/export/markdown";
import { renderExcelAssessment } from "@/lib/export/excel";
import { renderWordAssessment } from "@/lib/export/word";
import { renderPdfAssessment } from "@/lib/export/pdf";

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const user = await getCurrentUser();
  if (!isPublicReadOnlyMode() && !user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  // Rate limit public binary exports to deter compute abuse / automated scraping
  if (!user) {
    const ipHash = getClientIpHash(request);
    const rl = await checkRateLimit({
      key: `export:single:${ipHash}`,
      maxRequests: 20,
      windowMs: 60 * 1000,
    });
    if (!rl.allowed) {
      return NextResponse.json(
        { error: "Export rate limit reached. Please retry shortly." },
        { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
      );
    }
  }

  const { id } = await context.params;
  if (!id || id.length > 120) {
    return NextResponse.json({ error: "Invalid advisory id" }, { status: 400 });
  }
  const { searchParams } = new URL(request.url);
  const format = (searchParams.get("format") ?? "pdf").toLowerCase();
  const selectedRef = (searchParams.get("kb") ?? searchParams.get("ref") ?? null)?.slice(0, 64) || null;

  const db = await getDb();
  const rows = await db
    .select()
    .from(advisories)
    .where(eq(advisories.id, id))
    .limit(1);
  const row = rows[0];
  if (!row) {
    return NextResponse.json({ error: "Advisory not found" }, { status: 404 });
  }

  const advisory = mapRowToAdvisory(row as unknown as Record<string, unknown>);
  advisory.sourceUrl = sanitizeUrl(advisory.sourceUrl);
  advisory.tenableUrl = sanitizeUrl(advisory.tenableUrl);
  advisory.remediations = advisory.remediations.map((r) => ({
    ...r,
    url: sanitizeUrl(r.url),
  }));

  // Sanitize internal data for anonymous visitors
  const isAdmin = user?.role === "admin";
  if (!isAdmin) {
    advisory.assignee = null;
  }

  const notes = isAdmin
    ? await db
        .select()
        .from(advisoryNotes)
        .where(eq(advisoryNotes.advisoryId, id))
        .orderBy(desc(advisoryNotes.createdAt))
    : [];

  const linkedAssets = isAdmin
    ? await db
        .select({
          id: assets.id,
          name: assets.name,
          hostname: assets.hostname,
          environment: assets.environment,
          osVersion: assets.osVersion,
        })
        .from(advisoryAssets)
        .innerJoin(assets, eq(advisoryAssets.assetId, assets.id))
        .where(eq(advisoryAssets.advisoryId, id))
    : [];

  const bundle = buildAssessmentBundle({
    advisory,
    notes,
    linkedAssets,
    selectedRef,
  });

  const baseHeaders = {
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": isAdmin ? "private, no-store" : "public, max-age=300",
  };

  try {
    if (format === "md" || format === "markdown") {
      const md = renderMarkdownAssessment(bundle);
      return new NextResponse(md, {
        headers: {
          ...baseHeaders,
          "Content-Type": "text/markdown; charset=utf-8",
          "Content-Disposition": `attachment; filename="${bundle.fileStem}.md"`,
        },
      });
    }

    if (format === "json") {
      const json = renderJsonAssessment(bundle);
      return new NextResponse(json, {
        headers: {
          ...baseHeaders,
          "Content-Type": "application/json; charset=utf-8",
          "Content-Disposition": `attachment; filename="${bundle.fileStem}.json"`,
        },
      });
    }

    if (format === "xlsx" || format === "excel") {
      const buf = await renderExcelAssessment(bundle);
      return new NextResponse(new Uint8Array(buf), {
        headers: {
          ...baseHeaders,
          "Content-Type":
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
          "Content-Disposition": `attachment; filename="${bundle.fileStem}.xlsx"`,
        },
      });
    }

    if (format === "docx" || format === "word") {
      const buf = await renderWordAssessment(bundle);
      return new NextResponse(new Uint8Array(buf), {
        headers: {
          ...baseHeaders,
          "Content-Type":
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
          "Content-Disposition": `attachment; filename="${bundle.fileStem}.docx"`,
        },
      });
    }

    if (format === "pdf") {
      const buf = await renderPdfAssessment(bundle);
      return new NextResponse(new Uint8Array(buf), {
        headers: {
          ...baseHeaders,
          "Content-Type": "application/pdf",
          "Content-Disposition": `attachment; filename="${bundle.fileStem}.pdf"`,
        },
      });
    }

    return NextResponse.json(
      { error: "Unsupported format. Use md, xlsx, docx, pdf, or json." },
      { status: 400 }
    );
  } catch (err) {
    console.error(`[CVEPatchRadar] Export ${format} failed:`, err);
    return NextResponse.json(
      { error: "Failed to generate assessment export" },
      { status: 500 }
    );
  }
}
