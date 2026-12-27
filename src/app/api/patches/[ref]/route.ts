import { NextRequest, NextResponse } from "next/server";
import { getDb } from "@/db";
import { advisories } from "@/db/schema";
import { mapRowToAdvisory } from "@/lib/utils";
import { checkRateLimit, getClientIpHash } from "@/lib/security";
import { getCurrentUser } from "@/lib/auth";
import {
  buildPatchAdvisoryAssessment,
  renderPatchMarkdown,
} from "@/lib/export/patch-assessment";

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ ref: string }> }
) {
  const user = await getCurrentUser();
  if (!user) {
    const ipHash = getClientIpHash(request);
    const rl = await checkRateLimit({
      key: `export:patch:${ipHash}`,
      maxRequests: 20,
      windowMs: 60 * 1000,
    });
    if (!rl.allowed) {
      return NextResponse.json(
        { error: "Rate limit exceeded" },
        { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
      );
    }
  }

  const { ref } = await context.params;
  const format = (new URL(request.url).searchParams.get("format") ?? "json").toLowerCase();
  const db = await getDb();
  const rows = await db.select().from(advisories);
  const items = rows.map((r) => mapRowToAdvisory(r as unknown as Record<string, unknown>));
  const assessment = buildPatchAdvisoryAssessment(decodeURIComponent(ref), items);

  if (!assessment) {
    return NextResponse.json({ error: "Patch advisory not found" }, { status: 404 });
  }

  const headers = { "X-Content-Type-Options": "nosniff" };
  if (format === "md" || format === "markdown") {
    return new NextResponse(renderPatchMarkdown(assessment), {
      headers: {
        ...headers,
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition": `attachment; filename="${assessment.fileStem}.md"`,
      },
    });
  }

  return NextResponse.json(assessment, { headers });
}
