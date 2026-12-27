import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { getDb } from "@/db";
import { patchTuesdayReports } from "@/db/schema";
import { mapRowToPatchTuesdayReport } from "@/lib/patch-tuesday";
import { formatDate } from "@/lib/utils";

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  const format = (new URL(request.url).searchParams.get("format") ?? "json").toLowerCase();
  const db = await getDb();
  const rows = await db
    .select()
    .from(patchTuesdayReports)
    .where(eq(patchTuesdayReports.id, id))
    .limit(1);
  if (!rows[0]) {
    return NextResponse.json({ error: "Patch Tuesday report not found" }, { status: 404 });
  }
  const r = mapRowToPatchTuesdayReport(rows[0]);

  if (format === "md" || format === "markdown") {
    const s = r.summary;
    const lines = [
      `# ${r.cycleLabel} — Executive Assessment`,
      ``,
      `> **Prepared by:** CVEPatchRadar`,
      `> **Cycle Window:** ${formatDate(r.windowStart)} → ${formatDate(r.windowEnd)}`,
      `> **Generated:** ${formatDate(r.generatedAt)}`,
      ``,
      `## Summary`,
      `| Metric | Count |`,
      `| --- | --- |`,
      `| Total CVEs | ${s.totalCves} |`,
      `| Critical | ${s.severityCounts.Critical} |`,
      `| Important | ${s.severityCounts.Important} |`,
      `| Moderate | ${s.severityCounts.Moderate} |`,
      `| Low | ${s.severityCounts.Low} |`,
      `| CISA KEV | ${s.kevCount} |`,
      `| Out-of-Band (OOB) | ${s.oobCveCount} |`,
      `| Priority Unique KBs | ${s.uniqueKbCount} |`,
      ``,
      `## Product Groups`,
      ...s.productGroups.map((g) => `- **${g.group}:** ${g.cveCount} CVE(s)`),
      ``,
      `## Priority KB Matrix (Top ${r.kbs.length})`,
      `| KB | CVEs | Max CVSS | KEV | OOB | Reboot | Products |`,
      `| --- | --- | --- | --- | --- | --- | --- |`,
      ...r.kbs.map(
        (k) =>
          `| \`${k.kb}\` | ${k.cveCount} | ${k.maxCvss?.toFixed(1) ?? "—"} | ${k.hasKev ? "YES" : "No"} | ${k.isOob ? "OOB" : "—"} | ${k.rebootRequired ? "Yes" : "No"} | ${k.products.slice(0, 3).join(", ").replace(/\|/g, "\\|")} |`
      ),
    ];
    return new NextResponse(lines.join("\n"), {
      headers: {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition": `attachment; filename="CVEPatchRadar-${r.id}.md"`,
        "X-Content-Type-Options": "nosniff",
      },
    });
  }

  return NextResponse.json(r);
}
