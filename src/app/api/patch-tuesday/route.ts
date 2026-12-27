import { NextResponse } from "next/server";
import { desc } from "drizzle-orm";
import { getDb } from "@/db";
import { patchTuesdayReports } from "@/db/schema";
import { mapRowToPatchTuesdayReport } from "@/lib/patch-tuesday";

export async function GET() {
  const db = await getDb();
  const rows = await db
    .select()
    .from(patchTuesdayReports)
    .orderBy(desc(patchTuesdayReports.windowEnd));
  return NextResponse.json({
    reports: rows.map(mapRowToPatchTuesdayReport),
  });
}
