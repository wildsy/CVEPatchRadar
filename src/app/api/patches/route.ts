import { NextResponse } from "next/server";
import { desc } from "drizzle-orm";
import { getDb } from "@/db";
import { advisories } from "@/db/schema";
import { mapRowToAdvisory } from "@/lib/utils";
import { groupAdvisoriesByPatchRef } from "@/lib/export/patch-assessment";

export async function GET() {
  const db = await getDb();
  const rows = await db
    .select()
    .from(advisories)
    .orderBy(desc(advisories.publishedAt));
  const items = rows.map((r) => mapRowToAdvisory(r as unknown as Record<string, unknown>));
  const patches = groupAdvisoriesByPatchRef(items);
  return NextResponse.json({ patches, total: patches.length });
}
