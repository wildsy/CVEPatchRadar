import { NextResponse } from "next/server";
import { count } from "drizzle-orm";
import { getDb } from "@/db";
import { advisories } from "@/db/schema";

export async function GET() {
  try {
    const db = await getDb();
    const res = await db.select({ value: count() }).from(advisories);
    return NextResponse.json({
      status: "ok",
      advisoriesCount: Number(res[0]?.value ?? 0),
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    console.error("[CVEPatchRadar] Health check error:", err);
    return NextResponse.json({ status: "error" }, { status: 500 });
  }
}
