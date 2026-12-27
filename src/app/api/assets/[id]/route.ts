import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { getDb } from "@/db";
import { assets } from "@/db/schema";
import { requireAuthenticated } from "@/lib/auth";

export async function DELETE(
  request: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  const db = await getDb();
  await db.delete(assets).where(eq(assets.id, id));
  return NextResponse.json({ ok: true });
}
