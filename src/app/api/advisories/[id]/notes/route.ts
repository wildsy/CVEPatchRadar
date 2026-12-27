import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { getDb, getAppSettings } from "@/db";
import { advisories, advisoryNotes } from "@/db/schema";
import { slugId } from "@/lib/utils";
import { requireAuthenticated } from "@/lib/auth";
import { safeErrorMessage } from "@/lib/security";

const NoteSchema = z.object({
  content: z.string().min(1).max(4000),
  author: z.string().max(100).optional(),
});

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  const db = await getDb();
  const existing = await db
    .select({ id: advisories.id })
    .from(advisories)
    .where(eq(advisories.id, id))
    .limit(1);
  if (existing.length === 0) {
    return NextResponse.json({ error: "Advisory not found" }, { status: 404 });
  }

  try {
    const body = await request.json();
    const parsed = NoteSchema.parse(body);
    const cfg = await getAppSettings();
    const note = {
      id: slugId("note"),
      advisoryId: id,
      author: parsed.author?.trim() || auth.user?.displayName || cfg.analystName,
      content: parsed.content.trim(),
      createdAt: new Date().toISOString(),
    };
    await db.insert(advisoryNotes).values(note);
    return NextResponse.json({ note }, { status: 201 });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Failed to save note") },
      { status: 400 }
    );
  }
}
