import { NextRequest, NextResponse } from "next/server";
import { eq, desc } from "drizzle-orm";
import { z } from "zod";
import { getDb } from "@/db";
import { customVendors } from "@/db/schema";
import { slugId } from "@/lib/utils";
import { isPublicReadOnlyMode, requireAuthenticated } from "@/lib/auth";
import { sanitizeUrl, safeErrorMessage } from "@/lib/security";

const VendorSchema = z.object({
  name: z.string().min(2).max(100),
  platform: z.string().max(160).optional().default(""),
  feedUrl: z.string().max(400).optional().nullable(),
  feedType: z.enum(["manual", "rss", "json"]).default("manual"),
  color: z
    .string()
    .regex(/^#[0-9a-fA-F]{6}$/)
    .default("#94a3b8"),
});

export async function GET(request: NextRequest) {
  if (!isPublicReadOnlyMode()) {
    const auth = await requireAuthenticated(request);
    if (!auth.ok) return auth.response;
  }
  const db = await getDb();
  const items = await db
    .select()
    .from(customVendors)
    .orderBy(desc(customVendors.createdAt));
  return NextResponse.json({ items });
}

export async function POST(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  try {
    const body = await request.json();
    const parsed = VendorSchema.parse(body);
    const cleanUrl = sanitizeUrl(parsed.feedUrl);
    if (parsed.feedUrl && !cleanUrl) {
      return NextResponse.json(
        { error: "Feed URL must be a valid http:// or https:// URL" },
        { status: 400 }
      );
    }

    const db = await getDb();
    const item = {
      id: slugId("cv"),
      name: parsed.name.trim(),
      platform: parsed.platform,
      feedUrl: cleanUrl,
      feedType: parsed.feedType,
      color: parsed.color,
      enabled: true,
      createdAt: new Date().toISOString(),
    };
    await db.insert(customVendors).values(item);
    return NextResponse.json({ item }, { status: 201 });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Failed to create vendor") },
      { status: 400 }
    );
  }
}

export async function DELETE(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  const { searchParams } = new URL(request.url);
  const id = searchParams.get("id");
  if (!id || id.length > 80) {
    return NextResponse.json({ error: "Missing or invalid id" }, { status: 400 });
  }
  const db = await getDb();
  await db.delete(customVendors).where(eq(customVendors.id, id));
  return NextResponse.json({ ok: true });
}
