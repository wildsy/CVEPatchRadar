import { NextRequest, NextResponse } from "next/server";
import { desc, eq, and } from "drizzle-orm";
import { z } from "zod";
import { getDb } from "@/db";
import { assets, advisoryAssets } from "@/db/schema";
import { slugId } from "@/lib/utils";
import { requireAuthenticated } from "@/lib/auth";
import { safeErrorMessage } from "@/lib/security";

const CreateAssetSchema = z.object({
  name: z.string().min(1).max(120),
  hostname: z.string().max(180).optional().nullable(),
  environment: z.enum(["Prod", "UAT", "DR", "Dev", "Lab"]).default("Prod"),
  vendor: z.string().min(1).max(64).default("msrc"),
  osVersion: z.string().max(160).optional().default(""),
  owner: z.string().max(120).optional().nullable(),
  notes: z.string().max(1000).optional().nullable(),
});

const LinkActionSchema = z.object({
  action: z.enum(["link", "unlink"]),
  assetId: z.string().min(1).max(120),
  advisoryId: z.string().min(1).max(120),
});

export async function GET(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  const db = await getDb();
  const rows = await db.select().from(assets).orderBy(desc(assets.createdAt));
  const links = await db.select().from(advisoryAssets);
  const items = rows.map((a) => ({
    ...a,
    linkedAdvisoryCount: links.filter((l) => l.assetId === a.id).length,
  }));
  return NextResponse.json({ items });
}

export async function POST(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  try {
    const body = await request.json();
    if (body && (body.action === "link" || body.action === "unlink")) {
      const link = LinkActionSchema.parse(body);
      const db = await getDb();
      if (link.action === "link") {
        await db
          .insert(advisoryAssets)
          .values({
            assetId: link.assetId,
            advisoryId: link.advisoryId,
            linkedAt: new Date().toISOString(),
          })
          .onConflictDoNothing();
      } else {
        await db
          .delete(advisoryAssets)
          .where(
            and(
              eq(advisoryAssets.assetId, link.assetId),
              eq(advisoryAssets.advisoryId, link.advisoryId)
            )
          );
      }
      return NextResponse.json({ ok: true });
    }

    const parsed = CreateAssetSchema.parse(body);
    const db = await getDb();
    const asset = {
      id: slugId("asset"),
      name: parsed.name.trim(),
      hostname: parsed.hostname ?? null,
      environment: parsed.environment,
      vendor: parsed.vendor,
      osVersion: parsed.osVersion,
      owner: parsed.owner ?? null,
      notes: parsed.notes ?? null,
      createdAt: new Date().toISOString(),
    };
    await db.insert(assets).values(asset);
    return NextResponse.json({ asset }, { status: 201 });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Failed to save asset") },
      { status: 400 }
    );
  }
}
