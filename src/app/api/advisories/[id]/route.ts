import { NextRequest, NextResponse } from "next/server";
import { eq, desc } from "drizzle-orm";
import { z } from "zod";
import { getDb } from "@/db";
import { advisories, advisoryNotes, advisoryAssets, assets } from "@/db/schema";
import { mapRowToAdvisory } from "@/lib/utils";
import { generateGuidanceFromAdvisory } from "@/lib/patch-guidance";
import {
  getCurrentUser,
  isPublicReadOnlyMode,
  requireAuthenticated,
} from "@/lib/auth";
import { sanitizeUrl, safeErrorMessage } from "@/lib/security";

const PatchAdvisorySchema = z.object({
  triageStatus: z
    .enum([
      "New",
      "Reviewing",
      "Approved",
      "Scheduled",
      "Patched",
      "Deferred",
      "Risk Accepted",
    ])
    .optional(),
  assignee: z.string().max(120).nullable().optional(),
  slaDueDate: z.string().max(64).nullable().optional(),
  plannedDate: z.string().max(64).nullable().optional(),
  environmentTags: z.array(z.string().max(32)).max(20).optional(),
  tenablePluginId: z.string().max(32).nullable().optional(),
  tenablePluginName: z.string().max(256).nullable().optional(),
  tenableFamily: z.string().max(128).nullable().optional(),
  tenableSeverity: z.string().max(32).nullable().optional(),
  kbId: z.string().max(64).nullable().optional(),
  patchVersion: z.string().max(128).nullable().optional(),
  rebootRequired: z.boolean().optional(),
});

export async function GET(
  _req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const user = await getCurrentUser();
  if (!isPublicReadOnlyMode() && !user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { id } = await context.params;
  if (!id || id.length > 120) {
    return NextResponse.json({ error: "Invalid advisory id" }, { status: 400 });
  }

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

  // Strip internal operational data (notes, assets, assignee) for anonymous public visitors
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
          vendor: assets.vendor,
          osVersion: assets.osVersion,
        })
        .from(advisoryAssets)
        .innerJoin(assets, eq(advisoryAssets.assetId, assets.id))
        .where(eq(advisoryAssets.advisoryId, id))
    : [];

  const guidance = generateGuidanceFromAdvisory(advisory);

  return NextResponse.json({
    advisory,
    guidance,
    notes,
    linkedAssets,
  });
}

export async function PATCH(
  request: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  const db = await getDb();
  const rows = await db
    .select()
    .from(advisories)
    .where(eq(advisories.id, id))
    .limit(1);
  const existing = rows[0];
  if (!existing) {
    return NextResponse.json({ error: "Advisory not found" }, { status: 404 });
  }

  try {
    const body = await request.json();
    const parsed = PatchAdvisorySchema.parse(body);
    const now = new Date().toISOString();

    const updateData: Record<string, unknown> = { updatedAt: now };
    if (parsed.triageStatus !== undefined) {
      updateData.triageStatus = parsed.triageStatus;
      if (parsed.triageStatus === "Patched" && !existing.patchedAt) {
        updateData.patchedAt = now;
      } else if (parsed.triageStatus !== "Patched") {
        updateData.patchedAt = null;
      }
    }
    if (parsed.assignee !== undefined) updateData.assignee = parsed.assignee;
    if (parsed.slaDueDate !== undefined) updateData.slaDueDate = parsed.slaDueDate;
    if (parsed.plannedDate !== undefined) updateData.plannedDate = parsed.plannedDate;
    if (parsed.environmentTags !== undefined) {
      updateData.environmentTagsJson = JSON.stringify(parsed.environmentTags);
    }
    if (parsed.tenablePluginId !== undefined) {
      const cleanPlugin = parsed.tenablePluginId?.trim() || null;
      updateData.tenablePluginId = cleanPlugin;
      if (cleanPlugin && /^\d+$/.test(cleanPlugin)) {
        updateData.tenableUrl = `https://www.tenable.com/plugins/nessus/${cleanPlugin}`;
      }
    }
    if (parsed.tenablePluginName !== undefined)
      updateData.tenablePluginName = parsed.tenablePluginName;
    if (parsed.tenableFamily !== undefined)
      updateData.tenableFamily = parsed.tenableFamily;
    if (parsed.tenableSeverity !== undefined)
      updateData.tenableSeverity = parsed.tenableSeverity;
    if (parsed.kbId !== undefined) updateData.kbId = parsed.kbId;
    if (parsed.patchVersion !== undefined)
      updateData.patchVersion = parsed.patchVersion;
    if (parsed.rebootRequired !== undefined)
      updateData.rebootRequired = parsed.rebootRequired;

    await db.update(advisories).set(updateData).where(eq(advisories.id, id));

    const updatedRows = await db
      .select()
      .from(advisories)
      .where(eq(advisories.id, id))
      .limit(1);
    return NextResponse.json({
      advisory: mapRowToAdvisory(updatedRows[0] as unknown as Record<string, unknown>),
    });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Update failed") },
      { status: 400 }
    );
  }
}

export async function DELETE(
  request: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  const { id } = await context.params;
  const db = await getDb();
  await db.delete(advisories).where(eq(advisories.id, id));
  return NextResponse.json({ ok: true });
}
