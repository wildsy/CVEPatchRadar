import { NextRequest, NextResponse } from "next/server";
import { requireAuthenticated } from "@/lib/auth";
import { getAppSettings } from "@/db";
import { generatePatchTuesdayReport } from "@/lib/patch-tuesday";
import { safeErrorMessage } from "@/lib/security";

export async function POST(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  try {
    const cfg = await getAppSettings();
    const { report, isNewCycle } = await generatePatchTuesdayReport({
      kevPrimary: cfg.kevSourcePrimary,
    });
    return NextResponse.json({ ok: true, isNewCycle, report });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Failed to generate Patch Tuesday report") },
      { status: 500 }
    );
  }
}
