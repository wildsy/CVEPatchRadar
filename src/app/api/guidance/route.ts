import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { generatePatchGuidance } from "@/lib/patch-guidance";
import { getClientIpHash, checkRateLimit, safeErrorMessage } from "@/lib/security";

const GuidanceSchema = z.object({
  vendor: z
    .enum(["msrc", "redhat", "oracle_elsa", "oracle_solaris", "edb", "custom"])
    .default("msrc"),
  externalId: z.string().min(1).max(120).default("KB5051979"),
  kbId: z.string().max(64).optional(),
  patchVersion: z.string().max(128).optional(),
  affectedPackages: z.array(z.string().max(200)).max(50).optional(),
  rebootRequired: z.boolean().optional(),
  customVendorName: z.string().max(120).optional(),
});

export async function POST(request: NextRequest) {
  try {
    const ipHash = getClientIpHash(request);
    const rl = await checkRateLimit({
      key: `guidance:${ipHash}`,
      maxRequests: 60,
      windowMs: 60 * 1000,
    });
    if (!rl.allowed) {
      return NextResponse.json(
        { error: "Rate limit exceeded" },
        { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
      );
    }

    const body = await request.json();
    const parsed = GuidanceSchema.parse(body);
    const guidance = generatePatchGuidance(parsed);
    return NextResponse.json({ guidance });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Failed to generate guidance") },
      { status: 400 }
    );
  }
}
