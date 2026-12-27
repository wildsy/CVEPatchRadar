import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { getDb } from "@/db";
import { users } from "@/db/schema";
import { requireAuthenticated } from "@/lib/auth";
import { decryptTotpSecret, verifyTotpCode } from "@/lib/totp";
import {
  checkRateLimit,
  getClientIpHash,
  resetRateLimit,
  safeErrorMessage,
} from "@/lib/security";

const ConfirmSchema = z.object({
  totpCode: z.string().min(6).max(12),
});

const FIFTEEN_MIN_MS = 15 * 60 * 1000;

export async function POST(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;
  if (!auth.user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const ipHash = getClientIpHash(request);
  const rlKey = `2fa:confirm:${auth.user.id}:${ipHash}`;
  const rl = await checkRateLimit({
    key: rlKey,
    maxRequests: 8,
    windowMs: FIFTEEN_MIN_MS,
    lockoutMs: FIFTEEN_MIN_MS,
  });
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Too many verification attempts. Try again later." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
    );
  }

  try {
    const body = await request.json();
    const { totpCode } = ConfirmSchema.parse(body);

    const db = await getDb();
    const rows = await db
      .select()
      .from(users)
      .where(eq(users.id, auth.user.id))
      .limit(1);
    const user = rows[0];
    if (!user?.totpPendingEnc) {
      return NextResponse.json(
        { error: "Start 2FA setup first before confirming a code." },
        { status: 400 }
      );
    }

    const pendingSecret = decryptTotpSecret(user.totpPendingEnc);
    if (!pendingSecret) {
      return NextResponse.json(
        { error: "Pending 2FA secret could not be decrypted. Restart setup." },
        { status: 400 }
      );
    }

    const check = verifyTotpCode(pendingSecret, totpCode);
    if (!check.valid || check.step === null) {
      return NextResponse.json(
        { error: "Invalid 6-digit authenticator code." },
        { status: 401 }
      );
    }

    await db
      .update(users)
      .set({
        totpEnabled: true,
        totpSecretEnc: user.totpPendingEnc,
        totpPendingEnc: null,
        totpLastStep: check.step,
      })
      .where(eq(users.id, user.id));

    await resetRateLimit(rlKey);
    return NextResponse.json({ ok: true, totpEnabled: true });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Unable to confirm 2FA") },
      { status: 400 }
    );
  }
}
