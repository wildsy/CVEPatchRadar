import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { getDb } from "@/db";
import { users } from "@/db/schema";
import { requireAuthenticated } from "@/lib/auth";
import {
  generateEmailOtp,
  hashEmailOtp,
  isEmailConfigured,
  maskEmail,
  sendEmailOtp,
} from "@/lib/email";
import { checkRateLimit, getClientIpHash } from "@/lib/security";

/**
 * Authenticated admin-only Email OTP trigger (for Change Admin Password or Disable 2FA).
 */
export async function POST(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;
  if (!auth.user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  if (!isEmailConfigured()) {
    return NextResponse.json(
      { error: "Email delivery is not configured (set RESEND_API_KEY or BREVO_API_KEY, plus EMAIL_FROM)." },
      { status: 400 }
    );
  }

  const ipHash = getClientIpHash(request);
  const rl = await checkRateLimit({
    key: `emailotp:admin:${auth.user.id}:${ipHash}`,
    maxRequests: 3,
    windowMs: 15 * 60 * 1000,
    lockoutMs: 15 * 60 * 1000,
  });
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Too many email codes requested. Wait a few minutes and retry." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
    );
  }

  const db = await getDb();
  const rows = await db
    .select()
    .from(users)
    .where(eq(users.id, auth.user.id))
    .limit(1);
  const user = rows[0];
  if (!user?.adminEmail) {
    return NextResponse.json(
      { error: "Set and verify a recovery email address first." },
      { status: 400 }
    );
  }

  const { code, expiresAt } = generateEmailOtp();
  const sent = await sendEmailOtp({
    to: user.adminEmail,
    code,
    purpose: "admin security action",
  });
  if (!sent.sent) {
    return NextResponse.json({ error: sent.reason }, { status: 502 });
  }

  await db
    .update(users)
    .set({
      emailOtpHash: hashEmailOtp(user.id, code),
      emailOtpExpiresAt: expiresAt,
      emailOtpAttempts: 0,
    })
    .where(eq(users.id, user.id));

  return NextResponse.json({
    ok: true,
    maskedEmail: maskEmail(user.adminEmail),
    message: `A 6-digit code was sent to ${maskEmail(user.adminEmail)}.`,
  });
}
