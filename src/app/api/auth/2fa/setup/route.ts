import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import QRCode from "qrcode";
import { z } from "zod";
import { getDb } from "@/db";
import { users } from "@/db/schema";
import { requireAuthenticated, verifyPassword } from "@/lib/auth";
import {
  buildOtpAuthUri,
  encryptTotpSecret,
  generateTotpSecret,
} from "@/lib/totp";
import {
  checkRateLimit,
  getClientIpHash,
  safeErrorMessage,
} from "@/lib/security";

const SetupSchema = z.object({
  currentPassword: z.string().min(1).max(128),
});

const FIFTEEN_MIN_MS = 15 * 60 * 1000;

export async function POST(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;
  if (!auth.user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const ipHash = getClientIpHash(request);
  const rl = await checkRateLimit({
    key: `2fa:setup:${auth.user.id}:${ipHash}`,
    maxRequests: 5,
    windowMs: FIFTEEN_MIN_MS,
    lockoutMs: FIFTEEN_MIN_MS,
  });
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Too many 2FA setup attempts. Try again later." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
    );
  }

  try {
    const body = await request.json();
    const { currentPassword } = SetupSchema.parse(body);

    const db = await getDb();
    const rows = await db
      .select()
      .from(users)
      .where(eq(users.id, auth.user.id))
      .limit(1);
    const user = rows[0];
    if (!user || !verifyPassword(currentPassword, user.passwordHash)) {
      return NextResponse.json(
        { error: "Current password is incorrect." },
        { status: 401 }
      );
    }

    if (user.totpEnabled) {
      return NextResponse.json(
        { error: "2FA is already enabled on this account." },
        { status: 400 }
      );
    }

    const secret = generateTotpSecret();
    const otpauthUri = buildOtpAuthUri(secret, user.username);
    const qrDataUrl = await QRCode.toDataURL(otpauthUri, {
      errorCorrectionLevel: "M",
      margin: 4,
      width: 220,
      color: {
        dark: "#000000",
        light: "#FFFFFF",
      },
    });
    await db
      .update(users)
      .set({ totpPendingEnc: encryptTotpSecret(secret) })
      .where(eq(users.id, user.id));

    return NextResponse.json({
      ok: true,
      secret,
      otpauthUri,
      qrDataUrl,
    });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Unable to initialize 2FA") },
      { status: 400 }
    );
  }
}
