import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { z } from "zod";
import { getDb } from "@/db";
import { users } from "@/db/schema";
import { hashPassword, requireAuthenticated } from "@/lib/auth";
import { slugId } from "@/lib/utils";
import { safeErrorMessage } from "@/lib/security";

const RegisterSchema = z.object({
  username: z
    .string()
    .min(3)
    .max(50)
    .regex(/^[a-zA-Z0-9._-]+$/, "Username may only contain letters, numbers, ., _, -"),
  displayName: z.string().min(2).max(80),
  password: z.string().min(10).max(128),
  role: z.enum(["admin", "analyst"]).default("analyst"),
});

/**
 * Open public registration is permanently disabled to prevent first-user admin takeover.
 * Initial admin is bootstrapped strictly from ADMIN_USERNAME + ADMIN_PASSWORD_HASH (or ADMIN_PASSWORD).
 */
export async function POST(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  // Even when PUBLIC_READ_ONLY=false locally, require an existing admin session if in production
  if (process.env.NODE_ENV === "production" && !auth.user) {
    return NextResponse.json(
      { error: "Public registration is disabled. Configure ADMIN_USERNAME and ADMIN_PASSWORD_HASH env vars." },
      { status: 403 }
    );
  }

  try {
    const body = await request.json();
    const parsed = RegisterSchema.parse(body);
    const db = await getDb();
    const normalized = parsed.username.trim().toLowerCase();
    const existing = await db
      .select({ id: users.id })
      .from(users)
      .where(eq(users.username, normalized))
      .limit(1);
    if (existing.length > 0) {
      return NextResponse.json({ error: "Username already exists" }, { status: 409 });
    }

    const user = {
      id: slugId("usr"),
      username: normalized,
      displayName: parsed.displayName.trim(),
      role: parsed.role,
      passwordHash: hashPassword(parsed.password),
      createdAt: new Date().toISOString(),
    };
    await db.insert(users).values(user);
    return NextResponse.json(
      {
        ok: true,
        user: {
          id: user.id,
          username: user.username,
          displayName: user.displayName,
          role: user.role,
        },
      },
      { status: 201 }
    );
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Failed to create account") },
      { status: 400 }
    );
  }
}
