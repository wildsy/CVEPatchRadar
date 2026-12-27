import { NextResponse } from "next/server";
import { getDb, getAppSettings } from "@/db";
import { users } from "@/db/schema";
import { getCurrentUser, isPublicReadOnlyMode } from "@/lib/auth";
import { getEmailProviderName, isEmailConfigured } from "@/lib/email";

export async function GET() {
  const cfg = await getAppSettings();
  const user = await getCurrentUser();
  const db = await getDb();

  // Only return the user roster to authenticated admins
  const isAdmin = user?.role === "admin";
  const allUsers = isAdmin
    ? await db
        .select({
          id: users.id,
          username: users.username,
          displayName: users.displayName,
          role: users.role,
          createdAt: users.createdAt,
        })
        .from(users)
    : [];

  const anyRow = await db.select({ id: users.id }).from(users).limit(1);

  return NextResponse.json({
    authEnabled: cfg.authEnabled,
    publicReadOnly: isPublicReadOnlyMode(),
    user,
    hasUsers: anyRow.length > 0,
    users: allUsers,
    ...(isAdmin
      ? {
          emailOtpConfigured: isEmailConfigured(),
          emailProvider: getEmailProviderName(),
        }
      : {}),
  });
}
