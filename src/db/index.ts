import crypto from "crypto";
import postgres from "postgres";
import { drizzle, type PostgresJsDatabase } from "drizzle-orm/postgres-js";
import { eq } from "drizzle-orm";
import * as schema from "./schema";
import { seedDatabase } from "./seed";
import type { AppSettingsDTO } from "@/lib/types";

const globalForDb = globalThis as unknown as {
  __pgClient?: ReturnType<typeof postgres>;
  __pgDrizzle?: PostgresJsDatabase<typeof schema>;
  __pgInitPromise?: Promise<void>;
};

function getDatabaseUrl(): string {
  const url = process.env.DATABASE_URL?.trim();
  if (!url) {
    throw new Error("DATABASE_URL environment variable is not configured.");
  }
  return url;
}

function createClient() {
  const url = getDatabaseUrl();
  const isRemote =
    !url.includes("localhost") &&
    !url.includes("127.0.0.1") &&
    !url.includes("@postgres:");
  const requiresSsl = url.includes("sslmode=require") || isRemote;

  return postgres(url, {
    prepare: false, // Required for Neon pooled connections (PgBouncer transaction mode)
    max: process.env.VERCEL ? 3 : 5,
    idle_timeout: 20,
    connect_timeout: 15,
    ssl: requiresSsl ? "require" : undefined,
  });
}

async function initSchema(client: ReturnType<typeof postgres>) {
  // Fast-path: skip DDL and locks completely once schema is already initialized (zero PgBouncer contention)
  const ready = await client`
    SELECT 1
    FROM information_schema.columns
    WHERE table_schema = 'public'
      AND table_name = 'users'
      AND column_name = 'email_otp_attempts'
    LIMIT 1
  `;
  const ptReady = await client`
    SELECT 1
    FROM information_schema.tables
    WHERE table_schema = 'public'
      AND table_name = 'patch_tuesday_reports'
    LIMIT 1
  `;
  if (ready.length > 0 && ptReady.length > 0) {
    return;
  }

  // Transaction-scoped advisory lock with short lock_timeout (never blocks or leaks on PgBouncer)
  await client.begin(async (tx) => {
    await tx`SET LOCAL lock_timeout = '3s'`;
    const lockRes = await tx`SELECT pg_try_advisory_xact_lock(88421002) AS ok`;
    if (!lockRes[0]?.ok) return;

    await tx`
    CREATE TABLE IF NOT EXISTS advisories (
      id TEXT PRIMARY KEY,
      external_id TEXT NOT NULL UNIQUE,
      vendor TEXT NOT NULL,
      custom_vendor_name TEXT,
      title TEXT NOT NULL,
      summary TEXT NOT NULL DEFAULT '',
      severity TEXT NOT NULL DEFAULT 'Unknown',
      cvss_score DOUBLE PRECISION,
      epss_score DOUBLE PRECISION,
      epss_percentile DOUBLE PRECISION,
      cves_json TEXT NOT NULL DEFAULT '[]',
      affected_products_json TEXT NOT NULL DEFAULT '[]',
      affected_packages_json TEXT NOT NULL DEFAULT '[]',
      remediations_json TEXT NOT NULL DEFAULT '[]',
      kb_id TEXT,
      patch_version TEXT,
      reboot_required BOOLEAN NOT NULL DEFAULT FALSE,
      published_at TEXT NOT NULL,
      cve_published_at TEXT,
      patch_published_at TEXT,
      updated_at TEXT NOT NULL,
      source_url TEXT,
      source_type TEXT NOT NULL DEFAULT 'live',
      is_kev BOOLEAN NOT NULL DEFAULT FALSE,
      kev_date_added TEXT,
      kev_due_date TEXT,
      kev_ransomware TEXT,
      tenable_plugin_id TEXT,
      tenable_plugin_name TEXT,
      tenable_family TEXT,
      tenable_severity TEXT,
      tenable_url TEXT,
      triage_status TEXT NOT NULL DEFAULT 'New',
      assignee TEXT,
      sla_due_date TEXT,
      planned_date TEXT,
      patched_at TEXT,
      environment_tags_json TEXT NOT NULL DEFAULT '[]',
      enrichment_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    )
  `;

    // Safe idempotent migration for existing Postgres volumes
    await tx`ALTER TABLE advisories ADD COLUMN IF NOT EXISTS enrichment_json TEXT NOT NULL DEFAULT '{}'`;

    await tx`CREATE INDEX IF NOT EXISTS idx_advisories_vendor ON advisories(vendor)`;
    await tx`CREATE INDEX IF NOT EXISTS idx_advisories_severity ON advisories(severity)`;
    await tx`CREATE INDEX IF NOT EXISTS idx_advisories_status ON advisories(triage_status)`;
    await tx`CREATE INDEX IF NOT EXISTS idx_advisories_published ON advisories(published_at DESC)`;
    await tx`CREATE INDEX IF NOT EXISTS idx_advisories_kev ON advisories(is_kev)`;

    await tx`
    CREATE TABLE IF NOT EXISTS advisory_notes (
      id TEXT PRIMARY KEY,
      advisory_id TEXT NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
      author TEXT NOT NULL,
      content TEXT NOT NULL,
      created_at TEXT NOT NULL
    )
  `;

    await tx`
    CREATE TABLE IF NOT EXISTS assets (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      hostname TEXT,
      environment TEXT NOT NULL DEFAULT 'Prod',
      vendor TEXT NOT NULL DEFAULT 'msrc',
      os_version TEXT NOT NULL DEFAULT '',
      owner TEXT,
      notes TEXT,
      created_at TEXT NOT NULL
    )
  `;

    await tx`
    CREATE TABLE IF NOT EXISTS advisory_assets (
      advisory_id TEXT NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
      asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
      linked_at TEXT NOT NULL,
      PRIMARY KEY (advisory_id, asset_id)
    )
  `;

    await tx`
    CREATE TABLE IF NOT EXISTS custom_vendors (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE,
      platform TEXT NOT NULL DEFAULT '',
      feed_url TEXT,
      feed_type TEXT NOT NULL DEFAULT 'manual',
      color TEXT NOT NULL DEFAULT '#94a3b8',
      enabled BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TEXT NOT NULL
    )
  `;

    await tx`
    CREATE TABLE IF NOT EXISTS sync_logs (
      id TEXT PRIMARY KEY,
      source TEXT NOT NULL,
      status TEXT NOT NULL,
      items_fetched INTEGER NOT NULL DEFAULT 0,
      items_upserted INTEGER NOT NULL DEFAULT 0,
      message TEXT NOT NULL DEFAULT '',
      started_at TEXT NOT NULL,
      finished_at TEXT NOT NULL
    )
  `;

    await tx`
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )
  `;

    await tx`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'analyst',
      password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    )
  `;

    await tx`
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    )
  `;

    await tx`
    CREATE TABLE IF NOT EXISTS rate_limits (
      key TEXT PRIMARY KEY,
      count INTEGER NOT NULL DEFAULT 0,
      window_start TEXT NOT NULL,
      locked_until TEXT,
      updated_at TEXT NOT NULL
    )
  `;

    await tx`
    CREATE TABLE IF NOT EXISTS patch_tuesday_reports (
      id TEXT PRIMARY KEY,
      cycle_label TEXT NOT NULL,
      window_start TEXT NOT NULL,
      window_end TEXT NOT NULL,
      summary_json TEXT NOT NULL DEFAULT '{}',
      kbs_json TEXT NOT NULL DEFAULT '[]',
      source_docs_json TEXT NOT NULL DEFAULT '[]',
      generated_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    )
  `;

    // Safe idempotent 2FA (TOTP) & Email OTP fallback columns for existing Postgres volumes
    await tx`ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled BOOLEAN NOT NULL DEFAULT FALSE`;
    await tx`ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret_enc TEXT`;
    await tx`ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_pending_enc TEXT`;
    await tx`ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_step INTEGER`;
    await tx`ALTER TABLE users ADD COLUMN IF NOT EXISTS admin_email TEXT`;
    await tx`ALTER TABLE users ADD COLUMN IF NOT EXISTS email_otp_hash TEXT`;
    await tx`ALTER TABLE users ADD COLUMN IF NOT EXISTS email_otp_expires_at TEXT`;
    await tx`ALTER TABLE users ADD COLUMN IF NOT EXISTS email_otp_attempts INTEGER NOT NULL DEFAULT 0`;
  });
}

function hashPasswordScrypt(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

/**
 * Bootstraps an admin account strictly from environment variables so open
 * first-user registration is never needed on a public deployment.
 * Supports ADMIN_PASSWORD_HASH (preferred, "salt:hex") or ADMIN_PASSWORD.
 */
async function ensureAdminFromEnv(db: PostgresJsDatabase<typeof schema>) {
  const username = process.env.ADMIN_USERNAME?.trim().toLowerCase();
  const passwordHashEnv = process.env.ADMIN_PASSWORD_HASH?.trim();
  const passwordEnv = process.env.ADMIN_PASSWORD?.trim();
  if (!username || (!passwordHashEnv && !passwordEnv)) return;

  const displayName = process.env.ADMIN_DISPLAY_NAME?.trim() || "CVEPatchRadar Admin";
  const passwordHash = passwordHashEnv || hashPasswordScrypt(passwordEnv!);

  const existing = await db
    .select({ id: schema.users.id })
    .from(schema.users)
    .where(eq(schema.users.username, username))
    .limit(1);

  if (existing.length === 0) {
    await db.insert(schema.users).values({
      id: `usr-env-${crypto.createHash("sha256").update(username).digest("hex").slice(0, 12)}`,
      username,
      displayName,
      role: "admin",
      passwordHash,
      createdAt: new Date().toISOString(),
    });
  }
}

export async function getDb(): Promise<PostgresJsDatabase<typeof schema>> {
  if (!globalForDb.__pgClient || !globalForDb.__pgDrizzle) {
    const client = createClient();
    const db = drizzle(client, { schema });
    globalForDb.__pgClient = client;
    globalForDb.__pgDrizzle = db;
  }

  if (!globalForDb.__pgInitPromise) {
    globalForDb.__pgInitPromise = (async () => {
      await initSchema(globalForDb.__pgClient!);
      await seedDatabase(globalForDb.__pgDrizzle!);
      await ensureAdminFromEnv(globalForDb.__pgDrizzle!);
    })().catch((err) => {
      // Allow retry on transient cold-start failure
      globalForDb.__pgInitPromise = undefined;
      throw err;
    });
  }

  await globalForDb.__pgInitPromise;
  return globalForDb.__pgDrizzle;
}

export async function closeDb() {
  if (globalForDb.__pgClient) {
    await globalForDb.__pgClient.end({ timeout: 5 });
    globalForDb.__pgClient = undefined;
    globalForDb.__pgDrizzle = undefined;
    globalForDb.__pgInitPromise = undefined;
  }
}

export async function getAppSettings(): Promise<AppSettingsDTO> {
  const db = await getDb();
  const rows = await db.select().from(schema.settings);
  const map = new Map(rows.map((r) => [r.key, r.value]));
  const windowNum = Number(map.get("syncWindowDays") ?? 90);
  const autoHours = Number(map.get("autoSyncIntervalHours") ?? 0);

  // In hybrid public deployments, mutation auth is enforced by default
  const envPublicMode = process.env.PUBLIC_READ_ONLY;
  const authEnabled =
    envPublicMode === "false"
      ? map.get("authEnabled") === "true"
      : true;

  return {
    defaultTheme: map.get("defaultTheme") === "light" ? "light" : "dark",
    syncWindowDays: ([30, 90, 180, 365].includes(windowNum) ? windowNum : 90) as
      | 30
      | 90
      | 180
      | 365,
    autoSyncIntervalHours: ([0, 6, 12, 24].includes(autoHours) ? autoHours : 0) as
      | 0
      | 6
      | 12
      | 24,
    slaCriticalDays: Math.max(1, Number(map.get("slaCriticalDays") ?? 7) || 7),
    slaImportantDays: Math.max(1, Number(map.get("slaImportantDays") ?? 30) || 30),
    slaModerateDays: Math.max(1, Number(map.get("slaModerateDays") ?? 60) || 60),
    slaLowDays: Math.max(1, Number(map.get("slaLowDays") ?? 90) || 90),
    analystName: map.get("analystName") || "Security Ops Team",
    authEnabled,
    kevSourcePrimary: map.get("kevSourcePrimary") === "cisa" ? "cisa" : "github",
    alertEvents: (() => {
      try {
        const raw = map.get("alertEvents");
        return raw ? (JSON.parse(raw) as string[]) : undefined;
      } catch {
        return undefined;
      }
    })(),
    aiProvider: map.get("aiProvider") || "auto",
  };
}

export async function updateAppSetting(key: string, value: string) {
  const db = await getDb();
  const now = new Date().toISOString();
  await db
    .insert(settingsAlias)
    .values({ key, value, updatedAt: now })
    .onConflictDoUpdate({
      target: settingsAlias.key,
      set: { value, updatedAt: now },
    });
}

const settingsAlias = schema.settings;
