import {
  pgTable,
  text,
  doublePrecision,
  boolean,
  integer,
  primaryKey,
  index,
} from "drizzle-orm/pg-core";

export const advisories = pgTable(
  "advisories",
  {
    id: text("id").primaryKey(),
    externalId: text("external_id").notNull().unique(),
    vendor: text("vendor").notNull(), // msrc | redhat | oracle_elsa | oracle_solaris | edb | custom
    customVendorName: text("custom_vendor_name"),
    title: text("title").notNull(),
    summary: text("summary").notNull().default(""),
    severity: text("severity").notNull().default("Unknown"),
    cvssScore: doublePrecision("cvss_score"),
    epssScore: doublePrecision("epss_score"),
    epssPercentile: doublePrecision("epss_percentile"),
    cvesJson: text("cves_json").notNull().default("[]"),
    affectedProductsJson: text("affected_products_json").notNull().default("[]"),
    affectedPackagesJson: text("affected_packages_json").notNull().default("[]"),
    remediationsJson: text("remediations_json").notNull().default("[]"),
    kbId: text("kb_id"),
    patchVersion: text("patch_version"),
    rebootRequired: boolean("reboot_required").notNull().default(false),
    publishedAt: text("published_at").notNull(),
    cvePublishedAt: text("cve_published_at"),
    patchPublishedAt: text("patch_published_at"),
    updatedAt: text("updated_at").notNull(),
    sourceUrl: text("source_url"),
    sourceType: text("source_type").notNull().default("live"), // live | imported | sample
    isKev: boolean("is_kev").notNull().default(false),
    kevDateAdded: text("kev_date_added"),
    kevDueDate: text("kev_due_date"),
    kevRansomware: text("kev_ransomware"),
    tenablePluginId: text("tenable_plugin_id"),
    tenablePluginName: text("tenable_plugin_name"),
    tenableFamily: text("tenable_family"),
    tenableSeverity: text("tenable_severity"),
    tenableUrl: text("tenable_url"),
    triageStatus: text("triage_status").notNull().default("New"),
    assignee: text("assignee"),
    slaDueDate: text("sla_due_date"),
    plannedDate: text("planned_date"),
    patchedAt: text("patched_at"),
    environmentTagsJson: text("environment_tags_json").notNull().default("[]"),
    enrichmentJson: text("enrichment_json").notNull().default("{}"),
    createdAt: text("created_at").notNull(),
  },
  (table) => [
    index("idx_advisories_vendor").on(table.vendor),
    index("idx_advisories_severity").on(table.severity),
    index("idx_advisories_status").on(table.triageStatus),
    index("idx_advisories_published").on(table.publishedAt),
    index("idx_advisories_kev").on(table.isKev),
  ]
);

export const advisoryNotes = pgTable("advisory_notes", {
  id: text("id").primaryKey(),
  advisoryId: text("advisory_id")
    .notNull()
    .references(() => advisories.id, { onDelete: "cascade" }),
  author: text("author").notNull(),
  content: text("content").notNull(),
  createdAt: text("created_at").notNull(),
});

export const assets = pgTable("assets", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  hostname: text("hostname"),
  environment: text("environment").notNull().default("Prod"),
  vendor: text("vendor").notNull().default("msrc"),
  osVersion: text("os_version").notNull().default(""),
  owner: text("owner"),
  notes: text("notes"),
  createdAt: text("created_at").notNull(),
});

export const advisoryAssets = pgTable(
  "advisory_assets",
  {
    advisoryId: text("advisory_id")
      .notNull()
      .references(() => advisories.id, { onDelete: "cascade" }),
    assetId: text("asset_id")
      .notNull()
      .references(() => assets.id, { onDelete: "cascade" }),
    linkedAt: text("linked_at").notNull(),
  },
  (table) => [primaryKey({ columns: [table.advisoryId, table.assetId] })]
);

export const customVendors = pgTable("custom_vendors", {
  id: text("id").primaryKey(),
  name: text("name").notNull().unique(),
  platform: text("platform").notNull().default(""),
  feedUrl: text("feed_url"),
  feedType: text("feed_type").notNull().default("manual"), // manual | rss | json
  color: text("color").notNull().default("#94a3b8"),
  enabled: boolean("enabled").notNull().default(true),
  createdAt: text("created_at").notNull(),
});

export const syncLogs = pgTable("sync_logs", {
  id: text("id").primaryKey(),
  source: text("source").notNull(),
  status: text("status").notNull(), // success | partial | error | skipped
  itemsFetched: integer("items_fetched").notNull().default(0),
  itemsUpserted: integer("items_upserted").notNull().default(0),
  message: text("message").notNull().default(""),
  startedAt: text("started_at").notNull(),
  finishedAt: text("finished_at").notNull(),
});

export const settings = pgTable("settings", {
  key: text("key").primaryKey(),
  value: text("value").notNull(),
  updatedAt: text("updated_at").notNull(),
});

export const users = pgTable("users", {
  id: text("id").primaryKey(),
  username: text("username").notNull().unique(),
  displayName: text("display_name").notNull(),
  role: text("role").notNull().default("analyst"), // admin | analyst
  passwordHash: text("password_hash").notNull(),
  totpEnabled: boolean("totp_enabled").notNull().default(false),
  totpSecretEnc: text("totp_secret_enc"),
  totpPendingEnc: text("totp_pending_enc"),
  totpLastStep: integer("totp_last_step"),
  adminEmail: text("admin_email"),
  emailOtpHash: text("email_otp_hash"),
  emailOtpExpiresAt: text("email_otp_expires_at"),
  emailOtpAttempts: integer("email_otp_attempts").notNull().default(0),
  createdAt: text("created_at").notNull(),
});

export const sessions = pgTable("sessions", {
  /** SHA-256 hash of the session token so DB leaks cannot hijack sessions */
  tokenHash: text("token_hash").primaryKey(),
  userId: text("user_id")
    .notNull()
    .references(() => users.id, { onDelete: "cascade" }),
  expiresAt: text("expires_at").notNull(),
  createdAt: text("created_at").notNull(),
});

/** Postgres-backed rate limits & progressive lockout (safe across serverless instances) */
export const rateLimits = pgTable("rate_limits", {
  key: text("key").primaryKey(),
  count: integer("count").notNull().default(0),
  windowStart: text("window_start").notNull(),
  lockedUntil: text("locked_until"),
  updatedAt: text("updated_at").notNull(),
});

/** Compact monthly Microsoft Patch Tuesday cycle rollups (prev Patch Tuesday -> latest Patch Tuesday) */
export const patchTuesdayReports = pgTable("patch_tuesday_reports", {
  id: text("id").primaryKey(), // e.g., "pt-2026-12"
  cycleLabel: text("cycle_label").notNull(),
  windowStart: text("window_start").notNull(),
  windowEnd: text("window_end").notNull(),
  summaryJson: text("summary_json").notNull().default("{}"),
  kbsJson: text("kbs_json").notNull().default("[]"),
  sourceDocsJson: text("source_docs_json").notNull().default("[]"),
  generatedAt: text("generated_at").notNull(),
  createdAt: text("created_at").notNull(),
});
