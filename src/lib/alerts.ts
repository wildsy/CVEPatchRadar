import crypto from "crypto";
import { eq, inArray } from "drizzle-orm";
import { getDb } from "@/db";
import { settings } from "@/db/schema";
import { assertSafeOutboundUrl } from "./security";

export const WEBHOOK_URL_SETTING_KEY = "alert_webhook_url_enc";
export const WEBHOOK_TYPE_SETTING_KEY = "alert_webhook_type";
export const WEBHOOKS_SETTING_KEY = "alert_webhooks_enc";
export const MAX_WEBHOOKS = 10;

export const ALERT_EVENT_OPTIONS = [
  { key: "patch_tuesday", label: "Patch Tuesday Releases", description: "New monthly MSRC Patch Tuesday cycle rollup" },
  { key: "windows_oob", label: "Windows Out-of-Band (OOB)", description: "Emergency off-cycle Microsoft KBs" },
  { key: "critical_cve", label: "Critical CVEs (CVSS ≥ 9.0)", description: "Newly ingested Critical vulnerabilities" },
  { key: "cisa_kev", label: "CISA KEV Exploited", description: "Actively exploited vulnerabilities added to KEV" },
  { key: "solaris_sru", label: "New Solaris SRU Releases", description: "Oracle Solaris 11.4 SRU updates" },
  { key: "rhel_elsa_kernel", label: "RHEL / ELSA Kernel", description: "Linux kernel errata requiring reboot planning" },
  { key: "high_epss", label: "High EPSS Spike (≥ 50%)", description: "Elevated 30-day exploitation probability" },
  { key: "mssql", label: "Microsoft SQL Server", description: "SQL Server 2016–2025 security updates" },
  { key: "dotnet", label: ".NET Framework", description: ".NET / ASP.NET security advisories" },
  { key: "oracle_db_weblogic", label: "Oracle DB / WebLogic", description: "Database CSPU & WebLogic alerts" },
  { key: "postgresql", label: "PostgreSQL / EDB", description: "Upstream PostgreSQL 15–18 advisories" },
  { key: "debian_dsa", label: "Debian Security (DSA)", description: "New Debian Security Advisories" },
] as const;

export type AlertEventKey = (typeof ALERT_EVENT_OPTIONS)[number]["key"];

export const DEFAULT_ALERT_EVENTS: AlertEventKey[] = [
  "patch_tuesday",
  "windows_oob",
  "critical_cve",
  "cisa_kev",
  "solaris_sru",
];

export type WebhookType = "discord" | "slack" | "teams" | "telegram" | "generic";
export type WebhookTypePreference = "auto" | WebhookType;

function getWebhookEncryptionKey(): Buffer {
  const dedicated = process.env.TOTP_ENCRYPTION_KEY?.trim();
  const seed = dedicated || `${process.env.DATABASE_URL || "local"}:cvepatchradar-webhook-v1`;
  return crypto.createHash("sha256").update(seed).digest();
}

/** Encrypts a webhook URL at rest using AES-256-GCM (`iv:tag:ciphertext` hex). */
export function encryptWebhookUrl(rawUrl: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", getWebhookEncryptionKey(), iv);
  const enc = Buffer.concat([cipher.update(rawUrl.trim(), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString("hex")}:${tag.toString("hex")}:${enc.toString("hex")}`;
}

export function decryptWebhookUrl(payload: string | null | undefined): string | null {
  if (!payload) return null;
  const parts = payload.split(":");
  if (parts.length !== 3) return null;
  const [ivHex, tagHex, encHex] = parts;
  if (!ivHex || !tagHex || !encHex) return null;
  try {
    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      getWebhookEncryptionKey(),
      Buffer.from(ivHex, "hex")
    );
    decipher.setAuthTag(Buffer.from(tagHex, "hex"));
    const dec = Buffer.concat([
      decipher.update(Buffer.from(encHex, "hex")),
      decipher.final(),
    ]);
    return dec.toString("utf8");
  } catch {
    return null;
  }
}

/** Extracts Telegram chat_id and optional Forum/Topic message_thread_id from query params. */
export function parseTelegramTarget(rawUrl: string): {
  chatId: string;
  messageThreadId: number | null;
} {
  try {
    const u = new URL(rawUrl.trim());
    const chatId = u.searchParams.get("chat_id")?.trim() || "";
    const rawThread = u.searchParams.get("message_thread_id")?.trim() || "";
    const messageThreadId = /^\d+$/.test(rawThread) && Number(rawThread) > 0
      ? Number(rawThread)
      : null;
    return { chatId, messageThreadId };
  } catch {
    return { chatId: "", messageThreadId: null };
  }
}

/** Masks the secret portion of a webhook URL while preserving host/prefix for identification. */
export function maskWebhookUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl.trim());
    const lower = rawUrl.toLowerCase();
    if (lower.includes("api.telegram.org/bot")) {
      const { chatId, messageThreadId } = parseTelegramTarget(rawUrl);
      const chatTail = chatId.length >= 6 ? chatId.slice(-4) : "";
      const params: string[] = [];
      if (chatId) params.push(`chat_id=••••${chatTail}`);
      if (messageThreadId !== null) params.push(`thread=${messageThreadId}`);
      const chatSuffix = params.length > 0 ? `?${params.join("&")}` : "";
      return `${u.origin}/bot••••••/sendMessage${chatSuffix}`;
    }
    const segs = u.pathname.split("/").filter(Boolean);
    const tail = segs.length > 0 ? segs[segs.length - 1] : "";
    const last4 = tail.length >= 8 ? tail.slice(-4) : "";
    let prefix = "";
    if (lower.includes("discord.com/api/webhooks") || lower.includes("discordapp.com/api/webhooks")) {
      prefix = "/api/webhooks";
    } else if (lower.includes("hooks.slack.com")) {
      prefix = "/services";
    } else if (lower.includes("webhook.office.com")) {
      prefix = "/webhook";
    } else if (segs.length > 1) {
      prefix = `/${segs[0]}`;
    }
    const queryMask = u.search ? "?••••" : "";
    return `${u.origin}${prefix}/••••••${last4}${queryMask}`;
  } catch {
    return "https://••••••";
  }
}

export function isWebhookConfigured(): boolean {
  return Boolean(process.env.ALERT_WEBHOOK_URL?.trim());
}

export function detectWebhookType(url: string, override?: string | null): WebhookType {
  const configured = (override ?? process.env.ALERT_WEBHOOK_TYPE)?.trim().toLowerCase();
  if (
    configured === "discord" ||
    configured === "slack" ||
    configured === "teams" ||
    configured === "telegram" ||
    configured === "generic"
  ) {
    return configured;
  }
  const lower = url.toLowerCase();
  if (lower.includes("api.telegram.org/bot")) return "telegram";
  if (lower.includes("discord.com/api/webhooks") || lower.includes("discordapp.com/api/webhooks")) {
    return "discord";
  }
  if (lower.includes("hooks.slack.com")) return "slack";
  if (lower.includes("webhook.office.com") || lower.includes("powerplatform.com")) return "teams";
  return "generic";
}

export interface StoredWebhookRecord {
  id: string;
  label: string;
  urlEnc: string;
  configuredType: WebhookTypePreference;
  enabled: boolean;
  createdAt: string;
}

export interface ResolvedWebhookEntry {
  id: string;
  label: string;
  url: string;
  type: WebhookType;
  configuredType: WebhookTypePreference;
  maskedUrl: string;
  enabled: boolean;
  source: "settings" | "env";
  createdAt: string;
}

export interface PublicWebhookDTO {
  id: string;
  label: string;
  type: WebhookType;
  configuredType: WebhookTypePreference;
  maskedUrl: string;
  enabled: boolean;
  source: "settings" | "env";
  createdAt: string;
}

function normalizeWebhookTypePref(raw?: string | null): WebhookTypePreference {
  const s = raw?.trim().toLowerCase();
  if (
    s === "discord" ||
    s === "slack" ||
    s === "teams" ||
    s === "telegram" ||
    s === "generic"
  ) {
    return s;
  }
  return "auto";
}

function defaultLabelForType(type: WebhookType, index: number): string {
  const map: Record<WebhookType, string> = {
    telegram: "Telegram Bot",
    discord: "Discord Webhook",
    slack: "Slack Webhook",
    teams: "Microsoft Teams",
    generic: "Webhook",
  };
  return index === 0 ? map[type] : `${map[type]} ${index + 1}`;
}

export async function loadStoredWebhookRecords(): Promise<StoredWebhookRecord[]> {
  const db = await getDb();
  const rows = await db
    .select()
    .from(settings)
    .where(
      inArray(settings.key, [
        WEBHOOKS_SETTING_KEY,
        WEBHOOK_URL_SETTING_KEY,
        WEBHOOK_TYPE_SETTING_KEY,
      ])
    );
  const map = new Map(rows.map((r) => [r.key, r.value]));
  const rawList = map.get(WEBHOOKS_SETTING_KEY);
  if (rawList) {
    try {
      const parsed = JSON.parse(rawList) as StoredWebhookRecord[];
      if (Array.isArray(parsed)) {
        return parsed.filter((r) => r && typeof r.id === "string" && typeof r.urlEnc === "string");
      }
    } catch {
      // Fall through to legacy single-webhook key
    }
  }

  // Seamless backward compatibility with previously saved single webhook
  const legacyEnc = map.get(WEBHOOK_URL_SETTING_KEY);
  if (legacyEnc) {
    return [
      {
        id: "wh-legacy",
        label: "Primary Webhook",
        urlEnc: legacyEnc,
        configuredType: normalizeWebhookTypePref(map.get(WEBHOOK_TYPE_SETTING_KEY)),
        enabled: true,
        createdAt: new Date().toISOString(),
      },
    ];
  }
  return [];
}

export async function saveStoredWebhookRecords(records: StoredWebhookRecord[]): Promise<void> {
  const db = await getDb();
  const now = new Date().toISOString();
  await db
    .insert(settings)
    .values({
      key: WEBHOOKS_SETTING_KEY,
      value: JSON.stringify(records.slice(0, MAX_WEBHOOKS)),
      updatedAt: now,
    })
    .onConflictDoUpdate({
      target: settings.key,
      set: {
        value: JSON.stringify(records.slice(0, MAX_WEBHOOKS)),
        updatedAt: now,
      },
    });
  // Clean up legacy single-webhook keys once migrated into the list
  await db.delete(settings).where(eq(settings.key, WEBHOOK_URL_SETTING_KEY));
  await db.delete(settings).where(eq(settings.key, WEBHOOK_TYPE_SETTING_KEY));
}

export async function resolveAllWebhooks(): Promise<ResolvedWebhookEntry[]> {
  const entries: ResolvedWebhookEntry[] = [];
  try {
    const records = await loadStoredWebhookRecords();
    records.forEach((rec, idx) => {
      const url = decryptWebhookUrl(rec.urlEnc);
      if (!url) return;
      const type = detectWebhookType(url, rec.configuredType === "auto" ? null : rec.configuredType);
      entries.push({
        id: rec.id,
        label: rec.label?.trim() || defaultLabelForType(type, idx),
        url,
        type,
        configuredType: rec.configuredType,
        maskedUrl: maskWebhookUrl(url),
        enabled: rec.enabled !== false,
        source: "settings",
        createdAt: rec.createdAt || new Date().toISOString(),
      });
    });
  } catch {
    // Non-fatal: still include env var webhook if present
  }

  const envUrl = process.env.ALERT_WEBHOOK_URL?.trim();
  if (envUrl) {
    const envPref = normalizeWebhookTypePref(process.env.ALERT_WEBHOOK_TYPE);
    const type = detectWebhookType(envUrl, envPref === "auto" ? null : envPref);
    entries.push({
      id: "env-webhook",
      label: "Environment Variable",
      url: envUrl,
      type,
      configuredType: envPref,
      maskedUrl: maskWebhookUrl(envUrl),
      enabled: true,
      source: "env",
      createdAt: "",
    });
  }

  return entries;
}

export function toPublicWebhookDTO(entry: ResolvedWebhookEntry): PublicWebhookDTO {
  return {
    id: entry.id,
    label: entry.label,
    type: entry.type,
    configuredType: entry.configuredType,
    maskedUrl: entry.maskedUrl,
    enabled: entry.enabled,
    source: entry.source,
    createdAt: entry.createdAt,
  };
}

export async function clearSavedWebhookSettings(): Promise<void> {
  const db = await getDb();
  await db.delete(settings).where(eq(settings.key, WEBHOOKS_SETTING_KEY));
  await db.delete(settings).where(eq(settings.key, WEBHOOK_URL_SETTING_KEY));
  await db.delete(settings).where(eq(settings.key, WEBHOOK_TYPE_SETTING_KEY));
}

export interface ResolvedWebhookConfig {
  configured: boolean;
  url: string | null;
  type: WebhookType | null;
  configuredType: WebhookTypePreference;
  maskedUrl: string | null;
  source: "settings" | "env" | null;
}

/** Resolves the first enabled webhook (kept for backward compatibility). */
export async function resolveWebhookConfig(): Promise<ResolvedWebhookConfig> {
  const all = await resolveAllWebhooks();
  const first = all.find((w) => w.enabled) ?? all[0];
  if (!first) {
    return {
      configured: false,
      url: null,
      type: null,
      configuredType: "auto",
      maskedUrl: null,
      source: null,
    };
  }
  return {
    configured: first.enabled,
    url: first.url,
    type: first.type,
    configuredType: first.configuredType,
    maskedUrl: first.maskedUrl,
    source: first.source,
  };
}

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function buildPayload(
  type: WebhookType,
  title: string,
  lines: string[],
  meta?: Record<string, unknown>,
  rawUrl?: string
) {
  const bodyText = [title, ...lines].join("\n").slice(0, 1900);
  switch (type) {
    case "telegram": {
      const { chatId, messageThreadId } = rawUrl
        ? parseTelegramTarget(rawUrl)
        : { chatId: "", messageThreadId: null };
      const htmlLines = lines.map((line) =>
        escapeHtml(line).replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>")
      );
      const htmlBody = [`<b>${escapeHtml(title)}</b>`, "", ...htmlLines]
        .join("\n")
        .slice(0, 3900);
      return {
        chat_id: chatId,
        ...(messageThreadId !== null ? { message_thread_id: messageThreadId } : {}),
        text: htmlBody,
        parse_mode: "HTML",
        disable_web_page_preview: true,
      };
    }
    case "discord":
      return {
        username: "CVEPatchRadar",
        embeds: [
          {
            title: title.slice(0, 240),
            description: lines.join("\n").slice(0, 3500),
            color: 0x1d4ed8,
            footer: { text: "CVEPatchRadar · Lightweight Digest Alert" },
            timestamp: new Date().toISOString(),
          },
        ],
      };
    case "slack":
      return {
        text: bodyText,
      };
    case "teams":
      return {
        "@type": "MessageCard",
        "@context": "https://schema.org/extensions",
        themeColor: "1D4ED8",
        summary: title,
        title,
        text: lines.join("\n\n").slice(0, 3500),
      };
    default:
      return {
        source: "CVEPatchRadar",
        title,
        items: lines,
        timestamp: new Date().toISOString(),
        ...(meta ? { meta } : {}),
      };
  }
}

export interface AlertDigestResult {
  sent: boolean;
  skipped: boolean;
  reason: string;
}

/**
 * Sends at most ONE lightweight bundled digest webhook per sync run.
 * Strict 4s timeout, SSRF DNS check, no redirects, <1ms skip when unset.
 */
export async function sendAlertWebhook(params: {
  title: string;
  lines: string[];
  meta?: Record<string, unknown>;
  resolved?: ResolvedWebhookConfig;
}): Promise<AlertDigestResult> {
  const cfg = params.resolved ?? (await resolveWebhookConfig());
  const rawUrl = cfg.url?.trim();
  if (!rawUrl) {
    return { sent: false, skipped: true, reason: "Webhook URL is not configured." };
  }
  if (params.lines.length === 0) {
    return { sent: false, skipped: true, reason: "No matching alert events." };
  }

  const check = await assertSafeOutboundUrl(rawUrl, { allowLocalHttp: false });
  if (!check.ok) {
    console.warn(`[CVEPatchRadar] Alert webhook blocked: ${check.reason}`);
    return { sent: false, skipped: true, reason: check.reason };
  }

  const type = cfg.type ?? detectWebhookType(check.url);
  if (type === "telegram") {
    let chatId = "";
    try {
      chatId = new URL(check.url).searchParams.get("chat_id")?.trim() || "";
    } catch {
      chatId = "";
    }
    if (!chatId) {
      return {
        sent: false,
        skipped: true,
        reason: "Telegram webhook URL must include ?chat_id=<YOUR_CHAT_ID>.",
      };
    }
  }
  const payload = buildPayload(type, params.title, params.lines, params.meta, check.url);
  let targetUrl = check.url;
  if (type === "telegram") {
    const u = new URL(check.url);
    u.search = "";
    targetUrl = u.toString();
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 4000);
  try {
    const res = await fetch(targetUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "CVEPatchRadar",
      },
      body: JSON.stringify(payload),
      redirect: "error",
      signal: ctrl.signal,
    });
    if (!res.ok) {
      return { sent: false, skipped: false, reason: `Webhook returned HTTP ${res.status}` };
    }
    return { sent: true, skipped: false, reason: `Delivered via ${type}` };
  } catch (err) {
    return {
      sent: false,
      skipped: false,
      reason: err instanceof Error && err.name === "AbortError" ? "Webhook timed out (4s)" : "Webhook delivery failed",
    };
  } finally {
    clearTimeout(timer);
  }
}

export interface AlertFanOutResult {
  sent: boolean;
  skipped: boolean;
  sentCount: number;
  failedCount: number;
  skippedCount: number;
  totalEnabled: number;
  reason: string;
  results: Array<{
    id: string;
    label: string;
    type: WebhookType;
    sent: boolean;
    skipped: boolean;
    reason: string;
  }>;
}

/**
 * Sends one lightweight bundled digest to ALL enabled webhooks in parallel.
 * Per-webhook SSRF DNS check, no redirects, 4s timeout.
 */
export async function sendAlertWebhooks(params: {
  title: string;
  lines: string[];
  meta?: Record<string, unknown>;
  targets?: ResolvedWebhookEntry[];
}): Promise<AlertFanOutResult> {
  const all = params.targets ?? (await resolveAllWebhooks()).filter((w) => w.enabled);
  if (all.length === 0) {
    return {
      sent: false,
      skipped: true,
      sentCount: 0,
      failedCount: 0,
      skippedCount: 0,
      totalEnabled: 0,
      reason: "No enabled webhooks configured.",
      results: [],
    };
  }
  if (params.lines.length === 0) {
    return {
      sent: false,
      skipped: true,
      sentCount: 0,
      failedCount: 0,
      skippedCount: all.length,
      totalEnabled: all.length,
      reason: "No matching alert events.",
      results: [],
    };
  }

  const settled = await Promise.all(
    all.map(async (wh) => {
      const r = await sendAlertWebhook({
        title: params.title,
        lines: params.lines,
        meta: params.meta,
        resolved: {
          configured: true,
          url: wh.url,
          type: wh.type,
          configuredType: wh.configuredType,
          maskedUrl: wh.maskedUrl,
          source: wh.source,
        },
      });
      return {
        id: wh.id,
        label: wh.label,
        type: wh.type,
        ...r,
      };
    })
  );

  const sentCount = settled.filter((r) => r.sent).length;
  const skippedCount = settled.filter((r) => r.skipped && !r.sent).length;
  const failedCount = settled.filter((r) => !r.sent && !r.skipped).length;
  const parts: string[] = [];
  if (sentCount > 0) parts.push(`${sentCount} delivered`);
  if (failedCount > 0) parts.push(`${failedCount} failed`);
  if (skippedCount > 0) parts.push(`${skippedCount} skipped`);

  return {
    sent: sentCount > 0,
    skipped: sentCount === 0 && failedCount === 0,
    sentCount,
    failedCount,
    skippedCount,
    totalEnabled: all.length,
    reason: parts.length > 0 ? `Webhooks: ${parts.join(", ")}.` : "No webhooks delivered.",
    results: settled,
  };
}

export interface AlertCandidate {
  externalId: string;
  vendor: string;
  customVendorName?: string | null;
  title: string;
  severity: string;
  cvssScore?: number | null;
  epssScore?: number | null;
  isKev?: boolean;
  isNew?: boolean;
  patchTuesdayCycle?: string | null;
}

export function matchAlertLines(
  candidates: AlertCandidate[],
  enabledEvents: Set<AlertEventKey>
): string[] {
  const buckets = new Map<AlertEventKey, string[]>();
  const add = (key: AlertEventKey, item: string) => {
    if (!enabledEvents.has(key)) return;
    const arr = buckets.get(key) ?? [];
    if (arr.length < 5) arr.push(item);
    buckets.set(key, arr);
  };

  for (const c of candidates) {
    const hay = `${c.externalId} ${c.title} ${c.customVendorName ?? ""}`.toLowerCase();
    const label = `${c.externalId}${c.cvssScore != null ? ` (CVSS ${c.cvssScore.toFixed(1)})` : ""} — ${c.title.slice(0, 72)}`;

    if (c.patchTuesdayCycle) {
      add("patch_tuesday", c.title);
      continue;
    }
    if (!c.isNew) continue;
    if (c.isKev) add("cisa_kev", label);
    if ((c.cvssScore ?? 0) >= 9.0) add("critical_cve", label);
    if ((c.epssScore ?? 0) >= 0.5) add("high_epss", `${c.externalId} (EPSS ${((c.epssScore ?? 0) * 100).toFixed(1)}%)`);
    if (hay.includes("oob") || hay.includes("out-of-band")) add("windows_oob", label);
    if (c.vendor === "oracle_solaris" || hay.includes("solaris 11.4") || hay.includes("sru")) add("solaris_sru", label);
    if ((c.vendor === "redhat" || c.vendor === "oracle_elsa") && hay.includes("kernel")) add("rhel_elsa_kernel", label);
    if (hay.includes("sql server")) add("mssql", label);
    if (hay.includes(".net")) add("dotnet", label);
    if (hay.includes("oracle database") || hay.includes("weblogic") || hay.includes("cspu")) add("oracle_db_weblogic", label);
    if (c.vendor === "edb" || hay.includes("postgres")) add("postgresql", label);
    if (c.externalId.startsWith("DSA-") || hay.includes("debian")) add("debian_dsa", label);
  }

  const lines: string[] = [];
  for (const opt of ALERT_EVENT_OPTIONS) {
    const items = buckets.get(opt.key);
    if (items && items.length > 0) {
      lines.push(`**${opt.label}** (${items.length}${items.length === 5 ? "+" : ""}):\n${items.map((x) => `• ${x}`).join("\n")}`);
    }
  }
  return lines;
}
