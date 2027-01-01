import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getAppSettings, updateAppSetting } from "@/db";
import {
  getCurrentUser,
  hasAnyUsers,
  isPublicReadOnlyMode,
  requireAuthenticated,
} from "@/lib/auth";
import { assertSafeOutboundUrl, safeErrorMessage } from "@/lib/security";
import {
  ALERT_EVENT_OPTIONS,
  DEFAULT_ALERT_EVENTS,
  MAX_WEBHOOKS,
  clearSavedWebhookSettings,
  detectWebhookType,
  encryptWebhookUrl,
  loadStoredWebhookRecords,
  resolveAllWebhooks,
  saveStoredWebhookRecords,
  toPublicWebhookDTO,
} from "@/lib/alerts";
import { getAiProvidersStatus } from "@/lib/chat/providers";

const VALID_ALERT_KEYS = new Set<string>(ALERT_EVENT_OPTIONS.map((o) => o.key));

const WebhookTypeEnum = z.enum(["auto", "discord", "slack", "teams", "telegram", "generic"]);

const SettingsPatchSchema = z.object({
  defaultTheme: z.enum(["dark", "light"]).optional(),
  syncWindowDays: z
    .union([z.literal(30), z.literal(90), z.literal(180), z.literal(365)])
    .optional(),
  autoSyncIntervalHours: z
    .union([z.literal(0), z.literal(6), z.literal(12), z.literal(24)])
    .optional(),
  slaCriticalDays: z.number().int().min(1).max(365).optional(),
  slaImportantDays: z.number().int().min(1).max(365).optional(),
  slaModerateDays: z.number().int().min(1).max(365).optional(),
  slaLowDays: z.number().int().min(1).max(365).optional(),
  analystName: z.string().min(1).max(100).optional(),
  authEnabled: z.boolean().optional(),
  kevSourcePrimary: z.enum(["github", "cisa"]).optional(),
  alertEvents: z
    .array(z.string().max(40))
    .max(20)
    .transform((arr) => Array.from(new Set(arr.filter((k) => VALID_ALERT_KEYS.has(k)))))
    .optional(),
  aiProvider: z
    .enum(["auto", "gemini", "openai", "anthropic", "openrouter", "custom", "none"])
    .optional(),
  // Legacy single-webhook fields kept for backward compatibility
  webhookUrl: z.string().trim().max(1024).optional(),
  webhookType: WebhookTypeEnum.optional(),
  clearWebhook: z.boolean().optional(),
  // Multi-webhook management
  addWebhook: z
    .object({
      label: z.string().trim().max(60).optional(),
      url: z.string().trim().min(1).max(1024),
      type: WebhookTypeEnum.optional(),
    })
    .optional(),
  updateWebhook: z
    .object({
      id: z.string().trim().min(1).max(80),
      label: z.string().trim().min(1).max(60).optional(),
      url: z.string().trim().max(1024).optional(),
      type: WebhookTypeEnum.optional(),
      enabled: z.boolean().optional(),
    })
    .optional(),
  removeWebhookId: z.string().trim().min(1).max(80).optional(),
});

async function validateWebhookUrl(rawUrl: string, typePref?: string) {
  const check = await assertSafeOutboundUrl(rawUrl, { allowLocalHttp: false });
  if (!check.ok) {
    return { ok: false as const, error: `Webhook URL rejected: ${check.reason}` };
  }
  const isTelegram =
    typePref === "telegram" || check.url.toLowerCase().includes("api.telegram.org/bot");
  if (isTelegram) {
    const params = new URL(check.url).searchParams;
    const chatId = params.get("chat_id")?.trim();
    if (!chatId) {
      return {
        ok: false as const,
        error:
          "Telegram URL must include ?chat_id=<YOUR_CHAT_ID> (optional: &message_thread_id=<THREAD_ID>). Example: https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=123456789&message_thread_id=12345.",
      };
    }
    const rawThread = params.get("message_thread_id")?.trim();
    if (rawThread && (!/^\d+$/.test(rawThread) || Number(rawThread) <= 0)) {
      return {
        ok: false as const,
        error: "Telegram message_thread_id must be a positive integer.",
      };
    }
  }
  return { ok: true as const, url: check.url };
}

async function buildAdminMeta() {
  const all = await resolveAllWebhooks();
  const publicList = all.map(toPublicWebhookDTO);
  const firstActive = publicList.find((w) => w.enabled) ?? publicList[0] ?? null;
  return {
    webhooks: publicList,
    maxWebhooks: MAX_WEBHOOKS,
    webhookConfigured: publicList.some((w) => w.enabled),
    webhookType: firstActive?.type ?? null,
    webhookConfiguredType: firstActive?.configuredType ?? "auto",
    webhookUrlMasked: firstActive?.maskedUrl ?? null,
    webhookSource: firstActive?.source ?? null,
    alertOptions: ALERT_EVENT_OPTIONS,
    aiProvidersStatus: getAiProvidersStatus(),
  };
}

export async function GET() {
  const user = await getCurrentUser();
  const cfg = await getAppSettings();

  if (user?.role === "admin") {
    return NextResponse.json({
      settings: {
        ...cfg,
        alertEvents: cfg.alertEvents ?? [...DEFAULT_ALERT_EVENTS],
      },
      hasUsers: await hasAnyUsers(),
      publicReadOnly: isPublicReadOnlyMode(),
      ...(await buildAdminMeta()),
    });
  }

  // Non-admins in public read-only mode receive only non-sensitive SLA/display config
  if (!isPublicReadOnlyMode()) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  return NextResponse.json({
    settings: {
      defaultTheme: cfg.defaultTheme,
      syncWindowDays: cfg.syncWindowDays,
      autoSyncIntervalHours: 0,
      slaCriticalDays: cfg.slaCriticalDays,
      slaImportantDays: cfg.slaImportantDays,
      slaModerateDays: cfg.slaModerateDays,
      slaLowDays: cfg.slaLowDays,
      analystName: "Security Ops Team",
      authEnabled: cfg.authEnabled,
      kevSourcePrimary: cfg.kevSourcePrimary,
    },
    hasUsers: true,
    publicReadOnly: true,
  });
}

export async function PATCH(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  try {
    const body = await request.json();
    const parsed = SettingsPatchSchema.parse(body);

    if (parsed.authEnabled === false && isPublicReadOnlyMode()) {
      return NextResponse.json(
        { error: "Login enforcement cannot be disabled while PUBLIC_READ_ONLY mode is active." },
        { status: 400 }
      );
    }

    if (parsed.authEnabled === true && !(await hasAnyUsers())) {
      return NextResponse.json(
        { error: "Configure an admin account before enabling login." },
        { status: 400 }
      );
    }

    const {
      webhookUrl,
      webhookType,
      clearWebhook,
      addWebhook,
      updateWebhook,
      removeWebhookId,
      ...generalFields
    } = parsed;

    if (clearWebhook) {
      await clearSavedWebhookSettings();
    } else if (addWebhook) {
      const records = await loadStoredWebhookRecords();
      if (records.length >= MAX_WEBHOOKS) {
        return NextResponse.json(
          { error: `Maximum of ${MAX_WEBHOOKS} saved webhooks reached.` },
          { status: 400 }
        );
      }
      const typePref = addWebhook.type ?? "auto";
      const validated = await validateWebhookUrl(addWebhook.url, typePref);
      if (!validated.ok) {
        return NextResponse.json({ error: validated.error }, { status: 400 });
      }
      const detected = detectWebhookType(
        validated.url,
        typePref === "auto" ? null : typePref
      );
      const label =
        addWebhook.label && addWebhook.label.length > 0
          ? addWebhook.label
          : `${detected.charAt(0).toUpperCase() + detected.slice(1)} #${records.length + 1}`;
      records.push({
        id: `wh-${crypto.randomBytes(6).toString("hex")}`,
        label,
        urlEnc: encryptWebhookUrl(validated.url),
        configuredType: typePref,
        enabled: true,
        createdAt: new Date().toISOString(),
      });
      await saveStoredWebhookRecords(records);
    } else if (updateWebhook) {
      const records = await loadStoredWebhookRecords();
      const idx = records.findIndex((r) => r.id === updateWebhook.id);
      if (idx === -1) {
        return NextResponse.json({ error: "Webhook not found." }, { status: 404 });
      }
      const target = { ...records[idx] };
      if (updateWebhook.label !== undefined) target.label = updateWebhook.label;
      if (updateWebhook.type !== undefined) target.configuredType = updateWebhook.type;
      if (updateWebhook.enabled !== undefined) target.enabled = updateWebhook.enabled;
      if (updateWebhook.url && updateWebhook.url.length > 0) {
        const validated = await validateWebhookUrl(updateWebhook.url, target.configuredType);
        if (!validated.ok) {
          return NextResponse.json({ error: validated.error }, { status: 400 });
        }
        target.urlEnc = encryptWebhookUrl(validated.url);
      }
      records[idx] = target;
      await saveStoredWebhookRecords(records);
    } else if (removeWebhookId) {
      const records = await loadStoredWebhookRecords();
      const filtered = records.filter((r) => r.id !== removeWebhookId);
      if (filtered.length === records.length) {
        return NextResponse.json({ error: "Webhook not found." }, { status: 404 });
      }
      await saveStoredWebhookRecords(filtered);
    } else if (webhookUrl !== undefined && webhookUrl.length > 0) {
      const records = await loadStoredWebhookRecords();
      const typePref = webhookType ?? "auto";
      const validated = await validateWebhookUrl(webhookUrl, typePref);
      if (!validated.ok) {
        return NextResponse.json({ error: validated.error }, { status: 400 });
      }
      const detected = detectWebhookType(
        validated.url,
        typePref === "auto" ? null : typePref
      );
      records.push({
        id: `wh-${crypto.randomBytes(6).toString("hex")}`,
        label: `${detected.charAt(0).toUpperCase() + detected.slice(1)} #${records.length + 1}`,
        urlEnc: encryptWebhookUrl(validated.url),
        configuredType: typePref,
        enabled: true,
        createdAt: new Date().toISOString(),
      });
      await saveStoredWebhookRecords(records);
    }

    for (const [k, v] of Object.entries(generalFields)) {
      if (v !== undefined) {
        await updateAppSetting(
          k,
          Array.isArray(v) ? JSON.stringify(v) : String(v)
        );
      }
    }

    const updated = await getAppSettings();
    return NextResponse.json({
      settings: {
        ...updated,
        alertEvents: updated.alertEvents ?? [...DEFAULT_ALERT_EVENTS],
      },
      hasUsers: await hasAnyUsers(),
      publicReadOnly: isPublicReadOnlyMode(),
      ...(await buildAdminMeta()),
    });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Failed to save settings") },
      { status: 400 }
    );
  }
}
