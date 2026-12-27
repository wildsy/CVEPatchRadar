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
  WEBHOOK_TYPE_SETTING_KEY,
  WEBHOOK_URL_SETTING_KEY,
  clearSavedWebhookSettings,
  encryptWebhookUrl,
  resolveWebhookConfig,
} from "@/lib/alerts";
import { getAiProvidersStatus } from "@/lib/chat/providers";

const VALID_ALERT_KEYS = new Set<string>(ALERT_EVENT_OPTIONS.map((o) => o.key));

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
  webhookUrl: z.string().trim().max(1024).optional(),
  webhookType: z.enum(["auto", "discord", "slack", "teams", "telegram", "generic"]).optional(),
  clearWebhook: z.boolean().optional(),
});

async function buildAdminMeta() {
  const wh = await resolveWebhookConfig();
  return {
    webhookConfigured: wh.configured,
    webhookType: wh.type,
    webhookConfiguredType: wh.configuredType,
    webhookUrlMasked: wh.maskedUrl,
    webhookSource: wh.source,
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

    // Handle encrypted webhook URL & type separately so plaintext URLs are never stored or echoed back
    const { webhookUrl, webhookType, clearWebhook, ...generalFields } = parsed;

    if (clearWebhook) {
      await clearSavedWebhookSettings();
    } else if (webhookUrl !== undefined && webhookUrl.length > 0) {
      const check = await assertSafeOutboundUrl(webhookUrl, { allowLocalHttp: false });
      if (!check.ok) {
        return NextResponse.json(
          { error: `Webhook URL rejected: ${check.reason}` },
          { status: 400 }
        );
      }
      const isTelegramUrl =
        parsed.webhookType === "telegram" ||
        check.url.toLowerCase().includes("api.telegram.org/bot");
      if (isTelegramUrl) {
        const parsedUrl = new URL(check.url);
        const chatId = parsedUrl.searchParams.get("chat_id")?.trim();
        if (!chatId) {
          return NextResponse.json(
            {
              error:
                "Telegram URL must include ?chat_id=<YOUR_CHAT_ID> (example: https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=123456789).",
            },
            { status: 400 }
          );
        }
      }
      await updateAppSetting(WEBHOOK_URL_SETTING_KEY, encryptWebhookUrl(check.url));
    }

    if (!clearWebhook && webhookType !== undefined) {
      await updateAppSetting(WEBHOOK_TYPE_SETTING_KEY, webhookType);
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
