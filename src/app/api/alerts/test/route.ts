import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { requireAuthenticated } from "@/lib/auth";
import { checkRateLimit, getClientIpHash } from "@/lib/security";
import { resolveAllWebhooks, sendAlertWebhooks } from "@/lib/alerts";

const TestAlertSchema = z.object({
  webhookId: z.string().trim().max(80).optional(),
});

export async function POST(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  const ipHash = getClientIpHash(request);
  const rl = await checkRateLimit({
    key: `alert-test:${ipHash}`,
    maxRequests: 10,
    windowMs: 5 * 60 * 1000,
  });
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Test alert rate limit reached. Try again shortly." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
    );
  }

  let webhookId: string | undefined;
  try {
    const raw = await request.json();
    const parsed = TestAlertSchema.safeParse(raw);
    if (parsed.success) webhookId = parsed.data.webhookId;
  } catch {
    // Empty body tests all enabled webhooks
  }

  const all = await resolveAllWebhooks();
  const targets = webhookId
    ? all.filter((w) => w.id === webhookId)
    : all.filter((w) => w.enabled);

  if (webhookId && targets.length === 0) {
    return NextResponse.json({ error: "Webhook not found." }, { status: 404 });
  }
  if (targets.length === 0) {
    return NextResponse.json(
      { error: "No enabled webhook is configured. Add or enable one in Settings → Webhook Alert Preferences." },
      { status: 400 }
    );
  }

  const res = await sendAlertWebhooks({
    title: "CVEPatchRadar — Test Alert Webhook",
    lines: [
      "• Webhook delivery verified from your admin console.",
      "• Future alerts are sent as a single lightweight digest after sync runs.",
    ],
    meta: { test: true },
    targets,
  });

  return NextResponse.json(res, { status: res.sent ? 200 : 502 });
}
