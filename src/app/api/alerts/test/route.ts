import { NextRequest, NextResponse } from "next/server";
import { requireAuthenticated } from "@/lib/auth";
import { checkRateLimit, getClientIpHash } from "@/lib/security";
import { resolveWebhookConfig, sendAlertWebhook } from "@/lib/alerts";

export async function POST(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  const ipHash = getClientIpHash(request);
  const rl = await checkRateLimit({
    key: `alert-test:${ipHash}`,
    maxRequests: 5,
    windowMs: 5 * 60 * 1000,
  });
  if (!rl.allowed) {
    return NextResponse.json(
      { error: "Test alert rate limit reached. Try again shortly." },
      { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
    );
  }

  const wh = await resolveWebhookConfig();
  if (!wh.configured) {
    return NextResponse.json(
      { error: "No webhook URL is configured. Add one in Settings → Webhook Alert Preferences." },
      { status: 400 }
    );
  }

  const res = await sendAlertWebhook({
    title: "CVEPatchRadar — Test Alert Webhook",
    lines: [
      "• Webhook delivery verified from your admin console.",
      "• Future alerts are sent as a single lightweight digest after sync runs.",
    ],
    meta: { test: true },
    resolved: wh,
  });

  return NextResponse.json(res, { status: res.sent ? 200 : 502 });
}
