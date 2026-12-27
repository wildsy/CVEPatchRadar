import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { getCurrentUser } from "@/lib/auth";
import {
  verifyCsrfOrigin,
  getClientIpHash,
  checkRateLimit,
  safeErrorMessage,
} from "@/lib/security";
import { answerDeterministicGuest } from "@/lib/chat/deterministic";
import { answerAdminRag } from "@/lib/chat/rag";
import { getAppSettings } from "@/db";
import { getAiProvidersStatus, resolveActiveProvider } from "@/lib/chat/providers";

const ChatSchema = z.object({
  question: z.string().min(1).max(500),
  history: z
    .array(
      z.object({
        role: z.enum(["user", "assistant"]),
        content: z.string().max(1000),
      })
    )
    .max(6)
    .optional()
    .default([]),
});

export async function GET() {
  const user = await getCurrentUser();
  const isAdmin = user?.role === "admin";
  if (!isAdmin) {
    return NextResponse.json({
      mode: "deterministic",
      aiAvailable: false,
      providerLabel: null,
    });
  }
  const cfg = await getAppSettings();
  const active = resolveActiveProvider(cfg.aiProvider);
  const meta = active ? getAiProvidersStatus().find((p) => p.key === active) : null;
  return NextResponse.json({
    mode: active ? "ai-rag" : "deterministic",
    aiAvailable: Boolean(active),
    providerLabel: meta ? `${meta.label} (${meta.model})` : null,
  });
}

/**
 * HARD SECURITY BOUNDARY:
 * - Unauthenticated / non-admin requests ALWAYS execute answerDeterministicGuest() only.
 *   No client payload, header, or query flag can bypass this check or invoke any LLM API.
 * - Authenticated admin requests invoke answerAdminRag() with rate limiting.
 */
export async function POST(request: NextRequest) {
  const csrf = verifyCsrfOrigin(request);
  if (!csrf.ok) {
    return NextResponse.json({ error: csrf.reason || "Forbidden" }, { status: 403 });
  }

  try {
    const body = await request.json();
    const parsed = ChatSchema.parse(body);
    const user = await getCurrentUser();
    const isAdmin = user?.role === "admin";
    const ipHash = getClientIpHash(request);

    if (!isAdmin) {
      const rl = await checkRateLimit({
        key: `chat:guest:${ipHash}`,
        maxRequests: 10,
        windowMs: 15 * 60 * 1000,
      });
      if (!rl.allowed) {
        return NextResponse.json(
          { error: "Guest question limit reached (10 per 15 min). Sign in as Admin or retry later." },
          { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
        );
      }
      const answer = await answerDeterministicGuest(parsed.question);
      return NextResponse.json({ ...answer, remaining: rl.remaining });
    }

    const rl = await checkRateLimit({
      key: `chat:admin:${user.id}`,
      maxRequests: 20,
      windowMs: 15 * 60 * 1000,
    });
    if (!rl.allowed) {
      return NextResponse.json(
        { error: "Admin chat rate limit reached. Retry shortly." },
        { status: 429, headers: { "Retry-After": String(rl.retryAfterSec) } }
      );
    }

    const answer = await answerAdminRag({
      question: parsed.question,
      history: parsed.history,
    });
    return NextResponse.json({ ...answer, remaining: rl.remaining });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Unable to process question") },
      { status: 400 }
    );
  }
}
