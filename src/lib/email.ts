import crypto from "crypto";

const EMAIL_OTP_TTL_MS = 10 * 60 * 1000; // 10 minutes
export const EMAIL_OTP_MAX_ATTEMPTS = 5;

export function getEmailProviderName(): "resend" | "brevo" | null {
  const from = process.env.EMAIL_FROM?.trim();
  if (!from) return null;
  if (process.env.RESEND_API_KEY?.trim()) return "resend";
  if (process.env.BREVO_API_KEY?.trim()) return "brevo";
  return null;
}

export function isEmailConfigured(): boolean {
  return getEmailProviderName() !== null;
}

/** Masks an email address for UI display (e.g., `wildsystark@gmail.com` -> `w***@gmail.com`). */
export function maskEmail(email: string): string {
  const [local, domain] = email.split("@");
  if (!local || !domain) return "***";
  if (local.length <= 2) return `${local[0] ?? "*"}***@${domain}`;
  return `${local[0]}***${local[local.length - 1]}@${domain}`;
}

export function generateEmailOtp(): { code: string; expiresAt: string } {
  const num = crypto.randomInt(0, 1_000_000);
  return {
    code: String(num).padStart(6, "0"),
    expiresAt: new Date(Date.now() + EMAIL_OTP_TTL_MS).toISOString(),
  };
}

export function hashEmailOtp(scopeId: string, code: string): string {
  const clean = code.replace(/\s+/g, "");
  return crypto.createHash("sha256").update(`${scopeId}:${clean}`).digest("hex");
}

export function verifyEmailOtpHash(
  scopeId: string,
  code: string,
  storedHash: string | null | undefined,
  expiresAt: string | null | undefined
): boolean {
  const clean = code.replace(/\s+/g, "");
  if (!/^\d{6}$/.test(clean) || !storedHash || !expiresAt) return false;
  if (new Date(expiresAt).getTime() <= Date.now()) return false;
  const candidate = Buffer.from(hashEmailOtp(scopeId, clean), "hex");
  const expected = Buffer.from(storedHash, "hex");
  if (candidate.length !== expected.length || candidate.length === 0) return false;
  return crypto.timingSafeEqual(candidate, expected);
}

function parseFrom(raw: string): { name: string; email: string } {
  const m = raw.match(/^([^<]+)<([^>]+)>$/);
  if (m) return { name: m[1].trim(), email: m[2].trim() };
  return { name: "CVEPatchRadar", email: raw.trim() };
}

export async function sendEmailOtp(params: {
  to: string;
  code: string;
  purpose: string;
}): Promise<{ sent: boolean; reason: string }> {
  const provider = getEmailProviderName();
  const fromRaw = process.env.EMAIL_FROM?.trim();
  if (!provider || !fromRaw) {
    return {
      sent: false,
      reason: "Email delivery is not configured (set RESEND_API_KEY or BREVO_API_KEY, plus EMAIL_FROM).",
    };
  }

  const subject = `CVEPatchRadar Security Code: ${params.code}`;
  const text = [
    `Your CVEPatchRadar 6-digit verification code for ${params.purpose} is:`,
    ``,
    `    ${params.code}`,
    ``,
    `This code expires in 10 minutes and can only be used once.`,
    `If you did not request this code, change your admin password immediately.`,
  ].join("\n");

  const html = `
    <div style="font-family:Inter,system-ui,sans-serif;max-width:480px;margin:0 auto;padding:24px;color:#0F172A;background:#FFFFFF;border:1px solid #E2E8F0;border-radius:10px;">
      <div style="font-size:12px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;color:#1D4ED8;margin-bottom:8px;">CVEPatchRadar Security</div>
      <p style="font-size:14px;line-height:1.5;margin:0 0 16px 0;">Use this one-time 6-digit code to verify <strong>${params.purpose}</strong>:</p>
      <div style="font-family:ui-monospace,monospace;font-size:28px;font-weight:700;letter-spacing:0.25em;text-align:center;padding:16px;background:#0B192C;color:#FFFFFF;border-radius:8px;margin-bottom:16px;">${params.code}</div>
      <p style="font-size:12px;color:#64748B;margin:0;">Expires in 10 minutes · single-use only. If you did not request this code, ignore this email and review your admin security settings.</p>
    </div>
  `.trim();

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 5000);
  try {
    if (provider === "resend") {
      const res = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${process.env.RESEND_API_KEY!.trim()}`,
        },
        redirect: "error",
        signal: ctrl.signal,
        body: JSON.stringify({
          from: fromRaw,
          to: [params.to],
          subject,
          text,
          html,
        }),
      });
      if (!res.ok) {
        return { sent: false, reason: `Email provider returned HTTP ${res.status}.` };
      }
      return { sent: true, reason: "Delivered via Resend." };
    }

    // Brevo transactional API
    const fromParsed = parseFrom(fromRaw);
    const res = await fetch("https://api.brevo.com/v3/smtp/email", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "api-key": process.env.BREVO_API_KEY!.trim(),
      },
      redirect: "error",
      signal: ctrl.signal,
      body: JSON.stringify({
        sender: fromParsed,
        to: [{ email: params.to }],
        subject,
        textContent: text,
        htmlContent: html,
      }),
    });
    if (!res.ok) {
      return { sent: false, reason: `Email provider returned HTTP ${res.status}.` };
    }
    return { sent: true, reason: "Delivered via Brevo." };
  } catch (err) {
    return {
      sent: false,
      reason:
        err instanceof Error && err.name === "AbortError"
          ? "Email provider timed out."
          : "Email delivery failed.",
    };
  } finally {
    clearTimeout(timer);
  }
}
