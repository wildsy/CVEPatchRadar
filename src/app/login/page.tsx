"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import { Lock } from "lucide-react";

export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [emailOtpCode, setEmailOtpCode] = useState("");
  const [requiresTotp, setRequiresTotp] = useState(false);
  const [emailOtpAvailable, setEmailOtpAvailable] = useState(false);
  const [maskedEmail, setMaskedEmail] = useState<string | null>(null);
  const [otpMode, setOtpMode] = useState<"totp" | "email">("totp");
  const [sendingEmail, setSendingEmail] = useState(false);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfoMsg(null);
    setLoading(true);
    try {
      const payload: Record<string, string> = { username, password };
      if (requiresTotp) {
        if (otpMode === "email" && emailOtpCode.trim()) {
          payload.emailOtpCode = emailOtpCode.trim();
        } else if (totpCode.trim()) {
          payload.totpCode = totpCode.trim();
        }
      }
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        if (data.requiresTotp) {
          setRequiresTotp(true);
          setEmailOtpAvailable(Boolean(data.emailOtpAvailable));
          if (data.maskedEmail) setMaskedEmail(data.maskedEmail);
        }
        setError(data.error || "Invalid credentials");
      } else {
        router.replace("/");
        router.refresh();
      }
    } catch {
      setError("Network error while signing in");
    } finally {
      setLoading(false);
    }
  };

  const handleSendEmailOtp = async () => {
    setError(null);
    setInfoMsg(null);
    setSendingEmail(true);
    try {
      const res = await fetch("/api/auth/email-otp/send", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Could not send email code");
      } else {
        setOtpMode("email");
        if (data.maskedEmail) setMaskedEmail(data.maskedEmail);
        setInfoMsg(data.message || "Verification code sent to your recovery email.");
      }
    } catch {
      setError("Network error while sending email code");
    } finally {
      setSendingEmail(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-bg p-4">
      <div className="card w-full max-w-sm p-6 space-y-5">
        <div className="flex flex-col items-start gap-2">
          <img
            src={
              /* theme-aware CSS toggle */
              "/brand/logo-full-dark.svg"
            }
            alt="CVEPatchRadar"
            className="hidden h-8 w-auto dark:block"
          />
          <img
            src="/brand/logo-full-light.svg"
            alt="CVEPatchRadar"
            className="block h-8 w-auto dark:hidden"
          />
          <p className="text-xs text-fg-subtle">
            Admin sign-in for triage, notes, assets, sync, alerts &amp; AI RAG
          </p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3.5">
          <div>
            <label className="mb-1 block text-xs font-medium text-fg-muted">
              Username
            </label>
            <input
              type="text"
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="input-field"
              placeholder="admin"
              autoComplete="username"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-fg-muted">
              Password
            </label>
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="input-field"
              placeholder="••••••••"
              autoComplete="current-password"
            />
          </div>

          {requiresTotp && (
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <label className="text-xs font-medium text-fg-muted">
                  {otpMode === "email"
                    ? `6-Digit Email Code${maskedEmail ? ` (${maskedEmail})` : ""}`
                    : "6-Digit Authenticator Code (2FA)"}
                </label>
                {emailOtpAvailable && (
                  <button
                    type="button"
                    disabled={sendingEmail}
                    onClick={() => {
                      if (otpMode === "email") {
                        setOtpMode("totp");
                        setInfoMsg(null);
                      } else {
                        handleSendEmailOtp();
                      }
                    }}
                    className="text-[11px] text-accent hover:underline disabled:opacity-50"
                  >
                    {otpMode === "email"
                      ? "Use authenticator app"
                      : sendingEmail
                      ? "Sending…"
                      : "Use email code instead"}
                  </button>
                )}
              </div>
              <input
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                required
                maxLength={6}
                value={otpMode === "email" ? emailOtpCode : totpCode}
                onChange={(e) => {
                  const val = e.target.value.replace(/\D/g, "").slice(0, 6);
                  if (otpMode === "email") setEmailOtpCode(val);
                  else setTotpCode(val);
                }}
                className="input-field font-mono tracking-[0.25em]"
                placeholder="123456"
              />
            </div>
          )}

          {infoMsg && (
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-400">
              {infoMsg}
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-400">
              {error}
            </div>
          )}

          <button type="submit" disabled={loading} className="btn-primary w-full">
            <Lock className="h-4 w-4" />
            {loading ? "Signing in…" : "Sign in"}
          </button>
        </form>
      </div>
    </div>
  );
}
