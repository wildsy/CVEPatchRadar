"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import { KeyRound, ShieldCheck, Copy, Check, Mail } from "lucide-react";

interface AdminSecurityCardProps {
  isAdmin: boolean;
  totpEnabled: boolean;
  emailOtpConfigured: boolean;
  emailProvider: string | null;
  hasRecoveryEmail: boolean;
  recoveryEmailMasked: string | null;
  onStatusChange: () => Promise<void> | void;
}

export function AdminSecurityCard({
  isAdmin,
  totpEnabled,
  emailOtpConfigured,
  emailProvider,
  hasRecoveryEmail,
  recoveryEmailMasked,
  onStatusChange,
}: AdminSecurityCardProps) {
  const router = useRouter();

  // TOTP setup flow
  const [setupPw, setSetupPw] = useState("");
  const [setupSecret, setSetupSecret] = useState<string | null>(null);
  const [setupUri, setSetupUri] = useState<string | null>(null);
  const [setupQrDataUrl, setSetupQrDataUrl] = useState<string | null>(null);
  const [confirmCode, setConfirmCode] = useState("");
  const [copied, setCopied] = useState(false);
  const [tfaMsg, setTfaMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [tfaBusy, setTfaBusy] = useState(false);

  // Recovery Email setup flow
  const [recEmail, setRecEmail] = useState("");
  const [recPw, setRecPw] = useState("");
  const [recPendingMask, setRecPendingMask] = useState<string | null>(null);
  const [recCode, setRecCode] = useState("");
  const [recMsg, setRecMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [recBusy, setRecBusy] = useState(false);

  // Disable 2FA flow (supports TOTP or Email OTP)
  const [showDisable, setShowDisable] = useState(false);
  const [disablePw, setDisablePw] = useState("");
  const [disableMethod, setDisableMethod] = useState<"totp" | "email">("totp");
  const [disableCode, setDisableCode] = useState("");

  // Change password flow (supports TOTP or Email OTP)
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [pwMethod, setPwMethod] = useState<"totp" | "email">(totpEnabled ? "totp" : "email");
  const [pwCode, setPwCode] = useState("");
  const [sendingAdminOtp, setSendingAdminOtp] = useState(false);
  const [pwMsg, setPwMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [pwBusy, setPwBusy] = useState(false);

  const canChangePassword = totpEnabled || hasRecoveryEmail;

  const handleStart2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    setTfaBusy(true);
    setTfaMsg(null);
    try {
      const res = await fetch("/api/auth/2fa/setup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ currentPassword: setupPw }),
      });
      const d = await res.json();
      if (!res.ok) {
        setTfaMsg({ kind: "err", text: d.error || "Could not start 2FA setup." });
      } else {
        setSetupSecret(d.secret);
        setSetupUri(d.otpauthUri);
        setSetupQrDataUrl(d.qrDataUrl || null);
        setSetupPw("");
        setTfaMsg({
          kind: "ok",
          text: "Scan the QR code with Microsoft Authenticator (+ → Other account), Google Authenticator, Authy, 1Password, or Bitwarden, then enter the 6-digit code below.",
        });
      }
    } catch {
      setTfaMsg({ kind: "err", text: "Network error during 2FA setup." });
    } finally {
      setTfaBusy(false);
    }
  };

  const handleConfirm2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    setTfaBusy(true);
    setTfaMsg(null);
    try {
      const res = await fetch("/api/auth/2fa/confirm", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ totpCode: confirmCode }),
      });
      const d = await res.json();
      if (!res.ok) {
        setTfaMsg({ kind: "err", text: d.error || "Invalid authenticator code." });
      } else {
        setSetupSecret(null);
        setSetupUri(null);
        setSetupQrDataUrl(null);
        setConfirmCode("");
        setTfaMsg({ kind: "ok", text: "Authenticator 2FA (TOTP) is now enabled." });
        await onStatusChange();
      }
    } catch {
      setTfaMsg({ kind: "err", text: "Network error confirming 2FA." });
    } finally {
      setTfaBusy(false);
    }
  };

  const handleStartRecoveryEmail = async (e: React.FormEvent) => {
    e.preventDefault();
    setRecBusy(true);
    setRecMsg(null);
    try {
      const res = await fetch("/api/auth/email-otp/setup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: recEmail, currentPassword: recPw }),
      });
      const d = await res.json();
      if (!res.ok) {
        setRecMsg({ kind: "err", text: d.error || "Could not send verification email." });
      } else {
        setRecPendingMask(d.maskedEmail);
        setRecPw("");
        setRecMsg({
          kind: "ok",
          text: `Verification code sent to ${d.maskedEmail}. Enter it below to confirm.`,
        });
      }
    } catch {
      setRecMsg({ kind: "err", text: "Network error sending verification email." });
    } finally {
      setRecBusy(false);
    }
  };

  const handleConfirmRecoveryEmail = async (e: React.FormEvent) => {
    e.preventDefault();
    setRecBusy(true);
    setRecMsg(null);
    try {
      const res = await fetch("/api/auth/email-otp/verify-setup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ emailOtpCode: recCode }),
      });
      const d = await res.json();
      if (!res.ok) {
        setRecMsg({ kind: "err", text: d.error || "Invalid email code." });
      } else {
        setRecPendingMask(null);
        setRecEmail("");
        setRecCode("");
        setRecMsg({
          kind: "ok",
          text: `Recovery email verified (${d.recoveryEmailMasked}). Email OTP fallback is now active.`,
        });
        await onStatusChange();
      }
    } catch {
      setRecMsg({ kind: "err", text: "Network error verifying email." });
    } finally {
      setRecBusy(false);
    }
  };

  const handleSendAdminEmailOtp = async (target: "pw" | "disable") => {
    setSendingAdminOtp(true);
    if (target === "pw") setPwMsg(null);
    else setTfaMsg(null);
    try {
      const res = await fetch("/api/auth/email-otp/admin-send", { method: "POST" });
      const d = await res.json();
      const msg = res.ok
        ? { kind: "ok" as const, text: d.message || "Code sent to your recovery email." }
        : { kind: "err" as const, text: d.error || "Could not send email code." };
      if (target === "pw") {
        setPwMsg(msg);
        if (res.ok) setPwMethod("email");
      } else {
        setTfaMsg(msg);
        if (res.ok) setDisableMethod("email");
      }
    } catch {
      const msg = { kind: "err" as const, text: "Network error sending email code." };
      if (target === "pw") setPwMsg(msg);
      else setTfaMsg(msg);
    } finally {
      setSendingAdminOtp(false);
    }
  };

  const handleDisable2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    setTfaBusy(true);
    setTfaMsg(null);
    try {
      const payload: Record<string, string> = { currentPassword: disablePw };
      if (disableMethod === "email") payload.emailOtpCode = disableCode;
      else payload.totpCode = disableCode;
      const res = await fetch("/api/auth/2fa/disable", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const d = await res.json();
      if (!res.ok) {
        setTfaMsg({ kind: "err", text: d.error || "Could not disable 2FA." });
      } else {
        setDisablePw("");
        setDisableCode("");
        setShowDisable(false);
        setTfaMsg({ kind: "ok", text: "Authenticator 2FA (TOTP) has been disabled." });
        await onStatusChange();
      }
    } catch {
      setTfaMsg({ kind: "err", text: "Network error disabling 2FA." });
    } finally {
      setTfaBusy(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwMsg(null);
    if (newPassword !== confirmPassword) {
      setPwMsg({ kind: "err", text: "New passwords do not match." });
      return;
    }
    setPwBusy(true);
    try {
      const payload: Record<string, string> = {
        currentPassword,
        newPassword,
      };
      if (pwMethod === "email") payload.emailOtpCode = pwCode;
      else payload.totpCode = pwCode;

      const res = await fetch("/api/auth/change-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const d = await res.json();
      if (!res.ok) {
        setPwMsg({ kind: "err", text: d.error || "Could not change password." });
      } else {
        setCurrentPassword("");
        setNewPassword("");
        setConfirmPassword("");
        setPwCode("");
        setPwMsg({ kind: "ok", text: "Password updated! Redirecting to login…" });
        setTimeout(() => {
          router.replace("/login");
          router.refresh();
        }, 900);
      }
    } catch {
      setPwMsg({ kind: "err", text: "Network error while changing password." });
    } finally {
      setPwBusy(false);
    }
  };

  const handleCopySecret = async () => {
    if (!setupSecret) return;
    await navigator.clipboard.writeText(setupSecret);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="card p-5 space-y-5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-accent" />
          <h2 className="text-sm font-semibold text-fg">
            Admin Security — 2FA (Authenticator + Email Backup) &amp; Password
          </h2>
        </div>
        {isAdmin && (
          <div className="flex flex-wrap gap-1.5">
            <span
              className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                totpEnabled
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                  : "border-amber-500/30 bg-amber-500/10 text-amber-400"
              }`}
            >
              {totpEnabled ? "TOTP Active" : "TOTP Off"}
            </span>
            <span
              className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                hasRecoveryEmail
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                  : "border-border bg-surface-elevated text-fg-subtle"
              }`}
            >
              {hasRecoveryEmail ? "Email OTP Ready" : "No Recovery Email"}
            </span>
          </div>
        )}
      </div>

      {!isAdmin ? (
        <p className="text-[11px] text-fg-subtle">
          Sign in as Admin to enroll 2FA (Authenticator App &amp; Email OTP backup) and rotate your admin password directly in PostgreSQL.
        </p>
      ) : (
        <div className="space-y-5">
          {/* 1. Authenticator App (TOTP) */}
          <div className="rounded-lg border border-border bg-surface-elevated/40 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-fg">
                <ShieldCheck className="h-4 w-4 text-sky-400" />
                <span>Two-Factor Authentication — Authenticator App (TOTP)</span>
              </div>
              {totpEnabled && (
                <button
                  type="button"
                  onClick={() => setShowDisable((v) => !v)}
                  className="text-[11px] text-fg-muted hover:text-rose-400 underline underline-offset-2"
                >
                  {showDisable ? "Cancel" : "Disable / Reset TOTP"}
                </button>
              )}
            </div>

            {!totpEnabled && !setupSecret && (
              <form onSubmit={handleStart2fa} className="flex flex-wrap items-end gap-3">
                <div className="min-w-[220px] flex-1">
                  <label className="mb-1 block text-fg-muted">
                    Confirm Current Password to Enroll Authenticator
                  </label>
                  <input
                    required
                    type="password"
                    value={setupPw}
                    onChange={(e) => setSetupPw(e.target.value)}
                    className="input-field"
                    placeholder="Current admin password"
                    autoComplete="current-password"
                  />
                </div>
                <button type="submit" disabled={tfaBusy} className="btn-secondary text-xs">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  {tfaBusy ? "Generating…" : "Enable 2FA"}
                </button>
              </form>
            )}

            {!totpEnabled && setupSecret && (
              <div className="space-y-3">
                <div className="rounded-lg border border-border bg-bg p-4 flex flex-col gap-4 sm:flex-row sm:items-center">
                  {setupQrDataUrl && (
                    <div className="shrink-0 self-start rounded-lg bg-white p-2 shadow-sm">
                      {/* eslint-disable-next-line @next/next/no-img-element */}
                      <img
                        src={setupQrDataUrl}
                        alt="TOTP authenticator QR code"
                        width={180}
                        height={180}
                        className="h-[180px] w-[180px] block"
                      />
                    </div>
                  )}
                  <div className="min-w-0 flex-1 space-y-2.5">
                    <div className="space-y-1">
                      <div className="font-semibold text-fg">
                        Scan with Microsoft Authenticator or any TOTP app
                      </div>
                      <p className="text-[11px] leading-relaxed text-fg-subtle">
                        In <strong className="text-fg-muted">Microsoft Authenticator</strong>, tap{" "}
                        <strong className="text-fg-muted">+</strong> →{" "}
                        <strong className="text-fg-muted">Other account (Google, Facebook, etc.)</strong>{" "}
                        and scan this QR code. Also works with Google Authenticator, Authy, 1Password, and Bitwarden. Generated locally on the server — your secret is never sent to any external QR API.
                      </p>
                    </div>
                    <div className="space-y-1.5">
                      <div className="text-[10px] uppercase tracking-wider text-fg-subtle">
                        Or enter setup key manually (SHA-1 · 6 digits · 30s)
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <code className="rounded bg-surface-elevated px-2.5 py-1.5 font-mono text-xs tracking-wider text-fg select-all">
                          {setupSecret.replace(/(.{4})/g, "$1 ").trim()}
                        </code>
                        <button
                          type="button"
                          onClick={handleCopySecret}
                          className="btn-secondary h-7 px-2.5 py-0 text-[11px]"
                        >
                          {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                          {copied ? "Copied" : "Copy Key"}
                        </button>
                        {setupUri && (
                          <a href={setupUri} className="text-[11px] text-accent hover:underline">
                            Open in Authenticator App
                          </a>
                        )}
                      </div>
                    </div>
                  </div>
                </div>

                <form onSubmit={handleConfirm2fa} className="flex flex-wrap items-end gap-3">
                  <div className="w-[180px]">
                    <label className="mb-1 block text-fg-muted">6-Digit Verification Code</label>
                    <input
                      required
                      type="text"
                      inputMode="numeric"
                      maxLength={6}
                      value={confirmCode}
                      onChange={(e) => setConfirmCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                      className="input-field font-mono tracking-[0.25em]"
                      placeholder="123456"
                    />
                  </div>
                  <button type="submit" disabled={tfaBusy} className="btn-primary text-xs">
                    Confirm &amp; Enable 2FA
                  </button>
                </form>
              </div>
            )}

            {totpEnabled && showDisable && (
              <form onSubmit={handleDisable2fa} className="space-y-3 pt-1">
                {hasRecoveryEmail && emailOtpConfigured && (
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setDisableMethod("totp")}
                      className={`rounded border px-2.5 py-1 text-[11px] ${
                        disableMethod === "totp"
                          ? "border-accent/40 bg-accent-soft text-accent"
                          : "border-border text-fg-muted"
                      }`}
                    >
                      Authenticator Code
                    </button>
                    <button
                      type="button"
                      onClick={() => handleSendAdminEmailOtp("disable")}
                      disabled={sendingAdminOtp}
                      className={`rounded border px-2.5 py-1 text-[11px] ${
                        disableMethod === "email"
                          ? "border-accent/40 bg-accent-soft text-accent"
                          : "border-border text-fg-muted"
                      }`}
                    >
                      {sendingAdminOtp ? "Sending…" : `Send Email Code (${recoveryEmailMasked})`}
                    </button>
                  </div>
                )}
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <input
                    required
                    type="password"
                    value={disablePw}
                    onChange={(e) => setDisablePw(e.target.value)}
                    className="input-field"
                    placeholder="Current password"
                  />
                  <input
                    required
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    value={disableCode}
                    onChange={(e) => setDisableCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                    className="input-field font-mono tracking-[0.2em]"
                    placeholder={disableMethod === "email" ? "6-digit email code" : "6-digit TOTP code"}
                  />
                  <button type="submit" disabled={tfaBusy} className="btn-secondary text-xs text-rose-400">
                    Confirm Disable TOTP
                  </button>
                </div>
              </form>
            )}

            {tfaMsg && (
              <div className={tfaMsg.kind === "ok" ? "text-emerald-400" : "text-rose-400"}>
                {tfaMsg.text}
              </div>
            )}
          </div>

          {/* 2. Recovery Email (Email OTP Fallback) */}
          <div className="rounded-lg border border-border bg-surface-elevated/40 p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-fg">
                <Mail className="h-4 w-4 text-accent" />
                <span>Backup 2FA — Recovery Email (One-Time Code)</span>
              </div>
              <span className="font-mono text-[10px] text-fg-subtle">
                {emailOtpConfigured
                  ? `Provider: ${emailProvider}`
                  : "Env required: RESEND_API_KEY (or BREVO_API_KEY) + EMAIL_FROM"}
              </span>
            </div>

            <p className="text-[11px] text-fg-muted">
              {hasRecoveryEmail
                ? `Verified backup email: ${recoveryEmailMasked}. You can use a single-use 6-digit email code if you ever lose access to your authenticator app.`
                : "Add a verified backup email so you can receive a 6-digit one-time code for login, password changes, or resetting TOTP if you lose your phone."}
            </p>

            {!recPendingMask ? (
              <form onSubmit={handleStartRecoveryEmail} className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <input
                  required
                  type="email"
                  disabled={!emailOtpConfigured}
                  value={recEmail}
                  onChange={(e) => setRecEmail(e.target.value)}
                  className="input-field disabled:opacity-50"
                  placeholder="you@domain.com"
                />
                <input
                  required
                  type="password"
                  disabled={!emailOtpConfigured}
                  value={recPw}
                  onChange={(e) => setRecPw(e.target.value)}
                  className="input-field disabled:opacity-50"
                  placeholder="Current admin password"
                  autoComplete="current-password"
                />
                <button
                  type="submit"
                  disabled={!emailOtpConfigured || recBusy}
                  className="btn-secondary text-xs disabled:opacity-50"
                >
                  <Mail className="h-3.5 w-3.5" />
                  {recBusy ? "Sending…" : hasRecoveryEmail ? "Update Backup Email" : "Send Verification Code"}
                </button>
              </form>
            ) : (
              <form onSubmit={handleConfirmRecoveryEmail} className="flex flex-wrap items-end gap-3">
                <div className="w-[210px]">
                  <label className="mb-1 block text-fg-muted">
                    6-Digit Code Sent to {recPendingMask}
                  </label>
                  <input
                    required
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    value={recCode}
                    onChange={(e) => setRecCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                    className="input-field font-mono tracking-[0.25em]"
                    placeholder="123456"
                  />
                </div>
                <button type="submit" disabled={recBusy} className="btn-primary text-xs">
                  Verify Recovery Email
                </button>
                <button
                  type="button"
                  onClick={() => setRecPendingMask(null)}
                  className="btn-secondary text-xs"
                >
                  Cancel
                </button>
              </form>
            )}

            {recMsg && (
              <div className={recMsg.kind === "ok" ? "text-emerald-400" : "text-rose-400"}>
                {recMsg.text}
              </div>
            )}
          </div>

          {/* 3. Change Admin Password (strictly requires TOTP OR Email OTP) */}
          <form onSubmit={handleChangePassword} className="space-y-3 border-t border-border pt-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-fg">Change Admin Password</span>
              {!canChangePassword ? (
                <span className="text-[11px] text-amber-400">
                  Enable Authenticator 2FA or verify a backup email above first.
                </span>
              ) : (
                <div className="flex flex-wrap items-center gap-2">
                  {totpEnabled && (
                    <button
                      type="button"
                      onClick={() => setPwMethod("totp")}
                      className={`rounded border px-2.5 py-1 text-[11px] ${
                        pwMethod === "totp"
                          ? "border-accent/40 bg-accent-soft text-accent"
                          : "border-border text-fg-muted"
                      }`}
                    >
                      Use Authenticator
                    </button>
                  )}
                  {hasRecoveryEmail && emailOtpConfigured && (
                    <button
                      type="button"
                      disabled={sendingAdminOtp}
                      onClick={() => handleSendAdminEmailOtp("pw")}
                      className={`rounded border px-2.5 py-1 text-[11px] disabled:opacity-50 ${
                        pwMethod === "email"
                          ? "border-accent/40 bg-accent-soft text-accent"
                          : "border-border text-fg-muted"
                      }`}
                    >
                      {sendingAdminOtp ? "Sending…" : "Send Email Code"}
                    </button>
                  )}
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <label className="mb-1 block text-fg-muted">Current Password</label>
                <input
                  required
                  type="password"
                  disabled={!canChangePassword}
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className="input-field disabled:opacity-50"
                  placeholder="Current password"
                  autoComplete="current-password"
                />
              </div>
              <div>
                <label className="mb-1 block text-fg-muted">New Password (min 12 chars)</label>
                <input
                  required
                  type="password"
                  minLength={12}
                  disabled={!canChangePassword}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="input-field disabled:opacity-50"
                  placeholder="Strong new password"
                  autoComplete="new-password"
                />
              </div>
              <div>
                <label className="mb-1 block text-fg-muted">Confirm New Password</label>
                <input
                  required
                  type="password"
                  minLength={12}
                  disabled={!canChangePassword}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className="input-field disabled:opacity-50"
                  placeholder="Repeat new password"
                  autoComplete="new-password"
                />
              </div>
              <div>
                <label className="mb-1 block text-fg-muted">
                  {pwMethod === "email" ? "6-Digit Email Code" : "6-Digit 2FA Code"}
                </label>
                <input
                  required
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  disabled={!canChangePassword}
                  value={pwCode}
                  onChange={(e) => setPwCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                  className="input-field font-mono tracking-[0.25em] disabled:opacity-50"
                  placeholder="123456"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-[11px] text-fg-subtle">
                Updates PostgreSQL directly and signs out all active sessions (changing Vercel’s <code className="font-mono">ADMIN_PASSWORD_HASH</code> only bootstraps empty databases).
              </p>
              <button
                type="submit"
                disabled={!canChangePassword || pwBusy}
                className="btn-primary text-xs disabled:opacity-45"
              >
                <KeyRound className="h-3.5 w-3.5" />
                {pwBusy ? "Updating…" : "Change Password"}
              </button>
            </div>

            {pwMsg && (
              <div className={pwMsg.kind === "ok" ? "text-emerald-400" : "text-rose-400"}>
                {pwMsg.text}
              </div>
            )}
          </form>
        </div>
      )}
    </div>
  );
}
