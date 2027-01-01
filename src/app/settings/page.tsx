"use client";

import React, { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import { Settings, Shield, Plus, Trash2, Save, UserPlus, Lock, Bell, Sparkles, Send, Eye, EyeOff } from "lucide-react";
import { useTheme } from "@/components/ThemeProvider";
import { AdminSecurityCard } from "@/components/AdminSecurityCard";
import type { AppSettingsDTO } from "@/lib/types";

interface CustomVendorItem {
  id: string;
  name: string;
  platform: string;
  feedUrl: string | null;
  feedType: string;
  color: string;
}

interface LocalUser {
  id: string;
  username: string;
  displayName: string;
  role: string;
}

interface AlertOptionItem {
  key: string;
  label: string;
  description: string;
}

interface WebhookItemDTO {
  id: string;
  label: string;
  type: string;
  configuredType: "auto" | "discord" | "slack" | "teams" | "telegram" | "generic";
  maskedUrl: string;
  enabled: boolean;
  source: "settings" | "env";
  createdAt: string;
}

interface AiProviderStatusItem {
  key: string;
  label: string;
  configured: boolean;
  model: string;
  envHint: string;
}

export default function SettingsPage() {
  const { theme, setTheme } = useTheme();
  const [settings, setSettings] = useState<AppSettingsDTO | null>(null);
  const [vendors, setVendors] = useState<CustomVendorItem[]>([]);
  const [users, setUsers] = useState<LocalUser[]>([]);
  const [isAdmin, setIsAdmin] = useState(false);
  const [totpEnabled, setTotpEnabled] = useState(false);
  const [emailOtpConfigured, setEmailOtpConfigured] = useState(false);
  const [emailProvider, setEmailProvider] = useState<string | null>(null);
  const [hasRecoveryEmail, setHasRecoveryEmail] = useState(false);
  const [recoveryEmailMasked, setRecoveryEmailMasked] = useState<string | null>(null);
  const [saveMsg, setSaveMsg] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  // Admin-only multi-webhook metadata (zero plaintext URLs returned)
  const [webhooks, setWebhooks] = useState<WebhookItemDTO[]>([]);
  const [maxWebhooks, setMaxWebhooks] = useState(10);
  const [newWebhookLabel, setNewWebhookLabel] = useState("");
  const [newWebhookUrl, setNewWebhookUrl] = useState("");
  const [newWebhookType, setNewWebhookType] = useState<"auto" | "discord" | "slack" | "teams" | "telegram" | "generic">("auto");
  const [showWebhookInput, setShowWebhookInput] = useState(false);
  const [savingWebhook, setSavingWebhook] = useState(false);
  const [busyWebhookId, setBusyWebhookId] = useState<string | null>(null);
  const [webhookMsg, setWebhookMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [alertOptions, setAlertOptions] = useState<AlertOptionItem[]>([]);
  const [aiProviders, setAiProviders] = useState<AiProviderStatusItem[]>([]);
  const [testingAlert, setTestingAlert] = useState(false);
  const [alertTestMsg, setAlertTestMsg] = useState<string | null>(null);

  // New custom vendor
  const [vName, setVName] = useState("");
  const [vPlatform, setVPlatform] = useState("");
  const [vUrl, setVUrl] = useState("");
  const [vType, setVType] = useState<"manual" | "rss" | "json">("manual");

  // New local user
  const [uName, setUName] = useState("");
  const [uDisplay, setUDisplay] = useState("");
  const [uPass, setUPass] = useState("");
  const [uMsg, setUMsg] = useState<string | null>(null);

  const load = useCallback(async () => {
    const [sRes, vRes, aRes] = await Promise.all([
      fetch("/api/settings", { cache: "no-store" }),
      fetch("/api/vendors", { cache: "no-store" }),
      fetch("/api/auth/status", { cache: "no-store" }),
    ]);
    if (sRes.ok) {
      const sd = await sRes.json();
      setSettings(sd.settings);
      if (Array.isArray(sd.webhooks)) setWebhooks(sd.webhooks);
      if (typeof sd.maxWebhooks === "number") setMaxWebhooks(sd.maxWebhooks);
      if (Array.isArray(sd.alertOptions)) setAlertOptions(sd.alertOptions);
      if (Array.isArray(sd.aiProvidersStatus)) setAiProviders(sd.aiProvidersStatus);
    }
    if (vRes.ok) {
      const vd = await vRes.json();
      setVendors(vd.items ?? []);
    }
    if (aRes.ok) {
      const ad = await aRes.json();
      setUsers(ad.users ?? []);
      setIsAdmin(ad.user?.role === "admin");
      setTotpEnabled(Boolean(ad.user?.totpEnabled));
      setEmailOtpConfigured(Boolean(ad.emailOtpConfigured));
      setEmailProvider(ad.emailProvider ?? null);
      setHasRecoveryEmail(Boolean(ad.user?.hasRecoveryEmail));
      setRecoveryEmailMasked(ad.user?.recoveryEmailMasked ?? null);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!settings) return;
    setSaveMsg(null);
    setErrMsg(null);
    const res = await fetch("/api/settings", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(settings),
    });
    const d = await res.json();
    if (!res.ok) {
      setErrMsg(d.error || "Failed to save settings");
    } else {
      setSettings(d.settings);
      setSaveMsg("Settings saved");
      setTimeout(() => setSaveMsg(null), 2500);
    }
  };

  const toggleAlertEvent = (key: string) => {
    if (!settings) return;
    const current = new Set(settings.alertEvents ?? []);
    if (current.has(key)) current.delete(key);
    else current.add(key);
    setSettings({ ...settings, alertEvents: Array.from(current) });
  };

  const enabledWebhookCount = webhooks.filter((w) => w.enabled).length;

  const handleAddWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newWebhookUrl.trim()) return;
    setSavingWebhook(true);
    setWebhookMsg(null);
    setAlertTestMsg(null);
    try {
      const res = await fetch("/api/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          addWebhook: {
            label: newWebhookLabel.trim() || undefined,
            url: newWebhookUrl.trim(),
            type: newWebhookType,
          },
        }),
      });
      const d = await res.json();
      if (!res.ok) {
        setWebhookMsg({ kind: "err", text: d.error || "Could not add webhook" });
      } else {
        setNewWebhookLabel("");
        setNewWebhookUrl("");
        setNewWebhookType("auto");
        setShowWebhookInput(false);
        if (Array.isArray(d.webhooks)) setWebhooks(d.webhooks);
        setWebhookMsg({
          kind: "ok",
          text: "Webhook encrypted and added. Plaintext input cleared.",
        });
      }
    } catch {
      setWebhookMsg({ kind: "err", text: "Network error adding webhook" });
    } finally {
      setSavingWebhook(false);
    }
  };

  const handleToggleWebhook = async (item: WebhookItemDTO) => {
    if (item.source !== "settings") return;
    setBusyWebhookId(item.id);
    setWebhookMsg(null);
    try {
      const res = await fetch("/api/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          updateWebhook: { id: item.id, enabled: !item.enabled },
        }),
      });
      const d = await res.json();
      if (!res.ok) {
        setWebhookMsg({ kind: "err", text: d.error || "Could not update webhook" });
      } else if (Array.isArray(d.webhooks)) {
        setWebhooks(d.webhooks);
      }
    } catch {
      setWebhookMsg({ kind: "err", text: "Network error updating webhook" });
    } finally {
      setBusyWebhookId(null);
    }
  };

  const handleRemoveWebhook = async (item: WebhookItemDTO) => {
    if (item.source !== "settings") return;
    setBusyWebhookId(item.id);
    setWebhookMsg(null);
    setAlertTestMsg(null);
    try {
      const res = await fetch("/api/settings", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ removeWebhookId: item.id }),
      });
      const d = await res.json();
      if (!res.ok) {
        setWebhookMsg({ kind: "err", text: d.error || "Could not remove webhook" });
      } else {
        if (Array.isArray(d.webhooks)) setWebhooks(d.webhooks);
        setWebhookMsg({ kind: "ok", text: `Removed "${item.label}".` });
      }
    } catch {
      setWebhookMsg({ kind: "err", text: "Network error removing webhook" });
    } finally {
      setBusyWebhookId(null);
    }
  };

  const handleTestAlert = async (webhookId?: string) => {
    if (webhookId) setBusyWebhookId(webhookId);
    else setTestingAlert(true);
    setAlertTestMsg(null);
    try {
      const res = await fetch("/api/alerts/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(webhookId ? { webhookId } : {}),
      });
      const d = await res.json();
      if (!res.ok) {
        const detail =
          Array.isArray(d.results) && d.results.length > 0
            ? d.results.map((r: { label: string; reason: string }) => `${r.label}: ${r.reason}`).join(" · ")
            : d.error || d.reason || "Test alert failed";
        setAlertTestMsg(detail);
      } else {
        const detail =
          Array.isArray(d.results) && d.results.length > 0
            ? d.results.map((r: { label: string; reason: string }) => `${r.label}: ${r.reason}`).join(" · ")
            : d.reason || "Test alert delivered";
        setAlertTestMsg(detail);
      }
    } catch {
      setAlertTestMsg("Network error while testing webhook");
    } finally {
      setBusyWebhookId(null);
      setTestingAlert(false);
    }
  };

  const handleAddVendor = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!vName.trim()) return;
    const res = await fetch("/api/vendors", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: vName,
        platform: vPlatform,
        feedUrl: vUrl || null,
        feedType: vType,
      }),
    });
    if (res.ok) {
      setVName("");
      setVPlatform("");
      setVUrl("");
      load();
    }
  };

  const handleDeleteVendor = async (id: string) => {
    await fetch(`/api/vendors?id=${encodeURIComponent(id)}`, { method: "DELETE" });
    load();
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setUMsg(null);
    const res = await fetch("/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: uName,
        displayName: uDisplay,
        password: uPass,
        role: users.length === 0 ? "admin" : "analyst",
      }),
    });
    const d = await res.json();
    if (!res.ok) {
      setUMsg(d.error || "Could not create user");
    } else {
      setUMsg(`Created user '${d.user.username}'`);
      setUName("");
      setUDisplay("");
      setUPass("");
      load();
    }
  };

  if (!settings) {
    return <div className="card p-8 text-sm text-fg-muted">Loading settings…</div>;
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="flex items-center gap-2 text-xl font-bold tracking-tight text-fg">
          <Settings className="h-5 w-5 text-accent" />
          Settings &amp; Auth
        </h1>
        <p className="mt-1 text-sm text-fg-muted">
          SLA thresholds, sync window, KEV source priority, custom corporate vendors, and admin authentication.
        </p>
      </div>

      {!isAdmin && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-500/30 bg-amber-500/[0.07] px-4 py-3 text-xs text-fg">
          <span className="inline-flex items-center gap-2">
            <Lock className="h-4 w-4 text-amber-400" />
            <span>
              Viewing in <strong>public read-only mode</strong>. Sign in as Admin to save settings, manage vendors, or create accounts.
            </span>
          </span>
          <Link href="/login" className="btn-secondary h-7 px-2.5 py-0 text-[11px]">
            Admin Sign In
          </Link>
        </div>
      )}

      {/* General & SLA Settings */}
      <form onSubmit={handleSaveSettings} className="card p-5 space-y-4 text-xs">
        <h2 className="text-sm font-semibold text-fg">General, Sync &amp; SLA Configuration</h2>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label className="mb-1 block text-fg-muted">UI Theme</label>
            <select
              value={theme}
              onChange={(e) => {
                const next = e.target.value === "light" ? "light" : "dark";
                setTheme(next);
                setSettings({ ...settings, defaultTheme: next });
              }}
              className="input-field"
            >
              <option value="dark">Dark (Warm Charcoal / AI Studio)</option>
              <option value="light">Light (Warm Alabaster Paper)</option>
            </select>
          </div>
          <div>
            <label className="mb-1 block text-fg-muted">Default Live Sync Window</label>
            <select
              value={settings.syncWindowDays}
              onChange={(e) =>
                setSettings({
                  ...settings,
                  syncWindowDays: Number(e.target.value) as 30 | 90 | 180 | 365,
                })
              }
              className="input-field"
            >
              <option value={30}>30 days</option>
              <option value={90}>90 days (Recommended)</option>
              <option value={180}>180 days</option>
              <option value={365}>365 days</option>
            </select>
          </div>
          <div>
            <label className="mb-1 block text-fg-muted">CISA KEV Primary Feed</label>
            <select
              value={settings.kevSourcePrimary}
              onChange={(e) =>
                setSettings({
                  ...settings,
                  kevSourcePrimary: e.target.value === "cisa" ? "cisa" : "github",
                })
              }
              className="input-field"
            >
              <option value="github">cisagov/kev-data (GitHub)</option>
              <option value="cisa">cisa.gov Official Feed</option>
            </select>
          </div>
          <div>
            <label className="mb-1 block text-fg-muted">Default Analyst Name</label>
            <input
              value={settings.analystName}
              onChange={(e) => setSettings({ ...settings, analystName: e.target.value })}
              className="input-field"
            />
          </div>
        </div>

        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          <div>
            <label className="mb-1 block text-fg-muted">Critical SLA (days)</label>
            <input
              type="number"
              min={1}
              value={settings.slaCriticalDays}
              onChange={(e) =>
                setSettings({ ...settings, slaCriticalDays: Number(e.target.value) })
              }
              className="input-field font-mono"
            />
          </div>
          <div>
            <label className="mb-1 block text-fg-muted">Important SLA (days)</label>
            <input
              type="number"
              min={1}
              value={settings.slaImportantDays}
              onChange={(e) =>
                setSettings({ ...settings, slaImportantDays: Number(e.target.value) })
              }
              className="input-field font-mono"
            />
          </div>
          <div>
            <label className="mb-1 block text-fg-muted">Moderate SLA (days)</label>
            <input
              type="number"
              min={1}
              value={settings.slaModerateDays}
              onChange={(e) =>
                setSettings({ ...settings, slaModerateDays: Number(e.target.value) })
              }
              className="input-field font-mono"
            />
          </div>
          <div>
            <label className="mb-1 block text-fg-muted">Low SLA (days)</label>
            <input
              type="number"
              min={1}
              value={settings.slaLowDays}
              onChange={(e) =>
                setSettings({ ...settings, slaLowDays: Number(e.target.value) })
              }
              className="input-field font-mono"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-3">
          <label className="flex items-center gap-2.5 text-fg">
            <input
              type="checkbox"
              checked={settings.authEnabled}
              onChange={(e) =>
                setSettings({ ...settings, authEnabled: e.target.checked })
              }
            />
            <span className="font-medium">
              Require lightweight local login (PostgreSQL accounts + session cookie)
            </span>
          </label>
          <div className="flex items-center gap-3">
            {errMsg && <span className="text-rose-400">{errMsg}</span>}
            {saveMsg && <span className="text-emerald-400">{saveMsg}</span>}
            <button type="submit" className="btn-primary text-xs">
              <Save className="h-3.5 w-3.5" /> Save Settings
            </button>
          </div>
        </div>
      </form>

      {/* Admin Security — 2FA (TOTP + Email OTP Backup) & Change Password */}
      <AdminSecurityCard
        isAdmin={isAdmin}
        totpEnabled={totpEnabled}
        emailOtpConfigured={emailOtpConfigured}
        emailProvider={emailProvider}
        hasRecoveryEmail={hasRecoveryEmail}
        recoveryEmailMasked={recoveryEmailMasked}
        onStatusChange={load}
      />

      {/* Webhook Alert Preferences (multiple encrypted DB URLs with masking + env-var support) */}
      <div className="card p-5 space-y-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Bell className="h-4 w-4 text-accent" />
            <h2 className="text-sm font-semibold text-fg">Webhook Alert Preferences</h2>
            {isAdmin && (
              <span
                className={`rounded border px-2 py-0.5 font-mono text-[10px] ${
                  enabledWebhookCount > 0
                    ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                    : "border-border bg-surface-elevated text-fg-subtle"
                }`}
              >
                {enabledWebhookCount > 0
                  ? `${enabledWebhookCount} active (${webhooks.length}/${maxWebhooks})`
                  : "Not configured"}
              </span>
            )}
          </div>
          {isAdmin && (
            <button
              type="button"
              onClick={() => handleTestAlert()}
              disabled={testingAlert || enabledWebhookCount === 0}
              className="btn-secondary h-7 px-3 py-0 text-[11px] disabled:opacity-50"
            >
              <Send className="h-3 w-3" />
              {testingAlert ? "Sending…" : enabledWebhookCount > 1 ? `Test All (${enabledWebhookCount})` : "Send Test Alert"}
            </button>
          )}
        </div>

        <p className="text-fg-muted">
          Add multiple Discord, Slack, Microsoft Teams, Telegram (<code className="font-mono text-fg">https://api.telegram.org/bot&lt;TOKEN&gt;/sendMessage?chat_id=&lt;ID&gt;</code>), or generic <code className="font-mono text-fg">https://</code> destinations (up to {maxWebhooks}). URLs are stored encrypted with AES-256-GCM in PostgreSQL and always masked after saving. Every enabled webhook receives one bundled digest in parallel per sync run (SSRF-guarded, 4s timeout each).
        </p>

        {isAdmin && (
          <div className="rounded-lg border border-border bg-surface-elevated/40 p-4 space-y-3">
            {webhooks.length > 0 && (
              <div className="divide-y divide-border-subtle rounded-md border border-border bg-bg">
                {webhooks.map((wh) => (
                  <div
                    key={wh.id}
                    className={`flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 ${
                      wh.enabled ? "" : "opacity-60"
                    }`}
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Lock className={`h-3 w-3 shrink-0 ${wh.enabled ? "text-emerald-400" : "text-fg-subtle"}`} />
                        <span className="font-semibold text-fg">{wh.label}</span>
                        <span className="rounded border border-border bg-surface-elevated px-1.5 py-0.5 font-mono text-[9px] uppercase text-fg-muted">
                          {wh.type}
                        </span>
                        <span className="rounded border border-border bg-surface-elevated px-1.5 py-0.5 font-mono text-[9px] uppercase text-fg-subtle">
                          {wh.source === "settings" ? "Encrypted DB" : "Env Var"}
                        </span>
                        {!wh.enabled && (
                          <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[9px] uppercase text-amber-400">
                            Paused
                          </span>
                        )}
                      </div>
                      <div className="truncate font-mono text-[11px] text-fg-subtle select-all">
                        {wh.maskedUrl}
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      {wh.source === "settings" && (
                        <button
                          type="button"
                          onClick={() => handleToggleWebhook(wh)}
                          disabled={busyWebhookId === wh.id}
                          className="btn-secondary h-7 px-2.5 py-0 text-[11px] disabled:opacity-50"
                        >
                          {wh.enabled ? "Pause" : "Enable"}
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => handleTestAlert(wh.id)}
                        disabled={busyWebhookId === wh.id}
                        className="btn-secondary h-7 px-2.5 py-0 text-[11px] disabled:opacity-50"
                      >
                        <Send className="h-3 w-3" />
                        {busyWebhookId === wh.id ? "Sending…" : "Test"}
                      </button>
                      {wh.source === "settings" && (
                        <button
                          type="button"
                          onClick={() => handleRemoveWebhook(wh)}
                          disabled={busyWebhookId === wh.id}
                          aria-label={`Remove ${wh.label}`}
                          className="text-fg-subtle hover:text-rose-400 disabled:opacity-50"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}

            <form onSubmit={handleAddWebhook} className="grid grid-cols-1 gap-3 sm:grid-cols-12 sm:items-end">
              <div className="sm:col-span-3">
                <label className="mb-1 block text-fg-muted">Label</label>
                <input
                  type="text"
                  maxLength={60}
                  value={newWebhookLabel}
                  onChange={(e) => setNewWebhookLabel(e.target.value)}
                  placeholder="e.g. Telegram Ops"
                  className="input-field text-[11px]"
                />
              </div>
              <div className="sm:col-span-5">
                <label className="mb-1 block text-fg-muted">Webhook URL (HTTPS only)</label>
                <div className="relative">
                  <input
                    required
                    type={showWebhookInput ? "url" : "password"}
                    value={newWebhookUrl}
                    onChange={(e) => setNewWebhookUrl(e.target.value)}
                    placeholder={
                      newWebhookType === "telegram"
                        ? "https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<ID>&message_thread_id=<THREAD_ID>"
                        : "https://discord.com/api/webhooks/..."
                    }
                    autoComplete="off"
                    spellCheck={false}
                    className="input-field pr-9 font-mono text-[11px]"
                  />
                  <button
                    type="button"
                    onClick={() => setShowWebhookInput((v) => !v)}
                    aria-label={showWebhookInput ? "Hide webhook URL" : "Show webhook URL"}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-fg-subtle hover:text-fg"
                  >
                    {showWebhookInput ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  </button>
                </div>
              </div>
              <div className="sm:col-span-2">
                <label className="mb-1 block text-fg-muted">Format</label>
                <select
                  value={newWebhookType}
                  onChange={(e) =>
                    setNewWebhookType(
                      e.target.value as "auto" | "discord" | "slack" | "teams" | "telegram" | "generic"
                    )
                  }
                  className="input-field"
                >
                  <option value="auto">Auto-detect</option>
                  <option value="telegram">Telegram Bot</option>
                  <option value="discord">Discord</option>
                  <option value="slack">Slack</option>
                  <option value="teams">Teams</option>
                  <option value="generic">Generic JSON</option>
                </select>
              </div>
              <div className="sm:col-span-2">
                <button
                  type="submit"
                  disabled={savingWebhook || !newWebhookUrl.trim() || webhooks.length >= maxWebhooks}
                  className="btn-primary w-full justify-center text-xs disabled:opacity-45"
                >
                  <Plus className="h-3.5 w-3.5" />
                  {savingWebhook ? "Adding…" : "Add"}
                </button>
              </div>
            </form>

            {webhookMsg && (
              <div className={webhookMsg.kind === "ok" ? "text-emerald-400" : "text-rose-400"}>
                {webhookMsg.text}
              </div>
            )}
          </div>
        )}

        {alertTestMsg && (
          <div className="rounded border border-border bg-surface-elevated px-3 py-2 text-fg">
            {alertTestMsg}
          </div>
        )}

        {isAdmin && alertOptions.length > 0 ? (
          <>
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
              {alertOptions.map((opt) => {
                const checked = (settings.alertEvents ?? []).includes(opt.key);
                return (
                  <label
                    key={opt.key}
                    className={`flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 transition-colors ${
                      checked
                        ? "border-accent/40 bg-accent-soft/60"
                        : "border-border bg-surface-elevated/40 hover:bg-surface-elevated"
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleAlertEvent(opt.key)}
                      className="mt-0.5"
                    />
                    <span className="min-w-0">
                      <span className="block font-medium text-fg">{opt.label}</span>
                      <span className="block text-[11px] text-fg-subtle">{opt.description}</span>
                    </span>
                  </label>
                );
              })}
            </div>
            <div className="flex justify-end border-t border-border pt-3">
              <button
                type="button"
                onClick={handleSaveSettings}
                className="btn-primary text-xs"
              >
                <Save className="h-3.5 w-3.5" /> Save Alert Preferences
              </button>
            </div>
          </>
        ) : (
          <p className="text-[11px] text-fg-subtle">
            Sign in as Admin to customize alert event checkboxes and send a test webhook.
          </p>
        )}
      </div>

      {/* AI-Assisted RAG Provider (Admin-only, env-var API keys only) */}
      <div className="card p-5 space-y-4 text-xs">
        <div className="flex items-center gap-2">
          <Sparkles className="h-4 w-4 text-accent" />
          <h2 className="text-sm font-semibold text-fg">AI-Assisted RAG Provider (Admin Drawer)</h2>
        </div>
        <p className="text-fg-muted">
          Powers the <strong className="text-fg">Ask a question</strong> drawer for authenticated admins only. Guests are strictly limited to deterministic PostgreSQL lookups with zero LLM calls. API keys are read strictly from environment variables and never stored in Postgres.
        </p>

        {isAdmin ? (
          <>
            <div className="flex flex-wrap items-end gap-3">
              <div className="min-w-[240px]">
                <label className="mb-1 block text-fg-muted">Active Provider Preference</label>
                <select
                  value={settings.aiProvider || "auto"}
                  onChange={(e) => setSettings({ ...settings, aiProvider: e.target.value })}
                  className="input-field"
                >
                  <option value="auto">Auto (first configured provider)</option>
                  <option value="gemini">Google Gemini</option>
                  <option value="openai">OpenAI</option>
                  <option value="anthropic">Anthropic Claude</option>
                  <option value="openrouter">OpenRouter</option>
                  <option value="custom">Custom / Local (Ollama, LM Studio, vLLM)</option>
                  <option value="none">Disabled (DB lookups only for everyone)</option>
                </select>
              </div>
              <button
                type="button"
                onClick={handleSaveSettings}
                className="btn-primary text-xs"
              >
                <Save className="h-3.5 w-3.5" /> Save AI Preference
              </button>
            </div>

            {aiProviders.length > 0 && (
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                {aiProviders.map((p) => (
                  <div
                    key={p.key}
                    className="rounded-lg border border-border bg-surface-elevated/40 p-3 space-y-1"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium text-fg">{p.label}</span>
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[9px] uppercase ${
                          p.configured
                            ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                            : "border-border text-fg-subtle"
                        }`}
                      >
                        {p.configured ? "Configured" : "Not set"}
                      </span>
                    </div>
                    <div className="font-mono text-[10px] text-fg-muted">Model: {p.model}</div>
                    <div className="font-mono text-[10px] text-fg-subtle">Env: {p.envHint}</div>
                  </div>
                ))}
              </div>
            )}
          </>
        ) : (
          <p className="text-[11px] text-fg-subtle">
            Sign in as Admin to view provider status and choose the active RAG model.
          </p>
        )}
      </div>

      {/* Local Accounts */}
      <div className="card p-5 space-y-4 text-xs">
        <div className="flex items-center gap-2">
          <Shield className="h-4 w-4 text-sky-400" />
          <h2 className="text-sm font-semibold text-fg">Local Team Accounts (Optional)</h2>
        </div>

        <form onSubmit={handleCreateUser} className="grid grid-cols-1 gap-3 sm:grid-cols-4">
          <input
            required
            value={uName}
            onChange={(e) => setUName(e.target.value)}
            className="input-field"
            placeholder="Username (e.g. admin)"
          />
          <input
            required
            value={uDisplay}
            onChange={(e) => setUDisplay(e.target.value)}
            className="input-field"
            placeholder="Display Name"
          />
          <input
            required
            type="password"
            minLength={6}
            value={uPass}
            onChange={(e) => setUPass(e.target.value)}
            className="input-field"
            placeholder="Password (min 6 chars)"
          />
          <button type="submit" className="btn-secondary text-xs">
            <UserPlus className="h-3.5 w-3.5" /> Create Account
          </button>
        </form>
        {uMsg && <div className="text-sky-400">{uMsg}</div>}

        {users.length > 0 && (
          <div className="divide-y divide-border-subtle rounded-lg border border-border">
            {users.map((u) => (
              <div key={u.id} className="flex items-center justify-between px-3 py-2">
                <div>
                  <span className="font-semibold text-fg">{u.displayName}</span>{" "}
                  <span className="font-mono text-fg-subtle">(@{u.username})</span>
                </div>
                <span className="rounded border border-border bg-surface-elevated px-2 py-0.5 uppercase text-[10px] text-fg-muted">
                  {u.role}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Custom Corporate Vendors */}
      <div className="card p-5 space-y-4 text-xs">
        <h2 className="text-sm font-semibold text-fg">
          Custom Corporate Vendors (&ldquo;else corporate environments&rdquo;)
        </h2>

        <form onSubmit={handleAddVendor} className="grid grid-cols-1 gap-3 sm:grid-cols-5">
          <input
            required
            value={vName}
            onChange={(e) => setVName(e.target.value)}
            className="input-field"
            placeholder="Vendor (e.g. Palo Alto)"
          />
          <input
            value={vPlatform}
            onChange={(e) => setVPlatform(e.target.value)}
            className="input-field"
            placeholder="Platform (PAN-OS)"
          />
          <input
            value={vUrl}
            onChange={(e) => setVUrl(e.target.value)}
            className="input-field"
            placeholder="Advisory URL / RSS (opt.)"
          />
          <select
            value={vType}
            onChange={(e) => setVType(e.target.value as "manual" | "rss" | "json")}
            className="input-field"
          >
            <option value="manual">Manual / Import</option>
            <option value="rss">RSS Reference</option>
            <option value="json">JSON Reference</option>
          </select>
          <button type="submit" className="btn-secondary text-xs">
            <Plus className="h-3.5 w-3.5" /> Add Vendor
          </button>
        </form>

        <div className="divide-y divide-border-subtle rounded-lg border border-border">
          {vendors.map((v) => (
            <div key={v.id} className="flex items-center justify-between px-3 py-2.5">
              <div>
                <div className="font-semibold text-fg">{v.name}</div>
                <div className="text-[11px] text-fg-subtle">
                  {v.platform || "Corporate environment"} · {v.feedType}
                  {v.feedUrl ? ` · ${v.feedUrl}` : ""}
                </div>
              </div>
              <button
                type="button"
                onClick={() => handleDeleteVendor(v.id)}
                className="text-fg-subtle hover:text-rose-400"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
