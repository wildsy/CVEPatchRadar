"use client";

import React, { Suspense, useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import {
  FileSpreadsheet,
  Download,
  Printer,
  PackageCheck,
  CalendarDays,
  RefreshCw,
  ExternalLink,
  Search,
} from "lucide-react";
import { CORE_VENDORS, TRIAGE_STATUSES, type AdvisoryDTO } from "@/lib/types";
import type { PatchGroupSummary } from "@/lib/export/patch-assessment";
import type { PatchTuesdayReportDTO } from "@/lib/patch-tuesday";
import { SeverityBadge, VendorBadge, StatusBadge, KevBadge } from "@/components/Badges";
import { formatDate } from "@/lib/utils";

type ReportTab = "cves" | "patches" | "patch-tuesday";

function ReportsContent() {
  const sp = useSearchParams();
  const initialTab = sp.get("tab");
  const [tab, setTab] = useState<ReportTab>(
    initialTab === "patches"
      ? "patches"
      : initialTab === "patch-tuesday"
      ? "patch-tuesday"
      : "cves"
  );

  // Approach 1: By CVE / Advisory
  const [vendor, setVendor] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [status, setStatus] = useState("all");
  const [kevOnly, setKevOnly] = useState(false);
  const [items, setItems] = useState<AdvisoryDTO[]>([]);

  // Approach 2: By Patch Advisory (KB / RHSA / ELSA / DSA)
  const [patches, setPatches] = useState<PatchGroupSummary[]>([]);
  const [patchSearch, setPatchSearch] = useState("");
  const [patchesLoaded, setPatchesLoaded] = useState(false);

  // Auto Patch Tuesday Rollups
  const [ptReports, setPtReports] = useState<PatchTuesdayReportDTO[]>([]);
  const [ptLoaded, setPtLoaded] = useState(false);
  const [isAdmin, setIsAdmin] = useState(false);
  const [generatingPt, setGeneratingPt] = useState(false);
  const [ptMsg, setPtMsg] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/auth/status", { cache: "no-store" })
      .then((r) => r.json())
      .then((d) => setIsAdmin(d.user?.role === "admin"))
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (tab !== "cves") return;
    const params = new URLSearchParams();
    if (vendor !== "all") params.set("vendor", vendor);
    if (severity !== "all") params.set("severity", severity);
    if (status !== "all") params.set("status", status);
    if (kevOnly) params.set("kev", "true");
    fetch(`/api/advisories?${params.toString()}`, { cache: "no-store" })
      .then((r) => r.json())
      .then((d) => setItems(d.items ?? []));
  }, [tab, vendor, severity, status, kevOnly]);

  useEffect(() => {
    if (tab !== "patches" || patchesLoaded) return;
    fetch("/api/patches", { cache: "no-store" })
      .then((r) => r.json())
      .then((d) => {
        setPatches(d.patches ?? []);
        setPatchesLoaded(true);
      });
  }, [tab, patchesLoaded]);

  const loadPatchTuesday = useCallback(async () => {
    const res = await fetch("/api/patch-tuesday", { cache: "no-store" });
    if (res.ok) {
      const d = await res.json();
      setPtReports(d.reports ?? []);
    }
    setPtLoaded(true);
  }, []);

  useEffect(() => {
    if (tab === "patch-tuesday" && !ptLoaded) {
      loadPatchTuesday();
    }
  }, [tab, ptLoaded, loadPatchTuesday]);

  const handleGeneratePt = async () => {
    setGeneratingPt(true);
    setPtMsg(null);
    try {
      const res = await fetch("/api/patch-tuesday/generate", { method: "POST" });
      const d = await res.json();
      if (!res.ok) {
        setPtMsg(d.error || "Failed to generate Patch Tuesday rollup");
      } else {
        setPtMsg(`Generated ${d.report?.cycleLabel ?? "latest Patch Tuesday"} (${d.report?.summary?.totalCves ?? 0} CVEs)`);
        await loadPatchTuesday();
      }
    } catch {
      setPtMsg("Network error while generating report");
    } finally {
      setGeneratingPt(false);
    }
  };

  const filteredPatches = useMemo(() => {
    const q = patchSearch.trim().toLowerCase();
    if (!q) return patches;
    return patches.filter(
      (p) =>
        p.patchRef.toLowerCase().includes(q) ||
        p.sampleCves.some((c) => c.toLowerCase().includes(q)) ||
        p.affectedProducts.some((pr) => pr.toLowerCase().includes(q))
    );
  }, [patches, patchSearch]);

  const buildExportUrl = (format: "csv" | "json") => {
    const params = new URLSearchParams({ format });
    if (vendor !== "all") params.set("vendor", vendor);
    if (severity !== "all") params.set("severity", severity);
    if (status !== "all") params.set("status", status);
    if (kevOnly) params.set("kev", "true");
    return `/api/export?${params.toString()}`;
  };

  const critCount = items.filter((a) => a.severity === "Critical").length;
  const kevCount = items.filter((a) => a.isKev).length;
  const patchedCount = items.filter((a) => a.triageStatus === "Patched").length;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3 no-print">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-bold tracking-tight text-fg">
            <FileSpreadsheet className="h-5 w-5 text-accent" />
            Reports &amp; Assessments
          </h1>
          <p className="mt-1 text-sm text-fg-muted">
            Generate client assessments by CVE, by Patch Advisory (KB / RHSA / ELSA / DSA), or automated Patch Tuesday cycle rollups.
          </p>
        </div>

        {tab === "cves" && (
          <div className="flex flex-wrap items-center gap-2">
            <a href={buildExportUrl("csv")} className="btn-secondary text-xs">
              <Download className="h-3.5 w-3.5" /> CSV Export
            </a>
            <a href={buildExportUrl("json")} className="btn-secondary text-xs">
              <Download className="h-3.5 w-3.5" /> JSON Export
            </a>
            <button
              type="button"
              onClick={() => window.print()}
              className="btn-primary text-xs"
            >
              <Printer className="h-3.5 w-3.5" /> Print Summary
            </button>
          </div>
        )}

        {tab === "patch-tuesday" && isAdmin && (
          <button
            type="button"
            onClick={handleGeneratePt}
            disabled={generatingPt}
            className="btn-primary text-xs"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${generatingPt ? "animate-spin" : ""}`} />
            {generatingPt ? "Generating…" : "Generate Latest Patch Tuesday"}
          </button>
        )}
      </div>

      {/* Mode Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-border pb-2.5 no-print">
        <button
          type="button"
          onClick={() => setTab("cves")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors ${
            tab === "cves"
              ? "border border-accent/30 bg-accent-soft text-accent"
              : "text-fg-muted hover:bg-surface-elevated hover:text-fg"
          }`}
        >
          <FileSpreadsheet className="h-3.5 w-3.5" />
          By CVE / Advisory
        </button>
        <button
          type="button"
          onClick={() => setTab("patches")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors ${
            tab === "patches"
              ? "border border-accent/30 bg-accent-soft text-accent"
              : "text-fg-muted hover:bg-surface-elevated hover:text-fg"
          }`}
        >
          <PackageCheck className="h-3.5 w-3.5" />
          By Patch Advisory (KB / RHSA / ELSA / DSA)
        </button>
        <button
          type="button"
          onClick={() => setTab("patch-tuesday")}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors ${
            tab === "patch-tuesday"
              ? "border border-accent/30 bg-accent-soft text-accent"
              : "text-fg-muted hover:bg-surface-elevated hover:text-fg"
          }`}
        >
          <CalendarDays className="h-3.5 w-3.5" />
          Patch Tuesday Rollups
        </button>
      </div>

      {/* Tab 1: By CVE / Advisory */}
      {tab === "cves" && (
        <>
          <div className="card grid grid-cols-1 gap-3 p-3.5 text-xs sm:grid-cols-4 no-print">
            <select value={vendor} onChange={(e) => setVendor(e.target.value)} className="input-field">
              <option value="all">All Vendors</option>
              {CORE_VENDORS.map((v) => (
                <option key={v.key} value={v.key}>
                  {v.label}
                </option>
              ))}
            </select>
            <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="input-field">
              <option value="all">All Severities</option>
              <option>Critical</option>
              <option>Important</option>
              <option>Moderate</option>
              <option>Low</option>
            </select>
            <select value={status} onChange={(e) => setStatus(e.target.value)} className="input-field">
              <option value="all">All Statuses</option>
              {TRIAGE_STATUSES.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
            <label className="flex items-center gap-2 rounded-lg border border-border bg-surface-elevated px-3 py-2 text-fg-muted">
              <input
                type="checkbox"
                checked={kevOnly}
                onChange={(e) => setKevOnly(e.target.checked)}
              />
              CISA KEV Only
            </label>
          </div>

          <div className="card p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between border-b border-border pb-3">
              <div>
                <h2 className="text-base font-bold text-fg">
                  CVEPatchRadar — CVE &amp; Patch Advisory Executive Report
                </h2>
                <p className="text-xs text-fg-subtle">
                  Generated {new Date().toLocaleString()} · {items.length} advisories in scope
                </p>
              </div>
              <div className="flex gap-4 font-mono text-xs">
                <span>
                  Critical: <strong className="text-rose-400">{critCount}</strong>
                </span>
                <span>
                  KEV: <strong className="text-orange-400">{kevCount}</strong>
                </span>
                <span>
                  Patched: <strong className="text-emerald-400">{patchedCount}</strong>
                </span>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border bg-surface-elevated text-[10px] uppercase tracking-wider text-fg-subtle">
                  <tr>
                    <th className="px-3 py-2">Advisory</th>
                    <th className="px-3 py-2">Vendor</th>
                    <th className="px-3 py-2">Severity</th>
                    <th className="px-3 py-2">CVEs</th>
                    <th className="px-3 py-2">Patch/KB</th>
                    <th className="px-3 py-2">Status</th>
                    <th className="px-3 py-2">Published</th>
                    <th className="px-3 py-2 text-right no-print">Assess</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle">
                  {items.map((a) => (
                    <tr key={a.id}>
                      <td className="px-3 py-2">
                        <div className="flex items-center gap-1.5 font-mono font-semibold text-fg">
                          <Link href={`/advisories/${a.id}`} className="hover:text-accent">
                            {a.externalId}
                          </Link>
                          {a.isKev && <KevBadge />}
                        </div>
                        <div className="max-w-xs truncate text-[11px] text-fg-muted">
                          {a.title}
                        </div>
                      </td>
                      <td className="px-3 py-2">
                        <VendorBadge vendor={a.vendor} customVendorName={a.customVendorName} />
                      </td>
                      <td className="px-3 py-2">
                        <SeverityBadge severity={a.severity} />
                      </td>
                      <td className="px-3 py-2 font-mono text-[10px] text-fg-muted">
                        {a.cves.slice(0, 2).join(", ") || "—"}
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-fg">
                        {a.kbId || a.patchVersion || "—"}
                      </td>
                      <td className="px-3 py-2">
                        <StatusBadge status={a.triageStatus} />
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap text-fg-muted">
                        {formatDate(a.publishedAt)}
                      </td>
                      <td className="px-3 py-2 text-right whitespace-nowrap no-print">
                        <Link
                          href={`/advisories/${a.id}/report`}
                          className="inline-flex items-center gap-1 text-[11px] font-medium text-accent hover:underline"
                        >
                          Report <ExternalLink className="h-3 w-3" />
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {/* Tab 2: By Patch Advisory */}
      {tab === "patches" && (
        <div className="space-y-4">
          <div className="card flex items-center gap-2.5 p-3 text-xs">
            <Search className="h-4 w-4 text-fg-subtle shrink-0" />
            <input
              value={patchSearch}
              onChange={(e) => setPatchSearch(e.target.value)}
              placeholder="Filter by KB5143584, RHSA-2026:..., ELSA-..., DSA-..., CVE, or product…"
              className="w-full bg-transparent text-fg placeholder:text-fg-subtle focus:outline-none"
            />
            <span className="shrink-0 font-mono text-[11px] text-fg-subtle">
              {filteredPatches.length} patches
            </span>
          </div>

          <div className="card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-border bg-surface-elevated text-[10px] uppercase tracking-wider text-fg-subtle">
                  <tr>
                    <th className="px-4 py-2.5">Patch Advisory</th>
                    <th className="px-3 py-2.5">Vendor</th>
                    <th className="px-3 py-2.5">Peak Severity</th>
                    <th className="px-3 py-2.5">CVEs</th>
                    <th className="px-3 py-2.5">Max CVSS</th>
                    <th className="px-3 py-2.5">Max EPSS</th>
                    <th className="px-3 py-2.5">Published</th>
                    <th className="px-4 py-2.5 text-right">Assessment</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border-subtle">
                  {!patchesLoaded ? (
                    <tr>
                      <td colSpan={8} className="px-4 py-8 text-center text-fg-muted">
                        Grouping advisories by KB / RHSA / ELSA / DSA…
                      </td>
                    </tr>
                  ) : filteredPatches.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="px-4 py-8 text-center text-fg-muted">
                        No patch advisories match that filter.
                      </td>
                    </tr>
                  ) : (
                    filteredPatches.slice(0, 120).map((p) => (
                      <tr key={p.patchRef} className="hover:bg-surface-elevated/40">
                        <td className="px-4 py-2.5">
                          <div className="flex items-center gap-1.5 font-mono font-semibold text-accent">
                            <Link href={`/patches/${encodeURIComponent(p.patchRef)}/report`} className="hover:underline">
                              {p.patchRef}
                            </Link>
                            {p.hasKev && <KevBadge />}
                            {p.isOob && (
                              <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[9px] font-semibold uppercase text-amber-400">
                                OOB
                              </span>
                            )}
                          </div>
                          <div className="max-w-xs truncate text-[11px] text-fg-subtle">
                            {p.affectedProducts.slice(0, 2).join(", ") || p.sampleCves.slice(0, 2).join(", ")}
                          </div>
                        </td>
                        <td className="px-3 py-2.5">
                          <VendorBadge vendor={p.vendor} customVendorName={p.customVendorName} />
                        </td>
                        <td className="px-3 py-2.5">
                          <SeverityBadge severity={p.maxSeverity} />
                        </td>
                        <td className="px-3 py-2.5 font-mono font-semibold text-fg">{p.cveCount}</td>
                        <td className="px-3 py-2.5 font-mono text-fg">
                          {p.maxCvss !== null ? p.maxCvss.toFixed(1) : "—"}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-fg-muted">
                          {p.maxEpss !== null ? `${(p.maxEpss * 100).toFixed(1)}%` : "—"}
                        </td>
                        <td className="px-3 py-2.5 whitespace-nowrap text-fg-muted">
                          {p.patchPublishedAt ? formatDate(p.patchPublishedAt) : "—"}
                        </td>
                        <td className="px-4 py-2.5 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-2.5">
                            <a
                              href={`/api/patches/${encodeURIComponent(p.patchRef)}?format=md`}
                              className="text-[11px] text-fg-muted hover:text-fg"
                              title="Download Markdown assessment"
                            >
                              .md
                            </a>
                            <Link
                              href={`/patches/${encodeURIComponent(p.patchRef)}/report`}
                              className="inline-flex items-center gap-1 rounded border border-border bg-surface-elevated px-2 py-1 text-[11px] font-medium text-fg hover:border-border-strong"
                            >
                              Open Assessment <ExternalLink className="h-3 w-3" />
                            </Link>
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Tab 3: Patch Tuesday Rollups */}
      {tab === "patch-tuesday" && (
        <div className="space-y-4">
          {ptMsg && (
            <div className="rounded-lg border border-border bg-surface-elevated px-4 py-2.5 text-xs text-fg">
              {ptMsg}
            </div>
          )}

          {!ptLoaded ? (
            <div className="card p-8 text-center text-xs text-fg-muted">
              Loading Patch Tuesday cycle rollups…
            </div>
          ) : ptReports.length === 0 ? (
            <div className="card p-8 text-center space-y-2 text-xs text-fg-muted">
              <p>No Patch Tuesday rollups generated yet.</p>
              <p className="text-fg-subtle">
                {isAdmin
                  ? "Click \"Generate Latest Patch Tuesday\" above to build the exact monthly MSRC cycle rollup."
                  : "Sign in as Admin or wait for the next scheduled feed sync to generate the cycle rollup."}
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {ptReports.map((r) => (
                <div key={r.id} className="card p-5 space-y-4">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="font-mono text-[11px] uppercase tracking-wider text-fg-subtle">
                        {formatDate(r.windowStart)} → {formatDate(r.windowEnd)}
                      </div>
                      <h2 className="mt-0.5 text-base font-bold text-fg">{r.cycleLabel}</h2>
                    </div>
                    <span className="rounded border border-border bg-surface-elevated px-2 py-0.5 font-mono text-[11px] text-fg-muted">
                      {r.id}
                    </span>
                  </div>

                  <div className="grid grid-cols-4 gap-2 text-center">
                    <div className="rounded-lg border border-border bg-surface-elevated px-2 py-2">
                      <div className="text-[10px] text-fg-subtle">CVEs</div>
                      <div className="font-mono text-sm font-bold text-fg">{r.summary.totalCves}</div>
                    </div>
                    <div className="rounded-lg border border-border bg-surface-elevated px-2 py-2">
                      <div className="text-[10px] text-fg-subtle">Critical</div>
                      <div className="font-mono text-sm font-bold text-rose-400">
                        {r.summary.severityCounts.Critical}
                      </div>
                    </div>
                    <div className="rounded-lg border border-border bg-surface-elevated px-2 py-2">
                      <div className="text-[10px] text-fg-subtle">KEV</div>
                      <div className="font-mono text-sm font-bold text-amber-400">{r.summary.kevCount}</div>
                    </div>
                    <div className="rounded-lg border border-border bg-surface-elevated px-2 py-2">
                      <div className="text-[10px] text-fg-subtle">KBs</div>
                      <div className="font-mono text-sm font-bold text-fg">{r.summary.uniqueKbCount}</div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-3 text-xs">
                    <span className="text-fg-subtle">
                      Updated {formatDate(r.generatedAt)} · {r.summary.oobCveCount} OOB
                    </span>
                    <div className="flex items-center gap-2">
                      <a
                        href={`/api/patch-tuesday/${encodeURIComponent(r.id)}?format=md`}
                        className="btn-secondary h-7 px-2.5 py-0 text-[11px]"
                      >
                        <Download className="h-3 w-3" /> .md
                      </a>
                      <Link
                        href={`/patch-tuesday/${encodeURIComponent(r.id)}/report`}
                        className="btn-primary h-7 px-3 py-0 text-[11px]"
                      >
                        Open Report <ExternalLink className="h-3 w-3" />
                      </Link>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export default function ReportsPage() {
  return (
    <Suspense fallback={<div className="card p-8 text-xs text-fg-muted">Loading reports…</div>}>
      <ReportsContent />
    </Suspense>
  );
}
