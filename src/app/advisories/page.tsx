"use client";

import React, { Suspense, useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import {
  Search,
  Download,
  ExternalLink,
  Plus,
  X,
  Flame,
  RotateCw,
  Terminal,
} from "lucide-react";
import {
  StatusBadge,
  SourceBadge,
  KevBadge,
  SlaBadge,
  RebootBadge,
} from "@/components/Badges";
import {
  CORE_VENDORS,
  TRIAGE_STATUSES,
  type AdvisoryDTO,
  type VendorKey,
} from "@/lib/types";
import { extractProductSummary } from "@/lib/product-tags";
import { formatDate, cn } from "@/lib/utils";

function SeverityCvssPill({
  severity,
  cvss,
}: {
  severity: string;
  cvss: number | null;
}) {
  const cls =
    severity === "Critical"
      ? "border-rose-500/35 bg-rose-500/[0.12] text-rose-700 dark:text-rose-300"
      : severity === "Important"
      ? "border-amber-500/35 bg-amber-500/[0.12] text-amber-700 dark:text-amber-300"
      : severity === "Moderate"
      ? "border-yellow-500/30 bg-yellow-500/[0.08] text-yellow-800 dark:text-yellow-200"
      : severity === "Low"
      ? "border-sky-500/30 bg-sky-500/[0.08] text-sky-700 dark:text-sky-300"
      : "border-border bg-surface-elevated text-fg-muted";
  const label = severity === "Important" ? "High" : severity;
  return (
    <span
      className={cn(
        "inline-flex items-center whitespace-nowrap rounded-md border px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums",
        cls
      )}
    >
      {label}
      {cvss !== null ? ` · ${cvss.toFixed(1)}` : ""}
    </span>
  );
}

function AdvisoriesContent() {
  const sp = useSearchParams();
  const [items, setItems] = useState<AdvisoryDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [q, setQ] = useState(sp.get("q") ?? "");
  const [vendor, setVendor] = useState(sp.get("vendor") ?? "all");
  const [platform, setPlatform] = useState(sp.get("platform") ?? "all");
  const [severity, setSeverity] = useState(sp.get("severity") ?? "all");
  const [status, setStatus] = useState(sp.get("status") ?? "all");
  const [sourceType, setSourceType] = useState(sp.get("sourceType") ?? "all");
  const [kevOnly, setKevOnly] = useState(sp.get("kev") === "true");
  const [rebootOnly, setRebootOnly] = useState(sp.get("reboot") === "true");
  const [sort, setSort] = useState(sp.get("sort") ?? "published_desc");
  const [showAdd, setShowAdd] = useState(false);

  const [form, setForm] = useState({
    externalId: "",
    vendor: "oracle_solaris" as VendorKey,
    customVendorName: "",
    title: "",
    severity: "Important",
    cvssScore: "",
    cves: "",
    kbId: "",
    patchVersion: "",
    affectedPackages: "",
    rebootRequired: false,
    tenablePluginId: "",
    summary: "",
  });
  const [saving, setSaving] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (q.trim()) params.set("q", q.trim());
      if (vendor !== "all") params.set("vendor", vendor);
      if (platform !== "all") params.set("platform", platform);
      if (severity !== "all") params.set("severity", severity);
      if (status !== "all") params.set("status", status);
      if (sourceType !== "all") params.set("sourceType", sourceType);
      if (kevOnly) params.set("kev", "true");
      if (rebootOnly) params.set("reboot", "true");
      if (sort) params.set("sort", sort);
      const res = await fetch(`/api/advisories?${params.toString()}`, {
        cache: "no-store",
      });
      if (res.ok) {
        const data = await res.json();
        setItems(data.items ?? []);
      }
    } finally {
      setLoading(false);
    }
  }, [q, vendor, platform, severity, status, sourceType, kevOnly, rebootOnly, sort]);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    const handler = () => load();
    window.addEventListener("patchwatch-synced", handler);
    return () => window.removeEventListener("patchwatch-synced", handler);
  }, [load]);

  const exportUrl = () => {
    const params = new URLSearchParams({ format: "csv" });
    if (vendor !== "all") params.set("vendor", vendor);
    if (severity !== "all") params.set("severity", severity);
    if (status !== "all") params.set("status", status);
    if (kevOnly) params.set("kev", "true");
    return `/api/export?${params.toString()}`;
  };

  const resetFilters = () => {
    setQ("");
    setVendor("all");
    setPlatform("all");
    setSeverity("all");
    setStatus("all");
    setSourceType("all");
    setKevOnly(false);
    setRebootOnly(false);
  };

  const hasActiveFilter =
    Boolean(q.trim()) ||
    vendor !== "all" ||
    platform !== "all" ||
    severity !== "all" ||
    status !== "all" ||
    sourceType !== "all" ||
    kevOnly ||
    rebootOnly;

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setFormErr(null);
    try {
      const res = await fetch("/api/advisories", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          externalId: form.externalId,
          vendor: form.vendor,
          customVendorName:
            form.vendor === "custom"
              ? form.customVendorName || "Corporate Vendor"
              : null,
          title: form.title,
          summary: form.summary,
          severity: form.severity,
          cvssScore: form.cvssScore ? Number.parseFloat(form.cvssScore) : null,
          cves: form.cves
            .split(/[\s,;]+/)
            .map((s) => s.trim())
            .filter(Boolean),
          kbId: form.kbId || null,
          patchVersion: form.patchVersion || null,
          affectedPackages: form.affectedPackages
            .split(/[,\n]+/)
            .map((s) => s.trim())
            .filter(Boolean),
          rebootRequired: form.rebootRequired,
          tenablePluginId: form.tenablePluginId || null,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setFormErr(data.error || "Failed to add advisory");
      } else {
        setShowAdd(false);
        setForm({
          externalId: "",
          vendor: "oracle_solaris",
          customVendorName: "",
          title: "",
          severity: "Important",
          cvssScore: "",
          cves: "",
          kbId: "",
          patchVersion: "",
          affectedPackages: "",
          rebootRequired: false,
          tenablePluginId: "",
          summary: "",
        });
        load();
      }
    } catch {
      setFormErr("Network error");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-[26px] font-medium tracking-[-0.02em] text-fg">
            Unified Advisories
          </h1>
          <p className="mt-0.5 text-[13px] text-fg-muted">
            {loading ? "Loading…" : `${items.length} advisories matching current filters`}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <a href={exportUrl()} className="btn-secondary text-xs">
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </a>
          <button
            type="button"
            onClick={() => setShowAdd(true)}
            className="btn-primary text-xs"
          >
            <Plus className="h-3.5 w-3.5" />
            Add Advisory
          </button>
        </div>
      </div>

      {/* Quick Filter Chips (Vendors + SQL Server / .NET / IIS Shortcuts) */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => {
            setVendor("all");
            setPlatform("all");
          }}
          className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
            vendor === "all" && platform === "all"
              ? "border-border-strong bg-surface-elevated text-fg"
              : "border-border bg-surface text-fg-muted hover:text-fg hover:border-border-strong"
          }`}
        >
          All
        </button>
        {CORE_VENDORS.map((v) => (
          <button
            key={v.key}
            type="button"
            onClick={() => {
              setVendor(v.key);
              setPlatform("all");
            }}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
              vendor === v.key && platform === "all"
                ? "border-border-strong bg-surface-elevated text-fg"
                : "border-border bg-surface text-fg-muted hover:text-fg hover:border-border-strong"
            }`}
          >
            <span
              className="h-2 w-2 rounded-full"
              style={{ backgroundColor: v.color }}
            />
            {v.shortLabel}
          </button>
        ))}

        <span className="mx-1 h-4 w-px bg-border" aria-hidden="true" />

        <button
          type="button"
          onClick={() => {
            setVendor("all");
            setPlatform(platform === "mssql" ? "all" : "mssql");
          }}
          className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors ${
            platform.startsWith("mssql")
              ? "border-border-strong bg-surface-elevated text-fg"
              : "border-border bg-surface text-fg-muted hover:text-fg hover:border-border-strong"
          }`}
        >
          SQL Server
        </button>
        <button
          type="button"
          onClick={() => {
            setVendor("all");
            setPlatform(platform === "dotnet" ? "all" : "dotnet");
          }}
          className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors ${
            platform === "dotnet"
              ? "border-border-strong bg-surface-elevated text-fg"
              : "border-border bg-surface text-fg-muted hover:text-fg hover:border-border-strong"
          }`}
        >
          .NET Framework
        </button>
        <button
          type="button"
          onClick={() => {
            setVendor("all");
            setPlatform(platform === "iis_oob" ? "all" : "iis_oob");
          }}
          className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors ${
            platform === "iis_oob"
              ? "border-border-strong bg-surface-elevated text-fg"
              : "border-border bg-surface text-fg-muted hover:text-fg hover:border-border-strong"
          }`}
        >
          IIS / OOB
        </button>
      </div>

      {/* Filter Bar */}
      <div className="card p-3">
        <div className="grid grid-cols-1 gap-2.5 md:grid-cols-12">
          <div className="relative md:col-span-3">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-fg-subtle" />
            <input
              type="text"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search CVE, KB, SQL 2019…"
              className="input-field pl-9"
            />
          </div>

          <select
            value={platform}
            onChange={(e) => {
              setPlatform(e.target.value);
              if (e.target.value !== "all") setVendor("all");
            }}
            className="input-field md:col-span-3"
          >
            <option value="all">All Platforms / Types</option>
            <optgroup label="Microsoft SQL Server">
              <option value="mssql">SQL Server (All Versions)</option>
              <option value="mssql_2016">SQL Server 2016</option>
              <option value="mssql_2017">SQL Server 2017</option>
              <option value="mssql_2019">SQL Server 2019</option>
              <option value="mssql_2022">SQL Server 2022</option>
              <option value="mssql_2025">SQL Server 2025</option>
            </optgroup>
            <optgroup label="Windows & .NET">
              <option value="ws2016">Windows Server 2016</option>
              <option value="ws2019">Windows Server 2019</option>
              <option value="ws2022">Windows Server 2022</option>
              <option value="ws2025">Windows Server 2025</option>
              <option value="dotnet">.NET Framework Security Patches</option>
              <option value="iis_oob">Windows IIS / HTTP.sys / OOB</option>
            </optgroup>
            <optgroup label="Red Hat & Oracle Linux">
              <option value="rhel7">RHEL 7</option>
              <option value="rhel8">RHEL 8</option>
              <option value="rhel9">RHEL 9</option>
              <option value="rhel10">RHEL 10</option>
              <option value="ol7">Oracle Linux 7</option>
              <option value="ol8">Oracle Linux 8</option>
              <option value="ol9">Oracle Linux 9</option>
              <option value="ol10">Oracle Linux 10</option>
              <option value="uek6">UEK 6 (Linux 5.4)</option>
              <option value="uek7">UEK 7 (Linux 5.15 LTS)</option>
              <option value="uek8">UEK 8 (Linux 6.12 LTS)</option>
            </optgroup>
            <optgroup label="Solaris, NonStop & IBM i">
              <option value="solaris114">Oracle Solaris 11.4</option>
              <option value="as400">AS/400 (IBM i)</option>
              <option value="tandem">Guardian / Tandem (L24.08.00)</option>
            </optgroup>
            <optgroup label="Databases, Middleware & Runtime">
              <option value="mysql">MySQL</option>
              <option value="oracle_db">Oracle Database CSPU</option>
              <option value="postgresql">PostgreSQL / EDB</option>
              <option value="weblogic">Oracle WebLogic Server</option>
              <option value="java_jdk">Java / JDK / OpenJDK</option>
            </optgroup>
          </select>

          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="input-field md:col-span-2"
          >
            <option value="all">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="Important">High / Important</option>
            <option value="Moderate">Moderate</option>
            <option value="Low">Low</option>
          </select>

          <select
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="input-field md:col-span-2"
          >
            <option value="all">All Statuses</option>
            {TRIAGE_STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>

          <select
            value={sort}
            onChange={(e) => setSort(e.target.value)}
            className="input-field md:col-span-2"
          >
            <option value="published_desc">Newest First</option>
            <option value="severity_desc">Highest Severity</option>
            <option value="cvss_desc">Highest CVSS</option>
            <option value="epss_desc">Highest EPSS</option>
            <option value="sla_asc">SLA Due Soonest</option>
          </select>
        </div>

        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={sourceType}
              onChange={(e) => setSourceType(e.target.value)}
              className="rounded-md border border-border bg-surface-elevated px-2.5 py-1 text-xs text-fg-muted"
            >
              <option value="all">All Sources</option>
              <option value="live">Live API</option>
              <option value="imported">Imported</option>
            </select>
            <button
              type="button"
              onClick={() => setKevOnly((v) => !v)}
              className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium ${
                kevOnly
                  ? "border-rose-500/40 bg-rose-500/15 text-rose-700 dark:text-rose-300"
                  : "border-border bg-surface-elevated text-fg-muted"
              }`}
            >
              <Flame className="h-3.5 w-3.5" />
              CISA KEV Only
            </button>
            <button
              type="button"
              onClick={() => setRebootOnly((v) => !v)}
              className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium ${
                rebootOnly
                  ? "border-amber-500/40 bg-amber-500/15 text-amber-700 dark:text-amber-300"
                  : "border-border bg-surface-elevated text-fg-muted"
              }`}
            >
              <RotateCw className="h-3.5 w-3.5" />
              Reboot Required
            </button>
          </div>
          {hasActiveFilter && (
            <button
              type="button"
              onClick={resetFilters}
              className="text-xs text-fg-subtle hover:text-fg underline underline-offset-4"
            >
              Reset filters
            </button>
          )}
        </div>
      </div>

      {/* High-Readability Advisories Table */}
      <div className="card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[12px]">
            <thead className="border-b border-border bg-surface-elevated/70 text-[10px] font-medium uppercase tracking-wider text-fg-subtle">
              <tr>
                <th className="px-4 py-3 whitespace-nowrap">CVE / Advisory</th>
                <th className="px-3 py-3 whitespace-nowrap">Severity / CVSS</th>
                <th className="px-3 py-3 whitespace-nowrap">Product &amp; Versions</th>
                <th className="px-3 py-3">Title &amp; KB / Fix</th>
                <th className="px-3 py-3 whitespace-nowrap">Published</th>
                <th className="px-3 py-3 whitespace-nowrap">Status</th>
                <th className="px-4 py-3 text-right whitespace-nowrap">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {loading ? (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-fg-subtle">
                    Loading advisories…
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-fg-subtle">
                    No advisories match your current filters.
                  </td>
                </tr>
              ) : (
                items.map((a) => {
                  const ps = extractProductSummary(a);
                  const displayId = a.cves[0] || a.externalId;
                  const showSubId = a.cves[0] && a.externalId !== a.cves[0];
                  return (
                    <tr
                      key={a.id}
                      className="align-top transition-colors duration-150 hover:bg-surface-elevated/40"
                    >
                      {/* CVE / Advisory ID */}
                      <td className="px-4 py-3.5 whitespace-nowrap">
                        <Link
                          href={`/advisories/${a.id}`}
                          className="font-mono text-[12px] font-semibold text-accent hover:underline"
                        >
                          {displayId}
                        </Link>
                        {showSubId && (
                          <div className="mt-0.5 font-mono text-[10px] text-fg-subtle">
                            {a.externalId}
                          </div>
                        )}
                        <div className="mt-1.5 flex flex-wrap items-center gap-1">
                          {a.isKev && <KevBadge ransomware={a.kevRansomware} />}
                          {a.rebootRequired && <RebootBadge />}
                          <SourceBadge sourceType={a.sourceType} />
                        </div>
                      </td>

                      {/* Severity / CVSS + EPSS */}
                      <td className="px-3 py-3.5 whitespace-nowrap">
                        <SeverityCvssPill severity={a.severity} cvss={a.cvssScore} />
                        {a.epssScore !== null && (
                          <div className="mt-1.5 font-mono text-[10px] tabular-nums text-fg-subtle">
                            EPSS{" "}
                            <span
                              className={
                                a.epssScore >= 0.5
                                  ? "font-semibold text-rose-600 dark:text-rose-300"
                                  : a.epssScore >= 0.1
                                  ? "text-amber-600 dark:text-amber-300"
                                  : "text-fg-muted"
                              }
                            >
                              {(a.epssScore * 100).toFixed(1)}%
                            </span>
                          </div>
                        )}
                      </td>

                      {/* Product & Versions — bold name + crisp version pills */}
                      <td className="px-3 py-3.5 min-w-[175px]">
                        <div className="flex items-center gap-1.5 text-[12px] font-semibold text-fg">
                          <span
                            className="h-1.5 w-1.5 shrink-0 rounded-full"
                            style={{ backgroundColor: ps.dotColor }}
                            aria-hidden="true"
                          />
                          {ps.product}
                        </div>
                        {ps.versions.length > 0 && (
                          <div className="mt-1.5 flex flex-wrap gap-1">
                            {ps.versions.map((ver) => (
                              <span
                                key={ver}
                                className="rounded border border-border bg-bg px-1.5 py-0.5 font-mono text-[10px] text-fg-muted"
                              >
                                {ver}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>

                      {/* Title + KBs/Packages */}
                      <td className="px-3 py-3.5 min-w-[210px] max-w-[360px]">
                        <Link
                          href={`/advisories/${a.id}`}
                          className="line-clamp-2 text-[12px] font-medium leading-snug text-fg hover:text-accent transition-colors"
                        >
                          {a.title}
                        </Link>
                        {a.affectedPackages.length > 0 || a.kbId ? (
                          <div className="mt-1 flex flex-wrap items-center gap-1 font-mono text-[10px] text-fg-subtle">
                            {(a.affectedPackages.length > 0
                              ? a.affectedPackages
                              : a.kbId
                              ? [a.kbId]
                              : []
                            )
                              .slice(0, 3)
                              .map((p) => (
                                <span
                                  key={p}
                                  className="rounded bg-surface-elevated px-1.5 py-0.5"
                                >
                                  {p}
                                </span>
                              ))}
                            {a.affectedPackages.length > 3 && (
                              <span>+{a.affectedPackages.length - 3} more</span>
                            )}
                          </div>
                        ) : (
                          <div className="mt-1">
                            <span className="inline-flex rounded border border-border bg-surface-elevated px-1.5 py-0.5 text-[10px] text-fg-subtle">
                              No vendor patch yet
                            </span>
                          </div>
                        )}
                      </td>

                      {/* Published & SLA */}
                      <td className="px-3 py-3.5 whitespace-nowrap">
                        <div className="font-mono text-[11px] tabular-nums text-fg-muted">
                          {formatDate(a.publishedAt)}
                          {!a.cvePublishedAt && a.patchPublishedAt && (
                            <span
                              title="Patch / advisory release date (CVE publish date pending CNA/NVD or multi-CVE bundle)"
                              className="ml-1.5 rounded border border-border bg-surface-elevated px-1 py-px font-sans text-[9px] font-medium uppercase tracking-wide text-fg-subtle"
                            >
                              Patch
                            </span>
                          )}
                        </div>
                        <div className="mt-1">
                          <SlaBadge
                            slaDueDate={a.slaDueDate}
                            status={a.triageStatus}
                          />
                        </div>
                      </td>

                      {/* Status */}
                      <td className="px-3 py-3.5 whitespace-nowrap">
                        <StatusBadge status={a.triageStatus} />
                      </td>

                      {/* Actions */}
                      <td className="px-4 py-3.5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          <Link
                            href={`/advisories/${a.id}?tab=guidance`}
                            className="inline-flex items-center gap-1 rounded-md border border-border bg-surface-elevated px-2.5 py-1 text-[11px] font-medium text-fg transition-colors hover:border-border-strong hover:text-accent"
                            title="Open Patch Deployment / Execution Guidance"
                          >
                            <Terminal className="h-3 w-3" />
                            Patch
                          </Link>
                          {a.tenableUrl && (
                            <a
                              href={a.tenableUrl}
                              target="_blank"
                              rel="noreferrer"
                              className="text-fg-subtle hover:text-fg transition-colors"
                              title="Open Tenable CVE / Plugin Lookup"
                            >
                              <ExternalLink className="h-3.5 w-3.5" />
                            </a>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Add Advisory Modal */}
      {showAdd && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="card w-full max-w-xl max-h-[90vh] overflow-y-auto p-5">
            <div className="mb-4 flex items-center justify-between">
              <h2 className="text-base font-semibold text-fg">
                Add Manual Advisory
              </h2>
              <button
                type="button"
                onClick={() => setShowAdd(false)}
                className="rounded p-1 text-fg-muted hover:text-fg"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleCreate} className="space-y-3 text-xs">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-fg-muted">
                    Advisory / KB ID *
                  </label>
                  <input
                    required
                    value={form.externalId}
                    onChange={(e) =>
                      setForm({ ...form, externalId: e.target.value })
                    }
                    className="input-field"
                    placeholder="SRU-11.4.97 or PTF-SI12345"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-fg-muted">Vendor *</label>
                  <select
                    value={form.vendor}
                    onChange={(e) =>
                      setForm({ ...form, vendor: e.target.value as VendorKey })
                    }
                    className="input-field"
                  >
                    {CORE_VENDORS.map((v) => (
                      <option key={v.key} value={v.key}>
                        {v.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {form.vendor === "custom" && (
                <div>
                  <label className="mb-1 block text-fg-muted">
                    Custom Vendor Name
                  </label>
                  <input
                    value={form.customVendorName}
                    onChange={(e) =>
                      setForm({ ...form, customVendorName: e.target.value })
                    }
                    className="input-field"
                    placeholder="IBM i (AS/400) / HPE NonStop (L24.08.00) / MySQL"
                  />
                </div>
              )}

              <div>
                <label className="mb-1 block text-fg-muted">Title *</label>
                <input
                  required
                  value={form.title}
                  onChange={(e) => setForm({ ...form, title: e.target.value })}
                  className="input-field"
                  placeholder="Security update description"
                />
              </div>

              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="mb-1 block text-fg-muted">Severity</label>
                  <select
                    value={form.severity}
                    onChange={(e) =>
                      setForm({ ...form, severity: e.target.value })
                    }
                    className="input-field"
                  >
                    <option>Critical</option>
                    <option>Important</option>
                    <option>Moderate</option>
                    <option>Low</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-fg-muted">CVSS</label>
                  <input
                    type="number"
                    step="0.1"
                    min="0"
                    max="10"
                    value={form.cvssScore}
                    onChange={(e) =>
                      setForm({ ...form, cvssScore: e.target.value })
                    }
                    className="input-field"
                    placeholder="8.8"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-fg-muted">
                    Tenable Plugin ID
                  </label>
                  <input
                    value={form.tenablePluginId}
                    onChange={(e) =>
                      setForm({ ...form, tenablePluginId: e.target.value })
                    }
                    className="input-field"
                    placeholder="215104"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-fg-muted">
                    CVEs (comma/space separated)
                  </label>
                  <input
                    value={form.cves}
                    onChange={(e) => setForm({ ...form, cves: e.target.value })}
                    className="input-field"
                    placeholder="CVE-2026-105519"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-fg-muted">
                    KB / Patch Version
                  </label>
                  <input
                    value={form.patchVersion}
                    onChange={(e) =>
                      setForm({ ...form, patchVersion: e.target.value })
                    }
                    className="input-field"
                    placeholder="11.4.97 or KB5143581"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-fg-muted">
                  Affected Packages (comma separated)
                </label>
                <input
                  value={form.affectedPackages}
                  onChange={(e) =>
                    setForm({ ...form, affectedPackages: e.target.value })
                  }
                  className="input-field"
                  placeholder="KB5143581, KB5143582"
                />
              </div>

              <div>
                <label className="mb-1 block text-fg-muted">Summary</label>
                <textarea
                  rows={3}
                  value={form.summary}
                  onChange={(e) =>
                    setForm({ ...form, summary: e.target.value })
                  }
                  className="input-field"
                />
              </div>

              <label className="flex items-center gap-2 text-fg-muted">
                <input
                  type="checkbox"
                  checked={form.rebootRequired}
                  onChange={(e) =>
                    setForm({ ...form, rebootRequired: e.target.checked })
                  }
                />
                Reboot required after patching
              </label>

              {formErr && (
                <div className="rounded border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-rose-400">
                  {formErr}
                </div>
              )}

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowAdd(false)}
                  className="btn-secondary text-xs"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="btn-primary text-xs"
                >
                  {saving ? "Saving…" : "Create Advisory"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

export default function AdvisoriesPage() {
  return (
    <Suspense
      fallback={
        <div className="card p-6 text-sm text-fg-muted">Loading advisories…</div>
      }
    >
      <AdvisoriesContent />
    </Suspense>
  );
}
