"use client";

import React, { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import {
  Database,
  RefreshCw,
  Upload,
  CheckCircle2,
  XCircle,
  FileUp,
} from "lucide-react";
import { formatDateTime } from "@/lib/utils";
import type { VendorKey } from "@/lib/types";

interface SyncLogItem {
  id: string;
  source: string;
  status: string;
  itemsFetched: number;
  itemsUpserted: number;
  message: string;
  startedAt: string;
  finishedAt: string;
}

interface SourceStat {
  status: string;
  itemsFetched: number;
  latencyMs: number | null;
  finishedAt: string;
}

interface StackCounts {
  rhel: number;
  windows: number;
  mssql: number;
  solaris: number;
  oracle_linux: number;
  oracle_db: number;
  postgresql: number;
  weblogic: number;
  java_jdk: number;
  kev: number;
  oracle_alerts: number;
  dotnet: number;
  iis_oob: number;
  uek: number;
  as400: number;
  tandem: number;
  mysql: number;
  debian: number;
  nvd_enriched: number;
  cveorg_enriched: number;
  vuldb_enriched: number;
}

const PRINCIPAL_SOURCES = [
  { id: "kev", statKey: "cisa_kev", name: "CISA KEV Catalog", countKey: "kev" as const },
  { id: "nvd", statKey: "nvd", name: "NIST NVD CVE API v2.0", countKey: "nvd_enriched" as const },
  { id: "cveorg", statKey: "cveorg", name: "CVE.org (CNA Fallback)", countKey: "cveorg_enriched" as const },
  { id: "redhat", statKey: "redhat", name: "Red Hat Security Data API", countKey: "rhel" as const },
  { id: "msrc", statKey: "msrc", name: "Microsoft MSRC CVRF v3.0", countKey: "windows" as const },
  { id: "mssql", statKey: "mssql", name: "Microsoft SQL Server", countKey: "mssql" as const },
  { id: "debian", statKey: "debian", name: "Debian Security (DSA)", countKey: "debian" as const },
  { id: "oracle_csaf", statKey: "oracle_csaf", name: "Oracle Security Alerts (CSAF) & Solaris RSS", countKey: "oracle_alerts" as const },
  { id: "oracle_elsa", statKey: "oracle_elsa", name: "Oracle Linux OVAL / ELSA", countKey: "oracle_linux" as const },
  { id: "postgresql", statKey: "postgresql", name: "PostgreSQL Security", countKey: "postgresql" as const },
  { id: "vuldb", statKey: "vuldb", name: "VulDB (Optional API Key)", countKey: "vuldb_enriched" as const },
];

const OS_STACK = [
  {
    name: "Red Hat Enterprise Linux",
    source: "access.redhat.com",
    versions: ["RHEL 7", "RHEL 8", "RHEL 9", "RHEL 10"],
    countKey: "rhel" as const,
    href: "/advisories?vendor=redhat",
  },
  {
    name: "Windows Server",
    source: "api.msrc.microsoft.com (incl. IIS / OOB)",
    versions: ["2016", "2019", "2022", "2025"],
    countKey: "windows" as const,
    href: "/advisories?vendor=msrc",
  },
  {
    name: "Oracle Linux & UEK",
    source: "linux.oracle.com/security/oval",
    versions: ["OL 7", "OL 8", "OL 9", "UEK 6", "UEK 7", "UEK 8"],
    countKey: "oracle_linux" as const,
    href: "/advisories?vendor=oracle_elsa",
  },
  {
    name: "Oracle Solaris 11.4",
    source: "oracle.com/security-alerts (Bulletins) & MOS",
    versions: ["Solaris 11.4"],
    countKey: "solaris" as const,
    href: "/advisories?platform=solaris114",
  },
  {
    name: "AS/400 (IBM i)",
    source: "IBM Fix Central (manual / import)",
    versions: ["AS400", "IBM i PTF"],
    countKey: "as400" as const,
    href: "/advisories?platform=as400",
  },
  {
    name: "Guardian / Tandem (HPE NonStop)",
    source: "HPE Support Center (manual / import)",
    versions: ["L24.08.00", "SPR / IPM"],
    countKey: "tandem" as const,
    href: "/advisories?platform=tandem",
  },
  {
    name: "Debian Linux",
    source: "security-tracker.debian.org / dsa-long",
    versions: ["DSA", "Bookworm", "Trixie"],
    countKey: "debian" as const,
    href: "/advisories?platform=debian",
  },
];

const DB_MW_STACK = [
  {
    name: "Microsoft SQL Server",
    source: "api.msrc.microsoft.com",
    versions: ["2016", "2017", "2019", "2022", "2025"],
    countKey: "mssql" as const,
    href: "/advisories?platform=mssql",
  },
  {
    name: "Oracle Database CSPU",
    source: "oracle.com/security-alerts",
    versions: ["19c", "21c", "23ai", "CSPU"],
    countKey: "oracle_db" as const,
    href: "/advisories?platform=oracle_db",
  },
  {
    name: "PostgreSQL / EDB",
    source: "postgresql.org/support/security",
    versions: ["PG 15", "PG 16", "PG 17", "PG 18"],
    countKey: "postgresql" as const,
    href: "/advisories?platform=postgresql",
  },
  {
    name: "MySQL",
    source: "oracle.com/security-alerts / MySQL",
    versions: ["8.0", "8.4", "9.x"],
    countKey: "mysql" as const,
    href: "/advisories?platform=mysql",
  },
  {
    name: "Oracle WebLogic Server",
    source: "oracle.com/security-alerts",
    versions: ["12.2.1.4", "14.1.1", "14.1.2", "15.1.1"],
    countKey: "weblogic" as const,
    href: "/advisories?platform=weblogic",
  },
  {
    name: ".NET Framework",
    source: "api.msrc.microsoft.com",
    versions: ["3.5", "4.6.2", "4.7–4.7.2", "4.8", "4.8.1"],
    countKey: "dotnet" as const,
    href: "/advisories?platform=dotnet",
  },
  {
    name: "Java / JDK",
    source: "Oracle Java SE & Red Hat OpenJDK",
    versions: ["11", "17", "21", "25", "OpenJDK"],
    countKey: "java_jdk" as const,
    href: "/advisories?platform=java_jdk",
  },
];

const UEK_MATRIX = [
  { release: "UEK 8", upstream: "Linux 6.12 LTS", olSupport: "Oracle Linux 10 (default) & OL 9", arch: "x86_64 · aarch64" },
  { release: "UEK 7", upstream: "Linux 5.15 LTS", olSupport: "Oracle Linux 9 (default) & OL 8", arch: "x86_64 · aarch64" },
  { release: "UEK 6", upstream: "Linux 5.4", olSupport: "Oracle Linux 8 & OL 7", arch: "x86_64 · aarch64" },
];

const SAMPLE_SOLARIS_CSV = `externalId,vendor,title,severity,cvss,cves,patchVersion,affectedPackages,rebootRequired,tenablePluginId,summary
SRU-11.4.77.182.3,oracle_solaris,Oracle Solaris 11.4 SRU 77 Security Update,Important,8.1,"CVE-2025-21901;CVE-2025-21902",11.4.77.182.3,pkg://solaris/entire@11.4-11.4.77.0.1.182.3,true,216100,Monthly MOS SRU update including kernel and OpenSSL fixes.`;

const SAMPLE_EDB_JSON = JSON.stringify(
  [
    {
      externalId: "EDB-EPAS-16.7.0",
      vendor: "edb",
      title: "EDB Postgres Advanced Server 16.7.0 Security Release",
      severity: "Important",
      cvssScore: 8.2,
      cves: ["CVE-2025-1094"],
      patchVersion: "16.7.0",
      affectedPackages: ["edb-as16-server", "edb-as16-server-core"],
      rebootRequired: false,
      summary: "Minor security upgrade for EDB EPAS 16.",
    },
  ],
  null,
  2
);

export default function SourcesPage() {
  const [logs, setLogs] = useState<SyncLogItem[]>([]);
  const [sourceStats, setSourceStats] = useState<Record<string, SourceStat>>({});
  const [stackCounts, setStackCounts] = useState<StackCounts>({
    rhel: 0,
    windows: 0,
    mssql: 0,
    solaris: 0,
    oracle_linux: 0,
    oracle_db: 0,
    postgresql: 0,
    weblogic: 0,
    java_jdk: 0,
    kev: 0,
    oracle_alerts: 0,
    dotnet: 0,
    iis_oob: 0,
    uek: 0,
    as400: 0,
    tandem: 0,
    mysql: 0,
    debian: 0,
    nvd_enriched: 0,
    cveorg_enriched: 0,
    vuldb_enriched: 0,
  });
  const [windowDays, setWindowDays] = useState(90);
  const [syncingSource, setSyncingSource] = useState<string | null>(null);
  const [banner, setBanner] = useState<string | null>(null);
  const [format, setFormat] = useState<"csv" | "json">("csv");
  const [defaultVendor, setDefaultVendor] = useState<VendorKey>("oracle_solaris");
  const [customVendorName, setCustomVendorName] = useState("");
  const [content, setContent] = useState("");
  const [importMsg, setImportMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const load = useCallback(async () => {
    const res = await fetch("/api/sync", { cache: "no-store" });
    if (res.ok) {
      const d = await res.json();
      setLogs(d.logs ?? []);
      setSourceStats(d.sourceStats ?? {});
      if (d.stackCounts) setStackCounts(d.stackCounts);
      setWindowDays(d.syncWindowDays ?? 90);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const runSync = async (sourceId?: string) => {
    setSyncingSource(sourceId ?? "all");
    setBanner(null);
    try {
      const res = await fetch("/api/sync", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sources: sourceId ? [sourceId] : undefined,
          windowDays,
        }),
      });
      const data = await res.json();
      if (res.ok) {
        const okCount = (data.results ?? []).filter(
          (r: { status: string }) => r.status === "success"
        ).length;
        setBanner(
          `[${new Date().toLocaleTimeString()}] Live refresh completed (${okCount}/${data.results?.length ?? 0} OK)`
        );
      }
      await load();
      window.dispatchEvent(new CustomEvent("patchwatch-synced"));
    } finally {
      setSyncingSource(null);
    }
  };

  const handleFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setContent(text);
    setFormat(file.name.toLowerCase().endsWith(".json") ? "json" : "csv");
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    setImportMsg(null);
    const res = await fetch("/api/import", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        format,
        content,
        defaultVendor,
        customVendorName: customVendorName || undefined,
      }),
    });
    const d = await res.json();
    if (!res.ok) {
      setImportMsg({ ok: false, text: d.error || "Import failed" });
    } else {
      setImportMsg({
        ok: true,
        text: `Imported ${d.imported} advisories${
          d.detectedTenable ? " (auto-detected Tenable CSV format)" : ""
        }.`,
      });
      setContent("");
      load();
      window.dispatchEvent(new CustomEvent("patchwatch-synced"));
    }
  };

  return (
    <div className="space-y-9">
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border pb-6">
        <div className="space-y-1.5">
          <h1 className="flex items-center gap-2 text-[26px] font-medium tracking-[-0.02em] text-fg">
            <Database className="h-5 w-5 text-fg-subtle" />
            Sources &amp; Monitored Stack
          </h1>
          <p className="text-[14px] text-fg-muted">
            Official principal vendor feeds, response latency, and manual CSV/JSON import for gated portals &amp; Tenable exports.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {banner && (
            <span className="rounded-lg border border-border bg-surface-elevated px-3 py-1.5 font-mono text-[11px] text-accent">
              {banner}
            </span>
          )}
          <select
            value={windowDays}
            onChange={(e) => setWindowDays(Number(e.target.value))}
            className="input-field h-9 w-28 py-0 text-[12px]"
          >
            <option value={30}>Last 30d</option>
            <option value={90}>Last 90d</option>
            <option value={180}>Last 180d</option>
            <option value={365}>Last 365d</option>
          </select>
          <button
            type="button"
            disabled={syncingSource !== null}
            onClick={() => runSync()}
            className="btn-primary h-9 px-3.5 text-[12px]"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${syncingSource === "all" ? "animate-spin" : ""}`}
            />
            {syncingSource === "all" ? "Syncing…" : "Sync All"}
          </button>
        </div>
      </div>

      {/* Official Principal Sources */}
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-[11px] font-medium uppercase tracking-wider text-fg-subtle">
            Official Principal Sources
          </h2>
          <button
            type="button"
            disabled={syncingSource !== null}
            onClick={() => runSync("epss")}
            className="editorial-link text-[12px]"
          >
            {syncingSource === "epss" ? "Enriching EPSS…" : "Run EPSS enrichment →"}
          </button>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
          {PRINCIPAL_SOURCES.map((src) => {
            const stat = sourceStats[src.statKey];
            const isOk = !stat || stat.status === "success";
            const isSkipped = stat?.status === "skipped";
            const count =
              src.id === "mssql" || src.id === "oracle_csaf"
                ? stackCounts[src.countKey] || stat?.itemsFetched || 0
                : stat?.itemsFetched ?? stackCounts[src.countKey];
            return (
              <div
                key={src.id}
                className="card flex flex-col justify-between gap-3 p-4"
              >
                <div className="space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <span className="text-[13px] font-medium leading-snug text-fg">
                      {src.name}
                    </span>
                    <span
                      className={`shrink-0 rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-medium ${
                        stat
                          ? isOk
                            ? "border-emerald-500/30 bg-emerald-500/[0.08] text-emerald-700 dark:text-emerald-300"
                            : isSkipped
                            ? "border-amber-500/30 bg-amber-500/[0.08] text-amber-700 dark:text-amber-300"
                            : "border-rose-500/30 bg-rose-500/[0.08] text-rose-700 dark:text-rose-300"
                          : "border-border bg-surface-elevated text-fg-subtle"
                      }`}
                    >
                      {stat ? (isOk ? "OK" : isSkipped ? "SKIP" : "ERR") : "READY"}
                    </span>
                  </div>

                  <div className="flex items-baseline justify-between font-mono text-[11px] tabular-nums">
                    <span className="text-fg-muted">
                      <strong className="font-medium text-fg">{count}</strong> records
                    </span>
                    <span className="text-fg-subtle">
                      {stat?.latencyMs != null ? `${stat.latencyMs} ms` : "—"}
                    </span>
                  </div>
                </div>

                <div className="flex items-center justify-between border-t border-border-subtle pt-2.5">
                  <span className="truncate text-[10px] text-fg-subtle">
                    {stat
                      ? new Date(stat.finishedAt).toLocaleTimeString([], {
                          hour: "2-digit",
                          minute: "2-digit",
                        })
                      : "Not synced"}
                  </span>
                  <button
                    type="button"
                    disabled={syncingSource !== null}
                    onClick={() => runSync(src.id)}
                    className="btn-secondary h-7 px-2.5 py-0 text-[11px]"
                  >
                    <RefreshCw
                      className={`h-3 w-3 ${syncingSource === src.id ? "animate-spin text-accent" : ""}`}
                    />
                    {syncingSource === src.id ? "…" : "Sync Now"}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Monitored Infrastructure & Software Stack */}
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-[11px] font-medium uppercase tracking-wider text-fg-subtle">
            Monitored Infrastructure &amp; Software Stack
          </h2>
          <Link href="/advisories" className="editorial-link text-[12px]">
            Show all advisories →
          </Link>
        </div>

        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          {/* Operating Systems */}
          <div className="card p-5 space-y-4">
            <h3 className="text-[11px] font-medium uppercase tracking-wider text-fg-subtle">
              Operating Systems
            </h3>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {OS_STACK.map((item) => (
                <Link
                  key={item.name}
                  href={item.href}
                  className="card-hover p-3.5 space-y-2.5"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="truncate text-[13px] font-medium text-fg">
                        {item.name}
                      </div>
                      <div className="truncate font-mono text-[10px] text-fg-subtle">
                        {item.source}
                      </div>
                    </div>
                    <span className="shrink-0 rounded-md border border-border bg-surface-elevated px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums text-fg">
                      {stackCounts[item.countKey]}
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {item.versions.map((v) => (
                      <span
                        key={v}
                        className="rounded border border-border bg-bg px-1.5 py-0.5 font-mono text-[10px] text-fg-muted"
                      >
                        {v}
                      </span>
                    ))}
                  </div>
                </Link>
              ))}
            </div>
          </div>

          {/* Databases, Middleware & Runtime */}
          <div className="card p-5 space-y-4">
            <h3 className="text-[11px] font-medium uppercase tracking-wider text-fg-subtle">
              Databases, Middleware &amp; Runtime
            </h3>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {DB_MW_STACK.map((item) => (
                <Link
                  key={item.name}
                  href={item.href}
                  className="card-hover p-3.5 space-y-2.5"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="truncate text-[13px] font-medium text-fg">
                        {item.name}
                      </div>
                      <div className="truncate font-mono text-[10px] text-fg-subtle">
                        {item.source}
                      </div>
                    </div>
                    <span className="shrink-0 rounded-md border border-border bg-surface-elevated px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums text-fg">
                      {stackCounts[item.countKey]}
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {item.versions.map((v) => (
                      <span
                        key={v}
                        className="rounded border border-border bg-bg px-1.5 py-0.5 font-mono text-[10px] text-fg-muted"
                      >
                        {v}
                      </span>
                    ))}
                  </div>
                </Link>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* Oracle Linux UEK 6 / 7 / 8 Reference Matrix */}
      <section className="card p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-[14px] font-medium text-fg">
              Oracle Linux Unbreakable Enterprise Kernel (UEK 6 / 7 / 8)
            </h2>
            <p className="text-[12px] text-fg-subtle">
              Kernel lineage reference mapped to Oracle Linux 7 / 8 / 9 / 10 environments.
            </p>
          </div>
          <a
            href="https://docs.oracle.com/en/operating-systems/uek/"
            target="_blank"
            rel="noreferrer"
            className="editorial-link text-[12px]"
          >
            docs.oracle.com/en/operating-systems/uek/ →
          </a>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 text-[12px]">
          {UEK_MATRIX.map((u) => (
            <Link
              key={u.release}
              href={`/advisories?platform=${u.release.toLowerCase().replace(/\s+/g, "")}`}
              className="card-hover p-3.5 space-y-1"
            >
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold text-fg">{u.release}</span>
                <span className="rounded border border-border bg-bg px-1.5 py-0.5 font-mono text-[10px] text-accent">
                  {u.upstream}
                </span>
              </div>
              <div className="text-[11px] text-fg-muted">{u.olSupport}</div>
              <div className="font-mono text-[10px] text-fg-subtle">{u.arch}</div>
            </Link>
          ))}
        </div>
      </section>

      {/* Manual Importer */}
      <section className="card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="flex items-center gap-2 text-[15px] font-medium text-fg">
              <Upload className="h-4 w-4 text-fg-subtle" />
              Manual CSV / JSON Importer
            </h2>
            <p className="text-[12px] text-fg-subtle">
              Import Oracle Solaris SRU, EDB Postgres, custom vendors, or Tenable Nessus CSV exports (auto-detected, no API key required).
            </p>
          </div>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => {
                setFormat("csv");
                setDefaultVendor("oracle_solaris");
                setContent(SAMPLE_SOLARIS_CSV);
              }}
              className="btn-secondary h-8 px-2.5 py-0 text-[11px]"
            >
              Solaris CSV Sample
            </button>
            <button
              type="button"
              onClick={() => {
                setFormat("json");
                setDefaultVendor("edb");
                setContent(SAMPLE_EDB_JSON);
              }}
              className="btn-secondary h-8 px-2.5 py-0 text-[11px]"
            >
              EDB JSON Sample
            </button>
          </div>
        </div>

        <form onSubmit={handleImport} className="space-y-3 text-xs">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
            <select
              value={format}
              onChange={(e) => setFormat(e.target.value as "csv" | "json")}
              className="input-field"
            >
              <option value="csv">CSV Format</option>
              <option value="json">JSON Format</option>
            </select>
            <select
              value={defaultVendor}
              onChange={(e) => setDefaultVendor(e.target.value as VendorKey)}
              className="input-field"
            >
              <option value="oracle_solaris">Default: Oracle Solaris SRU</option>
              <option value="edb">Default: PostgreSQL / EDB</option>
              <option value="msrc">Default: Windows MSRC</option>
              <option value="redhat">Default: Red Hat Errata</option>
              <option value="oracle_elsa">Default: Oracle Linux ELSA</option>
              <option value="custom">Default: Custom Corporate</option>
            </select>
            <input
              value={customVendorName}
              onChange={(e) => setCustomVendorName(e.target.value)}
              className="input-field"
              placeholder="Custom vendor label (opt.)"
            />
            <label className="btn-secondary cursor-pointer text-xs">
              <FileUp className="h-3.5 w-3.5" />
              Choose File
              <input
                type="file"
                accept=".csv,.json,.txt"
                onChange={handleFile}
                className="hidden"
              />
            </label>
          </div>

          <textarea
            rows={6}
            value={content}
            onChange={(e) => setContent(e.target.value)}
            className="input-field font-mono text-xs"
            placeholder="Paste CSV or JSON advisory data here…"
          />

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              {importMsg && (
                <span
                  className={
                    importMsg.ok
                      ? "text-emerald-600 dark:text-emerald-400 font-medium"
                      : "text-rose-600 dark:text-rose-400 font-medium"
                  }
                >
                  {importMsg.text}
                </span>
              )}
            </div>
            <button
              type="submit"
              disabled={!content.trim()}
              className="btn-primary text-xs"
            >
              <Upload className="h-3.5 w-3.5" />
              Import Advisories
            </button>
          </div>
        </form>
      </section>

      {/* Sync Audit History */}
      <section className="card overflow-hidden">
        <div className="border-b border-border px-5 py-3.5">
          <h2 className="text-[15px] font-medium text-fg">
            Sync &amp; Import History
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[12px]">
            <thead className="border-b border-border bg-surface-elevated/60 text-[10px] font-medium uppercase tracking-wider text-fg-subtle">
              <tr>
                <th className="px-5 py-2.5">Source</th>
                <th className="px-3 py-2.5">Status</th>
                <th className="px-3 py-2.5">Fetched / Upserted</th>
                <th className="px-3 py-2.5">Message</th>
                <th className="px-5 py-2.5 text-right">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {logs.map((l) => (
                <tr key={l.id}>
                  <td className="px-5 py-2.5 font-mono font-medium text-fg">
                    {l.source}
                  </td>
                  <td className="px-3 py-2.5">
                    {l.status === "success" ? (
                      <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                        <CheckCircle2 className="h-3.5 w-3.5" /> OK
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-rose-600 dark:text-rose-400">
                        <XCircle className="h-3.5 w-3.5" /> {l.status}
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-2.5 font-mono tabular-nums text-fg-muted">
                    {l.itemsFetched} / {l.itemsUpserted}
                  </td>
                  <td className="px-3 py-2.5 text-fg-muted">{l.message}</td>
                  <td className="px-5 py-2.5 text-right whitespace-nowrap text-fg-subtle">
                    {formatDateTime(l.finishedAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
