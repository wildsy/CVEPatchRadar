"use client";

import React, { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import { ArrowRight, ExternalLink, Terminal } from "lucide-react";
import {
  VendorBarChart,
  TrendAreaChart,
  SeverityBreakdownBar,
} from "@/components/DashboardCharts";
import {
  SeverityBadge,
  VendorBadge,
  KevBadge,
  SourceBadge,
  StatusBadge,
} from "@/components/Badges";
import { formatDate } from "@/lib/utils";
import type { AdvisoryDTO } from "@/lib/types";

interface DashboardPayload {
  kpis: {
    total: number;
    openCount: number;
    patchedCount: number;
    criticalCount: number;
    kevCount: number;
    overdueCount: number;
    rebootCount: number;
  };
  byVendor: Array<{
    vendor: string;
    label: string;
    fullLabel: string;
    color: string;
    total: number;
    critical: number;
    kev: number;
    open: number;
  }>;
  bySeverity: Array<{ name: string; value: number; color: string }>;
  trend: Array<{ week: string; total: number; critical: number; kev: number }>;
  kevHighlights: AdvisoryDTO[];
  topEpss: AdvisoryDTO[];
  recentAdvisories: AdvisoryDTO[];
  schedule: {
    nextPatchTuesday: string;
    daysToPatchTuesday: number | null;
    nextOracleCpu: string;
    daysToOracleCpu: number | null;
  };
  sourceBreakdown: { live: number; imported: number; sample: number };
  syncWindowDays: number;
}

export default function OverviewPage() {
  const [data, setData] = useState<DashboardPayload | null>(null);
  const [latestPt, setLatestPt] = useState<{ id: string; cycleLabel: string } | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      const [res, ptRes] = await Promise.all([
        fetch("/api/dashboard", { cache: "no-store" }),
        fetch("/api/patch-tuesday", { cache: "no-store" }).catch(() => null),
      ]);
      if (res.ok) {
        setData(await res.json());
      }
      if (ptRes?.ok) {
        const ptData = await ptRes.json();
        const first = ptData.reports?.[0];
        if (first?.id) setLatestPt({ id: first.id, cycleLabel: first.cycleLabel });
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
    const handler = () => load();
    window.addEventListener("patchwatch-synced", handler);
    return () => window.removeEventListener("patchwatch-synced", handler);
  }, [load]);

  if (loading) {
    return (
      <div className="space-y-8">
        <div className="space-y-2">
          <div className="h-8 w-80 animate-pulse rounded-lg bg-surface-elevated" />
          <div className="h-4 w-96 animate-pulse rounded bg-surface" />
        </div>
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
          {[1, 2, 3, 4, 5].map((i) => (
            <div key={i} className="h-24 animate-pulse rounded-xl bg-surface" />
          ))}
        </div>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="card p-6 text-sm text-fg-muted">
        Unable to load dashboard metrics. Check API health at `/api/health`.
      </div>
    );
  }

  const kpis = [
    {
      label: "Advisories",
      value: data.kpis.total,
      meta: `${data.kpis.openCount} open · ${data.kpis.patchedCount} patched`,
    },
    {
      label: "Critical",
      value: data.kpis.criticalCount,
      meta: "CVSS ≥ 9.0",
      tone: "text-rose-600 dark:text-rose-300",
    },
    {
      label: "CISA KEV",
      value: data.kpis.kevCount,
      meta: "Actively exploited",
      tone: "text-accent",
    },
    {
      label: "SLA Overdue",
      value: data.kpis.overdueCount,
      meta: "Requires triage",
      tone:
        data.kpis.overdueCount > 0
          ? "text-rose-600 dark:text-rose-300"
          : "text-fg",
    },
    {
      label: "Reboot Pending",
      value: data.kpis.rebootCount,
      meta: "Unpatched hosts",
    },
  ];

  return (
    <div className="space-y-10">
      {/* Quiet Editorial Workspace Header */}
      <header className="flex flex-wrap items-end justify-between gap-6 border-b border-border pb-7">
        <div className="max-w-2xl space-y-2">
          <h1 className="text-[28px] font-medium leading-[1.2] tracking-[-0.02em] text-fg lg:text-[32px]">
            CVE &amp; Patch Advisories
          </h1>
          <p className="text-[14px] leading-relaxed text-fg-muted">
            Windows MSRC · Red Hat Errata · Oracle Linux ELSA · Solaris SRU · EDB Postgres
          </p>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 pt-1 font-mono text-[11px] text-fg-subtle">
            <span>{data.sourceBreakdown.live} live</span>
            <span>·</span>
            <span>{data.sourceBreakdown.imported} imported</span>
            <span>·</span>
            <span>{data.syncWindowDays}d window</span>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <Link href="/advisories" className="btn-secondary">
            Browse all
          </Link>
          <Link href="/patch-guide" className="btn-primary">
            <Terminal className="h-3.5 w-3.5" />
            Patch Guide
          </Link>
        </div>
      </header>

      {/* Architectural Hairline KPI Strip */}
      <section aria-label="Key metrics" className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        {kpis.map((k) => (
          <div key={k.label} className="card p-5">
            <div className="text-[12px] font-medium text-fg-muted">
              {k.label}
            </div>
            <div
              className={`mt-2.5 font-mono text-[28px] font-medium leading-none tabular-nums ${
                k.tone ?? "text-fg"
              }`}
            >
              {k.value}
            </div>
            <div className="mt-2.5 text-[12px] text-fg-subtle">{k.meta}</div>
          </div>
        ))}
      </section>

      {/* Upcoming Patch Windows — Editorial 2-col row */}
      <section className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="card flex items-center justify-between gap-4 p-5">
          <div className="space-y-1">
            <div className="text-[11px] font-medium uppercase tracking-wider text-fg-subtle">
              Next Microsoft Patch Tuesday
            </div>
            <div className="text-[17px] font-medium text-fg">
              {formatDate(data.schedule.nextPatchTuesday)}
            </div>
            <div className="text-[12px] text-fg-muted">
              MSRC cumulative updates · WSUS, DISM, .msu
            </div>
            <Link
              href={
                latestPt
                  ? `/patch-tuesday/${encodeURIComponent(latestPt.id)}/report`
                  : "/reports?tab=patch-tuesday"
              }
              className="editorial-link inline-flex items-center gap-1 pt-0.5 text-[12px]"
            >
              {latestPt ? `Latest rollup: ${latestPt.cycleLabel} →` : "Patch Tuesday rollups →"}
            </Link>
          </div>
          <div className="border-l border-border pl-5 text-right">
            <div className="font-mono text-[24px] font-medium tabular-nums text-fg">
              {data.schedule.daysToPatchTuesday ?? "—"}d
            </div>
            <div className="text-[11px] text-fg-subtle">away</div>
          </div>
        </div>

        <div className="card flex items-center justify-between gap-4 p-5">
          <div className="space-y-1">
            <div className="text-[11px] font-medium uppercase tracking-wider text-fg-subtle">
              Next Oracle CPU
            </div>
            <div className="text-[17px] font-medium text-fg">
              {formatDate(data.schedule.nextOracleCpu)}
            </div>
            <div className="text-[12px] text-fg-muted">
              Solaris SRU · Oracle Linux · Database
            </div>
          </div>
          <div className="border-l border-border pl-5 text-right">
            <div className="font-mono text-[24px] font-medium tabular-nums text-fg">
              {data.schedule.daysToOracleCpu ?? "—"}d
            </div>
            <div className="text-[11px] text-fg-subtle">away</div>
          </div>
        </div>
      </section>

      {/* Charts */}
      <section className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="card p-5">
          <div className="mb-4 flex items-baseline justify-between gap-2">
            <h2 className="text-[15px] font-medium text-fg">By Vendor</h2>
            <span className="text-[12px] text-fg-subtle">Total vs. CISA KEV</span>
          </div>
          <VendorBarChart data={data.byVendor} />
        </div>

        <div className="card p-5">
          <div className="mb-4 flex items-baseline justify-between gap-2">
            <h2 className="text-[15px] font-medium text-fg">8-Week Trend</h2>
            <span className="text-[12px] text-fg-subtle">Published &amp; Critical</span>
          </div>
          <TrendAreaChart data={data.trend} />
        </div>
      </section>

      {/* Severity Distribution */}
      <section className="card p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-[15px] font-medium text-fg">Severity Distribution</h2>
          <Link
            href="/advisories"
            className="editorial-link inline-flex items-center gap-1 text-[13px]"
          >
            View all advisories <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>
        <SeverityBreakdownBar data={data.bySeverity} />
      </section>

      {/* Editorial Ruled Lists: KEV + Top EPSS */}
      <section className="grid grid-cols-1 gap-8 lg:grid-cols-2">
        <div>
          <div className="mb-3 flex items-center justify-between border-b border-border pb-3">
            <h2 className="text-[15px] font-medium text-fg">CISA KEV Highlights</h2>
            <Link
              href="/advisories?kev=true"
              className="editorial-link text-[12px]"
            >
              Filter KEV →
            </Link>
          </div>
          <div className="divide-y divide-border-subtle">
            {data.kevHighlights.length === 0 ? (
              <p className="py-6 text-[13px] text-fg-subtle">
                No KEV-flagged advisories yet. Click Sync to enrich via cisagov/kev-data.
              </p>
            ) : (
              data.kevHighlights.map((a) => (
                <Link
                  key={a.id}
                  href={`/advisories/${a.id}`}
                  className="group flex items-start justify-between gap-4 py-3.5 transition-colors hover:bg-surface-elevated/40 px-2 -mx-2 rounded-lg"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[12px] font-medium text-fg group-hover:text-accent transition-colors">
                        {a.externalId}
                      </span>
                      <KevBadge ransomware={a.kevRansomware} />
                    </div>
                    <p className="truncate text-[13px] text-fg-muted">{a.title}</p>
                    <div className="text-[11px] text-fg-subtle">
                      {a.vendor.replace("_", " ").toUpperCase()} · {a.cves[0] ?? "—"}
                    </div>
                  </div>
                  <SeverityBadge severity={a.severity} />
                </Link>
              ))
            )}
          </div>
        </div>

        <div>
          <div className="mb-3 flex items-center justify-between border-b border-border pb-3">
            <h2 className="text-[15px] font-medium text-fg">Top EPSS Probability</h2>
            <Link
              href="/advisories?sort=epss_desc"
              className="editorial-link text-[12px]"
            >
              Sort by EPSS →
            </Link>
          </div>
          <div className="divide-y divide-border-subtle">
            {data.topEpss.map((a) => (
              <Link
                key={a.id}
                href={`/advisories/${a.id}`}
                className="group flex items-center justify-between gap-4 py-3.5 transition-colors hover:bg-surface-elevated/40 px-2 -mx-2 rounded-lg"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[12px] font-medium text-fg group-hover:text-accent transition-colors">
                      {a.externalId}
                    </span>
                    <VendorBadge
                      vendor={a.vendor}
                      customVendorName={a.customVendorName}
                    />
                  </div>
                  <p className="truncate font-mono text-[11px] text-fg-subtle">
                    {a.cves.slice(0, 2).join(" · ")}
                  </p>
                </div>
                <div className="shrink-0 text-right">
                  <div className="font-mono text-[15px] font-medium tabular-nums text-fg">
                    {((a.epssScore ?? 0) * 100).toFixed(1)}%
                  </div>
                  <div className="text-[10px] text-fg-subtle">
                    P{Math.round((a.epssPercentile ?? 0) * 100)}
                  </div>
                </div>
              </Link>
            ))}
          </div>
        </div>
      </section>

      {/* Recently Published — Quiet Clean Table */}
      <section className="card overflow-hidden">
        <div className="flex items-center justify-between border-b border-border px-5 py-3.5">
          <h2 className="text-[15px] font-medium text-fg">Recently Published</h2>
          <Link href="/advisories" className="editorial-link text-[12px]">
            Full table →
          </Link>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[12px]">
            <thead className="border-b border-border bg-surface-elevated/60 text-[10px] font-medium uppercase tracking-wider text-fg-subtle">
              <tr>
                <th className="px-4 py-2.5">Advisory</th>
                <th className="px-2.5 py-2.5">Vendor</th>
                <th className="px-2.5 py-2.5">Severity</th>
                <th className="px-2.5 py-2.5">CVSS</th>
                <th className="px-2.5 py-2.5">Status</th>
                <th className="px-2.5 py-2.5">Source</th>
                <th className="px-2.5 py-2.5">Published</th>
                <th className="px-4 py-2.5 text-right">Ref</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {data.recentAdvisories.map((a) => (
                <tr
                  key={a.id}
                  className="transition-colors duration-150 hover:bg-surface-elevated/40"
                >
                  <td className="px-4 py-2.5">
                    <Link
                      href={`/advisories/${a.id}`}
                      className="font-mono text-[12px] font-medium text-fg hover:text-accent transition-colors"
                    >
                      {a.externalId}
                    </Link>
                    <div className="max-w-[260px] truncate text-[11px] text-fg-muted">
                      {a.title}
                    </div>
                  </td>
                  <td className="px-2.5 py-2.5">
                    <VendorBadge
                      vendor={a.vendor}
                      customVendorName={a.customVendorName}
                    />
                  </td>
                  <td className="px-2.5 py-2.5">
                    <div className="flex items-center gap-1">
                      <SeverityBadge severity={a.severity} />
                      {a.isKev && <KevBadge />}
                    </div>
                  </td>
                  <td className="px-2.5 py-2.5 font-mono text-[12px] tabular-nums text-fg">
                    {a.cvssScore !== null ? a.cvssScore.toFixed(1) : "—"}
                  </td>
                  <td className="px-2.5 py-2.5">
                    <StatusBadge status={a.triageStatus} />
                  </td>
                  <td className="px-2.5 py-2.5">
                    <SourceBadge sourceType={a.sourceType} />
                  </td>
                  <td className="px-2.5 py-2.5 whitespace-nowrap text-[11px] tabular-nums text-fg-muted">
                    {formatDate(a.publishedAt)}
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    {a.tenableUrl && (
                      <a
                        href={a.tenableUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 whitespace-nowrap text-[11px] text-fg-muted hover:text-fg transition-colors"
                        title="Open Tenable CVE/Plugin Lookup"
                      >
                        Tenable <ExternalLink className="h-3 w-3" />
                      </a>
                    )}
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
