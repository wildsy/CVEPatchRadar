"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { ArrowLeft, Printer, Download, FileJson, ExternalLink } from "lucide-react";
import type { PatchTuesdayReportDTO } from "@/lib/patch-tuesday";
import { formatDate, formatDateTime } from "@/lib/utils";

export default function PatchTuesdayReportPage() {
  const params = useParams<{ id: string }>();
  const id = params.id ?? "";
  const [report, setReport] = useState<PatchTuesdayReportDTO | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!id) return;
    fetch(`/api/patch-tuesday/${encodeURIComponent(id)}`, { cache: "no-store" })
      .then(async (r) => {
        if (!r.ok) throw new Error(`Patch Tuesday report "${id}" not found`);
        return r.json();
      })
      .then((d: PatchTuesdayReportDTO) => setReport(d))
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load report"));
  }, [id]);

  if (error) {
    return (
      <div className="min-h-screen bg-white p-10 text-[#111318]">
        <p className="text-sm">{error}</p>
        <Link href="/reports?tab=patch-tuesday" className="mt-4 inline-block text-sm text-[#1D4ED8] underline">
          Back to Patch Tuesday Rollups
        </Link>
      </div>
    );
  }

  if (!report) {
    return (
      <div className="min-h-screen bg-white p-10 text-sm text-[#64748B]">
        Preparing Patch Tuesday executive assessment…
      </div>
    );
  }

  const s = report.summary;
  const maxGroup = Math.max(1, ...s.productGroups.map((g) => g.cveCount));

  return (
    <div className="min-h-screen bg-[#F3F6FB] text-[#111318] py-8 px-4 print:bg-white print:p-0">
      <style>{`@page { size: A4; margin: 14mm; }`}</style>

      <div className="no-print mx-auto mb-5 flex max-w-[960px] flex-wrap items-center justify-between gap-3">
        <Link
          href="/reports?tab=patch-tuesday"
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs font-medium text-[#111318] hover:bg-[#F3F6FB]"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Reports
        </Link>
        <div className="flex flex-wrap items-center gap-2">
          <a
            href={`/api/patch-tuesday/${encodeURIComponent(report.id)}?format=md`}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs font-medium text-[#111318] hover:bg-[#F3F6FB]"
          >
            <Download className="h-3.5 w-3.5" />
            Markdown (.md)
          </a>
          <a
            href={`/api/patch-tuesday/${encodeURIComponent(report.id)}?format=json`}
            download={`CVEPatchRadar-${report.id}.json`}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs font-medium text-[#111318] hover:bg-[#F3F6FB]"
          >
            <FileJson className="h-3.5 w-3.5" />
            JSON
          </a>
          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-2 rounded-lg bg-[#0B192C] px-4 py-1.5 text-xs font-medium text-white hover:bg-[#132A4A]"
          >
            <Printer className="h-3.5 w-3.5" />
            Print / Save as PDF
          </button>
        </div>
      </div>

      <article className="mx-auto max-w-[960px] overflow-hidden rounded-xl border border-[#CBD5E1] bg-white print:max-w-none print:rounded-none print:border-0">
        <header className="border-b-4 border-[#1D4ED8] bg-[#0B192C] px-8 py-7 text-white">
          <div className="flex items-center gap-2.5 text-[11px] font-semibold uppercase tracking-[0.14em] text-[#93C5FD]">
            <img src="/brand/icon-dark.svg" alt="" className="h-5 w-5" aria-hidden="true" />
            <span>CVEPatchRadar · Automated Patch Tuesday Cycle Report</span>
          </div>
          <h1 className="mt-2 text-[26px] font-semibold leading-snug tracking-[-0.02em] text-white">
            {report.cycleLabel}
          </h1>
          <p className="mt-2 text-[12px] text-[#CBD5E1]">
            MSRC Cycle Window: <span className="font-mono">{formatDate(report.windowStart)} → {formatDate(report.windowEnd)}</span> · Generated {formatDateTime(report.generatedAt)}
          </p>
        </header>

        <div className="space-y-7 p-8 text-[13px] leading-relaxed">
          {/* KPIs */}
          <section className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <div className="rounded-lg border border-[#CBD5E1] bg-[#F8FAFC] px-3 py-3 text-center">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">Total CVEs</div>
              <div className="mt-1 font-mono text-xl font-bold text-[#0B192C]">{s.totalCves}</div>
            </div>
            <div className="rounded-lg border border-[#FCA5A5] bg-[#FEF2F2] px-3 py-3 text-center text-[#991B1B]">
              <div className="text-[10px] font-semibold uppercase tracking-wider opacity-80">Critical</div>
              <div className="mt-1 font-mono text-xl font-bold">{s.severityCounts.Critical}</div>
            </div>
            <div className="rounded-lg border border-[#FCD34D] bg-[#FFFBEB] px-3 py-3 text-center text-[#92400E]">
              <div className="text-[10px] font-semibold uppercase tracking-wider opacity-80">Important</div>
              <div className="mt-1 font-mono text-xl font-bold">{s.severityCounts.Important}</div>
            </div>
            <div className="rounded-lg border border-[#FCA5A5] bg-[#FEF2F2] px-3 py-3 text-center text-[#991B1B]">
              <div className="text-[10px] font-semibold uppercase tracking-wider opacity-80">CISA KEV</div>
              <div className="mt-1 font-mono text-xl font-bold">{s.kevCount}</div>
            </div>
            <div className="rounded-lg border border-[#FDE68A] bg-[#FEFCE8] px-3 py-3 text-center text-[#854D0E]">
              <div className="text-[10px] font-semibold uppercase tracking-wider opacity-80">OOB CVEs</div>
              <div className="mt-1 font-mono text-xl font-bold">{s.oobCveCount}</div>
            </div>
            <div className="rounded-lg border border-[#CBD5E1] bg-[#F8FAFC] px-3 py-3 text-center">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">Priority KBs</div>
              <div className="mt-1 font-mono text-xl font-bold text-[#0B192C]">{s.uniqueKbCount}</div>
            </div>
          </section>

          {/* 1. Product Groups */}
          <section className="space-y-3">
            <h2 className="border-b-2 border-[#0B192C] pb-1.5 text-[12px] font-bold uppercase tracking-[0.08em] text-[#0B192C]">
              1. CVEs by Product Group
            </h2>
            <div className="space-y-2 rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] p-4">
              {s.productGroups.map((g) => (
                <div key={g.group} className="grid grid-cols-[190px_1fr_48px] items-center gap-3 text-[12px]">
                  <span className="font-medium text-[#0B192C] truncate">{g.group}</span>
                  <div className="h-2.5 overflow-hidden rounded-full bg-[#E2E8F0]">
                    <div
                      className="h-full rounded-full bg-[#1D4ED8]"
                      style={{ width: `${Math.max(3, Math.round((g.cveCount / maxGroup) * 100))}%` }}
                    />
                  </div>
                  <span className="text-right font-mono font-semibold text-[#0B192C]">{g.cveCount}</span>
                </div>
              ))}
            </div>
            <p className="text-[11px] text-[#64748B]">
              Severity breakdown: Critical {s.severityCounts.Critical} · Important {s.severityCounts.Important} · Moderate {s.severityCounts.Moderate} · Low {s.severityCounts.Low} · Unknown {s.severityCounts.Unknown} · Reboot-required CVEs: {s.rebootRequiredCves}.
            </p>
          </section>

          {/* 2. Highlighted CVEs */}
          {s.highlights.length > 0 && (
            <section className="space-y-3">
              <h2 className="border-b-2 border-[#0B192C] pb-1.5 text-[12px] font-bold uppercase tracking-[0.08em] text-[#0B192C]">
                2. Highest-Priority CVEs ({s.highlights.length})
              </h2>
              <div className="overflow-x-auto rounded-lg border border-[#CBD5E1]">
                <table className="w-full text-left text-[12px]">
                  <thead className="bg-[#0B192C] text-[10px] uppercase tracking-wider text-white">
                    <tr>
                      <th className="px-3 py-2">CVE</th>
                      <th className="px-3 py-2">Severity</th>
                      <th className="px-3 py-2">CVSS</th>
                      <th className="px-3 py-2">Flags</th>
                      <th className="px-3 py-2 whitespace-nowrap">Published</th>
                      <th className="px-3 py-2">Title</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#E2E8F0]">
                    {s.highlights.map((h) => (
                      <tr key={h.cve} className="hover:bg-[#F8FAFC]">
                        <td className="px-3 py-2 font-mono font-semibold text-[#1D4ED8] whitespace-nowrap">
                          <a
                            href={`https://msrc.microsoft.com/update-guide/vulnerability/${h.cve}`}
                            target="_blank"
                            rel="noreferrer"
                            className="hover:underline"
                          >
                            {h.cve}
                          </a>
                        </td>
                        <td className="px-3 py-2 whitespace-nowrap font-medium">{h.severity}</td>
                        <td className="px-3 py-2 font-mono">{h.cvss?.toFixed(1) ?? "—"}</td>
                        <td className="px-3 py-2 whitespace-nowrap text-[10px] font-bold">
                          {h.isKev && <span className="mr-1 rounded bg-[#FEF2F2] px-1.5 py-0.5 text-[#991B1B]">KEV</span>}
                          {h.isOob && <span className="rounded bg-[#FEFCE8] px-1.5 py-0.5 text-[#854D0E]">OOB</span>}
                          {!h.isKev && !h.isOob && "—"}
                        </td>
                        <td className="px-3 py-2 whitespace-nowrap font-mono text-[11px] text-[#475569]">
                          {formatDate(h.publishedDate)}
                        </td>
                        <td className="px-3 py-2 text-[#334155]">{h.title}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {/* 3. Priority KB Matrix */}
          <section className="space-y-3">
            <h2 className="border-b-2 border-[#0B192C] pb-1.5 text-[12px] font-bold uppercase tracking-[0.08em] text-[#0B192C]">
              3. Priority Server / SQL / .NET / IIS KB Matrix ({report.kbs.length})
            </h2>
            <div className="overflow-x-auto rounded-lg border border-[#CBD5E1]">
              <table className="w-full text-left text-[12px]">
                <thead className="bg-[#0B192C] text-[10px] uppercase tracking-wider text-white">
                  <tr>
                    <th className="px-3 py-2">KB</th>
                    <th className="px-3 py-2">CVEs</th>
                    <th className="px-3 py-2">Max CVSS</th>
                    <th className="px-3 py-2">Flags</th>
                    <th className="px-3 py-2">Reboot</th>
                    <th className="px-3 py-2">Fixed Builds</th>
                    <th className="px-3 py-2">Primary Products</th>
                    <th className="px-3 py-2 text-right no-print">Assess</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0]">
                  {report.kbs.map((k) => (
                    <tr key={k.kb} className="hover:bg-[#F8FAFC]">
                      <td className="px-3 py-2 font-mono font-semibold text-[#1D4ED8] whitespace-nowrap">
                        <Link href={`/patches/${encodeURIComponent(k.kb)}/report`} className="hover:underline">
                          {k.kb}
                        </Link>
                      </td>
                      <td className="px-3 py-2 font-mono">{k.cveCount}</td>
                      <td className="px-3 py-2 font-mono">{k.maxCvss?.toFixed(1) ?? "—"}</td>
                      <td className="px-3 py-2 whitespace-nowrap text-[10px] font-bold">
                        {k.hasKev && <span className="mr-1 rounded bg-[#FEF2F2] px-1.5 py-0.5 text-[#991B1B]">KEV</span>}
                        {k.isOob && <span className="rounded bg-[#FEFCE8] px-1.5 py-0.5 text-[#854D0E]">OOB</span>}
                        {!k.hasKev && !k.isOob && "—"}
                      </td>
                      <td className="px-3 py-2">{k.rebootRequired ? "Yes" : "No"}</td>
                      <td className="px-3 py-2 font-mono text-[11px] text-[#475569]">
                        {k.fixedBuilds.slice(0, 2).join(", ") || "—"}
                      </td>
                      <td className="px-3 py-2 text-[11px] text-[#334155]">
                        {k.products.slice(0, 3).join(", ") || "—"}
                      </td>
                      <td className="px-3 py-2 text-right no-print whitespace-nowrap">
                        <Link
                          href={`/patches/${encodeURIComponent(k.kb)}/report`}
                          className="inline-flex items-center gap-1 text-[11px] font-medium text-[#1D4ED8] hover:underline"
                        >
                          Open <ExternalLink className="h-3 w-3" />
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Source MSRC docs */}
          {report.sourceDocs.length > 0 && (
            <section className="space-y-2">
              <h2 className="border-b border-[#CBD5E1] pb-1 text-[11px] font-bold uppercase tracking-[0.08em] text-[#475569]">
                Source MSRC CVRF Documents
              </h2>
              <ul className="space-y-1 text-[11px] text-[#475569]">
                {report.sourceDocs.map((d) => (
                  <li key={d.id} className="font-mono">
                    {d.id} — {d.title} ({formatDate(d.initialReleaseDate)})
                  </li>
                ))}
              </ul>
            </section>
          )}

          <footer className="border-t border-[#CBD5E1] pt-4 text-[11px] text-[#64748B]">
            Compact cycle rollup stored by <strong>CVEPatchRadar</strong> · Next cycle automatically advances on the 2nd Tuesday of the following month.
          </footer>
        </div>
      </article>
    </div>
  );
}
