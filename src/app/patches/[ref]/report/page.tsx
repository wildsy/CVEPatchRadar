"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { ArrowLeft, Printer, Download, ExternalLink, FileJson } from "lucide-react";
import type { PatchAdvisoryAssessment } from "@/lib/export/patch-assessment";
import { formatDate } from "@/lib/utils";

export default function PatchAdvisoryReportPage() {
  const params = useParams<{ ref: string }>();
  const patchRef = decodeURIComponent(params.ref ?? "");
  const [report, setReport] = useState<PatchAdvisoryAssessment | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!patchRef) return;
    fetch(`/api/patches/${encodeURIComponent(patchRef)}`, { cache: "no-store" })
      .then(async (r) => {
        if (!r.ok) throw new Error(`Patch advisory "${patchRef}" not found`);
        return r.json();
      })
      .then((d: PatchAdvisoryAssessment) => setReport(d))
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load patch assessment"));
  }, [patchRef]);

  if (error) {
    return (
      <div className="min-h-screen bg-white p-10 text-[#111318]">
        <p className="text-sm">{error}</p>
        <Link href="/reports?tab=patches" className="mt-4 inline-block text-sm text-[#1D4ED8] underline">
          Back to Patch Advisory Reports
        </Link>
      </div>
    );
  }

  if (!report) {
    return (
      <div className="min-h-screen bg-white p-10 text-sm text-[#64748B]">
        Preparing patch advisory assessment…
      </div>
    );
  }

  const sevBadgeClass =
    report.maxSeverity === "Critical"
      ? "bg-[#FEF2F2] text-[#991B1B] border-[#FCA5A5]"
      : report.maxSeverity === "Important"
      ? "bg-[#FFFBEB] text-[#92400E] border-[#FCD34D]"
      : report.maxSeverity === "Moderate"
      ? "bg-[#FEFCE8] text-[#854D0E] border-[#FDE047]"
      : "bg-[#F0F9FF] text-[#075985] border-[#7DD3FC]";

  return (
    <div className="min-h-screen bg-[#F3F6FB] text-[#111318] py-8 px-4 print:bg-white print:p-0">
      <style>{`@page { size: A4; margin: 14mm; }`}</style>

      <div className="no-print mx-auto mb-5 flex max-w-[920px] flex-wrap items-center justify-between gap-3">
        <Link
          href="/reports?tab=patches"
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs font-medium text-[#111318] hover:bg-[#F3F6FB]"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Reports
        </Link>
        <div className="flex flex-wrap items-center gap-2">
          <a
            href={`/api/patches/${encodeURIComponent(report.patchRef)}?format=md`}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs font-medium text-[#111318] hover:bg-[#F3F6FB]"
          >
            <Download className="h-3.5 w-3.5" />
            Markdown (.md)
          </a>
          <a
            href={`/api/patches/${encodeURIComponent(report.patchRef)}?format=json`}
            download={`${report.fileStem}.json`}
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

      <article className="mx-auto max-w-[920px] overflow-hidden rounded-xl border border-[#CBD5E1] bg-white print:max-w-none print:rounded-none print:border-0">
        <header className="border-b-4 border-[#1D4ED8] bg-[#0B192C] px-8 py-7 text-white">
          <div className="flex items-center gap-2.5 text-[11px] font-semibold uppercase tracking-[0.14em] text-[#93C5FD]">
            <img src="/brand/icon-dark.svg" alt="" className="h-5 w-5" aria-hidden="true" />
            <span>CVEPatchRadar · Patch Advisory Assessment</span>
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-2.5">
            <h1 className="font-mono text-[26px] font-semibold leading-snug tracking-[-0.02em] text-white">
              {report.patchRef}
            </h1>
            {report.isOob && (
              <span className="rounded border border-[#FCD34D]/60 bg-[#F59E0B]/20 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-[#FDE68A]">
                Out-of-Band (OOB)
              </span>
            )}
          </div>
          <p className="mt-2 text-[12px] text-[#CBD5E1]">
            Advisory-centric rollup · Remediates {report.cves.length} tracked CVE(s) · Generated {report.generatedLabel}
          </p>
        </header>

        <div className="space-y-7 p-8 text-[13px] leading-relaxed">
          {/* KPI Strip */}
          <section className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className={`rounded-lg border px-4 py-3 text-center ${sevBadgeClass}`}>
              <div className="text-[10px] font-semibold uppercase tracking-wider opacity-80">Peak Severity</div>
              <div className="mt-1 text-lg font-bold">{report.maxSeverity}</div>
            </div>
            <div className="rounded-lg border border-[#CBD5E1] bg-[#F8FAFC] px-4 py-3 text-center">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">Max CVSS</div>
              <div className="mt-1 font-mono text-lg font-bold text-[#0B192C]">
                {report.maxCvss !== null ? report.maxCvss.toFixed(1) : "N/A"}
              </div>
            </div>
            <div className="rounded-lg border border-[#CBD5E1] bg-[#F8FAFC] px-4 py-3 text-center">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">Max EPSS</div>
              <div className="mt-1 font-mono text-lg font-bold text-[#0B192C]">
                {report.maxEpss !== null ? `${(report.maxEpss * 100).toFixed(1)}%` : "N/A"}
              </div>
            </div>
            <div
              className={`rounded-lg border px-4 py-3 text-center ${
                report.hasKev
                  ? "border-[#FCA5A5] bg-[#FEF2F2] text-[#991B1B]"
                  : "border-[#CBD5E1] bg-[#F8FAFC] text-[#0B192C]"
              }`}
            >
              <div className="text-[10px] font-semibold uppercase tracking-wider opacity-80">CISA KEV</div>
              <div className="mt-1 text-lg font-bold">{report.hasKev ? "EXPLOITED" : "No"}</div>
            </div>
          </section>

          {/* 1. Executive Summary */}
          <section className="space-y-3">
            <h2 className="border-b-2 border-[#0B192C] pb-1.5 text-[12px] font-bold uppercase tracking-[0.08em] text-[#0B192C]">
              1. Executive Summary &amp; Metadata
            </h2>
            <div className="rounded-r-lg border-l-4 border-[#1D4ED8] bg-[#EFF6FF] px-4 py-3 text-[#111318]">
              {report.executiveSummary}
            </div>
            <dl className="grid grid-cols-1 gap-x-6 gap-y-2 rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] p-4 text-[12px] sm:grid-cols-2">
              <div className="flex justify-between gap-3">
                <dt className="text-[#64748B]">Patch Published</dt>
                <dd className="font-mono font-medium text-[#0B192C]">
                  {report.patchPublishedAt ? formatDate(report.patchPublishedAt) : "—"}
                </dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-[#64748B]">CVEs Addressed</dt>
                <dd className="font-mono font-medium text-[#0B192C]">{report.cves.length}</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-[#64748B]">Reboot Required</dt>
                <dd className="font-medium text-[#0B192C]">
                  {report.rebootRequired ? "Yes (plan maintenance window)" : "No / Check Services"}
                </dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-[#64748B]">Fixed Build(s)</dt>
                <dd className="font-mono font-medium text-[#0B192C] text-right">
                  {report.fixedBuilds.length > 0 ? report.fixedBuilds.join(", ") : "—"}
                </dd>
              </div>
              {report.affectedProducts.length > 0 && (
                <div className="sm:col-span-2 flex flex-col gap-1 pt-1 border-t border-[#E2E8F0]">
                  <dt className="text-[#64748B]">Affected Products</dt>
                  <dd className="text-[#0B192C]">{report.affectedProducts.join(" · ")}</dd>
                </div>
              )}
              {report.cweList.length > 0 && (
                <div className="sm:col-span-2 flex flex-wrap items-center gap-2 pt-1 border-t border-[#E2E8F0]">
                  <dt className="text-[#64748B] mr-1">CWE Weaknesses:</dt>
                  {report.cweList.map((cwe) => (
                    <a
                      key={cwe.id}
                      href={cwe.url}
                      target="_blank"
                      rel="noreferrer"
                      className="rounded border border-[#CBD5E1] bg-white px-2 py-0.5 font-mono text-[11px] text-[#1D4ED8] hover:underline"
                    >
                      {cwe.label}
                    </a>
                  ))}
                </div>
              )}
            </dl>
          </section>

          {/* 2. CVEs Addressed */}
          <section className="space-y-3">
            <h2 className="border-b-2 border-[#0B192C] pb-1.5 text-[12px] font-bold uppercase tracking-[0.08em] text-[#0B192C]">
              2. CVEs Addressed by {report.patchRef} ({report.cves.length})
            </h2>
            <div className="overflow-x-auto rounded-lg border border-[#CBD5E1]">
              <table className="w-full text-left text-[12px]">
                <thead className="bg-[#0B192C] text-[10px] uppercase tracking-wider text-white">
                  <tr>
                    <th className="px-3 py-2.5">CVE</th>
                    <th className="px-3 py-2.5">Severity</th>
                    <th className="px-3 py-2.5">CVSS</th>
                    <th className="px-3 py-2.5">EPSS</th>
                    <th className="px-3 py-2.5">KEV</th>
                    <th className="px-3 py-2.5 whitespace-nowrap">Published</th>
                    <th className="px-3 py-2.5">Title</th>
                    <th className="px-3 py-2.5 text-right no-print">Report</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0]">
                  {report.cves.map((c) => (
                    <tr key={`${c.cve}-${c.advisoryId}`} className="hover:bg-[#F8FAFC]">
                      <td className="px-3 py-2 whitespace-nowrap font-mono font-semibold text-[#1D4ED8]">
                        <Link href={`/advisories/${c.advisoryId}`} className="hover:underline">
                          {c.cve}
                        </Link>
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap font-medium">{c.severity}</td>
                      <td className="px-3 py-2 font-mono">{c.cvssScore?.toFixed(1) ?? "—"}</td>
                      <td className="px-3 py-2 font-mono">
                        {c.epssScore != null ? `${(c.epssScore * 100).toFixed(1)}%` : "—"}
                      </td>
                      <td className="px-3 py-2 font-semibold">
                        {c.isKev ? <span className="text-[#991B1B]">YES</span> : "No"}
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap font-mono text-[11px] text-[#475569]">
                        {formatDate(c.cvePublishedAt)}
                      </td>
                      <td className="px-3 py-2 text-[#334155]">{c.title}</td>
                      <td className="px-3 py-2 text-right whitespace-nowrap no-print">
                        <Link
                          href={`/advisories/${c.advisoryId}/report`}
                          className="inline-flex items-center gap-1 text-[11px] font-medium text-[#1D4ED8] hover:underline"
                        >
                          CVE <ExternalLink className="h-3 w-3" />
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* 3. Execution Guidance */}
          <section className="space-y-3">
            <h2 className="border-b-2 border-[#0B192C] pb-1.5 text-[12px] font-bold uppercase tracking-[0.08em] text-[#0B192C]">
              3. Patch Execution Guidance ({report.guidance.platform})
            </h2>
            <div className="space-y-4">
              {report.guidance.methods.slice(0, 2).map((m) => (
                <div key={m.id} className="space-y-2 rounded-lg border border-[#CBD5E1] bg-[#F8FAFC] p-4">
                  <h3 className="text-[12px] font-bold text-[#0B192C]">{m.name}</h3>
                  {m.commands.map((cmd) => (
                    <div key={cmd.label} className="space-y-1">
                      <div className="text-[11px] font-semibold text-[#475569]">{cmd.label}</div>
                      <pre className="overflow-x-auto rounded-md bg-[#0B192C] p-3 font-mono text-[11px] leading-relaxed text-[#E2E8F0]">
                        {cmd.command}
                      </pre>
                    </div>
                  ))}
                </div>
              ))}
            </div>
          </section>

          <footer className="border-t border-[#CBD5E1] pt-4 text-[11px] text-[#64748B]">
            Generated by <strong>CVEPatchRadar</strong> on {report.generatedLabel}. Verify target OS build before deploying to production.
          </footer>
        </div>
      </article>
    </div>
  );
}
