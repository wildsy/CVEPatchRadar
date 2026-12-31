"use client";

import React, { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useParams, useSearchParams } from "next/navigation";
import { ArrowLeft, Printer, ExternalLink } from "lucide-react";
import { buildAssessmentBundle, type AssessmentBundle, type AssessmentNote, type AssessmentAsset } from "@/lib/export/assessment";
import { CvssBreakdownTable } from "@/components/CvssBreakdownTable";
import { formatDate, formatDateTime } from "@/lib/utils";
import type { AdvisoryDTO } from "@/lib/types";

function PrintableReportContent() {
  const params = useParams<{ id: string }>();
  const sp = useSearchParams();
  const selectedRef = sp.get("kb") ?? sp.get("ref") ?? null;
  const [bundle, setBundle] = useState<AssessmentBundle | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch(`/api/advisories/${params.id}`, { cache: "no-store" })
      .then(async (r) => {
        if (!r.ok) throw new Error("Advisory not found");
        return r.json();
      })
      .then((d: { advisory: AdvisoryDTO; notes: AssessmentNote[]; linkedAssets: AssessmentAsset[] }) => {
        setBundle(
          buildAssessmentBundle({
            advisory: d.advisory,
            notes: d.notes ?? [],
            linkedAssets: d.linkedAssets ?? [],
            selectedRef,
          })
        );
      })
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load report"));
  }, [params.id, selectedRef]);

  if (error) {
    return (
      <div className="min-h-screen bg-white p-10 text-[#111318]">
        <p className="text-sm">{error}</p>
        <Link href="/advisories" className="mt-4 inline-block text-sm text-[#1D4ED8] underline">
          Back to Advisories
        </Link>
      </div>
    );
  }

  if (!bundle) {
    return (
      <div className="min-h-screen bg-white p-10 text-sm text-[#64748B]">
        Preparing client assessment report…
      </div>
    );
  }

  const { advisory: a, guidance } = bundle;
  const sevBadgeClass =
    a.severity === "Critical"
      ? "bg-[#FEF2F2] text-[#991B1B] border-[#FCA5A5]"
      : a.severity === "Important"
      ? "bg-[#FFFBEB] text-[#92400E] border-[#FCD34D]"
      : a.severity === "Moderate"
      ? "bg-[#FEFCE8] text-[#854D0E] border-[#FDE047]"
      : "bg-[#F0F9FF] text-[#075985] border-[#7DD3FC]";

  return (
    <div className="min-h-screen bg-[#F3F6FB] text-[#111318] py-8 px-4 print:bg-white print:p-0">
      <style>{`@page { size: A4; margin: 14mm; }`}</style>

      {/* Non-print toolbar */}
      <div className="no-print mx-auto mb-5 flex max-w-[900px] flex-wrap items-center justify-between gap-3">
        <Link
          href={`/advisories/${a.id}`}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs font-medium text-[#111318] hover:bg-[#F3F6FB]"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Advisory
        </Link>
        <button
          type="button"
          onClick={() => window.print()}
          className="inline-flex items-center gap-2 rounded-lg bg-[#0B192C] px-4 py-2 text-xs font-medium text-white hover:bg-[#132A4A]"
        >
          <Printer className="h-3.5 w-3.5" />
          Print / Save as PDF (Google Sans)
        </button>
      </div>

      {/* Report Sheet — Midnight Blue · White · Black */}
      <article className="mx-auto max-w-[900px] overflow-hidden rounded-xl border border-[#CBD5E1] bg-white print:max-w-none print:rounded-none print:border-0">
        {/* Midnight Blue Header Banner */}
        <header className="border-b-4 border-[#1D4ED8] bg-[#0B192C] px-8 py-7 text-white">
          <div className="flex items-center gap-2.5 text-[11px] font-semibold uppercase tracking-[0.14em] text-[#93C5FD]">
            <img src="/brand/icon-dark.svg" alt="" className="h-5 w-5" aria-hidden="true" />
            <span>CVEPatchRadar · Client CVE Assessment Report</span>
          </div>
          <h1 className="mt-2 text-[24px] font-semibold leading-snug tracking-[-0.02em] text-white">
            {bundle.primaryId} — {a.title}
          </h1>
          <p className="mt-2 text-[12px] text-[#CBD5E1]">
            Advisory: <span className="font-mono">{a.externalId}</span> · {bundle.productLabel}
            {bundle.versionChips.length > 0 ? ` (${bundle.versionChips.join(", ")})` : ""} · Generated{" "}
            {bundle.generatedLabel}
            {bundle.selectedRef
              ? bundle.isMultiPatch
                ? ` · Runbook Commands Example: ${bundle.selectedRef} (verify per OS in matrix)`
                : ` · Patch Ref: ${bundle.selectedRef}`
              : ""}
          </p>
        </header>

        <div className="space-y-7 p-8 text-[13px] leading-relaxed">
          {/* KPI Grid */}
          <section className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className={`rounded-lg border px-4 py-3 text-center ${sevBadgeClass}`}>
              <div className="text-[10px] font-semibold uppercase tracking-wider opacity-80">
                Severity
              </div>
              <div className="mt-1 text-lg font-bold">{a.severity}</div>
            </div>
            <div className="rounded-lg border border-[#E2E8F0] border-t-2 border-t-[#0B192C] bg-[#F3F6FB] px-4 py-3 text-center">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">
                CVSS Score
              </div>
              <div className="mt-1 font-mono text-lg font-bold text-[#111318]">
                {a.cvssScore !== null ? a.cvssScore.toFixed(1) : "N/A"}
              </div>
            </div>
            <div className="rounded-lg border border-[#E2E8F0] border-t-2 border-t-[#0B192C] bg-[#F3F6FB] px-4 py-3 text-center">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">
                EPSS
              </div>
              <div className="mt-1 font-mono text-lg font-bold text-[#111318]">
                {a.epssScore !== null ? `${(a.epssScore * 100).toFixed(1)}%` : "N/A"}
              </div>
            </div>
            <div
              className={`rounded-lg border px-4 py-3 text-center ${
                a.isKev
                  ? "border-[#F87171] bg-[#FEE2E2] text-[#991B1B]"
                  : "border-[#E2E8F0] border-t-2 border-t-[#0B192C] bg-[#F3F6FB] text-[#334155]"
              }`}
            >
              <div className="text-[10px] font-semibold uppercase tracking-wider opacity-80">
                CISA KEV
              </div>
              <div className="mt-1 text-lg font-bold">
                {a.isKev ? "EXPLOITED" : "NO"}
              </div>
            </div>
          </section>

          {/* Summary & Recommendation */}
          <section className="space-y-3">
            <h2 className="border-b-2 border-[#0B192C] pb-1.5 text-[12px] font-bold uppercase tracking-wider text-[#0B192C]">
              1. Executive Summary &amp; Action
            </h2>
            <p className="text-[#111318]">
              {a.summary || "No additional vendor summary provided."}
            </p>
            <div className="rounded-r-lg border border-[#CBD5E1] border-l-4 border-l-[#1D4ED8] bg-[#F3F6FB] p-4">
              <div className="text-[10px] font-bold uppercase tracking-wider text-[#1D4ED8]">
                Recommended Client Action
              </div>
              <p className="mt-1 font-medium text-[#0B192C]">
                {bundle.executiveRecommendation}
              </p>
            </div>
            <div className="grid grid-cols-2 gap-x-6 gap-y-2 rounded-lg border border-[#E2E8F0] p-4 text-[12px]">
              <div>
                <span className="font-semibold text-[#64748B]">CVE Published: </span>
                <span>
            {a.cvePublishedAt
              ? formatDate(a.cvePublishedAt)
              : a.cves.length > 1
              ? "Multi-CVE (see list)"
              : "Pending CNA / NVD"}
          </span>
              </div>
              <div>
                <span className="font-semibold text-[#64748B]">Patch / KB Published: </span>
                <span>
                  {a.patchPublishedAt ? formatDate(a.patchPublishedAt) : "Not published yet"}
                </span>
              </div>
              <div>
                <span className="font-semibold text-[#64748B]">Reboot Required: </span>
                <span>{a.rebootRequired ? "Yes" : "No / Service Restart"}</span>
              </div>
              <div>
                <span className="font-semibold text-[#64748B]">Triage Status: </span>
                <span>{a.triageStatus}</span>
              </div>
              <div>
                <span className="font-semibold text-[#64748B]">SLA Posture: </span>
                <span>{bundle.slaSummary}</span>
              </div>
              <div>
                <span className="font-semibold text-[#64748B]">{bundle.patchScopeLabel}: </span>
                <span className={bundle.isMultiPatch ? "text-[#111318]" : "font-mono"}>
                  {bundle.patchRefSummary}
                </span>
              </div>
              <div>
                <span className="font-semibold text-[#64748B]">CVEs: </span>
                <span className="font-mono">{a.cves.join(", ") || "—"}</span>
              </div>
            </div>

            <CvssBreakdownTable
              breakdown={bundle.cvssBreakdown}
              cweList={bundle.cweList}
              variant="report"
            />
          </section>

          {/* KB / Patch Matrix */}
          <section className="space-y-3">
            <h2 className="border-b-2 border-[#0B192C] pb-1.5 text-[12px] font-bold uppercase tracking-wider text-[#0B192C]">
              2. Per-Product Patch / KB Matrix
            </h2>
            {a.remediations.length > 0 ? (
              <table className="w-full border-collapse text-left text-[12px]">
                <thead>
                  <tr className="bg-[#0B192C] text-white">
                    <th className="px-3 py-2 font-semibold">Product / OS</th>
                    <th className="px-3 py-2 font-semibold">KB / Advisory</th>
                    <th className="px-3 py-2 font-semibold">Fixed Build / Package</th>
                    <th className="px-3 py-2 font-semibold whitespace-nowrap">KB Published</th>
                    <th className="px-3 py-2 font-semibold">Restart</th>
                  </tr>
                </thead>
                <tbody>
                  {a.remediations.map((rem, i) => (
                    <tr
                      key={`${rem.product}-${rem.kbOrAdvisory}-${i}`}
                      className={i % 2 === 1 ? "bg-[#F3F6FB]" : "bg-white"}
                    >
                      <td className="border border-[#E2E8F0] px-3 py-2 font-medium text-[#111318]">
                        {rem.product}
                      </td>
                      <td className="border border-[#E2E8F0] px-3 py-2 font-mono font-semibold text-[#1D4ED8] whitespace-nowrap">
                        {rem.kbOrAdvisory}
                        {rem.releaseType && (
                          <span className="ml-1.5 rounded bg-[#FEF3C7] px-1 py-0.5 font-sans text-[9px] font-bold uppercase text-[#92400E]">
                            {rem.releaseType === "Out-of-band" ? "OOB" : rem.releaseType}
                          </span>
                        )}
                      </td>
                      <td className="border border-[#E2E8F0] px-3 py-2 font-mono text-[11px] text-[#334155]">
                        {rem.fixedBuild || "—"}
                      </td>
                      <td className="border border-[#E2E8F0] px-3 py-2 font-mono text-[11px] text-[#334155] whitespace-nowrap">
                        {rem.publishedDate ? formatDate(rem.publishedDate) : "—"}
                      </td>
                      <td className="border border-[#E2E8F0] px-3 py-2 text-[#334155]">
                        {rem.restartRequired || "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <p className="rounded-lg border border-[#E2E8F0] bg-[#F3F6FB] p-3 text-[12px] italic text-[#475569]">
                No official vendor patch is published in this feed yet. Monitor the advisory and apply compensating controls.
              </p>
            )}
          </section>

          {/* Patch Execution Guidance */}
          <section className="space-y-4">
            <h2 className="border-b-2 border-[#0B192C] pb-1.5 text-[12px] font-bold uppercase tracking-wider text-[#0B192C]">
              3. Patch Deployment &amp; Execution Guidance
            </h2>
            <p className="text-[12px] text-[#475569]">
              <strong>Platform:</strong> {guidance.platform} · <strong>Target:</strong>{" "}
              <span className="font-mono">{guidance.advisoryRef}</span> ·{" "}
              <strong>Est. Window:</strong> {guidance.estimatedDowntime}
            </p>

            <div className="space-y-3">
              <h3 className="text-[12px] font-bold text-[#132A4A]">3.1 Pre-Patch Checks</h3>
              {guidance.preChecks.map((c, i) => (
                <div key={i} className="space-y-1 break-inside-avoid">
                  <div className="text-[12px] font-semibold text-[#111318]">{c.label}</div>
                  <pre className="overflow-x-auto rounded border border-[#CBD5E1] border-l-4 border-l-[#0B192C] bg-[#F1F5F9] p-3 font-mono text-[10.5px] leading-relaxed text-[#111318] whitespace-pre-wrap">
                    {c.command}
                  </pre>
                </div>
              ))}
            </div>

            <div className="space-y-3">
              <h3 className="text-[12px] font-bold text-[#132A4A]">3.2 Deployment Methods</h3>
              {guidance.methods.map((m) => (
                <div key={m.id} className="space-y-2 rounded-lg border border-[#E2E8F0] p-3 break-inside-avoid">
                  <div className="text-[12px] font-bold text-[#0B192C]">
                    {m.name}{" "}
                    <span className="ml-1 rounded bg-[#F3F6FB] px-1.5 py-0.5 text-[10px] font-medium text-[#1D4ED8]">
                      {m.badge}
                    </span>
                  </div>
                  <p className="text-[11px] text-[#475569]">{m.summary}</p>
                  {m.commands.map((c, ci) => (
                    <div key={ci} className="space-y-1">
                      <div className="text-[11px] font-semibold text-[#111318]">{c.label}</div>
                      <pre className="overflow-x-auto rounded border border-[#CBD5E1] border-l-4 border-l-[#0B192C] bg-[#F1F5F9] p-2.5 font-mono text-[10.5px] leading-relaxed text-[#111318] whitespace-pre-wrap">
                        {c.command}
                      </pre>
                    </div>
                  ))}
                </div>
              ))}
            </div>

            <div className="space-y-4">
              <div className="space-y-2 break-inside-avoid">
                <h3 className="text-[12px] font-bold text-[#132A4A]">3.3 Post-Patch Verification</h3>
                {guidance.verification.map((c, i) => (
                  <div key={i} className="space-y-1">
                    <div className="text-[11px] font-semibold text-[#111318]">{c.label}</div>
                    <pre
                      className="overflow-x-auto rounded border border-[#CBD5E1] border-l-4 border-l-[#047857] bg-[#F1F5F9] p-2.5 font-mono text-[10px] leading-relaxed text-[#111318] whitespace-pre-wrap"
                    >
                      {c.command}
                    </pre>
                  </div>
                ))}
              </div>
              <div className="space-y-2 break-inside-avoid">
                <h3 className="text-[12px] font-bold text-[#132A4A]">3.4 Rollback Plan</h3>
                {guidance.rollback.map((c, i) => (
                  <div key={i} className="space-y-1">
                    <div className="text-[11px] font-semibold text-[#111318]">{c.label}</div>
                    <pre
                      className="overflow-x-auto rounded border border-[#CBD5E1] border-l-4 border-l-[#991B1B] bg-[#F1F5F9] p-2.5 font-mono text-[10px] leading-relaxed text-[#111318] whitespace-pre-wrap"
                    >
                      {c.command}
                    </pre>
                  </div>
                ))}
              </div>
            </div>
          </section>

          {/* Notes & References */}
          {bundle.notes.length > 0 && (
            <section className="space-y-2 break-inside-avoid">
              <h2 className="border-b-2 border-[#0B192C] pb-1.5 text-[12px] font-bold uppercase tracking-wider text-[#0B192C]">
                4. Analyst Notes
              </h2>
              <ul className="space-y-1.5 text-[12px]">
                {bundle.notes.map((n) => (
                  <li key={n.id}>
                    <strong className="text-[#0B192C]">{n.author}</strong>{" "}
                    <span className="text-[#64748B]">({formatDateTime(n.createdAt)}):</span>{" "}
                    {n.content}
                  </li>
                ))}
              </ul>
            </section>
          )}

          <section className="space-y-2 break-inside-avoid">
            <h2 className="border-b-2 border-[#0B192C] pb-1.5 text-[12px] font-bold uppercase tracking-wider text-[#0B192C]">
              {bundle.notes.length > 0 ? "5. References" : "4. References"}
            </h2>
            <ul className="space-y-1 text-[12px]">
              {bundle.referenceLinks.map((ref) => (
                <li key={`${ref.label}-${ref.url}`} className="flex items-center gap-1.5">
                  <span className="font-semibold text-[#334155]">{ref.label}:</span>
                  <a
                    href={ref.url}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 break-all text-[#1D4ED8] underline"
                  >
                    {ref.url}
                    <ExternalLink className="h-3 w-3 shrink-0 no-print" />
                  </a>
                </li>
              ))}
            </ul>
          </section>
        </div>

        <footer className="border-t border-[#E2E8F0] bg-[#F3F6FB] px-8 py-4 text-center text-[11px] text-[#64748B]">
          Confidential · Prepared with CVEPatchRadar · {bundle.primaryId} · {bundle.generatedLabel}
        </footer>
      </article>
    </div>
  );
}

export default function AdvisoryPrintableReportPage() {
  return (
    <Suspense fallback={<div className="p-8 text-sm">Loading report…</div>}>
      <PrintableReportContent />
    </Suspense>
  );
}
