import React from "react";
import type { CvssV3Breakdown, CweEntry } from "@/lib/cvss";

export function CvssBreakdownTable({
  breakdown,
  cweList,
  variant = "app",
}: {
  breakdown: CvssV3Breakdown | null;
  cweList: CweEntry[];
  variant?: "app" | "report";
}) {
  if (!breakdown && cweList.length === 0) return null;

  if (variant === "report") {
    return (
      <div className="space-y-3">
        {breakdown && (
          <div className="overflow-hidden rounded-lg border border-[#E2E8F0]">
            <div className="flex flex-wrap items-center justify-between gap-2 bg-[#0B192C] px-3 py-2 text-[11px] font-semibold uppercase tracking-wider text-white">
              <span>CVSS v{breakdown.version} Score Breakdown</span>
              {breakdown.temporalDetails.length > 0 && (
                <span className="font-mono text-[10px] font-normal normal-case text-[#CBD5E1]">
                  {breakdown.temporalDetails
                    .map((d) => `${d.metric}: ${d.value}`)
                    .join(" · ")}
                </span>
              )}
            </div>
            <table className="w-full text-left text-[11.5px]">
              <thead className="border-b border-[#E2E8F0] bg-[#F3F6FB] text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">
                <tr>
                  <th className="px-3 py-1.5">Metric</th>
                  <th className="px-3 py-1.5">Base</th>
                  <th className="px-3 py-1.5">Temporal</th>
                  <th className="px-3 py-1.5">Environmental</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {breakdown.rows.map((row, idx) => (
                  <tr
                    key={row.metric}
                    className={idx === 0 ? "bg-[#F8FAFC] font-semibold" : idx % 2 === 0 ? "bg-[#F3F6FB]/50" : "bg-white"}
                  >
                    <td className="px-3 py-1.5 text-[#334155]">{row.metric}</td>
                    <td className="px-3 py-1.5 font-mono text-[#111318]">{row.base}</td>
                    <td className="px-3 py-1.5 font-mono text-[#64748B]">{row.temporal}</td>
                    <td className="px-3 py-1.5 font-mono text-[#64748B]">{row.environmental}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="border-t border-[#E2E8F0] bg-[#F3F6FB] px-3 py-2 font-mono text-[11px] text-[#0B192C]">
              <span className="font-semibold text-[#64748B]">Vector: </span>
              <span className="break-all">{breakdown.vectorString}</span>
            </div>
          </div>
        )}

        {cweList.length > 0 && (
          <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] px-3.5 py-2.5">
            <div className="text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">
              CWE Weaknesses ({cweList.length})
            </div>
            <div className="mt-1.5 flex flex-wrap gap-2">
              {cweList.map((cwe) => (
                <a
                  key={cwe.id}
                  href={cwe.url}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center rounded border border-[#CBD5E1] bg-white px-2 py-0.5 font-mono text-[11px] text-[#0B192C] hover:border-[#1D4ED8] hover:text-[#1D4ED8]"
                >
                  {cwe.label}
                </a>
              ))}
            </div>
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {breakdown && (
        <div className="overflow-hidden rounded-lg border border-border">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-elevated/70 px-3.5 py-2">
            <span className="text-xs font-semibold text-fg">
              CVSS v{breakdown.version} Score Breakdown
            </span>
            {breakdown.temporalDetails.length > 0 && (
              <span className="font-mono text-[10px] text-fg-muted">
                {breakdown.temporalDetails
                  .map((d) => `${d.metric}: ${d.value}`)
                  .join(" · ")}
              </span>
            )}
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-border bg-surface text-[10px] font-medium uppercase tracking-wider text-fg-subtle">
                <tr>
                  <th className="px-3.5 py-1.5">Metric</th>
                  <th className="px-3.5 py-1.5">Base</th>
                  <th className="px-3.5 py-1.5">Temporal</th>
                  <th className="px-3.5 py-1.5">Environmental</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border-subtle">
                {breakdown.rows.map((row, idx) => (
                  <tr
                    key={row.metric}
                    className={idx === 0 ? "bg-surface-elevated/40 font-semibold" : ""}
                  >
                    <td className="px-3.5 py-1.5 text-fg-muted">{row.metric}</td>
                    <td className="px-3.5 py-1.5 font-mono text-fg">{row.base}</td>
                    <td className="px-3.5 py-1.5 font-mono text-fg-subtle">{row.temporal}</td>
                    <td className="px-3.5 py-1.5 font-mono text-fg-subtle">{row.environmental}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="border-t border-border bg-surface-elevated/50 px-3.5 py-2 font-mono text-[11px] text-fg-muted">
            <span className="font-semibold text-fg-subtle">Vector: </span>
            <span className="break-all text-fg">{breakdown.vectorString}</span>
          </div>
        </div>
      )}

      {cweList.length > 0 && (
        <div>
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-fg-subtle">
            CWE Weaknesses ({cweList.length})
          </h3>
          <div className="flex flex-wrap gap-2">
            {cweList.map((cwe) => (
              <a
                key={cwe.id}
                href={cwe.url}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center rounded-md border border-border bg-surface-elevated px-2.5 py-1 font-mono text-xs text-fg hover:border-accent/50 hover:text-accent"
              >
                {cwe.label}
              </a>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
