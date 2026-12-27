"use client";

import React from "react";
import { cn, daysUntil } from "@/lib/utils";
import {
  getVendorMeta,
  type Severity,
  type SourceType,
  type TriageStatus,
} from "@/lib/types";
import { Flame, RotateCw } from "lucide-react";

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const s = severity;
  const dot =
    s === "Critical"
      ? "bg-rose-500"
      : s === "Important"
      ? "bg-amber-500"
      : s === "Moderate"
      ? "bg-yellow-500"
      : s === "Low"
      ? "bg-sky-500"
      : "bg-fg-subtle";
  const text =
    s === "Critical"
      ? "text-rose-700 dark:text-rose-300 border-rose-500/25 bg-rose-500/[0.08]"
      : s === "Important"
      ? "text-amber-700 dark:text-amber-300 border-amber-500/25 bg-amber-500/[0.08]"
      : s === "Moderate"
      ? "text-yellow-800 dark:text-yellow-200 border-yellow-500/25 bg-yellow-500/[0.07]"
      : s === "Low"
      ? "text-sky-700 dark:text-sky-300 border-sky-500/25 bg-sky-500/[0.07]"
      : "text-fg-muted border-border bg-surface-elevated";
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium",
        text
      )}
    >
      <span className={cn("h-1.5 w-1.5 rounded-full", dot)} aria-hidden="true" />
      {s}
    </span>
  );
}

export function StatusBadge({ status }: { status: TriageStatus | string }) {
  const dot =
    status === "Patched"
      ? "bg-emerald-500"
      : status === "Scheduled"
      ? "bg-accent"
      : status === "Approved"
      ? "bg-indigo-400"
      : status === "Reviewing"
      ? "bg-amber-500"
      : "bg-fg-subtle";
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-border bg-surface-elevated px-2 py-0.5 text-[11px] font-medium text-fg-muted">
      <span className={cn("h-1.5 w-1.5 rounded-full", dot)} aria-hidden="true" />
      {status}
    </span>
  );
}

export function VendorBadge({
  vendor,
  customVendorName,
}: {
  vendor: string;
  customVendorName?: string | null;
}) {
  const meta = getVendorMeta(vendor, customVendorName);
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-border bg-surface px-2 py-0.5 text-[11px] font-medium text-fg">
      <span
        className="h-1.5 w-1.5 rounded-full"
        style={{ backgroundColor: meta.color }}
        aria-hidden="true"
      />
      {meta.shortLabel}
    </span>
  );
}

export function SourceBadge({ sourceType }: { sourceType: SourceType | string }) {
  return (
    <span
      className="inline-flex items-center whitespace-nowrap rounded border border-border px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider text-fg-subtle"
      title={`Data source: ${sourceType}`}
    >
      {sourceType}
    </span>
  );
}

export function KevBadge({ ransomware }: { ransomware?: string | null }) {
  return (
    <span
      className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-rose-500/30 bg-rose-500/[0.09] px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-rose-700 dark:text-rose-300"
      title={
        ransomware === "Known"
          ? "CISA KEV — Known Ransomware Campaign Use"
          : "CISA Known Exploited Vulnerability"
      }
    >
      <Flame className="h-2.5 w-2.5" aria-hidden="true" />
      KEV
    </span>
  );
}

export function RebootBadge() {
  return (
    <span
      className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-border bg-surface-elevated px-1.5 py-0.5 text-[10px] font-medium text-fg-muted"
      title="Reboot required"
    >
      <RotateCw className="h-2.5 w-2.5" aria-hidden="true" />
      Reboot
    </span>
  );
}

export function SlaBadge({
  slaDueDate,
  status,
}: {
  slaDueDate: string | null;
  status: string;
}) {
  if (status === "Patched" || status === "Risk Accepted") {
    return (
      <span className="text-[12px] font-medium text-emerald-700 dark:text-emerald-400">
        Closed
      </span>
    );
  }
  const d = daysUntil(slaDueDate);
  if (d === null) return <span className="text-[12px] text-fg-subtle">—</span>;
  if (d < 0) {
    return (
      <span className="inline-flex items-center whitespace-nowrap rounded-md border border-rose-500/30 bg-rose-500/[0.09] px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums text-rose-700 dark:text-rose-300">
        {Math.abs(d)}d overdue
      </span>
    );
  }
  if (d <= 5) {
    return (
      <span className="inline-flex items-center whitespace-nowrap rounded-md border border-amber-500/30 bg-amber-500/[0.09] px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums text-amber-700 dark:text-amber-300">
        {d}d left
      </span>
    );
  }
  return (
    <span className="font-mono text-[11px] tabular-nums text-fg-muted">
      {d}d left
    </span>
  );
}
