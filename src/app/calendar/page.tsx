"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { CalendarClock } from "lucide-react";
import {
  formatDate,
  daysUntil,
  getNextPatchTuesday,
  getNextOracleCpu,
} from "@/lib/utils";
import type { AdvisoryDTO } from "@/lib/types";
import {
  SeverityBadge,
  VendorBadge,
  SlaBadge,
  StatusBadge,
} from "@/components/Badges";

function getUpcomingPatchTuesdays(count = 6): Date[] {
  const out: Date[] = [];
  let cursor = new Date();
  for (let i = 0; i < count; i++) {
    const next = getNextPatchTuesday(cursor);
    out.push(next);
    cursor = new Date(next.getTime() + 86400000 * 2);
  }
  return out;
}

function getUpcomingOracleCpus(count = 4): Date[] {
  const out: Date[] = [];
  let cursor = new Date();
  for (let i = 0; i < count; i++) {
    const next = getNextOracleCpu(cursor);
    out.push(next);
    cursor = new Date(next.getTime() + 86400000 * 2);
  }
  return out;
}

export default function CalendarPage() {
  const [items, setItems] = useState<AdvisoryDTO[]>([]);

  useEffect(() => {
    fetch("/api/advisories?sort=sla_asc", { cache: "no-store" })
      .then((r) => r.json())
      .then((d) => setItems(d.items ?? []));
  }, []);

  const patchTuesdays = getUpcomingPatchTuesdays(6);
  const oracleCpus = getUpcomingOracleCpus(4);
  const openItems = items.filter(
    (a) => !["Patched", "Risk Accepted", "Deferred"].includes(a.triageStatus)
  );

  return (
    <div className="space-y-6">
      <div>
        <h1 className="flex items-center gap-2 text-xl font-bold tracking-tight text-fg">
          <CalendarClock className="h-5 w-5 text-accent" />
          Patch Calendar &amp; SLAs
        </h1>
        <p className="mt-1 text-sm text-fg-muted">
          Upcoming Microsoft Patch Tuesdays, quarterly Oracle CPUs, and active advisory SLA deadlines.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="card p-4 space-y-3">
          <h2 className="text-sm font-semibold text-sky-400">
            Microsoft Patch Tuesdays (2nd Tuesday)
          </h2>
          <div className="divide-y divide-border-subtle text-xs">
            {patchTuesdays.map((d) => {
              const iso = d.toISOString();
              const diff = daysUntil(iso);
              return (
                <div key={iso} className="flex items-center justify-between py-2.5">
                  <span className="font-medium text-fg">{formatDate(iso)}</span>
                  <span className="font-mono text-fg-muted">
                    {diff !== null ? `in ${diff} days` : "—"}
                  </span>
                </div>
              );
            })}
          </div>
        </div>

        <div className="card p-4 space-y-3">
          <h2 className="text-sm font-semibold text-orange-400">
            Oracle Critical Patch Updates (CPU — Jan / Apr / Jul / Oct)
          </h2>
          <div className="divide-y divide-border-subtle text-xs">
            {oracleCpus.map((d) => {
              const iso = d.toISOString();
              const diff = daysUntil(iso);
              return (
                <div key={iso} className="flex items-center justify-between py-2.5">
                  <span className="font-medium text-fg">{formatDate(iso)}</span>
                  <span className="font-mono text-fg-muted">
                    {diff !== null ? `in ${diff} days` : "—"}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      <div className="card overflow-hidden">
        <div className="border-b border-border px-4 py-3">
          <h2 className="text-sm font-semibold text-fg">
            Active SLA Deadlines ({openItems.length} open)
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-border bg-surface-elevated text-[11px] uppercase tracking-wider text-fg-subtle">
              <tr>
                <th className="px-4 py-2.5">Advisory</th>
                <th className="px-3 py-2.5">Vendor</th>
                <th className="px-3 py-2.5">Severity</th>
                <th className="px-3 py-2.5">Status</th>
                <th className="px-3 py-2.5">Published</th>
                <th className="px-3 py-2.5">SLA Due</th>
                <th className="px-4 py-2.5 text-right">Countdown</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {openItems.map((a) => (
                <tr key={a.id} className="hover:bg-surface-elevated/40">
                  <td className="px-4 py-2.5">
                    <Link
                      href={`/advisories/${a.id}`}
                      className="font-mono font-semibold text-accent hover:underline"
                    >
                      {a.externalId}
                    </Link>
                    <div className="max-w-sm truncate text-fg-muted">{a.title}</div>
                  </td>
                  <td className="px-3 py-2.5">
                    <VendorBadge vendor={a.vendor} customVendorName={a.customVendorName} />
                  </td>
                  <td className="px-3 py-2.5">
                    <SeverityBadge severity={a.severity} />
                  </td>
                  <td className="px-3 py-2.5">
                    <StatusBadge status={a.triageStatus} />
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap text-fg-muted">
                    {formatDate(a.publishedAt)}
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap text-fg">
                    {formatDate(a.slaDueDate)}
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    <SlaBadge slaDueDate={a.slaDueDate} status={a.triageStatus} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
