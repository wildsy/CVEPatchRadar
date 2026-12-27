"use client";

import React, { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import { KanbanSquare } from "lucide-react";
import {
  TRIAGE_STATUSES,
  type AdvisoryDTO,
  type TriageStatus,
} from "@/lib/types";
import {
  SeverityBadge,
  VendorBadge,
  KevBadge,
  SlaBadge,
} from "@/components/Badges";

export default function TriageBoardPage() {
  const [items, setItems] = useState<AdvisoryDTO[]>([]);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/advisories?sort=sla_asc", { cache: "no-store" });
      if (res.ok) {
        const data = await res.json();
        setItems(data.items ?? []);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const moveStatus = async (id: string, nextStatus: TriageStatus) => {
    setItems((prev) =>
      prev.map((a) => (a.id === id ? { ...a, triageStatus: nextStatus } : a))
    );
    await fetch(`/api/advisories/${id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ triageStatus: nextStatus }),
    });
  };

  const columns: TriageStatus[] = [
    "New",
    "Reviewing",
    "Approved",
    "Scheduled",
    "Patched",
  ];

  const deferred = items.filter(
    (a) => a.triageStatus === "Deferred" || a.triageStatus === "Risk Accepted"
  );

  return (
    <div className="space-y-5">
      <div>
        <h1 className="flex items-center gap-2 text-xl font-bold tracking-tight text-fg">
          <KanbanSquare className="h-5 w-5 text-accent" />
          Triage Board
        </h1>
        <p className="mt-1 text-sm text-fg-muted">
          Optional workflow queue to track patch approval, scheduling, and remediation status.
        </p>
      </div>

      {loading ? (
        <div className="card p-8 text-sm text-fg-muted">Loading board…</div>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-5">
          {columns.map((col) => {
            const colItems = items.filter((a) => a.triageStatus === col);
            return (
              <div
                key={col}
                className="flex flex-col rounded-xl border border-border bg-surface/60"
              >
                <div className="flex items-center justify-between border-b border-border px-3 py-2.5">
                  <span className="text-xs font-semibold text-fg">{col}</span>
                  <span className="rounded-full bg-surface-elevated px-2 py-0.5 font-mono text-[11px] text-fg-muted">
                    {colItems.length}
                  </span>
                </div>
                <div className="flex-1 space-y-2.5 p-2.5">
                  {colItems.length === 0 ? (
                    <div className="rounded-lg border border-dashed border-border p-4 text-center text-[11px] text-fg-subtle">
                      Empty
                    </div>
                  ) : (
                    colItems.map((a) => (
                      <div
                        key={a.id}
                        className="rounded-lg border border-border bg-surface p-3 space-y-2 text-xs hover:border-accent/40 transition-colors"
                      >
                        <div className="flex items-center justify-between gap-1">
                          <VendorBadge
                            vendor={a.vendor}
                            customVendorName={a.customVendorName}
                          />
                          {a.isKev && <KevBadge />}
                        </div>
                        <Link
                          href={`/advisories/${a.id}`}
                          className="block font-mono font-semibold text-accent hover:underline"
                        >
                          {a.externalId}
                        </Link>
                        <p className="line-clamp-2 text-[11px] text-fg-muted">
                          {a.title}
                        </p>
                        <div className="flex items-center justify-between gap-1">
                          <SeverityBadge severity={a.severity} />
                          <SlaBadge
                            slaDueDate={a.slaDueDate}
                            status={a.triageStatus}
                          />
                        </div>
                        <select
                          value={a.triageStatus}
                          onChange={(e) =>
                            moveStatus(a.id, e.target.value as TriageStatus)
                          }
                          className="w-full rounded border border-border bg-surface-elevated px-2 py-1 text-[11px] text-fg"
                        >
                          {TRIAGE_STATUSES.map((s) => (
                            <option key={s} value={s}>
                              Move → {s}
                            </option>
                          ))}
                        </select>
                      </div>
                    ))
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {deferred.length > 0 && (
        <div className="card p-4 space-y-3">
          <h2 className="text-sm font-semibold text-fg">
            Deferred / Risk Accepted ({deferred.length})
          </h2>
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2 lg:grid-cols-3">
            {deferred.map((a) => (
              <div
                key={a.id}
                className="flex items-center justify-between rounded-lg border border-border bg-surface-elevated px-3 py-2 text-xs"
              >
                <div>
                  <Link
                    href={`/advisories/${a.id}`}
                    className="font-mono font-semibold text-accent hover:underline"
                  >
                    {a.externalId}
                  </Link>
                  <div className="text-[11px] text-fg-subtle">{a.triageStatus}</div>
                </div>
                <SeverityBadge severity={a.severity} />
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
