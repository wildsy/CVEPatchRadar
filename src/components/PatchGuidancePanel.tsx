"use client";

import React, { useState, useEffect } from "react";
import type { PatchGuidance } from "@/lib/types";
import { CopyBlock } from "./CopyBlock";
import {
  Terminal,
  ShieldCheck,
  Undo2,
  ClipboardCheck,
  Clock,
  RotateCw,
  Info,
  Download,
} from "lucide-react";

export function PatchGuidancePanel({ guidance }: { guidance: PatchGuidance }) {
  const [activeMethod, setActiveMethod] = useState(
    guidance.methods[0]?.id ?? "default"
  );

  useEffect(() => {
    setActiveMethod(guidance.methods[0]?.id ?? "default");
  }, [guidance.advisoryRef, guidance.platform]);

  const currentMethod =
    guidance.methods.find((m) => m.id === activeMethod) ?? guidance.methods[0];

  return (
    <div className="space-y-7">
      {/* Header strip */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-border pb-4">
        <div>
          <div className="text-[11px] font-medium uppercase tracking-wider text-fg-subtle">
            Execution Guidance
          </div>
          <div className="mt-1 text-[16px] font-medium text-fg">
            {guidance.platform}{" "}
            <span className="font-mono text-[14px] text-accent">
              {guidance.advisoryRef}
            </span>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-[12px]">
          <span className="inline-flex items-center gap-1.5 rounded-md border border-border bg-surface-elevated px-2.5 py-1 text-fg-muted">
            <Clock className="h-3.5 w-3.5 text-fg-subtle" />
            {guidance.estimatedDowntime}
          </span>
          <span
            className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-medium ${
              guidance.rebootRequired
                ? "border-amber-500/30 bg-amber-500/[0.08] text-amber-700 dark:text-amber-300"
                : "border-emerald-500/30 bg-emerald-500/[0.08] text-emerald-700 dark:text-emerald-300"
            }`}
          >
            <RotateCw className="h-3.5 w-3.5" />
            {guidance.rebootRequired ? "Reboot Required" : "No Reboot Expected"}
          </span>
        </div>
      </div>

      {/* Pre-checks */}
      <section className="space-y-3">
        <h4 className="flex items-center gap-2 text-[12px] font-medium uppercase tracking-wider text-fg-muted">
          <ClipboardCheck className="h-4 w-4 text-fg-subtle" />
          1. Pre-Patch Checks
        </h4>
        <div className="space-y-3">
          {guidance.preChecks.map((cmd, idx) => (
            <CopyBlock key={idx} {...cmd} />
          ))}
        </div>
      </section>

      {/* Deployment Methods Tabs */}
      <section className="space-y-3.5">
        <h4 className="flex items-center gap-2 text-[12px] font-medium uppercase tracking-wider text-fg-muted">
          <Terminal className="h-4 w-4 text-fg-subtle" />
          2. Deployment Method
        </h4>
        <div className="flex flex-wrap gap-2">
          {guidance.methods.map((m) => {
            const active = m.id === currentMethod?.id;
            return (
              <button
                key={m.id}
                type="button"
                onClick={() => setActiveMethod(m.id)}
                className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-[12px] font-medium transition-colors duration-150 ${
                  active
                    ? "border-border-strong bg-surface-elevated text-fg"
                    : "border-border bg-surface text-fg-muted hover:border-border-strong hover:text-fg"
                }`}
              >
                {m.name}
                <span className="rounded bg-bg px-1.5 py-0.5 text-[10px] text-fg-subtle">
                  {m.badge}
                </span>
              </button>
            );
          })}
        </div>

        {currentMethod && (
          <div className="space-y-3.5 rounded-xl border border-border bg-surface-elevated/40 p-4">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="max-w-prose">
                <p className="text-[13px] font-medium text-fg">
                  {currentMethod.summary}
                </p>
                <p className="mt-1 text-[12px] text-fg-subtle">
                  Best for · {currentMethod.bestFor}
                </p>
              </div>
              {currentMethod.requiresDownload && (
                <span className="inline-flex items-center gap-1 rounded-md border border-border bg-surface px-2 py-0.5 text-[11px] text-fg-muted">
                  <Download className="h-3 w-3" />
                  Download Required
                </span>
              )}
            </div>
            <div className="space-y-3">
              {currentMethod.commands.map((cmd, idx) => (
                <CopyBlock key={idx} {...cmd} />
              ))}
            </div>
          </div>
        )}
      </section>

      {/* Verification & Rollback */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <section className="space-y-3">
          <h4 className="flex items-center gap-2 text-[12px] font-medium uppercase tracking-wider text-fg-muted">
            <ShieldCheck className="h-4 w-4 text-fg-subtle" />
            3. Post-Patch Verification
          </h4>
          <div className="space-y-3">
            {guidance.verification.map((cmd, idx) => (
              <CopyBlock key={idx} {...cmd} />
            ))}
          </div>
        </section>

        <section className="space-y-3">
          <h4 className="flex items-center gap-2 text-[12px] font-medium uppercase tracking-wider text-fg-muted">
            <Undo2 className="h-4 w-4 text-fg-subtle" />
            4. Rollback Plan
          </h4>
          <div className="space-y-3">
            {guidance.rollback.map((cmd, idx) => (
              <CopyBlock key={idx} {...cmd} />
            ))}
          </div>
        </section>
      </div>

      {/* Operational notes */}
      {guidance.notes.length > 0 && (
        <div className="border-t border-border pt-4">
          <div className="mb-2 flex items-center gap-1.5 text-[12px] font-medium text-fg">
            <Info className="h-3.5 w-3.5 text-fg-subtle" />
            Operational Notes
          </div>
          <ul className="list-disc space-y-1.5 pl-5 text-[12px] leading-relaxed text-fg-muted">
            {guidance.notes.map((n, i) => (
              <li key={i}>{n}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
