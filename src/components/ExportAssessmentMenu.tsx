"use client";

import React, { useEffect, useRef, useState } from "react";
import Link from "next/link";
import {
  ChevronDown,
  Download,
  FileCode2,
  FileJson,
  FileSpreadsheet,
  FileText,
  Printer,
} from "lucide-react";

interface ExportAssessmentMenuProps {
  advisoryId: string;
  selectedRef?: string | null;
}

const FORMATS = [
  {
    key: "docx",
    label: "Word Document (.docx)",
    desc: "Client brief · Midnight Blue theme",
    icon: FileText,
  },
  {
    key: "xlsx",
    label: "Excel Workbook (.xlsx)",
    desc: "4 sheets: Summary, KB Matrix, Plan, Notes",
    icon: FileSpreadsheet,
  },
  {
    key: "pdf",
    label: "PDF Report (.pdf)",
    desc: "Direct A4 PDF download",
    icon: FileText,
  },
  {
    key: "md",
    label: "Markdown (.md)",
    desc: "Notion · GitHub · Ticket ready",
    icon: FileCode2,
  },
  {
    key: "json",
    label: "Structured JSON (.json)",
    desc: "Recommended for SIEM / GRC automation",
    icon: FileJson,
  },
] as const;

export function ExportAssessmentMenu({
  advisoryId,
  selectedRef,
}: ExportAssessmentMenuProps) {
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onEsc = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onEsc);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onEsc);
    };
  }, []);

  const buildUrl = (format: string) => {
    const params = new URLSearchParams({ format });
    if (selectedRef) params.set("kb", selectedRef);
    return `/api/advisories/${encodeURIComponent(advisoryId)}/export?${params.toString()}`;
  };

  const printUrl = selectedRef
    ? `/advisories/${encodeURIComponent(advisoryId)}/report?kb=${encodeURIComponent(selectedRef)}`
    : `/advisories/${encodeURIComponent(advisoryId)}/report`;

  return (
    <div ref={wrapRef} className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="inline-flex w-full items-center justify-center gap-2 rounded-lg border border-[#1E3A5F] bg-[#0B192C] px-3.5 py-2 text-xs font-medium text-white transition-colors duration-150 hover:bg-[#132A4A]"
        aria-expanded={open}
        aria-haspopup="menu"
      >
        <Download className="h-3.5 w-3.5 text-[#93C5FD]" />
        Export Assessment
        <ChevronDown
          className={`h-3.5 w-3.5 transition-transform duration-150 ${
            open ? "rotate-180" : ""
          }`}
        />
      </button>

      {open && (
        <div
          role="menu"
          className="animate-scale-in absolute right-0 z-40 mt-2 w-72 overflow-hidden rounded-xl border border-[#1E3A5F]/40 bg-surface shadow-xl"
        >
          <div className="border-b border-border bg-[#0B192C] px-3.5 py-2.5 text-white">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[#93C5FD]">
              Client Assessment Export
            </div>
            <div className="mt-0.5 truncate text-[11px] text-[#CBD5E1]">
              Midnight Blue · White · Black
              {selectedRef ? ` · ${selectedRef}` : ""}
            </div>
          </div>

          <div className="p-1.5 space-y-0.5">
            {FORMATS.map((f) => {
              const Icon = f.icon;
              return (
                <a
                  key={f.key}
                  href={buildUrl(f.key)}
                  role="menuitem"
                  onClick={() => setOpen(false)}
                  className="flex items-start gap-2.5 rounded-lg px-2.5 py-2 text-left transition-colors hover:bg-surface-elevated"
                >
                  <Icon className="mt-0.5 h-4 w-4 shrink-0 text-accent" />
                  <div className="min-w-0">
                    <div className="text-[12px] font-medium text-fg">
                      {f.label}
                    </div>
                    <div className="text-[11px] text-fg-subtle">{f.desc}</div>
                  </div>
                </a>
              );
            })}

            <div className="my-1 border-t border-border" />

            <Link
              href={printUrl}
              target="_blank"
              role="menuitem"
              onClick={() => setOpen(false)}
              className="flex items-start gap-2.5 rounded-lg px-2.5 py-2 text-left transition-colors hover:bg-surface-elevated"
            >
              <Printer className="mt-0.5 h-4 w-4 shrink-0 text-fg-muted" />
              <div className="min-w-0">
                <div className="text-[12px] font-medium text-fg">
                  Printable Report (Google Sans)
                </div>
                <div className="text-[11px] text-fg-subtle">
                  Full-bleed preview · Save as PDF
                </div>
              </div>
            </Link>
          </div>
        </div>
      )}
    </div>
  );
}
