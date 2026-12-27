"use client";

import React, { useState } from "react";
import { Check, Copy } from "lucide-react";

export function CopyBlock({
  label,
  command,
  description,
}: {
  label: string;
  command: string;
  description?: string;
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Fallback
    }
  };

  return (
    <div className="overflow-hidden rounded-xl border border-border bg-[rgb(var(--code-bg))]">
      <div className="flex items-center justify-between border-b border-border bg-surface px-3.5 py-2">
        <span className="text-[12px] font-medium text-fg">{label}</span>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1.5 rounded-md border border-transparent px-2 py-0.5 text-[11px] font-medium text-fg-muted transition-colors duration-150 hover:border-border hover:bg-surface-elevated hover:text-fg"
          aria-label={`Copy command: ${label}`}
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 text-emerald-500" />
              <span className="text-emerald-600 dark:text-emerald-400">Copied</span>
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" />
              Copy
            </>
          )}
        </button>
      </div>
      <pre className="overflow-x-auto p-3.5 font-mono text-[12px] leading-[1.65] text-[rgb(var(--code-fg))] whitespace-pre">
        <code>{command}</code>
      </pre>
      {description && (
        <div className="border-t border-border-subtle bg-surface/70 px-3.5 py-2 text-[12px] text-fg-muted">
          {description}
        </div>
      )}
    </div>
  );
}
