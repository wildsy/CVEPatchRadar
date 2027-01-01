"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { ArrowRight, Sparkles, Database, X } from "lucide-react";

interface Citation {
  label: string;
  href: string;
}

interface ChatTurn {
  id: string;
  role: "user" | "assistant";
  content: string;
  mode?: "deterministic" | "ai-rag";
  provider?: string;
  citations?: Citation[];
}

interface ChatStatus {
  mode: "deterministic" | "ai-rag";
  aiAvailable: boolean;
  providerLabel: string | null;
}

const INITIAL_SUGGESTIONS = [
  "What is in the latest Patch Tuesday?",
  "Show active CISA KEV vulnerabilities",
  "Summarize CVE-2026-105519",
];

export function AskDrawer() {
  const [open, setOpen] = useState(false);
  const [status, setStatus] = useState<ChatStatus>({
    mode: "deterministic",
    aiAvailable: false,
    providerLabel: null,
  });
  const [remaining, setRemaining] = useState<number | null>(null);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [suggested, setSuggested] = useState<string[]>(INITIAL_SUGGESTIONS);
  const [turns, setTurns] = useState<ChatTurn[]>([
    {
      id: "welcome",
      role: "assistant",
      mode: "deterministic",
      content:
        "Ask about any tracked CVE, KB / RHSA / ELSA advisory, CISA KEV exploits, SLA posture, or the latest Patch Tuesday cycle.",
    },
  ]);

  const scrollRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const loadStatus = useCallback(async () => {
    try {
      const res = await fetch("/api/chat", { cache: "no-store" });
      if (res.ok) {
        const d = (await res.json()) as ChatStatus;
        setStatus(d);
      }
    } catch {
      // Keep default deterministic status
    }
  }, []);

  useEffect(() => {
    if (open) {
      loadStatus();
      setTimeout(() => inputRef.current?.focus(), 60);
    }
  }, [open, loadStatus]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && open) setOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [turns, sending]);

  const sendQuestion = async (rawQuestion: string) => {
    const q = rawQuestion.trim();
    if (!q || sending) return;
    setError(null);
    setSending(true);
    setInput("");

    const userTurn: ChatTurn = {
      id: `u-${Date.now()}`,
      role: "user",
      content: q,
    };
    setTurns((prev) => [...prev, userTurn]);

    try {
      const history = turns
        .filter((t) => t.id !== "welcome")
        .slice(-4)
        .map((t) => ({ role: t.role, content: t.content.slice(0, 900) }));

      const res = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question: q, history }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Unable to process question.");
        return;
      }

      if (typeof data.remaining === "number") {
        setRemaining(data.remaining);
      }
      if (Array.isArray(data.suggested) && data.suggested.length > 0) {
        setSuggested(data.suggested.slice(0, 3));
      }

      const replyTurn: ChatTurn = {
        id: `a-${Date.now()}`,
        role: "assistant",
        content: String(data.reply ?? ""),
        mode: data.mode === "ai-rag" ? "ai-rag" : "deterministic",
        provider: typeof data.provider === "string" ? data.provider : undefined,
        citations: Array.isArray(data.citations) ? data.citations : [],
      };
      setTurns((prev) => [...prev, replyTurn]);
    } catch {
      setError("Network error while contacting CVEPatchRadar Q&A.");
    } finally {
      setSending(false);
    }
  };

  const isAiMode = status.mode === "ai-rag" && status.aiAvailable;

  return (
    <>
      {/* Quiet bottom-right floating anchor matching dhaafin editorial reference */}
      <button
        type="button"
        onClick={() => setOpen(true)}
        className={`no-print fixed bottom-5 right-5 z-40 inline-flex h-10 items-center gap-2 rounded-md border border-border-strong bg-surface px-4 text-[13px] font-medium text-fg shadow-sm transition-all duration-200 ease-out hover:bg-surface-elevated active:scale-[0.97] ${
          open
            ? "pointer-events-none translate-y-2 scale-95 opacity-0"
            : "pointer-events-auto translate-y-0 scale-100 opacity-100"
        }`}
        aria-label="Open Ask a question drawer"
        tabIndex={open ? -1 : 0}
      >
        <img src="/brand/icon-dark.svg" alt="" className="hidden h-4 w-4 dark:block" aria-hidden="true" />
        <img src="/brand/icon-light.svg" alt="" className="block h-4 w-4 dark:hidden" aria-hidden="true" />
        <span>Ask a question</span>
      </button>

      {/* Editorial Right-Side Drawer — always mounted for smooth GPU slide */}
      <div
        className={`no-print fixed inset-0 z-50 flex justify-end transition-opacity duration-300 ease-out ${
          open
            ? "pointer-events-auto opacity-100"
            : "pointer-events-none opacity-0"
        }`}
        aria-hidden={!open}
      >
        <div
          className={`fixed inset-0 bg-black/45 backdrop-blur-[2px] transition-opacity duration-300 ease-out ${
            open ? "opacity-100" : "opacity-0"
          }`}
          onClick={() => setOpen(false)}
          aria-hidden="true"
        />
        <aside
          role="dialog"
          aria-modal="true"
          aria-label="Ask CVEPatchRadar"
          className={`relative z-10 flex h-full w-full max-w-[400px] flex-col border-l border-border bg-bg text-fg shadow-2xl will-change-transform transition-transform duration-300 ease-[cubic-bezier(0.22,1,0.36,1)] ${
            open ? "translate-x-0" : "translate-x-full"
          }`}
        >
            {/* Header */}
            <header className="flex items-center justify-between gap-3 border-b border-border bg-surface px-5 py-3.5">
              <div className="flex items-center gap-2 min-w-0">
                <img src="/brand/icon-dark.svg" alt="" className="hidden h-4 w-4 shrink-0 dark:block" aria-hidden="true" />
                <img src="/brand/icon-light.svg" alt="" className="block h-4 w-4 shrink-0 dark:hidden" aria-hidden="true" />
                <span className="text-[14px] font-semibold tracking-tight text-fg truncate">
                  Ask a question
                </span>
              </div>

              <div className="flex items-center gap-3 shrink-0">
                <span
                  className="text-[11px] font-medium text-fg-subtle whitespace-nowrap"
                  title={
                    isAiMode
                      ? `Admin AI RAG active via ${status.providerLabel}`
                      : "Deterministic Postgres lookup only (zero LLM calls)"
                  }
                >
                  {isAiMode
                    ? "AI RAG"
                    : remaining !== null
                    ? `${remaining} free left`
                    : "DB Only"}
                </span>
                <button
                  type="button"
                  onClick={() => setOpen(false)}
                  className="inline-flex items-center gap-1 text-[12px] text-fg-muted hover:text-fg transition-colors"
                >
                  <span className="hidden sm:inline">Close</span>
                  <X className="h-3.5 w-3.5 sm:hidden" />
                </button>
              </div>
            </header>

            {/* Subtle Mode Strip */}
            <div className="flex items-center justify-between border-b border-border-subtle bg-surface/60 px-5 py-2 text-[11px] text-fg-subtle">
              <span className="inline-flex items-center gap-1.5">
                {isAiMode ? (
                  <>
                    <Sparkles className="h-3 w-3 text-accent" />
                    <span className="truncate max-w-[240px]">
                      Grounded RAG · {status.providerLabel}
                    </span>
                  </>
                ) : (
                  <>
                    <Database className="h-3 w-3 text-fg-subtle" />
                    <span>Guest mode · Database lookup only</span>
                  </>
                )}
              </span>
              {!isAiMode && (
                <Link
                  href="/login"
                  onClick={() => setOpen(false)}
                  className="underline decoration-border-strong underline-offset-2 hover:text-fg"
                >
                  Admin
                </Link>
              )}
            </div>

            {/* Conversation Stream */}
            <div ref={scrollRef} className="flex-1 overflow-y-auto px-5 py-4 space-y-5">
              {turns.map((turn) => (
                <div key={turn.id} className="animate-fade-up space-y-2 border-b border-border-subtle pb-4 last:border-b-0">
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={
                        turn.role === "assistant"
                          ? "font-serif italic text-[12px] text-fg-subtle"
                          : "text-[11px] font-medium text-fg-subtle"
                      }
                    >
                      {turn.role === "assistant" ? "Reply" : "You"}
                    </span>
                    {turn.role === "assistant" && turn.id !== "welcome" && (
                      <span className="rounded border border-border px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wider text-fg-subtle">
                        {turn.mode === "ai-rag"
                          ? turn.provider || "AI RAG"
                          : "DB Lookup"}
                      </span>
                    )}
                  </div>

                  {turn.role === "user" ? (
                    <div className="border-l-2 border-border-strong bg-surface-elevated/80 px-3.5 py-2.5 text-[13px] leading-relaxed text-fg whitespace-pre-line break-words">
                      {turn.content}
                    </div>
                  ) : (
                    <div className="space-y-3">
                      <p className="text-[13px] leading-relaxed text-fg whitespace-pre-line break-words">
                        {turn.content}
                      </p>
                      {turn.citations && turn.citations.length > 0 && (
                        <div className="flex flex-wrap gap-1.5">
                          {turn.citations.map((c) => (
                            <Link
                              key={`${turn.id}-${c.href}-${c.label}`}
                              href={c.href}
                              onClick={() => setOpen(false)}
                              className="inline-flex items-center gap-1 rounded border border-border bg-surface px-2 py-0.5 text-[11px] font-medium text-accent hover:border-accent/40 hover:bg-accent-soft transition-colors"
                            >
                              <span>{c.label}</span>
                              <ArrowRight className="h-2.5 w-2.5" />
                            </Link>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              ))}

              {sending && (
                <div className="space-y-1.5">
                  <span className="font-serif italic text-[12px] text-fg-subtle">Reply</span>
                  <p className="text-[12px] text-fg-subtle animate-pulse">
                    {isAiMode ? "Retrieving advisories and synthesizing answer…" : "Querying Postgres records…"}
                  </p>
                </div>
              )}

              {error && (
                <div className="rounded border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-[12px] text-rose-400">
                  {error}
                </div>
              )}

              {/* Numbered Suggested Chips */}
              <div className="pt-2 space-y-2">
                <div className="text-[11px] font-medium text-fg-subtle">Suggested</div>
                <div className="divide-y divide-border-subtle border-y border-border-subtle">
                  {suggested.map((s, idx) => (
                    <button
                      key={`${idx}-${s}`}
                      type="button"
                      disabled={sending}
                      onClick={() => sendQuestion(s)}
                      className="flex w-full items-center justify-between gap-3 py-2.5 text-left text-[12px] text-fg-muted hover:text-fg transition-colors disabled:opacity-50"
                    >
                      <span className="flex items-center gap-2.5 min-w-0">
                        <span className="font-mono text-[10px] text-fg-subtle shrink-0">
                          {String(idx + 1).padStart(2, "0")}
                        </span>
                        <span className="truncate">{s}</span>
                      </span>
                      <ArrowRight className="h-3 w-3 shrink-0 text-fg-subtle" />
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* Pinned Input Footer */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                sendQuestion(input);
              }}
              className="flex items-center gap-2 border-t border-border bg-surface p-3.5"
            >
              <input
                ref={inputRef}
                type="text"
                maxLength={500}
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder="Ask a question..."
                className="flex-1 rounded border border-border bg-bg px-3 py-2 text-[13px] text-fg placeholder:text-fg-subtle focus:border-accent focus:outline-none"
              />
              <button
                type="submit"
                disabled={sending || !input.trim()}
                className="rounded bg-fg px-4 py-2 text-[12px] font-medium text-bg transition-opacity hover:opacity-90 disabled:opacity-40"
              >
                Send
              </button>
            </form>
          </aside>
      </div>
    </>
  );
}
