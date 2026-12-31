"use client";

import React, { Suspense, useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { useParams, useSearchParams } from "next/navigation";
import {
  ArrowLeft,
  ExternalLink,
  Terminal,
  FileText,
  MessageSquare,
  Send,
  ShieldAlert,
  Save,
  Trash2,
} from "lucide-react";
import { useRouter } from "next/navigation";
import {
  SeverityBadge,
  StatusBadge,
  VendorBadge,
  SourceBadge,
  KevBadge,
  SlaBadge,
  RebootBadge,
} from "@/components/Badges";
import { PatchGuidancePanel } from "@/components/PatchGuidancePanel";
import { ExportAssessmentMenu } from "@/components/ExportAssessmentMenu";
import { CvssBreakdownTable } from "@/components/CvssBreakdownTable";
import { parseCvssV3Vector, formatCweList } from "@/lib/cvss";
import { generatePatchGuidance } from "@/lib/patch-guidance";
import {
  TRIAGE_STATUSES,
  ENVIRONMENT_TIERS,
  type AdvisoryDTO,
  type PatchGuidance,
} from "@/lib/types";
import { formatDate, formatDateTime, buildTenableLookupUrl } from "@/lib/utils";

interface NoteDTO {
  id: string;
  author: string;
  content: string;
  createdAt: string;
}

interface LinkedAsset {
  id: string;
  name: string;
  hostname: string | null;
  environment: string;
  osVersion: string;
}

function AdvisoryDetailContent() {
  const params = useParams<{ id: string }>();
  const sp = useSearchParams();
  const router = useRouter();
  const [advisory, setAdvisory] = useState<AdvisoryDTO | null>(null);
  const [guidance, setGuidance] = useState<PatchGuidance | null>(null);
  const [notes, setNotes] = useState<NoteDTO[]>([]);
  const [linkedAssets, setLinkedAssets] = useState<LinkedAsset[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedRef, setSelectedRef] = useState<string | null>(null);
  const [tab, setTab] = useState<"guidance" | "overview" | "notes">(
    sp.get("tab") === "overview"
      ? "overview"
      : sp.get("tab") === "notes"
      ? "notes"
      : "guidance"
  );

  // Editable triage fields
  const [triageStatus, setTriageStatus] = useState("New");
  const [assignee, setAssignee] = useState("");
  const [tenablePluginId, setTenablePluginId] = useState("");
  const [envTags, setEnvTags] = useState<string[]>([]);
  const [saving, setSaving] = useState(false);
  const [saveMsg, setSaveMsg] = useState<string | null>(null);
  const [noteText, setNoteText] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch(`/api/advisories/${params.id}`, { cache: "no-store" });
      if (res.ok) {
        const data = await res.json();
        setAdvisory(data.advisory);
        setGuidance(data.guidance);
        setNotes(data.notes ?? []);
        setLinkedAssets(data.linkedAssets ?? []);
        setTriageStatus(data.advisory.triageStatus);
        setAssignee(data.advisory.assignee ?? "");
        setTenablePluginId(data.advisory.tenablePluginId ?? "");
        setEnvTags(data.advisory.environmentTags ?? []);
      }
    } finally {
      setLoading(false);
    }
  }, [params.id]);

  useEffect(() => {
    load();
  }, [load]);

  const handleSaveTriage = async () => {
    if (!advisory) return;
    setSaving(true);
    setSaveMsg(null);
    try {
      const res = await fetch(`/api/advisories/${advisory.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          triageStatus,
          assignee: assignee.trim() || null,
          tenablePluginId: tenablePluginId.trim() || null,
          environmentTags: envTags,
        }),
      });
      if (res.ok) {
        const data = await res.json();
        setAdvisory(data.advisory);
        setSaveMsg("Saved");
        setTimeout(() => setSaveMsg(null), 2000);
      }
    } finally {
      setSaving(false);
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!advisory || !noteText.trim()) return;
    const res = await fetch(`/api/advisories/${advisory.id}/notes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ content: noteText.trim() }),
    });
    if (res.ok) {
      const data = await res.json();
      setNotes((prev) => [data.note, ...prev]);
      setNoteText("");
    }
  };

  const handleDelete = async () => {
    if (!advisory || !confirm(`Delete advisory ${advisory.externalId}?`)) return;
    const res = await fetch(`/api/advisories/${advisory.id}`, { method: "DELETE" });
    if (res.ok) router.replace("/advisories");
  };

  if (loading) {
    return <div className="card p-8 text-sm text-fg-muted">Loading advisory…</div>;
  }

  if (!advisory || !guidance) {
    return (
      <div className="card p-8 space-y-3 text-sm">
        <p className="text-fg-muted">Advisory not found.</p>
        <Link href="/advisories" className="btn-secondary text-xs">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Advisories
        </Link>
      </div>
    );
  }

  const toggleEnv = (env: string) => {
    setEnvTags((prev) =>
      prev.includes(env) ? prev.filter((x) => x !== env) : [...prev, env]
    );
  };

  const activeGuidance = selectedRef
    ? generatePatchGuidance({
        vendor: advisory.vendor,
        externalId: selectedRef.startsWith("KB")
          ? advisory.externalId
          : selectedRef,
        kbId: selectedRef.startsWith("KB") ? selectedRef : advisory.kbId,
        patchVersion: advisory.patchVersion,
        affectedPackages: advisory.affectedPackages,
        rebootRequired: advisory.rebootRequired,
        customVendorName: advisory.customVendorName,
      })
    : guidance;

  return (
    <div className="space-y-5">
      {/* Breadcrumb */}
      <div className="flex items-center justify-between gap-2">
        <Link
          href="/advisories"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-fg-muted hover:text-accent"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Advisories
        </Link>
        <button
          type="button"
          onClick={handleDelete}
          className="inline-flex items-center gap-1 rounded-lg border border-border px-2.5 py-1 text-xs text-fg-subtle hover:border-rose-500/40 hover:text-rose-400"
        >
          <Trash2 className="h-3.5 w-3.5" /> Delete
        </button>
      </div>

      {/* Hero Header */}
      <div className="card p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2 min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <VendorBadge
                vendor={advisory.vendor}
                customVendorName={advisory.customVendorName}
              />
              <span className="font-mono text-sm font-bold text-accent">
                {advisory.externalId}
              </span>
              <SeverityBadge severity={advisory.severity} />
              <StatusBadge status={advisory.triageStatus} />
              {advisory.isKev && <KevBadge ransomware={advisory.kevRansomware} />}
              {advisory.rebootRequired && <RebootBadge />}
              <SourceBadge sourceType={advisory.sourceType} />
            </div>
            <h1 className="text-lg font-bold tracking-tight text-fg">
              {advisory.title}
            </h1>
            <p className="text-sm text-fg-muted leading-relaxed">
              {advisory.summary}
            </p>
          </div>

          <div className="flex flex-col gap-2 shrink-0 text-xs">
            <ExportAssessmentMenu
              advisoryId={advisory.id}
              selectedRef={selectedRef}
            />
            {advisory.sourceUrl && (
              <a
                href={advisory.sourceUrl}
                target="_blank"
                rel="noreferrer"
                className="btn-secondary text-xs"
              >
                Vendor Advisory <ExternalLink className="h-3.5 w-3.5" />
              </a>
            )}
            {advisory.tenableUrl && (
              <a
                href={advisory.tenableUrl}
                target="_blank"
                rel="noreferrer"
                className="btn-secondary text-xs"
              >
                Tenable Ref <ExternalLink className="h-3.5 w-3.5" />
              </a>
            )}
          </div>
        </div>

        {/* Key metrics strip */}
        <div className="grid grid-cols-2 gap-3 border-t border-border pt-4 sm:grid-cols-6">
          <div>
            <div className="text-[10px] uppercase tracking-wider text-fg-subtle">CVSS</div>
            <div className="font-mono text-base font-bold text-fg">
              {advisory.cvssScore !== null ? advisory.cvssScore.toFixed(1) : "—"}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase tracking-wider text-fg-subtle">EPSS</div>
            <div className="font-mono text-base font-bold text-rose-400">
              {advisory.epssScore !== null
                ? `${(advisory.epssScore * 100).toFixed(1)}%`
                : "—"}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase tracking-wider text-fg-subtle">CVE Published</div>
            <div className="text-sm font-medium text-fg">
              {advisory.cvePublishedAt
                ? formatDate(advisory.cvePublishedAt)
                : advisory.cves.length > 1
                ? "Multi-CVE (see list)"
                : "Pending CNA / NVD"}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase tracking-wider text-fg-subtle">Patch / KB Published</div>
            <div className="text-sm font-medium text-fg">
              {advisory.patchPublishedAt
                ? formatDate(advisory.patchPublishedAt)
                : "Not published"}
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase tracking-wider text-fg-subtle">SLA Due</div>
            <div className="mt-0.5">
              <SlaBadge slaDueDate={advisory.slaDueDate} status={advisory.triageStatus} />
            </div>
          </div>
          <div>
            <div className="text-[10px] uppercase tracking-wider text-fg-subtle">Patch / KB</div>
            <div className="font-mono text-sm font-medium text-fg">
              {selectedRef || advisory.kbId || advisory.patchVersion || "—"}
            </div>
          </div>
        </div>
      </div>

      {/* Main Split: Tabs + Triage Sidebar */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className="space-y-4 xl:col-span-8">
          <div className="flex flex-wrap gap-2 border-b border-border pb-2">
            <button
              type="button"
              onClick={() => setTab("guidance")}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold ${
                tab === "guidance"
                  ? "bg-accent-soft text-accent border border-accent/30"
                  : "text-fg-muted hover:text-fg"
              }`}
            >
              <Terminal className="h-3.5 w-3.5" />
              Patch Execution Guidance
            </button>
            <button
              type="button"
              onClick={() => setTab("overview")}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold ${
                tab === "overview"
                  ? "bg-accent-soft text-accent border border-accent/30"
                  : "text-fg-muted hover:text-fg"
              }`}
            >
              <FileText className="h-3.5 w-3.5" />
              CVEs, Packages &amp; Tenable
            </button>
            <button
              type="button"
              onClick={() => setTab("notes")}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold ${
                tab === "notes"
                  ? "bg-accent-soft text-accent border border-accent/30"
                  : "text-fg-muted hover:text-fg"
              }`}
            >
              <MessageSquare className="h-3.5 w-3.5" />
              Notes ({notes.length})
            </button>
          </div>

          {advisory.remediations && advisory.remediations.length > 0 && (
            <div className="card overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-surface-elevated/60 px-4 py-2.5">
                <h3 className="text-[12px] font-semibold text-fg">
                  Per-Product Patch / KB Matrix ({advisory.remediations.length})
                </h3>
                <span className="text-[11px] text-fg-subtle">
                  Click any KB / RHSA to switch execution commands below
                </span>
              </div>
              <div className="overflow-x-auto max-h-[280px] overflow-y-auto">
                <table className="w-full text-left text-[12px]">
                  <thead className="sticky top-0 border-b border-border bg-surface text-[10px] font-medium uppercase tracking-wider text-fg-subtle">
                    <tr>
                      <th className="px-4 py-2">Product / OS</th>
                      <th className="px-3 py-2">KB / Advisory</th>
                      <th className="px-3 py-2">Fixed Build / Package</th>
                      <th className="px-3 py-2 whitespace-nowrap">KB Published</th>
                      <th className="px-3 py-2">Restart</th>
                      <th className="px-4 py-2 text-right">Download</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border-subtle">
                    {advisory.remediations.map((rem, idx) => {
                      const isSel = selectedRef === rem.kbOrAdvisory;
                      return (
                        <tr
                          key={`${rem.product}-${rem.kbOrAdvisory}-${idx}`}
                          onClick={() => {
                            setSelectedRef(rem.kbOrAdvisory);
                            setTab("guidance");
                          }}
                          className={`cursor-pointer transition-colors ${
                            isSel
                              ? "bg-accent-soft"
                              : "hover:bg-surface-elevated/50"
                          }`}
                        >
                          <td className="px-4 py-2 font-medium text-fg">
                            {rem.product}
                          </td>
                          <td className="px-3 py-2 whitespace-nowrap">
                            <span className="font-mono font-semibold text-accent">
                              {rem.kbOrAdvisory}
                            </span>
                            {rem.releaseType && (
                              <span className="ml-1.5 rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider text-amber-400">
                                {rem.releaseType === "Out-of-band" ? "OOB" : rem.releaseType}
                              </span>
                            )}
                            {rem.kbOrAdvisory && /^(KB\d+|RHSA-|RHBA-|RHEA-|ELSA-|DSA-|SRU-)/i.test(rem.kbOrAdvisory.trim()) && (
                              <Link
                                href={`/patches/${encodeURIComponent(rem.kbOrAdvisory.trim().toUpperCase())}/report`}
                                onClick={(e) => e.stopPropagation()}
                                className="ml-1.5 inline-flex items-center gap-0.5 rounded border border-border bg-surface-elevated px-1.5 py-0.5 text-[9px] font-medium text-fg-muted hover:border-accent/40 hover:text-accent"
                                title={`Open Patch Advisory Assessment for ${rem.kbOrAdvisory}`}
                              >
                                Assess
                              </Link>
                            )}
                          </td>
                          <td className="px-3 py-2 font-mono text-[11px] text-fg-muted">
                            {rem.fixedBuild || "—"}
                          </td>
                          <td className="px-3 py-2 whitespace-nowrap font-mono text-[11px] text-fg-muted">
                            {rem.publishedDate ? formatDate(rem.publishedDate) : "—"}
                          </td>
                          <td className="px-3 py-2 text-[11px] text-fg-muted">
                            {rem.restartRequired || "—"}
                          </td>
                          <td
                            className="px-4 py-2 text-right"
                            onClick={(e) => e.stopPropagation()}
                          >
                            {rem.url ? (
                              <a
                                href={rem.url}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 text-[11px] text-fg-muted hover:text-accent"
                              >
                                Catalog <ExternalLink className="h-3 w-3" />
                              </a>
                            ) : (
                              "—"
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {tab === "guidance" && (
            <div className="card p-5">
              <PatchGuidancePanel guidance={activeGuidance} />
            </div>
          )}

          {tab === "overview" && (
            <div className="card p-5 space-y-5 text-sm">
              <section>
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-fg-subtle">
                  Referenced CVEs ({advisory.cves.length})
                </h3>
                {advisory.cves.length === 0 ? (
                  <p className="text-xs text-fg-subtle">No CVEs listed.</p>
                ) : (
                  <div className="flex flex-wrap gap-2">
                    {advisory.cves.map((cve) => (
                      <div
                        key={cve}
                        className="inline-flex items-center gap-2 rounded-lg border border-border bg-surface-elevated px-2.5 py-1 font-mono text-xs"
                      >
                        <span className="text-fg font-semibold">{cve}</span>
                        <a
                          href={`https://nvd.nist.gov/vuln/detail/${cve}`}
                          target="_blank"
                          rel="noreferrer"
                          className="text-[10px] text-fg-subtle hover:text-accent"
                        >
                          NVD
                        </a>
                        <a
                          href={`https://www.cve.org/CVERecord?id=${encodeURIComponent(cve)}`}
                          target="_blank"
                          rel="noreferrer"
                          className="text-[10px] text-fg-subtle hover:text-accent"
                        >
                          CVE.org
                        </a>
                        <a
                          href={buildTenableLookupUrl(cve)}
                          target="_blank"
                          rel="noreferrer"
                          className="text-[10px] text-sky-400 hover:underline"
                        >
                          Tenable
                        </a>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              {advisory.enrichment &&
                (advisory.enrichment.nvdStatus ||
                  advisory.enrichment.cveOrgState ||
                  advisory.enrichment.vuldbId ||
                  (advisory.enrichment.cwes?.length ?? 0) > 0) && (
                  <section className="space-y-2 border-t border-border-subtle pt-4">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-fg-subtle">
                      Cross-Source Enrichment (NVD · CVE.org · VulDB)
                    </h3>
                    <div className="flex flex-wrap gap-2 text-[11px]">
                      {advisory.enrichment.nvdStatus && (
                        <span className="rounded-md border border-sky-500/30 bg-sky-500/[0.08] px-2 py-0.5 font-mono text-sky-700 dark:text-sky-300">
                          NVD: {advisory.enrichment.nvdStatus}
                        </span>
                      )}
                      {typeof advisory.enrichment.cpeCount === "number" &&
                        advisory.enrichment.cpeCount > 0 && (
                          <span className="rounded-md border border-border bg-surface-elevated px-2 py-0.5 font-mono text-fg-muted">
                            CPEs: {advisory.enrichment.cpeCount}
                          </span>
                        )}
                      {advisory.enrichment.cveOrgState && (
                        <span className="rounded-md border border-indigo-500/30 bg-indigo-500/[0.08] px-2 py-0.5 font-mono text-indigo-700 dark:text-indigo-300">
                          CVE.org CNA: {advisory.enrichment.cveOrgState}
                        </span>
                      )}
                      {advisory.enrichment.vuldbId && (
                        <span className="rounded-md border border-emerald-500/30 bg-emerald-500/[0.08] px-2 py-0.5 font-mono text-emerald-700 dark:text-emerald-300">
                          VulDB #{advisory.enrichment.vuldbId}
                          {advisory.enrichment.vuldbRisk
                            ? ` (${advisory.enrichment.vuldbRisk})`
                            : ""}
                        </span>
                      )}
                    </div>
                  </section>
                )}

              <CvssBreakdownTable
                breakdown={parseCvssV3Vector(advisory.enrichment?.cvssVector, {
                  baseScore: advisory.cvssScore,
                  temporalScore: advisory.enrichment?.cvssTemporalScore ?? null,
                  environmentalScore: advisory.enrichment?.cvssEnvironmentalScore ?? null,
                })}
                cweList={formatCweList(advisory.enrichment?.cwes)}
                variant="app"
              />

              <section className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <div>
                  <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-fg-subtle">
                    Affected Products
                  </h3>
                  <ul className="space-y-1 text-xs text-fg-muted">
                    {advisory.affectedProducts.length > 0
                      ? advisory.affectedProducts.map((p, i) => (
                          <li key={i} className="rounded bg-surface-elevated px-2.5 py-1.5 border border-border-subtle">
                            {p}
                          </li>
                        ))
                      : "—"}
                  </ul>
                </div>
                <div>
                  <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-fg-subtle">
                    Affected Packages / KBs
                  </h3>
                  <ul className="space-y-1 font-mono text-xs text-fg-muted">
                    {advisory.affectedPackages.length > 0
                      ? advisory.affectedPackages.map((p, i) => (
                          <li key={i} className="rounded bg-surface-elevated px-2.5 py-1.5 border border-border-subtle">
                            {p}
                          </li>
                        ))
                      : "—"}
                  </ul>
                </div>
              </section>

              <section className="rounded-lg border border-border bg-surface-elevated p-4">
                <h3 className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-sky-400">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  Lightweight Tenable Reference
                </h3>
                <div className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-3">
                  <div>
                    <span className="text-fg-subtle">Plugin ID: </span>
                    <span className="font-mono text-fg">
                      {advisory.tenablePluginId || "Not linked"}
                    </span>
                  </div>
                  <div>
                    <span className="text-fg-subtle">Family: </span>
                    <span className="text-fg">
                      {advisory.tenableFamily || "—"}
                    </span>
                  </div>
                  <div>
                    <span className="text-fg-subtle">Risk: </span>
                    <span className="text-fg">
                      {advisory.tenableSeverity || "—"}
                    </span>
                  </div>
                </div>
                {advisory.tenablePluginName && (
                  <p className="mt-2 text-xs text-fg-muted">
                    {advisory.tenablePluginName}
                  </p>
                )}
              </section>
            </div>
          )}

          {tab === "notes" && (
            <div className="card p-5 space-y-4">
              <form onSubmit={handleAddNote} className="space-y-2.5">
                <textarea
                  rows={3}
                  value={noteText}
                  onChange={(e) => setNoteText(e.target.value)}
                  className="input-field"
                  placeholder="Record UAT test results, change ticket ID, maintenance window, or exception justification…"
                />
                <div className="flex justify-end">
                  <button type="submit" className="btn-primary text-xs">
                    <Send className="h-3.5 w-3.5" /> Add Note
                  </button>
                </div>
              </form>

              <div className="divide-y divide-border-subtle">
                {notes.length === 0 ? (
                  <p className="py-4 text-center text-xs text-fg-subtle">
                    No triage notes recorded yet.
                  </p>
                ) : (
                  notes.map((n) => (
                    <div key={n.id} className="py-3">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-semibold text-fg">{n.author}</span>
                        <span className="text-fg-subtle">{formatDateTime(n.createdAt)}</span>
                      </div>
                      <p className="mt-1 text-xs leading-relaxed text-fg-muted whitespace-pre-wrap">
                        {n.content}
                      </p>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>

        {/* Right Triage Sidebar */}
        <div className="space-y-4 xl:col-span-4">
          <div className="card p-4 space-y-3.5 text-xs">
            <h3 className="text-sm font-semibold text-fg">Triage &amp; Workflow</h3>

            <div>
              <label className="mb-1 block text-fg-muted">Patch Status</label>
              <select
                value={triageStatus}
                onChange={(e) => setTriageStatus(e.target.value)}
                className="input-field"
              >
                {TRIAGE_STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="mb-1 block text-fg-muted">Assignee / Team</label>
              <input
                value={assignee}
                onChange={(e) => setAssignee(e.target.value)}
                className="input-field"
                placeholder="Linux Team / DBA / Infra Ops"
              />
            </div>

            <div>
              <label className="mb-1 block text-fg-muted">
                Tenable Plugin ID (optional)
              </label>
              <input
                value={tenablePluginId}
                onChange={(e) => setTenablePluginId(e.target.value)}
                className="input-field font-mono"
                placeholder="e.g. 214312"
              />
            </div>

            <div>
              <label className="mb-1.5 block text-fg-muted">
                Environment Tags (Optional)
              </label>
              <div className="flex flex-wrap gap-1.5">
                {ENVIRONMENT_TIERS.map((env) => {
                  const active = envTags.includes(env);
                  return (
                    <button
                      key={env}
                      type="button"
                      onClick={() => toggleEnv(env)}
                      className={`rounded-md border px-2 py-1 text-[11px] font-medium ${
                        active
                          ? "border-accent bg-accent-soft text-accent"
                          : "border-border bg-surface-elevated text-fg-subtle hover:text-fg"
                      }`}
                    >
                      {env}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="flex items-center justify-between pt-1">
              <span className="text-[11px] text-emerald-400">{saveMsg ?? ""}</span>
              <button
                type="button"
                onClick={handleSaveTriage}
                disabled={saving}
                className="btn-primary text-xs"
              >
                <Save className="h-3.5 w-3.5" />
                {saving ? "Saving…" : "Save Changes"}
              </button>
            </div>
          </div>

          {linkedAssets.length > 0 && (
            <div className="card p-4 space-y-2.5 text-xs">
              <h3 className="text-sm font-semibold text-fg">
                Linked Assets <span className="text-fg-subtle font-normal">(Optional)</span>
              </h3>
              <ul className="space-y-1.5">
                {linkedAssets.map((asset) => (
                  <li
                    key={asset.id}
                    className="rounded-lg border border-border bg-surface-elevated px-3 py-2"
                  >
                    <div className="flex items-center justify-between font-medium text-fg">
                      <span>{asset.name}</span>
                      <span className="rounded bg-surface px-1.5 py-0.5 text-[10px] text-fg-subtle">
                        {asset.environment}
                      </span>
                    </div>
                    <div className="mt-0.5 text-[11px] text-fg-subtle">
                      {asset.osVersion} {asset.hostname ? `· ${asset.hostname}` : ""}
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export default function AdvisoryDetailPage() {
  return (
    <Suspense
      fallback={<div className="card p-6 text-sm text-fg-muted">Loading…</div>}
    >
      <AdvisoryDetailContent />
    </Suspense>
  );
}
