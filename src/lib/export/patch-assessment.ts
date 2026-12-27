import type { AdvisoryDTO, PatchGuidance, Severity, VendorKey } from "@/lib/types";
import { SEVERITY_ORDER } from "@/lib/types";
import { generatePatchGuidance } from "@/lib/patch-guidance";
import { formatCweList, type CweEntry } from "@/lib/cvss";
import { formatDate, formatDateTime } from "@/lib/utils";
import { sanitizeFilenameSegment } from "./assessment";

export interface PatchGroupSummary {
  patchRef: string;
  vendor: VendorKey;
  customVendorName: string | null;
  cveCount: number;
  advisoryCount: number;
  maxSeverity: Severity;
  maxCvss: number | null;
  maxEpss: number | null;
  hasKev: boolean;
  isOob: boolean;
  rebootRequired: boolean;
  patchPublishedAt: string | null;
  affectedProducts: string[];
  fixedBuilds: string[];
  sampleCves: string[];
}

export interface PatchAdvisoryAssessment {
  patchRef: string;
  generatedAt: string;
  generatedLabel: string;
  vendor: VendorKey;
  maxSeverity: Severity;
  maxCvss: number | null;
  maxEpss: number | null;
  hasKev: boolean;
  isOob: boolean;
  rebootRequired: boolean;
  patchPublishedAt: string | null;
  affectedProducts: string[];
  fixedBuilds: string[];
  cweList: CweEntry[];
  cves: Array<{
    cve: string;
    advisoryId: string;
    externalId: string;
    title: string;
    severity: Severity;
    cvssScore: number | null;
    epssScore: number | null;
    isKev: boolean;
    cvePublishedAt: string | null;
  }>;
  guidance: PatchGuidance;
  executiveSummary: string;
  fileStem: string;
}

/** Extracts every distinct patch reference (KB / RHSA / ELSA / DSA / SRU) referenced by an advisory */
export function extractPatchRefsFromAdvisory(a: AdvisoryDTO): string[] {
  const refs = new Set<string>();
  for (const r of a.remediations ?? []) {
    const clean = r.kbOrAdvisory?.trim();
    if (clean) refs.add(clean.toUpperCase());
  }
  if (a.kbId && /^(KB\d+|RHSA-|RHBA-|RHEA-|ELSA-|DSA-|SRU-)/i.test(a.kbId.trim())) {
    refs.add(a.kbId.trim().toUpperCase());
  }
  for (const pkg of a.affectedPackages ?? []) {
    const clean = pkg.trim();
    if (/^(KB\d+|RHSA-|RHBA-|RHEA-|ELSA-|DSA-|SRU-)/i.test(clean)) {
      refs.add(clean.toUpperCase());
    }
  }
  return Array.from(refs);
}

export function groupAdvisoriesByPatchRef(advisories: AdvisoryDTO[]): PatchGroupSummary[] {
  const map = new Map<
    string,
    {
      patchRef: string;
      vendor: VendorKey;
      customVendorName: string | null;
      cves: Set<string>;
      advIds: Set<string>;
      maxSeverity: Severity;
      maxCvss: number | null;
      maxEpss: number | null;
      hasKev: boolean;
      isOob: boolean;
      rebootRequired: boolean;
      patchPublishedAt: string | null;
      products: Set<string>;
      builds: Set<string>;
    }
  >();

  for (const a of advisories) {
    const refs = extractPatchRefsFromAdvisory(a);
    for (const ref of refs) {
      const cur = map.get(ref) ?? {
        patchRef: ref,
        vendor: a.vendor,
        customVendorName: a.customVendorName,
        cves: new Set<string>(),
        advIds: new Set<string>(),
        maxSeverity: "Unknown" as Severity,
        maxCvss: null,
        maxEpss: null,
        hasKev: false,
        isOob: false,
        rebootRequired: false,
        patchPublishedAt: null,
        products: new Set<string>(),
        builds: new Set<string>(),
      };
      cur.advIds.add(a.id);
      for (const c of a.cves) cur.cves.add(c);
      if ((SEVERITY_ORDER[a.severity] ?? 0) > (SEVERITY_ORDER[cur.maxSeverity] ?? 0)) {
        cur.maxSeverity = a.severity;
      }
      if (a.cvssScore !== null && (cur.maxCvss === null || a.cvssScore > cur.maxCvss)) {
        cur.maxCvss = a.cvssScore;
      }
      if (a.epssScore !== null && (cur.maxEpss === null || a.epssScore > cur.maxEpss)) {
        cur.maxEpss = a.epssScore;
      }
      if (a.isKev) cur.hasKev = true;
      if (a.rebootRequired) cur.rebootRequired = true;

      for (const rem of a.remediations ?? []) {
        if (rem.kbOrAdvisory?.toUpperCase() === ref) {
          if (rem.releaseType === "Out-of-band") cur.isOob = true;
          if (rem.product) cur.products.add(rem.product);
          if (rem.fixedBuild) cur.builds.add(rem.fixedBuild);
          if (rem.publishedDate && (!cur.patchPublishedAt || rem.publishedDate > cur.patchPublishedAt)) {
            cur.patchPublishedAt = rem.publishedDate;
          }
        }
      }
      if (cur.products.size === 0) {
        for (const p of a.affectedProducts.slice(0, 3)) cur.products.add(p);
      }
      if (!cur.patchPublishedAt && a.patchPublishedAt) {
        cur.patchPublishedAt = a.patchPublishedAt;
      }
      map.set(ref, cur);
    }
  }

  return Array.from(map.values())
    .map((x) => ({
      patchRef: x.patchRef,
      vendor: x.vendor,
      customVendorName: x.customVendorName,
      cveCount: x.cves.size,
      advisoryCount: x.advIds.size,
      maxSeverity: x.maxSeverity,
      maxCvss: x.maxCvss,
      maxEpss: x.maxEpss,
      hasKev: x.hasKev,
      isOob: x.isOob,
      rebootRequired: x.rebootRequired,
      patchPublishedAt: x.patchPublishedAt,
      affectedProducts: Array.from(x.products).slice(0, 6),
      fixedBuilds: Array.from(x.builds).slice(0, 4),
      sampleCves: Array.from(x.cves).slice(0, 6),
    }))
    .sort(
      (a, b) =>
        (b.hasKev ? 1 : 0) - (a.hasKev ? 1 : 0) ||
        (b.isOob ? 1 : 0) - (a.isOob ? 1 : 0) ||
        (b.maxCvss ?? 0) - (a.maxCvss ?? 0) ||
        b.cveCount - a.cveCount
    );
}

export function buildPatchAdvisoryAssessment(
  patchRefRaw: string,
  allAdvisories: AdvisoryDTO[]
): PatchAdvisoryAssessment | null {
  const ref = patchRefRaw.trim().toUpperCase();
  const matched = allAdvisories.filter((a) => extractPatchRefsFromAdvisory(a).includes(ref));
  if (matched.length === 0) return null;

  let maxSeverity: Severity = "Unknown";
  let maxCvss: number | null = null;
  let maxEpss: number | null = null;
  let hasKev = false;
  let isOob = false;
  let rebootRequired = false;
  let patchPublishedAt: string | null = null;
  const products = new Set<string>();
  const builds = new Set<string>();
  const packages = new Set<string>();
  const cweRaw: string[] = [];
  const cveEntries: PatchAdvisoryAssessment["cves"] = [];
  const seenCve = new Set<string>();

  for (const a of matched) {
    if ((SEVERITY_ORDER[a.severity] ?? 0) > (SEVERITY_ORDER[maxSeverity] ?? 0)) {
      maxSeverity = a.severity;
    }
    if (a.cvssScore !== null && (maxCvss === null || a.cvssScore > maxCvss)) maxCvss = a.cvssScore;
    if (a.epssScore !== null && (maxEpss === null || a.epssScore > maxEpss)) maxEpss = a.epssScore;
    if (a.isKev) hasKev = true;
    if (a.rebootRequired) rebootRequired = true;
    if (a.enrichment?.cwes) cweRaw.push(...a.enrichment.cwes);
    for (const p of a.affectedPackages) packages.add(p);

    for (const rem of a.remediations ?? []) {
      if (rem.kbOrAdvisory?.toUpperCase() === ref) {
        if (rem.releaseType === "Out-of-band") isOob = true;
        if (rem.product) products.add(rem.product);
        if (rem.fixedBuild) builds.add(rem.fixedBuild);
        if (rem.publishedDate && (!patchPublishedAt || rem.publishedDate > patchPublishedAt)) {
          patchPublishedAt = rem.publishedDate;
        }
      }
    }
    if (!patchPublishedAt && a.patchPublishedAt) patchPublishedAt = a.patchPublishedAt;

    const cves = a.cves.length > 0 ? a.cves : [a.externalId];
    for (const cve of cves) {
      if (seenCve.has(cve)) continue;
      seenCve.add(cve);
      cveEntries.push({
        cve,
        advisoryId: a.id,
        externalId: a.externalId,
        title: a.title,
        severity: a.severity,
        cvssScore: a.cvssScore,
        epssScore: a.epssScore,
        isKev: a.isKev,
        cvePublishedAt: a.cvePublishedAt || a.publishedAt,
      });
    }
  }

  cveEntries.sort(
    (a, b) =>
      (b.isKev ? 1 : 0) - (a.isKev ? 1 : 0) || (b.cvssScore ?? 0) - (a.cvssScore ?? 0)
  );

  const primary = matched[0];
  const guidance = generatePatchGuidance({
    vendor: primary.vendor,
    externalId: ref.startsWith("KB") ? primary.externalId : ref,
    kbId: ref.startsWith("KB") ? ref : primary.kbId,
    patchVersion: Array.from(builds)[0] || primary.patchVersion,
    affectedPackages: Array.from(packages).slice(0, 12),
    rebootRequired,
    customVendorName: primary.customVendorName,
  });

  const nowIso = new Date().toISOString();
  const cweList = formatCweList(cweRaw);
  const executiveSummary = hasKev
    ? `PRIORITY ESCALATION: Patch advisory ${ref} remediates ${cveEntries.length} tracked CVE(s), including actively exploited CISA KEV vulnerability(ies). Peak severity is ${maxSeverity} (CVSS ${maxCvss?.toFixed(1) ?? "N/A"}). Deploy after rapid pilot validation${rebootRequired ? " with a planned reboot window." : "."}`
    : `Patch advisory ${ref} addresses ${cveEntries.length} tracked CVE(s) with peak severity ${maxSeverity} (CVSS ${maxCvss?.toFixed(1) ?? "N/A"}). ${rebootRequired ? "Schedule a maintenance window including system reboot." : "Validate dependent service restarts during rollout."}`;

  return {
    patchRef: ref,
    generatedAt: nowIso,
    generatedLabel: formatDateTime(nowIso),
    vendor: primary.vendor,
    maxSeverity,
    maxCvss,
    maxEpss,
    hasKev,
    isOob,
    rebootRequired,
    patchPublishedAt,
    affectedProducts:
      products.size > 0 ? Array.from(products) : matched.flatMap((m) => m.affectedProducts).slice(0, 8),
    fixedBuilds: Array.from(builds),
    cweList,
    cves: cveEntries,
    guidance,
    executiveSummary,
    fileStem: `CVEPatchRadar-Patch-${sanitizeFilenameSegment(ref)}`,
  };
}

export function renderPatchMarkdown(a: PatchAdvisoryAssessment): string {
  const lines: string[] = [];
  lines.push(`# Patch Advisory Assessment — ${a.patchRef}`);
  lines.push("");
  lines.push(`> **Prepared by:** CVEPatchRadar`);
  lines.push(`> **Generated:** ${a.generatedLabel}`);
  lines.push(`> **Scope:** Advisory-centric rollup (${a.cves.length} CVE(s) remediated by \`${a.patchRef}\`)`);
  lines.push("");
  lines.push(`## 1. Executive Summary`);
  lines.push("");
  lines.push(`| Metric | Value |`);
  lines.push(`| --- | --- |`);
  lines.push(`| **Patch Advisory** | \`${a.patchRef}\`${a.isOob ? " (Out-of-band)" : ""} |`);
  lines.push(`| **Peak Severity** | **${a.maxSeverity}** |`);
  lines.push(`| **Max CVSS** | ${a.maxCvss !== null ? a.maxCvss.toFixed(1) : "N/A"} |`);
  lines.push(`| **Max EPSS** | ${a.maxEpss !== null ? `${(a.maxEpss * 100).toFixed(1)}%` : "N/A"} |`);
  lines.push(`| **Contains CISA KEV** | ${a.hasKev ? "**YES**" : "No"} |`);
  lines.push(`| **CVEs Addressed** | ${a.cves.length} |`);
  lines.push(`| **Patch Published** | ${a.patchPublishedAt ? formatDate(a.patchPublishedAt) : "—"} |`);
  lines.push(`| **Reboot Required** | ${a.rebootRequired ? "Yes" : "No / Check Services"} |`);
  lines.push("");
  lines.push(a.executiveSummary);
  lines.push("");
  if (a.fixedBuilds.length > 0) {
    lines.push(`**Fixed Build(s):** ${a.fixedBuilds.map((b) => `\`${b}\``).join(", ")}`);
    lines.push("");
  }
  if (a.cweList.length > 0) {
    lines.push(`**CWE Weaknesses:** ${a.cweList.map((c) => `[${c.label}](${c.url})`).join(", ")}`);
    lines.push("");
  }
  lines.push(`## 2. CVEs Addressed by ${a.patchRef}`);
  lines.push("");
  lines.push(`| CVE | Severity | CVSS | EPSS | KEV | Published | Title |`);
  lines.push(`| --- | --- | --- | --- | --- | --- | --- |`);
  for (const c of a.cves) {
    lines.push(
      `| \`${c.cve}\` | ${c.severity} | ${c.cvssScore?.toFixed(1) ?? "—"} | ${c.epssScore != null ? `${(c.epssScore * 100).toFixed(1)}%` : "—"} | ${c.isKev ? "YES" : "No"} | ${formatDate(c.cvePublishedAt)} | ${c.title.replace(/\|/g, "\\|")} |`
    );
  }
  lines.push("");
  lines.push(`## 3. Execution Guidance (${a.guidance.platform})`);
  for (const m of a.guidance.methods.slice(0, 2)) {
    lines.push(`### ${m.name}`);
    for (const cmd of m.commands) {
      lines.push(`**${cmd.label}**`);
      lines.push("```text");
      lines.push(cmd.command);
      lines.push("```");
    }
  }
  lines.push("");
  lines.push(`---`);
  lines.push(`*Confidential — Generated by CVEPatchRadar on ${a.generatedLabel}.*`);
  return lines.join("\n");
}
