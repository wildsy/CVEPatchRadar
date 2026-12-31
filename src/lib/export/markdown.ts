import { formatDate, formatDateTime } from "@/lib/utils";
import type { AssessmentBundle } from "./assessment";

function mdCell(val: string | null | undefined): string {
  return (val ?? "—").replace(/\|/g, "\\|").replace(/\r?\n/g, " ").trim() || "—";
}

export function renderMarkdownAssessment(b: AssessmentBundle): string {
  const { advisory: a, guidance } = b;
  const lines: string[] = [];

  lines.push(`# CVE Assessment Report — ${b.primaryId}`);
  lines.push("");
  lines.push(`> **Prepared by:** CVEPatchRadar  `);
  lines.push(`> **Advisory ID:** \`${a.externalId}\`  `);
  lines.push(`> **Generated:** ${b.generatedLabel}  `);
  lines.push(`> **Classification:** Client Security Assessment`);
  if (b.selectedRef) {
    lines.push(
      b.isMultiPatch
        ? `> **Runbook Command Example:** \`${b.selectedRef}\` *(commands in Section 3 only — select the matching KB/advisory for each affected OS in Section 2)*`
        : `> **Patch Reference:** \`${b.selectedRef}\``
    );
  }
  lines.push("");

  lines.push(`## 1. Executive Risk Snapshot`);
  lines.push("");
  lines.push(`| Metric | Value |`);
  lines.push(`| --- | --- |`);
  lines.push(`| **Primary Identifier** | \`${b.primaryId}\` |`);
  lines.push(`| **Product & Versions** | ${mdCell(`${b.productLabel}${b.versionChips.length ? ` (${b.versionChips.join(", ")})` : ""}`)} |`);
  lines.push(`| **Severity** | **${a.severity}** |`);
  lines.push(`| **CVSS Base Score** | ${a.cvssScore !== null ? a.cvssScore.toFixed(1) : "N/A"} |`);
  lines.push(`| **EPSS Probability** | ${a.epssScore !== null ? `${(a.epssScore * 100).toFixed(1)}% (P${Math.round((a.epssPercentile ?? 0) * 100)})` : "N/A"} |`);
  lines.push(`| **CISA KEV Status** | ${a.isKev ? `**YES** (Added: ${a.kevDateAdded ?? "—"}, Due: ${a.kevDueDate ?? "—"}, Ransomware: ${a.kevRansomware ?? "Unknown"})` : "No"} |`);
  lines.push(`| **Reboot Required** | ${a.rebootRequired ? "Yes" : "No / Service Restart"} |`);
  lines.push(`| **CVE Published Date** | ${a.cvePublishedAt ? formatDate(a.cvePublishedAt) : a.cves.length > 1 ? "Multi-CVE (see list)" : "Pending CNA / NVD"} |`);
  lines.push(`| **Patch / KB Published Date** | ${a.patchPublishedAt ? formatDate(a.patchPublishedAt) : "Not published yet"} |`);
  lines.push(`| **Triage Status** | ${a.triageStatus} |`);
  lines.push(`| **SLA Status** | ${b.slaSummary} |`);
  lines.push(`| **Assignee / Team** | ${mdCell(a.assignee)} |`);
  lines.push(`| **Environment Tags** | ${a.environmentTags.length > 0 ? a.environmentTags.join(", ") : "—"} |`);
  lines.push(`| **Data Source** | \`${a.sourceType.toUpperCase()}\` |`);
  lines.push("");

  lines.push(`## 2. Vulnerability Summary & Recommendation`);
  lines.push("");
  lines.push(`### ${a.title}`);
  lines.push("");
  lines.push(a.summary || "No additional vendor summary provided.");
  lines.push("");
  lines.push(`**Recommended Client Action:**  `);
  lines.push(b.executiveRecommendation);
  lines.push("");

  if (a.cves.length > 0) {
    lines.push(`**Referenced CVEs:** ${a.cves.map((c) => `\`${c}\``).join(", ")}`);
    lines.push("");
  }

  if (b.cvssBreakdown) {
    lines.push(`### CVSS v${b.cvssBreakdown.version} Score Breakdown`);
    lines.push("");
    lines.push(`| Metric | Base | Temporal | Environmental |`);
    lines.push(`| --- | --- | --- | --- |`);
    for (const row of b.cvssBreakdown.rows) {
      lines.push(`| ${row.metric} | ${row.base} | ${row.temporal} | ${row.environmental} |`);
    }
    lines.push("");
    lines.push(`**Vector:** \`${b.cvssBreakdown.vectorString}\``);
    if (b.cvssBreakdown.temporalDetails.length > 0) {
      lines.push(
        `**Temporal Factors:** ${b.cvssBreakdown.temporalDetails
          .map((d) => `${d.metric}: ${d.value}`)
          .join(" · ")}`
      );
    }
    lines.push("");
  }

  if (b.cweList.length > 0) {
    lines.push(
      `**CWE Weaknesses:** ${b.cweList.map((c) => `[${c.label}](${c.url})`).join(", ")}`
    );
    lines.push("");
  }

  lines.push(`## 3. Per-Product Patch / KB Matrix`);
  lines.push("");
  if (a.remediations.length > 0) {
    lines.push(`| Product / OS | KB / Advisory | Fixed Build / Package | KB Published | Restart | Reference |`);
    lines.push(`| --- | --- | --- | --- | --- | --- |`);
    for (const r of a.remediations) {
      const kbLabel = r.releaseType ? `\`${mdCell(r.kbOrAdvisory)}\` (${r.releaseType})` : `\`${mdCell(r.kbOrAdvisory)}\``;
      lines.push(
        `| ${mdCell(r.product)} | ${kbLabel} | \`${mdCell(r.fixedBuild)}\` | ${r.publishedDate ? formatDate(r.publishedDate) : "—"} | ${mdCell(r.restartRequired)} | ${r.url ? `[Download / Ref](${r.url})` : "—"} |`
      );
    }
  } else if (b.patchRefCount > 0 || a.patchVersion || a.affectedPackages.length > 0) {
    lines.push(`- **${b.patchScopeLabel}:** ${b.isMultiPatch ? b.patchRefSummary : `\`${b.patchRefSummary}\``}`);
    if (a.affectedPackages.length > 0) {
      lines.push(`- **Affected Packages / KBs:** ${a.affectedPackages.map((p) => `\`${p}\``).join(", ")}`);
    }
  } else {
    lines.push(`> *No official vendor patch is published in this feed yet. Monitor the vendor advisory and apply compensating controls.*`);
  }
  lines.push("");

  if (a.affectedProducts.length > 0) {
    lines.push(`### Affected Products`);
    lines.push("");
    for (const p of a.affectedProducts) {
      lines.push(`- ${p}`);
    }
    lines.push("");
  }

  lines.push(`## 4. Patch Deployment & Execution Guidance`);
  lines.push("");
  lines.push(`- **Platform:** ${guidance.platform}`);
  lines.push(`- **Target Reference:** \`${guidance.advisoryRef}\``);
  lines.push(`- **Estimated Window:** ${guidance.estimatedDowntime}`);
  lines.push(`- **Reboot Required:** ${guidance.rebootRequired ? "Yes" : "No expected"}`);
  lines.push("");

  lines.push(`### 4.1 Pre-Patch Checks`);
  for (const c of guidance.preChecks) {
    lines.push(`#### ${c.label}`);
    if (c.description) lines.push(`${c.description}`);
    lines.push("```text");
    lines.push(c.command);
    lines.push("```");
    lines.push("");
  }

  lines.push(`### 4.2 Deployment Methods`);
  for (const m of guidance.methods) {
    lines.push(`#### ${m.name} (${m.badge})`);
    lines.push(`${m.summary}`);
    lines.push(`*Best for:* ${m.bestFor}`);
    lines.push("");
    for (const c of m.commands) {
      lines.push(`**${c.label}**`);
      if (c.description) lines.push(`*${c.description}*`);
      lines.push("```text");
      lines.push(c.command);
      lines.push("```");
      lines.push("");
    }
  }

  lines.push(`### 4.3 Post-Patch Verification`);
  for (const c of guidance.verification) {
    lines.push(`#### ${c.label}`);
    if (c.description) lines.push(`${c.description}`);
    lines.push("```text");
    lines.push(c.command);
    lines.push("```");
    lines.push("");
  }

  lines.push(`### 4.4 Rollback Plan`);
  for (const c of guidance.rollback) {
    lines.push(`#### ${c.label}`);
    if (c.description) lines.push(`${c.description}`);
    lines.push("```text");
    lines.push(c.command);
    lines.push("```");
    lines.push("");
  }

  if (guidance.notes.length > 0) {
    lines.push(`### Operational Notes`);
    for (const n of guidance.notes) {
      lines.push(`- ${n}`);
    }
    lines.push("");
  }

  if (b.notes.length > 0 || b.linkedAssets.length > 0) {
    lines.push(`## 5. Analyst Notes & Optional Asset Context`);
    lines.push("");
    if (b.linkedAssets.length > 0) {
      lines.push(`| Asset | Hostname | Environment | OS Version |`);
      lines.push(`| --- | --- | --- | --- |`);
      for (const as of b.linkedAssets) {
        lines.push(`| ${mdCell(as.name)} | ${mdCell(as.hostname)} | ${mdCell(as.environment)} | ${mdCell(as.osVersion)} |`);
      }
      lines.push("");
    }
    for (const n of b.notes) {
      lines.push(`- **${n.author}** (${formatDateTime(n.createdAt)}): ${n.content}`);
    }
    lines.push("");
  }

  lines.push(`## 6. References`);
  lines.push("");
  for (const ref of b.referenceLinks) {
    lines.push(`- [${ref.label}](${ref.url})`);
  }
  lines.push("");
  lines.push(`---`);
  lines.push(`*Confidential — Generated by CVEPatchRadar on ${b.generatedLabel}.*`);

  return lines.join("\n");
}

export function renderJsonAssessment(b: AssessmentBundle): string {
  return JSON.stringify(
    {
      reportMetadata: {
        generator: "CVEPatchRadar",
        classification: "Client Security Assessment",
        generatedAt: b.generatedAt,
        primaryId: b.primaryId,
        focusedPatchReference: b.selectedRef,
      },
      executiveSummary: {
        product: b.productLabel,
        versions: b.versionChips,
        riskTier: b.riskTierLabel,
        slaSummary: b.slaSummary,
        applicablePatches: b.patchRefSummary,
        cvssBreakdown: b.cvssBreakdown,
        cweWeaknesses: b.cweList,
        recommendation: b.executiveRecommendation,
      },
      advisory: b.advisory,
      patchGuidance: b.guidance,
      analystNotes: b.notes,
      linkedAssets: b.linkedAssets,
      references: b.referenceLinks,
    },
    null,
    2
  );
}
