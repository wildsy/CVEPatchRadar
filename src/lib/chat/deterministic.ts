import { desc } from "drizzle-orm";
import { getDb } from "@/db";
import { advisories, patchTuesdayReports } from "@/db/schema";
import { mapRowToAdvisory, formatDate, daysUntil } from "@/lib/utils";
import { buildPatchAdvisoryAssessment } from "@/lib/export/patch-assessment";
import { mapRowToPatchTuesdayReport } from "@/lib/patch-tuesday";

export interface ChatAnswer {
  mode: "deterministic" | "ai-rag";
  provider?: string;
  reply: string;
  citations: Array<{ label: string; href: string }>;
  suggested: string[];
}

const DEFAULT_SUGGESTIONS = [
  "What is in the latest Patch Tuesday?",
  "Show active CISA KEV vulnerabilities",
  "Summarize CVE-2026-105519",
];

/**
 * STRICTLY DETERMINISTIC Guest Q&A Engine.
 * NEVER imports or calls any LLM/AI SDK or external API.
 * Uses parameterized Drizzle Postgres queries and fixed response templates only.
 */
export async function answerDeterministicGuest(questionRaw: string): Promise<ChatAnswer> {
  const q = questionRaw.trim();
  const lower = q.toLowerCase();
  const db = await getDb();

  // 1. Specific CVE lookup (e.g., CVE-2026-105519)
  const cveMatch = q.match(/CVE-\d{4}-\d{4,}/i);
  if (cveMatch) {
    const targetCve = cveMatch[0].toUpperCase();
    const rows = await db.select().from(advisories).orderBy(desc(advisories.publishedAt));
    const hits = rows
      .map((r) => mapRowToAdvisory(r as unknown as Record<string, unknown>))
      .filter((a) => a.cves.includes(targetCve) || a.externalId.toUpperCase().includes(targetCve));

    if (hits.length === 0) {
      return {
        mode: "deterministic",
        reply: `${targetCve} was not found in CVEPatchRadar's current database window. Try broadening your sync window or searching in Advisories.`,
        citations: [{ label: "Browse Advisories", href: "/advisories" }],
        suggested: DEFAULT_SUGGESTIONS,
      };
    }

    const a = hits[0];
    const kbList = Array.from(
      new Set(a.remediations.map((r) => r.kbOrAdvisory).filter(Boolean))
    );
    const lines = [
      `${targetCve} — ${a.title}`,
      `Severity: ${a.severity} · CVSS: ${a.cvssScore?.toFixed(1) ?? "N/A"} · EPSS: ${a.epssScore != null ? `${(a.epssScore * 100).toFixed(1)}%` : "N/A"} · CISA KEV: ${a.isKev ? "EXPLOITED" : "No"}`,
      `CVE Published: ${a.cvePublishedAt ? formatDate(a.cvePublishedAt) : a.cves.length > 1 ? "Multi-CVE" : "Pending CNA/NVD"} · Patch / KB Published: ${a.patchPublishedAt ? formatDate(a.patchPublishedAt) : "Not published yet"}`,
      kbList.length > 1
        ? `Applicable patches (${kbList.length}): ${kbList.slice(0, 6).join(", ")}${kbList.length > 6 ? "…" : ""} (verify per OS in the matrix).`
        : kbList.length === 1
        ? `Patch reference: ${kbList[0]}.`
        : `No vendor patch listed yet in this feed.`,
    ];
    if (a.enrichment?.cwes?.length) {
      lines.push(`CWEs: ${a.enrichment.cwes.join(", ")}`);
    }
    return {
      mode: "deterministic",
      reply: lines.join("\n"),
      citations: [
        { label: `Open ${a.externalId}`, href: `/advisories/${a.id}` },
        { label: "Printable Assessment", href: `/advisories/${a.id}/report` },
      ],
      suggested: [
        kbList[0] ? `What CVEs does ${kbList[0]} fix?` : "Show active CISA KEV vulnerabilities",
        "What is in the latest Patch Tuesday?",
        "Which CVEs are overdue SLA?",
      ],
    };
  }

  // 2. Specific Patch Advisory lookup (KB / RHSA / ELSA / DSA / SRU)
  const patchMatch = q.match(/\b(KB\d{6,8}|RHSA-\d{4}:\d+|ELSA-\d{4}-\d+|DSA-\d{3,6}-\d+|SRU-[0-9.]+)\b/i);
  if (patchMatch) {
    const ref = patchMatch[1].toUpperCase();
    const rows = await db.select().from(advisories);
    const items = rows.map((r) => mapRowToAdvisory(r as unknown as Record<string, unknown>));
    const assessment = buildPatchAdvisoryAssessment(ref, items);
    if (!assessment) {
      return {
        mode: "deterministic",
        reply: `No advisories linked to ${ref} were found in the current database.`,
        citations: [{ label: "Browse Patch Advisories", href: "/reports" }],
        suggested: DEFAULT_SUGGESTIONS,
      };
    }
    return {
      mode: "deterministic",
      reply: [
        `${assessment.patchRef}${assessment.isOob ? " (Out-of-band)" : ""} addresses ${assessment.cves.length} CVE(s).`,
        `Peak Severity: ${assessment.maxSeverity} · Max CVSS: ${assessment.maxCvss?.toFixed(1) ?? "N/A"} · CISA KEV: ${assessment.hasKev ? "YES" : "No"} · Reboot: ${assessment.rebootRequired ? "Yes" : "No"}`,
        assessment.fixedBuilds.length > 0
          ? `Fixed build(s): ${assessment.fixedBuilds.slice(0, 4).join(", ")}`
          : "",
        `Top CVEs: ${assessment.cves.slice(0, 5).map((c) => c.cve).join(", ")}`,
      ]
        .filter(Boolean)
        .join("\n"),
      citations: [
        {
          label: `Open ${assessment.patchRef} Assessment`,
          href: `/patches/${encodeURIComponent(assessment.patchRef)}/report`,
        },
      ],
      suggested: DEFAULT_SUGGESTIONS,
    };
  }

  // 3. Patch Tuesday rollup question
  if (lower.includes("patch tuesday") || lower.includes("msrc cycle")) {
    const ptRows = await db
      .select()
      .from(patchTuesdayReports)
      .orderBy(desc(patchTuesdayReports.windowEnd))
      .limit(1);
    if (ptRows.length === 0) {
      return {
        mode: "deterministic",
        reply: "No Patch Tuesday rollup report has been generated yet. An admin can run sync or click Generate Patch Tuesday Assessment in Reports.",
        citations: [{ label: "Open Reports", href: "/reports" }],
        suggested: DEFAULT_SUGGESTIONS,
      };
    }
    const pt = mapRowToPatchTuesdayReport(ptRows[0]);
    const s = pt.summary;
    return {
      mode: "deterministic",
      reply: [
        `${pt.cycleLabel} (${formatDate(pt.windowStart)} → ${formatDate(pt.windowEnd)})`,
        `Total CVEs: ${s.totalCves} · Critical: ${s.severityCounts.Critical} · Important: ${s.severityCounts.Important} · CISA KEV: ${s.kevCount} · OOB: ${s.oobCveCount}`,
        `Unique priority KBs: ${s.uniqueKbCount} · Reboot-flagged CVEs: ${s.rebootRequiredCves}`,
        s.productGroups.length > 0
          ? `Top product groups: ${s.productGroups.slice(0, 4).map((g) => `${g.group} (${g.cveCount})`).join(", ")}`
          : "",
      ]
        .filter(Boolean)
        .join("\n"),
      citations: [
        { label: `Open ${pt.cycleLabel} Report`, href: `/patch-tuesday/${pt.id}/report` },
      ],
      suggested: [
        "Show active CISA KEV vulnerabilities",
        "Which CVEs are overdue SLA?",
        "What feeds does CVEPatchRadar monitor?",
      ],
    };
  }

  // 4. CISA KEV / exploited
  if (lower.includes("kev") || lower.includes("exploit")) {
    const rows = await db.select().from(advisories).orderBy(desc(advisories.publishedAt));
    const kevs = rows
      .map((r) => mapRowToAdvisory(r as unknown as Record<string, unknown>))
      .filter((a) => a.isKev);
    const top = kevs.slice(0, 5);
    return {
      mode: "deterministic",
      reply: [
        `${kevs.length} advisory(ies) in CVEPatchRadar match the CISA KEV catalog.`,
        ...top.map(
          (a) =>
            `• ${a.cves[0] || a.externalId} (${a.severity}, CVSS ${a.cvssScore?.toFixed(1) ?? "—"}, EPSS ${a.epssScore != null ? `${(a.epssScore * 100).toFixed(1)}%` : "—"})`
        ),
      ].join("\n"),
      citations: [
        { label: "Filter CISA KEV Only", href: "/advisories?kev=true" },
        ...top.slice(0, 2).map((a) => ({ label: a.cves[0] || a.externalId, href: `/advisories/${a.id}` })),
      ],
      suggested: DEFAULT_SUGGESTIONS,
    };
  }

  // 5. SLA / overdue / critical counts
  if (lower.includes("overdue") || lower.includes("sla") || lower.includes("critical")) {
    const rows = await db.select().from(advisories);
    const items = rows.map((r) => mapRowToAdvisory(r as unknown as Record<string, unknown>));
    const critical = items.filter((a) => a.severity === "Critical").length;
    const overdue = items.filter((a) => {
      if (["Patched", "Risk Accepted"].includes(a.triageStatus)) return false;
      const d = daysUntil(a.slaDueDate);
      return d !== null && d < 0;
    }).length;
    return {
      mode: "deterministic",
      reply: [
        `Current public posture across ${items.length} tracked advisories:`,
        `• Critical severity: ${critical}`,
        `• Past SLA window (unclosed): ${overdue}`,
        `SLA clock uses CVE Published Date + configured severity days (default: Critical 7d, Important 30d, Moderate 60d, Low 90d).`,
      ].join("\n"),
      citations: [
        { label: "Sort by SLA Due", href: "/advisories?sort=sla_asc" },
        { label: "Critical Only", href: "/advisories?severity=Critical" },
      ],
      suggested: DEFAULT_SUGGESTIONS,
    };
  }

  // 6. Platform/stack or general overview
  const platformHints: Array<[string, string, string]> = [
    ["sql server", "mssql", "Microsoft SQL Server"],
    ["mssql", "mssql", "Microsoft SQL Server"],
    ["windows server 2022", "ws2022", "Windows Server 2022"],
    ["windows server 2019", "ws2019", "Windows Server 2019"],
    ["windows server 2025", "ws2025", "Windows Server 2025"],
    [".net", "dotnet", ".NET Framework"],
    ["iis", "iis_oob", "Windows IIS / OOB"],
    ["oob", "iis_oob", "Windows IIS / OOB"],
    ["debian", "debian", "Debian Security (DSA)"],
    ["postgres", "postgresql", "PostgreSQL / EDB"],
    ["solaris", "solaris114", "Oracle Solaris 11.4"],
    ["weblogic", "weblogic", "Oracle WebLogic"],
    ["uek", "uek7", "Oracle Linux UEK"],
  ];
  for (const [needle, slug, label] of platformHints) {
    if (lower.includes(needle)) {
      return {
        mode: "deterministic",
        reply: `Filter advisories directly for ${label} using the button below. In guest mode, replies are strictly database-backed (no AI model is invoked). Sign in as Admin to unlock AI-Assisted RAG analysis.`,
        citations: [{ label: `Open ${label}`, href: `/advisories?platform=${slug}` }],
        suggested: DEFAULT_SUGGESTIONS,
      };
    }
  }

  // 7. Sources / about
  if (lower.includes("source") || lower.includes("feed") || lower.includes("what is") || lower.includes("about")) {
    return {
      mode: "deterministic",
      reply: [
        `CVEPatchRadar tracks official feeds from:`,
        `• Windows MSRC CVRF v3.0 (Server 2016–2025, SQL Server, .NET, IIS/OOB)`,
        `• Red Hat Security Data API (RHSA/RHBA/RHEA + kernel)`,
        `• Oracle Linux OVAL/ELSA (OL 7–9, UEK 6–8) & Oracle CSAF (DB, WebLogic, Java, Solaris 11.4)`,
        `• Debian Security (DSA) & PostgreSQL Security (PG 15–18)`,
        `• CISA KEV, FIRST EPSS, NIST NVD CVE v2.0, CVE.org CNA fallback & optional VulDB`,
      ].join("\n"),
      citations: [{ label: "View Sources & Stack", href: "/sources" }],
      suggested: DEFAULT_SUGGESTIONS,
    };
  }

  return {
    mode: "deterministic",
    reply: [
      `Guest mode answers strictly from CVEPatchRadar's verified database — no AI model is called.`,
      `Try asking about a specific CVE (e.g., CVE-2026-105519), a patch ref (e.g., KB5143584 or ELSA-2026-500773), "Patch Tuesday", "CISA KEV", or "overdue SLA".`,
      `Sign in as Admin to enable AI-Assisted RAG chat.`,
    ].join("\n"),
    citations: [
      { label: "Browse Advisories", href: "/advisories" },
      { label: "Admin Sign In", href: "/login" },
    ],
    suggested: DEFAULT_SUGGESTIONS,
  };
}
