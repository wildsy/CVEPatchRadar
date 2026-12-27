import { extractProductSummary } from "@/lib/product-tags";
import { generatePatchGuidance } from "@/lib/patch-guidance";
import { buildTenableLookupUrl, formatDate, formatDateTime, daysUntil } from "@/lib/utils";
import {
  parseCvssV3Vector,
  formatCweList,
  type CvssV3Breakdown,
  type CweEntry,
} from "@/lib/cvss";
import type { AdvisoryDTO, PatchGuidance, Severity } from "@/lib/types";

export interface AssessmentNote {
  id: string;
  author: string;
  content: string;
  createdAt: string;
}

export interface AssessmentAsset {
  id: string;
  name: string;
  hostname: string | null;
  environment: string;
  osVersion: string;
}

export interface AssessmentBundle {
  generatedAt: string;
  generatedLabel: string;
  primaryId: string;
  advisory: AdvisoryDTO;
  productLabel: string;
  versionChips: string[];
  selectedRef: string | null;
  guidance: PatchGuidance;
  notes: AssessmentNote[];
  linkedAssets: AssessmentAsset[];
  referenceLinks: Array<{ label: string; url: string }>;
  riskTierLabel: string;
  slaSummary: string;
  isMultiPatch: boolean;
  patchRefCount: number;
  patchScopeLabel: string;
  patchRefSummary: string;
  cvssBreakdown: CvssV3Breakdown | null;
  cweList: CweEntry[];
  executiveRecommendation: string;
  fileStem: string;
}

/**
 * Executive Midnight Blue · White · Black report palette
 * paired with restrained semantic severity tones.
 */
export const REPORT_PALETTE = {
  midnight: "0B192C",       // Deep midnight blue banner & table headers
  midnightMid: "132A4A",    // Secondary midnight blue strip
  royal: "1D4ED8",          // Crisp royal blue interactive accent
  iceBg: "F3F6FB",          // Light midnight-tinted zebra/panel fill
  iceBorder: "CBD5E1",      // Subtle cool divider
  iceBorderSoft: "E2E8F0",  // Hairline inner row rule
  white: "FFFFFF",
  black: "111318",          // Deep neutral black text
  slate: "334155",          // Body secondary text
  muted: "64748B",          // Caption / metadata text
  codeBg: "0F172A",         // Deep slate-black command surface
  codeFg: "E2E8F0",         // Crisp monospace text on dark code box
  codeLightBg: "F1F5F9",    // Light command surface (Word/Excel)
  // Semantic badge pairs (fg, bg, border)
  critical: { fg: "991B1B", bg: "FEF2F2", border: "FCA5A5" },
  important: { fg: "92400E", bg: "FFFBEB", border: "FCD34D" },
  moderate: { fg: "854D0E", bg: "FEFCE8", border: "FDE047" },
  low: { fg: "075985", bg: "F0F9FF", border: "7DD3FC" },
  unknown: { fg: "334155", bg: "F1F5F9", border: "CBD5E1" },
  kev: { fg: "991B1B", bg: "FEE2E2", border: "F87171" },
  patched: { fg: "065F46", bg: "ECFDF5", border: "6EE7B7" },
} as const;

export function getSeverityColors(severity: Severity | string) {
  switch (severity) {
    case "Critical":
      return REPORT_PALETTE.critical;
    case "Important":
      return REPORT_PALETTE.important;
    case "Moderate":
      return REPORT_PALETTE.moderate;
    case "Low":
      return REPORT_PALETTE.low;
    default:
      return REPORT_PALETTE.unknown;
  }
}

export function sanitizeFilenameSegment(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 80) || "advisory";
}

function getUniquePatchRefs(advisory: AdvisoryDTO): string[] {
  const fromRem = advisory.remediations
    .map((r) => r.kbOrAdvisory?.trim())
    .filter((v): v is string => Boolean(v));
  if (fromRem.length > 0) {
    return Array.from(new Set(fromRem));
  }
  const kbPkg = advisory.affectedPackages
    .map((p) => p.trim())
    .filter((p) => /^(KB\d+|RHSA-|RHBA-|RHEA-|ELSA-|DSA-)/i.test(p));
  if (kbPkg.length > 0) {
    return Array.from(new Set(kbPkg));
  }
  const single = advisory.kbId || advisory.patchVersion;
  return single ? [single.trim()] : [];
}

function buildPatchSummary(advisory: AdvisoryDTO, uniqueRefs: string[]) {
  const isMultiPatch = uniqueRefs.length > 1;
  const allKb = uniqueRefs.length > 0 && uniqueRefs.every((r) => /^KB\d+/i.test(r));
  const unit = allKb ? "KBs" : "advisories";
  const patchScopeLabel = isMultiPatch ? "Applicable Patches" : "Primary KB / Patch";
  const patchRefSummary = isMultiPatch
    ? `Multiple (${uniqueRefs.length} ${unit} — see matrix)`
    : uniqueRefs[0] || advisory.patchVersion || "Pending vendor patch";
  return {
    isMultiPatch,
    patchRefCount: uniqueRefs.length,
    patchScopeLabel,
    patchRefSummary,
  };
}

function buildRecommendation(
  advisory: AdvisoryDTO,
  uniqueRefs: string[],
  selectedRef: string | null
): string {
  const isMultiPatch = uniqueRefs.length > 1;
  const singleTarget = !isMultiPatch
    ? uniqueRefs[0] || selectedRef || advisory.kbId || advisory.patchVersion
    : null;
  const hasPatch =
    uniqueRefs.length > 0 ||
    Boolean(advisory.kbId || advisory.patchVersion) ||
    advisory.affectedPackages.length > 0;
  const targetPhrase = isMultiPatch
    ? "the applicable KB / update matching each affected OS or product version in the Per-Product Patch / KB Matrix below"
    : singleTarget
    ? singleTarget
    : "the applicable vendor patch from the matrix below";
  const rebootClause = advisory.rebootRequired
    ? " Plan a controlled reboot/failover window after installation."
    : " Validate whether dependent services require a restart after installation.";

  if (advisory.triageStatus === "Patched") {
    return `Remediation is marked Patched. Retain post-patch verification evidence and confirm closure on the next authenticated vulnerability scan.`;
  }
  if (!hasPatch) {
    return `No official vendor patch is published in this feed yet. Monitor the vendor advisory closely, restrict external exposure/apply compensating WAF or network controls, and re-check on the next sync.`;
  }
  if (advisory.isKev) {
    return `PRIORITY ESCALATION (CISA KEV${
      advisory.kevRansomware === "Known" ? " — Known Ransomware Use" : ""
    }): Immediately validate exposure of internet-facing and critical systems, deploy ${targetPhrase}, and capture pre/post-patch verification evidence.${rebootClause}`;
  }
  if (advisory.severity === "Critical") {
    return `Prioritize emergency change approval and deploy ${targetPhrase} within your Critical SLA window (validate in UAT/pilot first when feasible).${rebootClause}`;
  }
  if (advisory.severity === "Important") {
    return `Schedule deployment of ${targetPhrase} during the next approved maintenance cycle within your Important SLA window.${rebootClause}`;
  }
  return `Include ${
    isMultiPatch ? "the applicable updates per affected product/version" : singleTarget || "this update"
  } in routine monthly maintenance patching and track completion against SLA.${rebootClause}`;
}

export function buildAssessmentBundle(params: {
  advisory: AdvisoryDTO;
  notes: AssessmentNote[];
  linkedAssets: AssessmentAsset[];
  selectedRef?: string | null;
}): AssessmentBundle {
  const { advisory, notes, linkedAssets } = params;
  const selectedRef = params.selectedRef?.trim() || null;
  const ps = extractProductSummary(advisory);
  const primaryId = advisory.cves[0] || advisory.externalId;

  const guidance = generatePatchGuidance({
    vendor: advisory.vendor,
    externalId:
      selectedRef && !selectedRef.toUpperCase().startsWith("KB")
        ? selectedRef
        : advisory.externalId,
    kbId:
      selectedRef && selectedRef.toUpperCase().startsWith("KB")
        ? selectedRef.toUpperCase()
        : advisory.kbId,
    patchVersion: advisory.patchVersion,
    affectedPackages: advisory.affectedPackages,
    rebootRequired: advisory.rebootRequired,
    customVendorName: advisory.customVendorName,
  });

  const referenceLinks: Array<{ label: string; url: string }> = [];
  if (advisory.sourceUrl) {
    referenceLinks.push({ label: "Official Vendor Advisory", url: advisory.sourceUrl });
  }
  if (advisory.tenableUrl) {
    referenceLinks.push({
      label: advisory.tenablePluginId
        ? `Tenable Plugin #${advisory.tenablePluginId}`
        : "Tenable CVE Research",
      url: advisory.tenableUrl,
    });
  }
  for (const cve of advisory.cves.slice(0, 8)) {
    referenceLinks.push({
      label: `NVD — ${cve}`,
      url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`,
    });
    if (!advisory.tenableUrl) {
      referenceLinks.push({
        label: `Tenable — ${cve}`,
        url: buildTenableLookupUrl(cve),
      });
    }
  }

  const slaDays = daysUntil(advisory.slaDueDate);
  const slaSummary =
    advisory.triageStatus === "Patched" || advisory.triageStatus === "Risk Accepted"
      ? "Closed"
      : slaDays === null
      ? "Not set"
      : slaDays < 0
      ? `${Math.abs(slaDays)} days overdue (Due ${formatDate(advisory.slaDueDate)})`
      : `${slaDays} days remaining (Due ${formatDate(advisory.slaDueDate)})`;

  const riskTierLabel = advisory.isKev
    ? `${advisory.severity} · CISA KEV`
    : advisory.severity;

  const uniquePatchRefs = getUniquePatchRefs(advisory);
  const patchMeta = buildPatchSummary(advisory, uniquePatchRefs);
  const cvssBreakdown = parseCvssV3Vector(advisory.enrichment?.cvssVector, {
    baseScore: advisory.cvssScore,
    temporalScore: advisory.enrichment?.cvssTemporalScore ?? null,
    environmentalScore: advisory.enrichment?.cvssEnvironmentalScore ?? null,
  });
  const cweList = formatCweList(advisory.enrichment?.cwes);
  const nowIso = new Date().toISOString();

  return {
    generatedAt: nowIso,
    generatedLabel: formatDateTime(nowIso),
    primaryId,
    advisory,
    productLabel: ps.product,
    versionChips: ps.versions,
    selectedRef,
    guidance,
    notes,
    linkedAssets,
    referenceLinks,
    riskTierLabel,
    slaSummary,
    ...patchMeta,
    cvssBreakdown,
    cweList,
    executiveRecommendation: buildRecommendation(advisory, uniquePatchRefs, selectedRef),
    fileStem: `CVEPatchRadar-Assessment-${sanitizeFilenameSegment(primaryId)}`,
  };
}
