export type VendorKey =
  | "msrc"
  | "redhat"
  | "oracle_elsa"
  | "oracle_solaris"
  | "edb"
  | "custom";

export type Severity = "Critical" | "Important" | "Moderate" | "Low" | "Unknown";

export type TriageStatus =
  | "New"
  | "Reviewing"
  | "Approved"
  | "Scheduled"
  | "Patched"
  | "Deferred"
  | "Risk Accepted";

export type SourceType = "live" | "imported" | "sample";

export type EnvironmentTier = "Prod" | "UAT" | "DR" | "Dev" | "Lab";

export const CORE_VENDORS: Array<{
  key: VendorKey;
  label: string;
  shortLabel: string;
  platform: string;
  feedMode: "live" | "hybrid" | "manual";
  feedDescription: string;
  color: string;
}> = [
  {
    key: "msrc",
    label: "Windows MSRC",
    shortLabel: "MSRC",
    platform: "Windows Server / Desktop",
    feedMode: "live",
    feedDescription: "Microsoft Security Response Center CVRF API v3.0",
    color: "#38bdf8",
  },
  {
    key: "redhat",
    label: "Red Hat Errata",
    shortLabel: "RHEL",
    platform: "Red Hat Enterprise Linux",
    feedMode: "live",
    feedDescription: "Red Hat Security Data API (RHSA/RHBA/RHEA)",
    color: "#f43f5e",
  },
  {
    key: "oracle_elsa",
    label: "Oracle Linux ELSA",
    shortLabel: "ELSA",
    platform: "Oracle Linux (UEK / RHCK)",
    feedMode: "live",
    feedDescription: "Oracle Linux Errata RSS Feed (ELSA)",
    color: "#fb923c",
  },
  {
    key: "oracle_solaris",
    label: "Oracle Solaris SRU",
    shortLabel: "Solaris",
    platform: "Oracle Solaris 11.4",
    feedMode: "manual",
    feedDescription: "My Oracle Support (MOS) — Seed + CSV/JSON Import",
    color: "#a78bfa",
  },
  {
    key: "edb",
    label: "EDB Postgres",
    shortLabel: "EDB",
    platform: "EDB Postgres Advanced Server & Tools",
    feedMode: "manual",
    feedDescription: "EnterpriseDB Portal — Seed + CSV/JSON Import",
    color: "#34d399",
  },
  {
    key: "custom",
    label: "Custom Corporate",
    shortLabel: "Custom",
    platform: "VMware / Cisco / Fortinet / Middleware",
    feedMode: "hybrid",
    feedDescription: "Custom Corporate Vendor Manager & Importer",
    color: "#94a3b8",
  },
];

export const SEVERITY_ORDER: Record<Severity, number> = {
  Critical: 4,
  Important: 3,
  Moderate: 2,
  Low: 1,
  Unknown: 0,
};

export const TRIAGE_STATUSES: TriageStatus[] = [
  "New",
  "Reviewing",
  "Approved",
  "Scheduled",
  "Patched",
  "Deferred",
  "Risk Accepted",
];

export const ENVIRONMENT_TIERS: EnvironmentTier[] = [
  "Prod",
  "UAT",
  "DR",
  "Dev",
  "Lab",
];

export function getVendorMeta(vendor: string, customLabel?: string | null) {
  const found = CORE_VENDORS.find((v) => v.key === vendor);
  if (found) {
    if (vendor === "custom" && customLabel) {
      const short =
        customLabel.length > 12 ? customLabel.split(" ")[0] : customLabel;
      return { ...found, label: customLabel, shortLabel: short };
    }
    return found;
  }
  return {
    key: "custom" as VendorKey,
    label: customLabel || vendor,
    shortLabel: (customLabel || vendor).slice(0, 10),
    platform: "Corporate Environment",
    feedMode: "manual" as const,
    feedDescription: "Custom source",
    color: "#94a3b8",
  };
}

export interface ProductRemediation {
  product: string;
  kbOrAdvisory: string;
  fixedBuild?: string | null;
  restartRequired?: string | null;
  publishedDate?: string | null;
  releaseType?: string | null;
  url?: string | null;
}

export interface AdvisoryDTO {
  id: string;
  externalId: string;
  vendor: VendorKey;
  customVendorName: string | null;
  title: string;
  summary: string;
  severity: Severity;
  cvssScore: number | null;
  epssScore: number | null;
  epssPercentile: number | null;
  cves: string[];
  affectedProducts: string[];
  affectedPackages: string[];
  remediations: ProductRemediation[];
  kbId: string | null;
  patchVersion: string | null;
  rebootRequired: boolean;
  publishedAt: string;
  cvePublishedAt: string | null;
  patchPublishedAt: string | null;
  updatedAt: string;
  sourceUrl: string | null;
  sourceType: SourceType;
  isKev: boolean;
  kevDateAdded: string | null;
  kevDueDate: string | null;
  kevRansomware: string | null;
  tenablePluginId: string | null;
  tenablePluginName: string | null;
  tenableFamily: string | null;
  tenableSeverity: string | null;
  tenableUrl: string | null;
  triageStatus: TriageStatus;
  assignee: string | null;
  slaDueDate: string | null;
  plannedDate: string | null;
  patchedAt: string | null;
  environmentTags: string[];
  enrichment?: AdvisoryEnrichment;
  createdAt: string;
}

export interface AdvisoryEnrichment {
  nvdStatus?: string | null;
  nvdPublished?: string | null;
  cwes?: string[];
  cpeCount?: number;
  cvssVector?: string | null;
  cvssTemporalScore?: number | null;
  cvssEnvironmentalScore?: number | null;
  cveOrgState?: string | null;
  cveOrgPublished?: string | null;
  cveOrgAffected?: string[];
  vuldbId?: string | null;
  vuldbRisk?: string | null;
}

export interface PatchCommandBlock {
  label: string;
  command: string;
  description?: string;
}

export interface PatchGuidanceMethod {
  id: string;
  name: string;
  badge: string;
  summary: string;
  bestFor: string;
  requiresDownload?: boolean;
  commands: PatchCommandBlock[];
}

export interface PatchGuidance {
  platform: string;
  advisoryRef: string;
  rebootRequired: boolean;
  estimatedDowntime: string;
  preChecks: PatchCommandBlock[];
  methods: PatchGuidanceMethod[];
  verification: PatchCommandBlock[];
  rollback: PatchCommandBlock[];
  notes: string[];
}

export interface AppSettingsDTO {
  defaultTheme: "dark" | "light";
  syncWindowDays: 30 | 90 | 180 | 365;
  autoSyncIntervalHours: 0 | 6 | 12 | 24;
  slaCriticalDays: number;
  slaImportantDays: number;
  slaModerateDays: number;
  slaLowDays: number;
  analystName: string;
  authEnabled: boolean;
  kevSourcePrimary: "github" | "cisa";
  alertEvents?: string[];
  aiProvider?: string;
}
