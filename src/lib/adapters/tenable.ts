import { buildTenableLookupUrl } from "@/lib/utils";

export interface TenableMeta {
  pluginId?: string | null;
  pluginName?: string | null;
  family?: string | null;
  severity?: string | null;
  url: string;
}

/**
 * Lightweight Tenable integration without requiring paid API keys:
 * - Builds direct CVE -> Tenable research lookup links
 * - Builds direct Plugin ID -> Tenable plugin reference links when available
 * - Parses Nessus/Tenable CSV export rows during manual import
 */
export function getTenableRef(cve?: string | null, pluginId?: string | null): TenableMeta {
  if (pluginId && /^\d+$/.test(pluginId.trim())) {
    return {
      pluginId: pluginId.trim(),
      url: `https://www.tenable.com/plugins/nessus/${pluginId.trim()}`,
    };
  }
  if (cve && cve.trim()) {
    return {
      url: buildTenableLookupUrl(cve),
    };
  }
  return {
    url: "https://www.tenable.com/plugins",
  };
}

export function inferVendorFromTenable(
  pluginFamily: string,
  pluginName: string,
  osHint = ""
): "msrc" | "redhat" | "oracle_elsa" | "oracle_solaris" | "edb" | "custom" {
  const hay = `${pluginFamily} ${pluginName} ${osHint}`.toLowerCase();
  if (hay.includes("microsoft") || hay.includes("windows") || /\bkb\d{6,8}\b/.test(hay)) {
    return "msrc";
  }
  if (hay.includes("solaris") || hay.includes("sru")) {
    return "oracle_solaris";
  }
  if (hay.includes("oracle linux") || hay.includes("elsa-")) {
    return "oracle_elsa";
  }
  if (hay.includes("red hat") || hay.includes("rhel") || hay.includes("rhsa-")) {
    return "redhat";
  }
  if (hay.includes("enterprisedb") || hay.includes("edb") || hay.includes("epas")) {
    return "edb";
  }
  return "custom";
}

export function extractCvesFromText(text: string): string[] {
  const matches = text.match(/CVE-\d{4}-\d{4,7}/gi) ?? [];
  return Array.from(new Set(matches.map((m) => m.toUpperCase())));
}

export function extractKbFromText(text: string): string | null {
  const match = text.match(/\bKB\d{6,8}\b/i);
  return match ? match[0].toUpperCase() : null;
}
