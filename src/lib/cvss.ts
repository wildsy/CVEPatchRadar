export interface CvssBreakdownRow {
  metric: string;
  base: string;
  temporal: string;
  environmental: string;
}

export interface CvssV3Breakdown {
  version: "3.0" | "3.1";
  vectorString: string;
  baseScore: number | null;
  temporalScore: number | null;
  environmentalScore: number | null;
  rows: CvssBreakdownRow[];
  temporalDetails: Array<{ metric: string; value: string }>;
}

const AV_MAP: Record<string, string> = {
  N: "Network",
  A: "Adjacent Network",
  L: "Local",
  P: "Physical",
};
const AC_MAP: Record<string, string> = { L: "Low", H: "High" };
const PR_MAP: Record<string, string> = { N: "None", L: "Low", H: "High" };
const UI_MAP: Record<string, string> = { N: "None", R: "Required" };
const S_MAP: Record<string, string> = { U: "Unchanged", C: "Changed" };
const CIA_MAP: Record<string, string> = { N: "None", L: "Low", H: "High" };
const E_MAP: Record<string, string> = {
  X: "Not Defined",
  U: "Unproven",
  P: "Proof-of-Concept",
  F: "Functional",
  H: "High",
};
const RL_MAP: Record<string, string> = {
  X: "Not Defined",
  O: "Official Fix",
  T: "Temporary Fix",
  W: "Workaround",
  U: "Unavailable",
};
const RC_MAP: Record<string, string> = {
  X: "Not Defined",
  U: "Unknown",
  R: "Reasonable",
  C: "Confirmed",
};

const ENV_MOD = (raw: string | undefined, map: Record<string, string>) => {
  if (!raw || raw === "X") return "N/A";
  return map[raw] ?? raw;
};

/**
 * Parses an official CVSS v3.0 / v3.1 vector string into the 4-column
 * Base / Temporal / Environmental breakdown table. Never invents values.
 */
export function parseCvssV3Vector(
  vectorString: string | null | undefined,
  scores?: {
    baseScore?: number | null;
    temporalScore?: number | null;
    environmentalScore?: number | null;
  }
): CvssV3Breakdown | null {
  if (!vectorString) return null;
  const trimmed = vectorString.trim();
  const verMatch = trimmed.match(/^CVSS:(3\.[01])\//i);
  if (!verMatch) return null;

  const version = verMatch[1] as "3.0" | "3.1";
  const parts: Record<string, string> = {};
  for (const seg of trimmed.slice(verMatch[0].length).split("/")) {
    const [k, v] = seg.split(":");
    if (k && v) parts[k.toUpperCase()] = v.toUpperCase();
  }

  if (!parts.AV || !parts.AC || !parts.PR || !parts.UI || !parts.S) {
    return null;
  }

  const baseScore =
    typeof scores?.baseScore === "number" && Number.isFinite(scores.baseScore)
      ? scores.baseScore
      : null;
  const temporalScore =
    typeof scores?.temporalScore === "number" &&
    Number.isFinite(scores.temporalScore) &&
    scores.temporalScore > 0
      ? scores.temporalScore
      : null;
  const environmentalScore =
    typeof scores?.environmentalScore === "number" &&
    Number.isFinite(scores.environmentalScore) &&
    scores.environmentalScore > 0
      ? scores.environmentalScore
      : null;

  const rows: CvssBreakdownRow[] = [
    {
      metric: "Base Score",
      base: baseScore !== null ? baseScore.toFixed(1) : "N/A",
      temporal: temporalScore !== null ? temporalScore.toFixed(1) : "N/A",
      environmental:
        environmentalScore !== null ? environmentalScore.toFixed(1) : "N/A",
    },
    {
      metric: "Attack Vector",
      base: AV_MAP[parts.AV] ?? parts.AV,
      temporal: "N/A",
      environmental: ENV_MOD(parts.MAV, AV_MAP),
    },
    {
      metric: "Attack Complexity",
      base: AC_MAP[parts.AC] ?? parts.AC,
      temporal: "N/A",
      environmental: ENV_MOD(parts.MAC, AC_MAP),
    },
    {
      metric: "Privileges Required",
      base: PR_MAP[parts.PR] ?? parts.PR,
      temporal: "N/A",
      environmental: ENV_MOD(parts.MPR, PR_MAP),
    },
    {
      metric: "User Interaction",
      base: UI_MAP[parts.UI] ?? parts.UI,
      temporal: "N/A",
      environmental: ENV_MOD(parts.MUI, UI_MAP),
    },
    {
      metric: "Scope",
      base: S_MAP[parts.S] ?? parts.S,
      temporal: "N/A",
      environmental: ENV_MOD(parts.MS, S_MAP),
    },
    {
      metric: "Confidentiality",
      base: CIA_MAP[parts.C] ?? parts.C ?? "N/A",
      temporal: "N/A",
      environmental: ENV_MOD(parts.MC, CIA_MAP),
    },
    {
      metric: "Integrity Impact",
      base: CIA_MAP[parts.I] ?? parts.I ?? "N/A",
      temporal: "N/A",
      environmental: ENV_MOD(parts.MI, CIA_MAP),
    },
    {
      metric: "Availability Impact",
      base: CIA_MAP[parts.A] ?? parts.A ?? "N/A",
      temporal: "N/A",
      environmental: ENV_MOD(parts.MA, CIA_MAP),
    },
  ];

  const temporalDetails: Array<{ metric: string; value: string }> = [];
  if (parts.E && parts.E !== "X") {
    temporalDetails.push({
      metric: "Exploit Code Maturity",
      value: E_MAP[parts.E] ?? parts.E,
    });
  }
  if (parts.RL && parts.RL !== "X") {
    temporalDetails.push({
      metric: "Remediation Level",
      value: RL_MAP[parts.RL] ?? parts.RL,
    });
  }
  if (parts.RC && parts.RC !== "X") {
    temporalDetails.push({
      metric: "Report Confidence",
      value: RC_MAP[parts.RC] ?? parts.RC,
    });
  }

  return {
    version,
    vectorString: trimmed,
    baseScore,
    temporalScore,
    environmentalScore,
    rows,
    temporalDetails,
  };
}

const CWE_NAMES: Record<string, string> = {
  "CWE-20": "Improper Input Validation",
  "CWE-22": "Path Traversal",
  "CWE-59": "Improper Link Resolution (Symlink Following)",
  "CWE-78": "OS Command Injection",
  "CWE-79": "Cross-site Scripting (XSS)",
  "CWE-89": "SQL Injection",
  "CWE-94": "Code Injection",
  "CWE-119": "Improper Restriction of Operations within Memory Buffer",
  "CWE-120": "Classic Buffer Overflow",
  "CWE-122": "Heap-based Buffer Overflow",
  "CWE-125": "Out-of-bounds Read",
  "CWE-190": "Integer Overflow or Wraparound",
  "CWE-200": "Exposure of Sensitive Information",
  "CWE-269": "Improper Privilege Management",
  "CWE-284": "Improper Access Control",
  "CWE-287": "Improper Authentication",
  "CWE-306": "Missing Authentication for Critical Function",
  "CWE-352": "Cross-Site Request Forgery (CSRF)",
  "CWE-362": "Race Condition",
  "CWE-400": "Uncontrolled Resource Consumption",
  "CWE-415": "Double Free",
  "CWE-416": "Use After Free",
  "CWE-434": "Unrestricted Upload of File with Dangerous Type",
  "CWE-476": "NULL Pointer Dereference",
  "CWE-502": "Deserialization of Untrusted Data",
  "CWE-611": "Improper Restriction of XML External Entity Reference",
  "CWE-787": "Out-of-bounds Write",
  "CWE-798": "Use of Hard-coded Credentials",
  "CWE-843": "Type Confusion",
  "CWE-862": "Missing Authorization",
  "CWE-863": "Incorrect Authorization",
  "CWE-918": "Server-Side Request Forgery (SSRF)",
};

export interface CweEntry {
  id: string;
  name: string | null;
  label: string;
  url: string;
}

export function formatCweList(cwes: string[] | undefined | null): CweEntry[] {
  if (!cwes || cwes.length === 0) return [];
  const seen = new Set<string>();
  const out: CweEntry[] = [];
  for (const raw of cwes) {
    const id = raw.trim().toUpperCase();
    const numMatch = id.match(/^CWE-(\d+)$/);
    if (!numMatch || seen.has(id)) continue;
    seen.add(id);
    const name = CWE_NAMES[id] ?? null;
    out.push({
      id,
      name,
      label: name ? `${id} — ${name}` : id,
      url: `https://cwe.mitre.org/data/definitions/${numMatch[1]}.html`,
    });
  }
  return out;
}
