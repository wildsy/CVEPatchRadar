import type { AdvisoryDTO } from "./types";

export interface ProductSummary {
  product: string;
  versions: string[];
  dotColor: string;
}

/**
 * Extracts a clean, scannable product label and deduplicated version chips
 * (e.g., "SQL Server" -> ["2017", "2019", "2022", "2025"],
 *  "Oracle Linux" -> ["OL 8", "OL 9", "UEK 7"])
 * for table display.
 */
export function extractProductSummary(a: AdvisoryDTO): ProductSummary {
  const prods = a.affectedProducts ?? [];
  const pkgs = a.affectedPackages ?? [];
  const remProds = (a.remediations ?? []).map((r) => r.product);
  const text = [a.title, a.customVendorName ?? "", ...prods, ...remProds].join(" ");
  const lower = text.toLowerCase();
  const versions = new Set<string>();

  const addMatches = (re: RegExp, fmt?: (m: string) => string) => {
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      versions.add(fmt ? fmt(m[1]) : m[1]);
    }
  };

  // --- Microsoft SQL Server ---
  if (lower.includes("sql server")) {
    addMatches(/sql\s+server\s+(2016|2017|2019|2022|2025)\b/gi);
    return {
      product: "SQL Server",
      versions: Array.from(versions).sort(),
      dotColor: "#38bdf8",
    };
  }

  // --- .NET / .NET Framework ---
  if (lower.includes(".net framework") || (a.vendor === "msrc" && lower.includes(".net "))) {
    addMatches(/(?:framework\s+|and\s+|\/)(3\.5|4\.6\.2|4\.7\.2|4\.7\.1|4\.7|4\.8\.1|4\.8)\b/gi);
    // Also surface Windows Server versions affected
    addMatches(/windows\s+server\s+(2016|2019|2022|2025)\b/gi, (y) => `WS ${y}`);
    return {
      product: lower.includes(".net framework") ? ".NET Framework" : ".NET Runtime",
      versions: Array.from(versions).slice(0, 6),
      dotColor: "#818cf8",
    };
  }

  // --- Windows IIS / HTTP.sys ---
  if (
    a.vendor === "msrc" &&
    (lower.includes("internet information services") ||
      /\biis\b/i.test(text) ||
      lower.includes("http.sys"))
  ) {
    addMatches(/windows\s+server\s+(2016|2019|2022|2025)\b/gi);
    addMatches(/windows\s+(?:10|11)\s+version\s+(21H2|22H2|23H2|24H2|25H2|26H1|26H2)\b/gi);
    if (versions.size === 0 && lower.includes("windows 11")) versions.add("Win 11");
    if (versions.size === 0 && lower.includes("windows 10")) versions.add("Win 10");
    return {
      product: "Windows IIS / Server",
      versions: Array.from(versions).sort().slice(0, 8),
      dotColor: "#38bdf8",
    };
  }

  // --- Azure Linux (Mariner / azl) ---
  if (a.vendor === "msrc" && (lower.includes("azure linux") || lower.includes("mariner"))) {
    addMatches(/azure\s+linux\s+(\d+\.\d+)\b/gi, (v) => `AZL ${v}`);
    return {
      product: "Azure Linux",
      versions: Array.from(versions).slice(0, 4),
      dotColor: "#0ea5e9",
    };
  }

  // --- Windows Server / Client ---
  if (a.vendor === "msrc") {
    addMatches(/windows\s+server\s+(2016|2019|2022|2025)\b/gi);
    addMatches(/windows\s+(?:10|11)\s+version\s+(21H2|22H2|23H2|24H2|25H2|26H1|26H2)\b/gi);
    if (lower.includes("windows 11") && !Array.from(versions).some((v) => v.includes("H"))) versions.add("Win 11");
    if (lower.includes("windows 10") && !Array.from(versions).some((v) => v.includes("H"))) versions.add("Win 10");
    if (versions.size === 0 && lower.includes("exchange server")) {
      return { product: "Exchange Server", versions: [], dotColor: "#38bdf8" };
    }
    if (versions.size === 0 && lower.includes("azure")) {
      return { product: "Microsoft Azure", versions: [], dotColor: "#38bdf8" };
    }
    return {
      product: "Windows Server",
      versions: Array.from(versions).sort().slice(0, 8),
      dotColor: "#38bdf8",
    };
  }

  // --- Red Hat Enterprise Linux ---
  if (a.vendor === "redhat") {
    const pkgText = [...pkgs, ...prods, a.title].join(" ");
    const elMatches = pkgText.match(/\.el(7|8|9|10)\b/gi) ?? [];
    for (const em of elMatches) {
      versions.add(`RHEL ${em.replace(/\.el/i, "")}`);
    }
    addMatches(/(?:rhel|enterprise linux)\s*(7|8|9|10)\b/gi, (v) => `RHEL ${v}`);
    return {
      product: "Red Hat Linux",
      versions: Array.from(versions).sort().slice(0, 4),
      dotColor: "#f43f5e",
    };
  }

  // --- Oracle Linux / UEK ---
  if (a.vendor === "oracle_elsa") {
    addMatches(/oracle\s+linux\s+(7|8|9|10)\b/gi, (v) => `OL ${v}`);
    if (lower.includes("uek")) {
      if (lower.includes("6.12") || lower.includes("uek8") || lower.includes("uekr8")) {
        versions.add("UEK 8");
      } else if (lower.includes("5.15") || lower.includes("uek7") || lower.includes("uekr7")) {
        versions.add("UEK 7");
      } else if (lower.includes("5.4") || lower.includes("uek6") || lower.includes("uekr6")) {
        versions.add("UEK 6");
      } else {
        versions.add("UEK");
      }
    }
    return {
      product: lower.includes("unbreakable enterprise kernel")
        ? "Oracle Linux (UEK)"
        : "Oracle Linux",
      versions: Array.from(versions).slice(0, 5),
      dotColor: "#fb923c",
    };
  }

  // --- Oracle Solaris ---
  if (a.vendor === "oracle_solaris") {
    versions.add("11.4");
    const sru = a.externalId.match(/11\.4\.(\d+)/)?.[1];
    if (sru) versions.add(`SRU ${sru}`);
    if (lower.includes("sparc")) versions.add("SPARC");
    if (lower.includes("x86")) versions.add("x86_64");
    return {
      product: "Oracle Solaris",
      versions: Array.from(versions),
      dotColor: "#a78bfa",
    };
  }

  // --- PostgreSQL / EDB ---
  if (a.vendor === "edb") {
    addMatches(/postgresql\s+(\d{2})\b/gi, (v) => `PG ${v}`);
    return {
      product: lower.includes("epas") ? "EDB EPAS" : "PostgreSQL",
      versions: Array.from(versions).sort().slice(0, 5),
      dotColor: "#34d399",
    };
  }

  // --- Custom / Oracle Security Alerts / AS400 / Tandem ---
  const label = a.customVendorName || "Corporate";
  if (lower.includes("weblogic")) versions.add("WebLogic");
  if (lower.includes("oracle database") || lower.includes("cspu")) versions.add("DB");
  if (lower.includes("java")) versions.add("Java");
  if (lower.includes("mysql")) versions.add("MySQL");
  if (lower.includes("l24.08")) versions.add("L24.08");
  return {
    product: label.length > 22 ? label.split(" ").slice(0, 2).join(" ") : label,
    versions: Array.from(versions).slice(0, 4),
    dotColor: "#94a3b8",
  };
}
