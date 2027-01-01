import { normalizeSeverity, buildTenableLookupUrl } from "@/lib/utils";
import type { ProductRemediation } from "@/lib/types";
import type { RawFetchedAdvisory } from "./msrc";

const REDHAT_API_BASE = "https://access.redhat.com/hydra/rest/securitydata/cve.json";
const REDHAT_CVE_DETAIL = "https://access.redhat.com/hydra/rest/securitydata/cve";

interface RedHatCveItem {
  CVE: string;
  severity?: string;
  public_date?: string;
  advisories?: string[];
  bugzilla_description?: string;
  cvss3_score?: string;
  cvss3_scoring_vector?: string;
  cvss_score?: string;
  CWE?: string;
  affected_packages?: string[];
}

interface RedHatCveDetail {
  name: string;
  threat_severity?: string;
  public_date?: string;
  cwe?: string;
  bugzilla?: { description?: string };
  cvss3?: { cvss3_base_score?: string; cvss3_scoring_vector?: string };
  affected_release?: Array<{
    product_name?: string;
    advisory?: string;
    package?: string;
    release_date?: string;
  }>;
}

async function fetchJsonSafe<T>(url: string, timeoutMs = 15000): Promise<T | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: {
        Accept: "application/json",
        "User-Agent": "CVEPatchRadar/1.0",
      },
      cache: "no-store",
    });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchRedHatAdvisories(
  windowDays: number,
  options?: { priorityCves?: string[] }
): Promise<RawFetchedAdvisory[]> {
  const afterDate = new Date(Date.now() - windowDays * 86400000)
    .toISOString()
    .slice(0, 10);

  // Pull newest + Critical + Important in parallel so kernel/OpenSSL/OpenSSH CVEs
  // (like CVE-2026-98432) are NEVER truncated by a small per_page limit.
  // Red Hat's bulk cve.json includes upstream draft/"Not affected" CVEs with zero
  // advisories and zero affected_packages; we filter those out strictly below.
  const [recentList, criticalList, importantList] = await Promise.all([
    fetchJsonSafe<RedHatCveItem[]>(`${REDHAT_API_BASE}?after=${afterDate}&per_page=200`),
    fetchJsonSafe<RedHatCveItem[]>(
      `${REDHAT_API_BASE}?after=${afterDate}&severity=critical&per_page=150`
    ),
    fetchJsonSafe<RedHatCveItem[]>(
      `${REDHAT_API_BASE}?after=${afterDate}&severity=important&per_page=200`
    ),
  ]);

  const combined = [
    ...(criticalList ?? []),
    ...(importantList ?? []),
    ...(recentList ?? []),
  ];

  const byId = new Map<string, RawFetchedAdvisory>();
  const seenCves = new Set<string>();

  for (const item of combined) {
    const cve = item.CVE?.trim().toUpperCase();
    if (!cve) continue;
    const advisoriesList = (item.advisories ?? []).filter(Boolean);
    const allPkgs = (item.affected_packages ?? []).filter(Boolean);
    // Skip upstream/draft/Not-affected CVEs with NO Red Hat errata and NO affected packages.
    // Priority CVEs (CISA KEV + ELSA kernel) are still checked via the detail endpoint below.
    if (advisoriesList.length === 0 && allPkgs.length === 0) continue;

    seenCves.add(cve);
    const primaryAdvisory =
      advisoriesList.find((a) => a.startsWith("RHSA")) ??
      advisoriesList[0] ??
      null;
    const externalId = primaryAdvisory || `RH-${cve}`;
    const cvssRaw = item.cvss3_score ?? item.cvss_score;
    const cvss = cvssRaw ? Number.parseFloat(cvssRaw) : null;
    const severity = normalizeSeverity(
      item.severity,
      Number.isNaN(cvss ?? NaN) ? null : cvss
    );
    const desc = (item.bugzilla_description ?? cve).trim();
    const pkgs = allPkgs.slice(0, 12);
    const pkgText = allPkgs.join(" ").toLowerCase();
    const isKernel = `${desc} ${pkgText}`.toLowerCase().includes("kernel");
    const inferredProducts = new Set<string>();
    if (/\.el10\b|rhel10/.test(pkgText)) inferredProducts.add("Red Hat Enterprise Linux 10");
    if (/\.el9\b|rhel9/.test(pkgText)) inferredProducts.add("Red Hat Enterprise Linux 9");
    if (/\.el8\b|rhel8/.test(pkgText)) inferredProducts.add("Red Hat Enterprise Linux 8");
    if (/\.el7\b|rhel7/.test(pkgText)) inferredProducts.add("Red Hat Enterprise Linux 7");
    if (inferredProducts.size === 0) {
      inferredProducts.add(primaryAdvisory ? "Red Hat Product / Errata" : "Red Hat (see advisory)");
    }

    const existing = byId.get(externalId);
    if (!existing) {
      byId.set(externalId, {
        externalId,
        vendor: "redhat",
        title: primaryAdvisory
          ? `${severity}: ${desc.slice(0, 120)} (${primaryAdvisory})`
          : `${severity}: ${desc.slice(0, 130)}`,
        summary: desc,
        severity,
        cvssScore: cvss !== null && !Number.isNaN(cvss) ? cvss : null,
        cves: [cve],
        affectedProducts: Array.from(inferredProducts),
        affectedPackages: pkgs,
        remediations: [],
        kbId: primaryAdvisory,
        patchVersion: pkgs[0] ?? null,
        rebootRequired: isKernel,
        publishedAt: item.public_date ?? new Date().toISOString(),
        cvePublishedAt: item.public_date ?? null,
        patchPublishedAt: primaryAdvisory ? (item.public_date ?? null) : null,
        sourceUrl: primaryAdvisory
          ? `https://access.redhat.com/errata/${primaryAdvisory}`
          : `https://access.redhat.com/security/cve/${cve}`,
        sourceType: "live",
        tenableUrl: buildTenableLookupUrl(cve),
        enrichment:
          item.cvss3_scoring_vector || item.CWE
            ? {
                cvssVector: item.cvss3_scoring_vector ?? null,
                cwes: item.CWE
                  ? (item.CWE.match(/CWE-\d+/gi) ?? []).map((c) => c.toUpperCase())
                  : undefined,
              }
            : undefined,
      });
    } else {
      existing.cves = Array.from(new Set([...existing.cves, cve]));
      if ((cvss ?? 0) > (existing.cvssScore ?? 0)) {
        existing.cvssScore = cvss;
        existing.severity = severity;
      }
    }
  }

  // Direct lookup for priority CVEs (CISA KEV + recent Oracle ELSA kernel CVEs such as CVE-2026-98432)
  // Always enrich even if seen in the bulk list so we get the full per-RHEL-version RHSA matrix!
  const priorityQueue = Array.from(
    new Set(
      (options?.priorityCves ?? [])
        .map((c) => c.trim().toUpperCase())
        .filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c))
    )
  ).slice(0, 20);

  const detailResults = await Promise.all(
    priorityQueue.map((cve) =>
      fetchJsonSafe<RedHatCveDetail>(`${REDHAT_CVE_DETAIL}/${cve}.json`, 10000)
    )
  );

  for (const det of detailResults) {
    if (!det?.name) continue;
    const cve = det.name.toUpperCase();
    const releases = det.affected_release ?? [];
    if (releases.length === 0) continue;

    // Group RHEL affected releases into clean per-product RHSA remediations
    const remMap = new Map<string, ProductRemediation>();
    const products = new Set<string>();
    const allReleaseProducts = new Set<string>();
    const packages = new Set<string>();
    for (const rel of releases) {
      const prod = rel.product_name ?? "Red Hat Enterprise Linux";
      const adv = rel.advisory ?? "";
      const pkg = rel.package ?? "";
      allReleaseProducts.add(prod);
      if (prod.toLowerCase().includes("red hat enterprise linux") || prod.toLowerCase().includes("rhel")) {
        products.add(prod);
      }
      if (pkg) packages.add(pkg);
      if (adv) {
        const key = `${prod}|${adv}`;
        if (!remMap.has(key)) {
          remMap.set(key, {
            product: prod,
            kbOrAdvisory: adv,
            fixedBuild: pkg || null,
            restartRequired: prod.toLowerCase().includes("kernel") || pkg.toLowerCase().includes("kernel") ? "Yes" : null,
            publishedDate: rel.release_date ?? null,
            url: `https://access.redhat.com/errata/${adv}`,
          });
        }
      }
    }

    const rhelRems = Array.from(remMap.values()).slice(0, 20);
    const primaryAdv = rhelRems[0]?.kbOrAdvisory ?? releases[0]?.advisory ?? null;
    const cvssRaw = det.cvss3?.cvss3_base_score;
    const cvss = cvssRaw ? Number.parseFloat(cvssRaw) : null;
    const severity = normalizeSeverity(
      det.threat_severity,
      cvss !== null && !Number.isNaN(cvss) ? cvss : null
    );
    const desc = (det.bugzilla?.description ?? cve).trim();
    const isKernel = `${desc} ${Array.from(packages).join(" ")}`
      .toLowerCase()
      .includes("kernel");

    const externalId = `RH-${cve}`;
    byId.set(externalId, {
      externalId,
      vendor: "redhat",
      customVendorName: isKernel ? "RHEL Kernel" : null,
      title: `${severity}: ${desc.slice(0, 120)}${primaryAdv ? ` (${primaryAdv})` : ""}`,
      summary: desc,
      severity,
      cvssScore: cvss !== null && !Number.isNaN(cvss) ? cvss : null,
      cves: [cve],
      affectedProducts:
        products.size > 0
          ? Array.from(products).slice(0, 10)
          : Array.from(allReleaseProducts).slice(0, 10),
      affectedPackages: Array.from(packages).slice(0, 12),
      remediations: rhelRems,
      kbId: primaryAdv,
      patchVersion: Array.from(packages)[0] ?? null,
      rebootRequired: isKernel,
      publishedAt: det.public_date ?? new Date().toISOString(),
      cvePublishedAt: det.public_date ?? null,
      patchPublishedAt:
        rhelRems
          .map((r) => r.publishedDate)
          .filter((d): d is string => Boolean(d))
          .sort()[0] ?? null,
      sourceUrl: primaryAdv
        ? `https://access.redhat.com/errata/${primaryAdv}`
        : `https://access.redhat.com/security/cve/${cve}`,
      sourceType: "live",
      tenableUrl: buildTenableLookupUrl(cve),
      enrichment:
        det.cvss3?.cvss3_scoring_vector || det.cwe
          ? {
              cvssVector: det.cvss3?.cvss3_scoring_vector ?? null,
              cwes: det.cwe
                ? (det.cwe.match(/CWE-\d+/gi) ?? []).map((c) => c.toUpperCase())
                : undefined,
            }
          : undefined,
    });
  }

  return Array.from(byId.values());
}
