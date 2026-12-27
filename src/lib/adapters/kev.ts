export interface KevEntry {
  cveID: string;
  vendorProject?: string;
  product?: string;
  vulnerabilityName?: string;
  dateAdded: string;
  dueDate: string;
  knownRansomwareCampaignUse?: string;
  shortDescription?: string;
}

const GITHUB_KEV_URL =
  "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json";
const CISA_OFFICIAL_KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

async function fetchJsonWithTimeout(url: string, timeoutMs = 12000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: {
        "User-Agent": "CVEPatchRadar/1.0",
        Accept: "application/json",
      },
      cache: "no-store",
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} from ${url}`);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchKevCatalog(
  primary: "github" | "cisa" = "github"
): Promise<{ map: Map<string, KevEntry>; sourceUrl: string }> {
  const urls =
    primary === "github"
      ? [GITHUB_KEV_URL, CISA_OFFICIAL_KEV_URL]
      : [CISA_OFFICIAL_KEV_URL, GITHUB_KEV_URL];

  let lastErr: unknown = null;
  for (const url of urls) {
    try {
      const data = (await fetchJsonWithTimeout(url)) as {
        vulnerabilities?: KevEntry[];
      };
      const map = new Map<string, KevEntry>();
      for (const item of data.vulnerabilities ?? []) {
        if (item.cveID) {
          map.set(item.cveID.toUpperCase(), item);
        }
      }
      return { map, sourceUrl: url };
    } catch (err) {
      lastErr = err;
    }
  }
  throw new Error(
    `Failed to fetch CISA KEV catalog from both cisagov/kev-data and cisa.gov: ${
      lastErr instanceof Error ? lastErr.message : String(lastErr)
    }`
  );
}
