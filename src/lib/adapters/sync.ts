import { and, eq, inArray, isNull, like } from "drizzle-orm";
import { getDb, getAppSettings } from "@/db";
import { advisories, advisoryAssets, advisoryNotes, syncLogs } from "@/db/schema";
import {
  computeSlaDueDate,
  safeJsonParse,
  slugId,
  buildTenableLookupUrl,
} from "@/lib/utils";
import { sanitizeUrl } from "@/lib/security";
import { fetchKevCatalog, type KevEntry } from "./kev";
import { fetchEpssScores } from "./epss";
import { fetchMsrcAdvisories, type RawFetchedAdvisory } from "./msrc";
import { fetchRedHatAdvisories } from "./redhat";
import { fetchOracleElsaAdvisories } from "./oracle-elsa";
import { fetchOracleCsafAdvisories } from "./oracle-csaf";
import { fetchPostgreSqlAdvisories } from "./postgresql";
import { fetchDebianAdvisories } from "./debian";
import { fetchNvdEnrichment } from "./nvd";
import { fetchCveOrgRecords } from "./cveorg";
import { fetchVulDbEnrichment } from "./vuldb";
import {
  DEFAULT_ALERT_EVENTS,
  resolveAllWebhooks,
  matchAlertLines,
  sendAlertWebhooks,
  type AlertCandidate,
  type AlertEventKey,
} from "@/lib/alerts";
import { generatePatchTuesdayReport } from "@/lib/patch-tuesday";
import type { AdvisoryEnrichment, Severity } from "@/lib/types";

export interface SyncResultSummary {
  source: string;
  status: "success" | "partial" | "error" | "skipped";
  itemsFetched: number;
  itemsUpserted: number;
  durationMs: number;
  message: string;
}

async function runWithConcurrency<T>(
  items: T[],
  limit: number,
  worker: (item: T) => Promise<void>
): Promise<void> {
  if (items.length === 0) return;
  let nextIdx = 0;
  const count = Math.min(limit, items.length);
  await Promise.all(
    Array.from({ length: count }, async () => {
      while (nextIdx < items.length) {
        const i = nextIdx++;
        await worker(items[i]);
      }
    })
  );
}

async function upsertAdvisories(
  rawList: RawFetchedAdvisory[],
  kevMap: Map<string, KevEntry>
): Promise<{ upserted: number; newlyAdded: AlertCandidate[] }> {
  if (rawList.length === 0) return { upserted: 0, newlyAdded: [] };
  const db = await getDb();
  const cfg = await getAppSettings();
  const now = new Date().toISOString();

  // Preload all existing rows ONCE (eliminates ~1,100 sequential WAN SELECTs per sync)
  const existingAll = await db.select().from(advisories);
  const existingByExtId = new Map(existingAll.map((row) => [row.externalId, row]));

  let upserted = 0;
  const newlyAdded: AlertCandidate[] = [];

  await runWithConcurrency(rawList, 5, async (r) => {
    const existing = existingByExtId.get(r.externalId);

    const matchedKev =
      r.cves.map((c) => kevMap.get(c.toUpperCase())).find(Boolean) ?? null;

    const cleanSourceUrl = sanitizeUrl(r.sourceUrl);
    const cleanTenableUrl = sanitizeUrl(r.tenableUrl);
    const cleanRemediations = (r.remediations ?? []).map((rem) => ({
      ...rem,
      url: sanitizeUrl(rem.url),
    }));

    if (existing) {
      const mergedCves = Array.from(
        new Set([...safeJsonParse<string[]>(existing.cvesJson, []), ...r.cves])
      );
      const mergedKev =
        matchedKev ||
        r.cves.map((c) => kevMap.get(c.toUpperCase())).find(Boolean);
      const nextSeverity = (
        r.severity !== "Unknown" ? r.severity : existing.severity
      ) as Severity;
      const existingEnr = safeJsonParse<AdvisoryEnrichment>(existing.enrichmentJson, {});
      const mergedCwes = Array.from(
        new Set([...(existingEnr.cwes ?? []), ...(r.enrichment?.cwes ?? [])])
      );
      const mergedEnr: AdvisoryEnrichment = {
        ...existingEnr,
        ...(r.enrichment?.cveOrgPublished
          ? { cveOrgPublished: r.enrichment.cveOrgPublished }
          : {}),
        ...(r.enrichment?.nvdPublished
          ? { nvdPublished: r.enrichment.nvdPublished }
          : {}),
        ...(r.enrichment?.cvssVector ? { cvssVector: r.enrichment.cvssVector } : {}),
        ...(r.enrichment?.cvssTemporalScore != null
          ? { cvssTemporalScore: r.enrichment.cvssTemporalScore }
          : {}),
        ...(r.enrichment?.cvssEnvironmentalScore != null
          ? { cvssEnvironmentalScore: r.enrichment.cvssEnvironmentalScore }
          : {}),
        ...(mergedCwes.length > 0 ? { cwes: mergedCwes } : {}),
      };

      // Authoritative single-CVE date precedence: CVE.org (CNA) -> NVD -> explicit vendor CVE date.
      // When a patch-only feed explicitly passes cvePublishedAt: null (ELSA/SRU/DSA/PG/CPU),
      // clear any stale previously copied patch/sync date unless authoritative CNA/NVD exists.
      const authoritativeCveDate =
        mergedCves.length === 1
          ? mergedEnr.cveOrgPublished ?? mergedEnr.nvdPublished ?? r.cvePublishedAt ?? null
          : r.cvePublishedAt ?? null;
      const nextCvePublishedAt =
        authoritativeCveDate !== null
          ? authoritativeCveDate
          : r.cvePublishedAt === null
          ? null
          : existing.cvePublishedAt;
      const nextPublishedAt =
        mergedCves.length === 1 && authoritativeCveDate
          ? authoritativeCveDate
          : r.publishedAt ?? existing.publishedAt;
      const publishedChanged =
        Boolean(nextPublishedAt) && nextPublishedAt !== existing.publishedAt;

      await db
        .update(advisories)
        .set({
          title: r.title,
          summary: r.summary || existing.summary,
          customVendorName: r.customVendorName ?? existing.customVendorName,
          severity: nextSeverity,
          cvssScore:
            existingEnr.nvdStatus && existing.cvssScore !== null
              ? existing.cvssScore
              : r.cvssScore ?? existing.cvssScore,
          enrichmentJson: JSON.stringify(mergedEnr),
          cvesJson: JSON.stringify(mergedCves),
          affectedProductsJson:
            r.affectedProducts.length > 0
              ? JSON.stringify(r.affectedProducts)
              : existing.affectedProductsJson,
          affectedPackagesJson:
            r.affectedPackages.length > 0
              ? JSON.stringify(r.affectedPackages)
              : existing.affectedPackagesJson,
          remediationsJson:
            cleanRemediations.length > 0
              ? JSON.stringify(cleanRemediations)
              : existing.remediationsJson,
          kbId: r.kbId ?? existing.kbId,
          patchVersion: r.patchVersion ?? existing.patchVersion,
          rebootRequired: r.rebootRequired || existing.rebootRequired,
          publishedAt: nextPublishedAt,
          cvePublishedAt: nextCvePublishedAt,
          patchPublishedAt: r.patchPublishedAt ?? existing.patchPublishedAt,
          slaDueDate:
            publishedChanged && existing.triageStatus === "New"
              ? computeSlaDueDate(nextPublishedAt, nextSeverity, cfg)
              : existing.slaDueDate,
          sourceUrl: cleanSourceUrl ?? existing.sourceUrl,
          sourceType: "live",
          isKev: mergedKev ? true : existing.isKev,
          kevDateAdded: mergedKev?.dateAdded ?? existing.kevDateAdded,
          kevDueDate: mergedKev?.dueDate ?? existing.kevDueDate,
          kevRansomware:
            mergedKev?.knownRansomwareCampaignUse ?? existing.kevRansomware,
          tenableUrl:
            existing.tenableUrl ??
            cleanTenableUrl ??
            (mergedCves[0] ? buildTenableLookupUrl(mergedCves[0]) : null),
          updatedAt: now,
        })
        .where(eq(advisories.id, existing.id));
      if (mergedKev && !existing.isKev) {
        newlyAdded.push({
          externalId: r.externalId,
          vendor: r.vendor,
          customVendorName: r.customVendorName ?? existing.customVendorName,
          title: r.title,
          severity: nextSeverity,
          cvssScore:
            existingEnr.nvdStatus && existing.cvssScore !== null
              ? existing.cvssScore
              : r.cvssScore ?? existing.cvssScore,
          epssScore: existing.epssScore,
          isKev: true,
          isNew: true,
        });
      }
      upserted++;
    } else {
      await db.insert(advisories).values({
        id: slugId("adv"),
        externalId: r.externalId,
        vendor: r.vendor,
        customVendorName: r.customVendorName ?? null,
        title: r.title,
        summary: r.summary,
        severity: r.severity,
        cvssScore: r.cvssScore,
        epssScore: null,
        epssPercentile: null,
        cvesJson: JSON.stringify(r.cves),
        affectedProductsJson: JSON.stringify(r.affectedProducts),
        affectedPackagesJson: JSON.stringify(r.affectedPackages),
        remediationsJson: JSON.stringify(cleanRemediations),
        kbId: r.kbId,
        patchVersion: r.patchVersion,
        rebootRequired: r.rebootRequired,
        publishedAt: r.cvePublishedAt ?? r.publishedAt,
        // Keep null when vendor only provided a patch/advisory date (wait for authoritative CNA/NVD)
        cvePublishedAt: r.cvePublishedAt === undefined ? null : r.cvePublishedAt,
        patchPublishedAt: r.patchPublishedAt ?? null,
        updatedAt: now,
        sourceUrl: cleanSourceUrl,
        sourceType: "live",
        isKev: Boolean(matchedKev),
        kevDateAdded: matchedKev?.dateAdded ?? null,
        kevDueDate: matchedKev?.dueDate ?? null,
        kevRansomware: matchedKev?.knownRansomwareCampaignUse ?? null,
        tenablePluginId: null,
        tenablePluginName: null,
        tenableFamily: null,
        tenableSeverity: null,
        tenableUrl:
          cleanTenableUrl ??
          (r.cves[0] ? buildTenableLookupUrl(r.cves[0]) : null),
        triageStatus: "New",
        assignee: null,
        slaDueDate: computeSlaDueDate(
          r.cvePublishedAt ?? r.publishedAt,
          r.severity,
          cfg
        ),
        plannedDate: null,
        patchedAt: null,
        environmentTagsJson: "[]",
        enrichmentJson: JSON.stringify(r.enrichment ?? {}),
        createdAt: now,
      });
      newlyAdded.push({
        externalId: r.externalId,
        vendor: r.vendor,
        customVendorName: r.customVendorName ?? null,
        title: r.title,
        severity: r.severity,
        cvssScore: r.cvssScore,
        epssScore: null,
        isKev: Boolean(matchedKev),
        isNew: true,
      });
      upserted++;
    }
  });
  return { upserted, newlyAdded };
}

async function logSync(result: SyncResultSummary, startedAt: string) {
  const db = await getDb();
  await db.insert(syncLogs).values({
    id: slugId("sync"),
    source: result.source,
    status: result.status,
    itemsFetched: result.itemsFetched,
    itemsUpserted: result.itemsUpserted,
    message: `${result.message} (${result.durationMs} ms)`,
    startedAt,
    finishedAt: new Date().toISOString(),
  });
}

export async function runHybridSync(options?: {
  sources?: string[];
  windowDays?: number;
  onProgress?: (result: SyncResultSummary) => void;
}): Promise<SyncResultSummary[]> {
  const emit = (res: SyncResultSummary) => {
    results.push(res);
    options?.onProgress?.(res);
  };
  const cfg = await getAppSettings();
  const windowDays = options?.windowDays ?? cfg.syncWindowDays;
  const targets = new Set(
    options?.sources && options.sources.length > 0
      ? options.sources
      : [
          "kev",
          "msrc",
          "redhat",
          "oracle_elsa",
          "oracle_csaf",
          "postgresql",
          "debian",
          "epss",
          "nvd",
          "cveorg",
          "vuldb",
          "patch_tuesday",
        ]
  );

  const results: SyncResultSummary[] = [];
  const alertCandidates: AlertCandidate[] = [];
  let kevMap = new Map<string, KevEntry>();

  // 1. CISA KEV (cisagov/kev-data GitHub primary, CISA official fallback)
  if (targets.has("kev") || targets.has("cisa_kev")) {
    const started = new Date().toISOString();
    const t0 = Date.now();
    try {
      const { map, sourceUrl } = await fetchKevCatalog(cfg.kevSourcePrimary);
      kevMap = map;
      const db = await getDb();
      const allRows = await db.select().from(advisories);
      let enriched = 0;
      const now = new Date().toISOString();
      const kevUpdates: Array<{
        id: string;
        dateAdded: string;
        dueDate: string | null;
        ransomware: string | null;
      }> = [];
      for (const row of allRows) {
        const cves = safeJsonParse<string[]>(row.cvesJson, []);
        const hit = cves.map((c) => kevMap.get(c.toUpperCase())).find(Boolean);
        if (hit && !row.isKev) {
          kevUpdates.push({
            id: row.id,
            dateAdded: hit.dateAdded,
            dueDate: hit.dueDate,
            ransomware: hit.knownRansomwareCampaignUse ?? null,
          });
          alertCandidates.push({
            externalId: row.externalId,
            vendor: row.vendor,
            customVendorName: row.customVendorName,
            title: row.title,
            severity: row.severity,
            cvssScore: row.cvssScore,
            epssScore: row.epssScore,
            isKev: true,
            isNew: true,
          });
        }
      }
      await runWithConcurrency(kevUpdates, 5, async (u) => {
        await db
          .update(advisories)
          .set({
            isKev: true,
            kevDateAdded: u.dateAdded,
            kevDueDate: u.dueDate,
            kevRansomware: u.ransomware,
            updatedAt: now,
          })
          .where(eq(advisories.id, u.id));
        enriched++;
      });
      const res: SyncResultSummary = {
        source: "cisa_kev",
        status: "success",
        itemsFetched: map.size,
        itemsUpserted: enriched,
        durationMs: Date.now() - t0,
        message: `Loaded ${map.size} KEV entries from ${
          sourceUrl.includes("github") ? "cisagov/kev-data" : "cisa.gov"
        }; flagged ${enriched} advisories.`,
      };
      emit(res);
      await logSync(res, started);
    } catch (err) {
      const res: SyncResultSummary = {
        source: "cisa_kev",
        status: "error",
        itemsFetched: 0,
        itemsUpserted: 0,
        durationMs: Date.now() - t0,
        message: err instanceof Error ? err.message : "KEV sync failed",
      };
      emit(res);
      await logSync(res, started);
    }
  }

  // 2. Windows MSRC CVRF (includes Microsoft SQL Server & OOB KEV-priority)
  if (targets.has("msrc") || targets.has("mssql")) {
    const started = new Date().toISOString();
    const t0 = Date.now();
    try {
      const kevSet = new Set<string>(kevMap.keys());
      if (kevSet.size === 0) {
        try {
          const { map } = await fetchKevCatalog(cfg.kevSourcePrimary);
          kevMap = map;
          for (const k of map.keys()) kevSet.add(k);
        } catch {
          // Proceed even if KEV fetch fails transiently
        }
      }
      const isSqlOnly = targets.has("mssql") && !targets.has("msrc");
      const items = await fetchMsrcAdvisories(windowDays, {
        kevSet,
        sqlOnly: isSqlOnly,
      });
      const { upserted: count, newlyAdded } = await upsertAdvisories(items, kevMap);
      alertCandidates.push(...newlyAdded);
      const res: SyncResultSummary = {
        source: isSqlOnly ? "mssql" : "msrc",
        status: "success",
        itemsFetched: items.length,
        itemsUpserted: count,
        durationMs: Date.now() - t0,
        message: `Synced ${count} ${isSqlOnly ? "SQL Server" : "MSRC / OOB / SQL Server"} advisories (${windowDays}d window).`,
      };
      emit(res);
      await logSync(res, started);
    } catch (err) {
      const isSqlOnly = targets.has("mssql") && !targets.has("msrc");
      const res: SyncResultSummary = {
        source: isSqlOnly ? "mssql" : "msrc",
        status: "error",
        itemsFetched: 0,
        itemsUpserted: 0,
        durationMs: Date.now() - t0,
        message: err instanceof Error ? err.message : "MSRC sync failed",
      };
      emit(res);
      await logSync(res, started);
    }
  }

  // 3. Red Hat Security Data API (with direct KEV & ELSA kernel CVE cross-enrichment)
  if (targets.has("redhat")) {
    const started = new Date().toISOString();
    const t0 = Date.now();
    try {
      const db = await getDb();
      const existingRows = await db.select().from(advisories);
      const priorityCves: string[] = [];
      for (const row of existingRows) {
        if (
          row.isKev ||
          (row.vendor === "oracle_elsa" &&
            row.title.toLowerCase().includes("kernel"))
        ) {
          priorityCves.push(...safeJsonParse<string[]>(row.cvesJson, []));
        }
      }
      const items = await fetchRedHatAdvisories(windowDays, { priorityCves });
      const { upserted: count, newlyAdded } = await upsertAdvisories(items, kevMap);
      alertCandidates.push(...newlyAdded);

      // Prune stale synthetic RH-CVE-* rows that came from Red Hat's bulk draft/"Not affected"
      // feed (no RHSA/advisory, no affected packages, no remediations, untouched New status,
      // and no notes/linked assets). Real RHEL advisories and cross-enriched KEV/kernel CVEs
      // (with affected_release/remediations) are preserved.
      let pruned = 0;
      const candidateEmpty = await db
        .select({ id: advisories.id })
        .from(advisories)
        .where(
          and(
            eq(advisories.vendor, "redhat"),
            like(advisories.externalId, "RH-CVE-%"),
            isNull(advisories.kbId),
            eq(advisories.affectedPackagesJson, "[]"),
            eq(advisories.remediationsJson, "[]"),
            eq(advisories.triageStatus, "New")
          )
        );
      if (candidateEmpty.length > 0) {
        const candIds = candidateEmpty.map((r) => r.id);
        const [noted, linked] = await Promise.all([
          db
            .select({ id: advisoryNotes.advisoryId })
            .from(advisoryNotes)
            .where(inArray(advisoryNotes.advisoryId, candIds)),
          db
            .select({ id: advisoryAssets.advisoryId })
            .from(advisoryAssets)
            .where(inArray(advisoryAssets.advisoryId, candIds)),
        ]);
        const protectedIds = new Set([...noted.map((n) => n.id), ...linked.map((l) => l.id)]);
        const toDelete = candIds.filter((id) => !protectedIds.has(id));
        if (toDelete.length > 0) {
          await db.delete(advisories).where(inArray(advisories.id, toDelete));
          pruned = toDelete.length;
        }
      }

      const res: SyncResultSummary = {
        source: "redhat",
        status: "success",
        itemsFetched: items.length,
        itemsUpserted: count,
        durationMs: Date.now() - t0,
        message: `Synced ${count} verified Red Hat errata & affected CVEs (${windowDays}d window${
          pruned > 0 ? `; pruned ${pruned} un-affected/draft RH-CVE entries` : ""
        }).`,
      };
      emit(res);
      await logSync(res, started);
    } catch (err) {
      const res: SyncResultSummary = {
        source: "redhat",
        status: "error",
        itemsFetched: 0,
        itemsUpserted: 0,
        durationMs: Date.now() - t0,
        message: err instanceof Error ? err.message : "Red Hat sync failed",
      };
      emit(res);
      await logSync(res, started);
    }
  }

  // 4. Oracle Linux ELSA / OVAL (native bzip2 CLI when available, pure-JS seek-bzip fallback on serverless)
  if (targets.has("oracle_elsa")) {
    const started = new Date().toISOString();
    const t0 = Date.now();
    try {
      const items = await fetchOracleElsaAdvisories(windowDays);
      const { upserted: count, newlyAdded } = await upsertAdvisories(items, kevMap);
      alertCandidates.push(...newlyAdded);
      const res: SyncResultSummary = {
        source: "oracle_elsa",
        status: "success",
        itemsFetched: items.length,
        itemsUpserted: count,
        durationMs: Date.now() - t0,
        message: `Synced ${count} ELSA advisories from Oracle Linux OVAL (${windowDays}d window).`,
      };
      emit(res);
      await logSync(res, started);
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : String(err);
      const res: SyncResultSummary = {
        source: "oracle_elsa",
        status: "error",
        itemsFetched: 0,
        itemsUpserted: 0,
        durationMs: Date.now() - t0,
        message: rawMsg,
      };
      emit(res);
      await logSync(res, started);
    }
  }

  // 5. Oracle Security Alerts & Solaris 11.4 Bulletins (Database, WebLogic, Java SE, Solaris SRU)
  if (targets.has("oracle_csaf")) {
    const started = new Date().toISOString();
    const t0 = Date.now();
    try {
      const items = await fetchOracleCsafAdvisories(windowDays);
      const solarisCount = items.filter((i) => i.vendor === "oracle_solaris").length;
      const { upserted: count, newlyAdded } = await upsertAdvisories(items, kevMap);
      alertCandidates.push(...newlyAdded);
      const res: SyncResultSummary = {
        source: "oracle_csaf",
        status: "success",
        itemsFetched: items.length,
        itemsUpserted: count,
        durationMs: Date.now() - t0,
        message: `Synced ${count} Oracle Security Alerts & Solaris SRU records (${solarisCount} Solaris).`,
      };
      emit(res);
      await logSync(res, started);
    } catch (err) {
      const res: SyncResultSummary = {
        source: "oracle_csaf",
        status: "error",
        itemsFetched: 0,
        itemsUpserted: 0,
        durationMs: Date.now() - t0,
        message: err instanceof Error ? err.message : "Oracle CSAF sync failed",
      };
      emit(res);
      await logSync(res, started);
    }
  }

  // 6. PostgreSQL Security (PG 15/16/17/18 -> feeds EDB Postgres awareness)
  if (targets.has("postgresql")) {
    const started = new Date().toISOString();
    const t0 = Date.now();
    try {
      const items = await fetchPostgreSqlAdvisories(windowDays);
      const { upserted: count, newlyAdded } = await upsertAdvisories(items, kevMap);
      alertCandidates.push(...newlyAdded);
      const res: SyncResultSummary = {
        source: "postgresql",
        status: "success",
        itemsFetched: items.length,
        itemsUpserted: count,
        durationMs: Date.now() - t0,
        message: `Synced ${count} PostgreSQL upstream security advisories (PG 15–18 / EDB).`,
      };
      emit(res);
      await logSync(res, started);
    } catch (err) {
      const res: SyncResultSummary = {
        source: "postgresql",
        status: "error",
        itemsFetched: 0,
        itemsUpserted: 0,
        durationMs: Date.now() - t0,
        message: err instanceof Error ? err.message : "PostgreSQL sync failed",
      };
      emit(res);
      await logSync(res, started);
    }
  }

  // 7. Debian Security Advisories (official DSA RDF/RSS feed)
  if (targets.has("debian")) {
    const started = new Date().toISOString();
    const t0 = Date.now();
    try {
      const items = await fetchDebianAdvisories(windowDays);
      const { upserted: count, newlyAdded } = await upsertAdvisories(items, kevMap);
      alertCandidates.push(...newlyAdded);
      const res: SyncResultSummary = {
        source: "debian",
        status: "success",
        itemsFetched: items.length,
        itemsUpserted: count,
        durationMs: Date.now() - t0,
        message: `Synced ${count} Debian Security Advisories (DSA) (${windowDays}d window).`,
      };
      emit(res);
      await logSync(res, started);
    } catch (err) {
      const res: SyncResultSummary = {
        source: "debian",
        status: "error",
        itemsFetched: 0,
        itemsUpserted: 0,
        durationMs: Date.now() - t0,
        message: err instanceof Error ? err.message : "Debian sync failed",
      };
      emit(res);
      await logSync(res, started);
    }
  }

  // 8. FIRST EPSS Enrichment
  if (targets.has("epss")) {
    const started = new Date().toISOString();
    const t0 = Date.now();
    try {
      const db = await getDb();
      const allRows = await db.select().from(advisories);
      const allCves = allRows.flatMap((r) =>
        safeJsonParse<string[]>(r.cvesJson, [])
      );
      const scoreMap = await fetchEpssScores(allCves);
      let updated = 0;
      const now = new Date().toISOString();
      const epssUpdates: Array<{ id: string; epss: number; pct: number | null }> = [];
      for (const row of allRows) {
        const cves = safeJsonParse<string[]>(row.cvesJson, []);
        let bestEpss: number | null = null;
        let bestPct: number | null = null;
        for (const c of cves) {
          const hit = scoreMap.get(c.toUpperCase());
          if (hit && (bestEpss === null || hit.epss > bestEpss)) {
            bestEpss = hit.epss;
            bestPct = hit.percentile;
          }
        }
        if (bestEpss !== null) {
          const changed =
            row.epssScore === null ||
            Math.abs(row.epssScore - bestEpss) > 0.0001 ||
            row.epssPercentile === null ||
            Math.abs(row.epssPercentile - (bestPct ?? 0)) > 0.0001;
          if (changed) {
            epssUpdates.push({ id: row.id, epss: bestEpss, pct: bestPct });
          }
        }
      }
      await runWithConcurrency(epssUpdates, 5, async (u) => {
        await db
          .update(advisories)
          .set({
            epssScore: u.epss,
            epssPercentile: u.pct,
            updatedAt: now,
          })
          .where(eq(advisories.id, u.id));
        updated++;
      });
      const res: SyncResultSummary = {
        source: "epss",
        status: "success",
        itemsFetched: scoreMap.size,
        itemsUpserted: updated,
        durationMs: Date.now() - t0,
        message: `Fetched FIRST EPSS scores for ${scoreMap.size} CVEs and updated ${updated} advisories.`,
      };
      emit(res);
      await logSync(res, started);
    } catch (err) {
      const res: SyncResultSummary = {
        source: "epss",
        status: "error",
        itemsFetched: 0,
        itemsUpserted: 0,
        durationMs: Date.now() - t0,
        message: err instanceof Error ? err.message : "EPSS sync failed",
      };
      emit(res);
      await logSync(res, started);
    }
  }

  // 9. NVD CVE 2.0 Enrichment (uses NVD_API_KEY when set; throttles safely otherwise)
  const nvdUnanalyzed: string[] = [];
  if (targets.has("nvd")) {
    const started = new Date().toISOString();
    const t0 = Date.now();
    try {
      const db = await getDb();
      const allRows = await db.select().from(advisories);
      // Prioritize KEV, then Critical/Important newest CVEs not yet NVD-analyzed
      const priorityRows = [...allRows].sort((a, b) => {
        if (a.isKev !== b.isKev) return a.isKev ? -1 : 1;
        const aEnr = safeJsonParse<AdvisoryEnrichment>(a.enrichmentJson, {});
        const bEnr = safeJsonParse<AdvisoryEnrichment>(b.enrichmentJson, {});
        const aHas = Boolean(aEnr.nvdStatus) ? 1 : 0;
        const bHas = Boolean(bEnr.nvdStatus) ? 1 : 0;
        if (aHas !== bHas) return aHas - bHas;
        return (b.cvssScore ?? 0) - (a.cvssScore ?? 0);
      });
      const candidateCves = priorityRows.flatMap((r) =>
        safeJsonParse<string[]>(r.cvesJson, [])
      );
      const { map, hasApiKey, unanalyzed, fetchedCount } =
        await fetchNvdEnrichment(candidateCves);
      nvdUnanalyzed.push(...unanalyzed);

      let updated = 0;
      const now = new Date().toISOString();
      for (const row of priorityRows) {
        const cves = safeJsonParse<string[]>(row.cvesJson, []);
        const hit = cves.map((c) => map.get(c.toUpperCase())).find(Boolean);
        if (!hit) continue;
        const cur = safeJsonParse<AdvisoryEnrichment>(row.enrichmentJson, {});
        const nextEnr: AdvisoryEnrichment = {
          ...cur,
          nvdStatus: hit.vulnStatus ?? cur.nvdStatus,
          nvdPublished: hit.published ?? cur.nvdPublished,
          cvssVector: cur.cvssVector ?? hit.cvssVector,
          cwes: Array.from(new Set([...(cur.cwes ?? []), ...hit.cwes])),
          cpeCount: hit.cpeCount || cur.cpeCount,
        };
        const authoritative =
          cves.length === 1
            ? nextEnr.cveOrgPublished ?? nextEnr.nvdPublished ?? row.cvePublishedAt
            : row.cvePublishedAt;
        const nextPublishedAt =
          cves.length === 1 && authoritative ? authoritative : row.publishedAt;
        const dateFixed =
          Boolean(nextPublishedAt) &&
          nextPublishedAt.slice(0, 10) !== row.publishedAt.slice(0, 10);
        await db
          .update(advisories)
          .set({
            enrichmentJson: JSON.stringify(nextEnr),
            cvssScore: row.cvssScore ?? hit.cvssScore,
            severity:
              row.severity === "Unknown" && hit.severity
                ? hit.severity
                : row.severity,
            publishedAt: nextPublishedAt,
            cvePublishedAt: authoritative,
            slaDueDate:
              dateFixed && row.triageStatus === "New"
                ? computeSlaDueDate(nextPublishedAt, row.severity as Severity, cfg)
                : row.slaDueDate,
            updatedAt: now,
          })
          .where(eq(advisories.id, row.id));
        updated++;
      }

      // Self-heal any previously stored single-CVE advisories that already carry authoritative NVD/CNA dates
      for (const row of allRows) {
        const cves = safeJsonParse<string[]>(row.cvesJson, []);
        if (cves.length !== 1) continue;
        const cur = safeJsonParse<AdvisoryEnrichment>(row.enrichmentJson, {});
        const authDate = cur.cveOrgPublished ?? cur.nvdPublished ?? null;
        if (!authDate) continue;
        const needsFix =
          !row.cvePublishedAt ||
          row.cvePublishedAt.slice(0, 10) !== authDate.slice(0, 10) ||
          row.publishedAt.slice(0, 10) !== authDate.slice(0, 10);
        if (!needsFix) continue;
        await db
          .update(advisories)
          .set({
            publishedAt: authDate,
            cvePublishedAt: authDate,
            slaDueDate:
              row.triageStatus === "New"
                ? computeSlaDueDate(authDate, row.severity as Severity, cfg)
                : row.slaDueDate,
            updatedAt: now,
          })
          .where(eq(advisories.id, row.id));
      }

      const res: SyncResultSummary = {
        source: "nvd",
        status: "success",
        itemsFetched: fetchedCount,
        itemsUpserted: updated,
        durationMs: Date.now() - t0,
        message: `Enriched ${updated} advisories via NIST NVD (${
          hasApiKey ? "API key active" : "public rate limit — set NVD_API_KEY for faster batching"
        }; ${unanalyzed.length} pending analysis).`,
      };
      emit(res);
      await logSync(res, started);
    } catch (err) {
      const res: SyncResultSummary = {
        source: "nvd",
        status: "error",
        itemsFetched: 0,
        itemsUpserted: 0,
        durationMs: Date.now() - t0,
        message: err instanceof Error ? err.message : "NVD enrichment failed",
      };
      emit(res);
      await logSync(res, started);
    }
  }

  // 10. CVE.org CNA Record Fallback (for CVEs NVD hasn't analyzed yet or KEV records with versions/CPEs)
  if (targets.has("cveorg")) {
    const started = new Date().toISOString();
    const t0 = Date.now();
    try {
      const db = await getDb();
      const allRows = await db.select().from(advisories);
      // Prioritize single-CVE advisories missing authoritative CVE.org dates (PG, Debian, Oracle Alerts)
      // plus KEV/unanalyzed records.
      const fallbackCves = [
        ...nvdUnanalyzed,
        ...allRows
          .filter((r) => {
            const cves = safeJsonParse<string[]>(r.cvesJson, []);
            const enr = safeJsonParse<AdvisoryEnrichment>(r.enrichmentJson, {});
            return cves.length === 1 && !enr.cveOrgPublished && !r.cvePublishedAt;
          })
          .flatMap((r) => safeJsonParse<string[]>(r.cvesJson, [])),
        ...allRows
          .filter((r) => {
            const enr = safeJsonParse<AdvisoryEnrichment>(r.enrichmentJson, {});
            const unanalyzed =
              !enr.nvdStatus ||
              /awaiting analysis|received|reserved/i.test(enr.nvdStatus);
            return (r.isKev || unanalyzed) && !enr.cveOrgState;
          })
          .flatMap((r) => safeJsonParse<string[]>(r.cvesJson, [])),
      ];
      const map = await fetchCveOrgRecords(fallbackCves);
      let updated = 0;
      const now = new Date().toISOString();
      for (const row of allRows) {
        const cves = safeJsonParse<string[]>(row.cvesJson, []);
        const hit = cves.map((c) => map.get(c.toUpperCase())).find(Boolean);
        if (!hit) continue;
        const cur = safeJsonParse<AdvisoryEnrichment>(row.enrichmentJson, {});
        const nextEnr: AdvisoryEnrichment = {
          ...cur,
          cveOrgState: hit.state ?? cur.cveOrgState,
          cveOrgPublished: hit.datePublished ?? cur.cveOrgPublished,
          cvssVector: cur.cvssVector ?? hit.cvssVector,
          cveOrgAffected:
            hit.affectedSummary.length > 0
              ? hit.affectedSummary
              : cur.cveOrgAffected,
          cwes: Array.from(new Set([...(cur.cwes ?? []), ...hit.cwes])),
        };
        const authoritative =
          cves.length === 1
            ? nextEnr.cveOrgPublished ?? nextEnr.nvdPublished ?? row.cvePublishedAt
            : row.cvePublishedAt;
        const nextPublishedAt =
          cves.length === 1 && authoritative ? authoritative : row.publishedAt;
        const dateFixed =
          Boolean(nextPublishedAt) &&
          nextPublishedAt.slice(0, 10) !== row.publishedAt.slice(0, 10);
        await db
          .update(advisories)
          .set({
            enrichmentJson: JSON.stringify(nextEnr),
            cvssScore: row.cvssScore ?? hit.cvssScore,
            publishedAt: nextPublishedAt,
            cvePublishedAt: authoritative,
            slaDueDate:
              dateFixed && row.triageStatus === "New"
                ? computeSlaDueDate(nextPublishedAt, row.severity as Severity, cfg)
                : row.slaDueDate,
            updatedAt: now,
          })
          .where(eq(advisories.id, row.id));
        updated++;
      }

      // Self-heal any previously stored single-CVE advisories with authoritative CNA/NVD dates
      // (fixes e.g. DSA-6727-1 where cveOrgPublished=2026-12-10 vs stale patch date 2026-12-21)
      for (const row of allRows) {
        const cves = safeJsonParse<string[]>(row.cvesJson, []);
        if (cves.length !== 1) continue;
        const cur = safeJsonParse<AdvisoryEnrichment>(row.enrichmentJson, {});
        const authDate = cur.cveOrgPublished ?? cur.nvdPublished ?? null;
        if (!authDate) continue;
        const needsFix =
          !row.cvePublishedAt ||
          row.cvePublishedAt.slice(0, 10) !== authDate.slice(0, 10) ||
          row.publishedAt.slice(0, 10) !== authDate.slice(0, 10);
        if (!needsFix) continue;
        await db
          .update(advisories)
          .set({
            publishedAt: authDate,
            cvePublishedAt: authDate,
            slaDueDate:
              row.triageStatus === "New"
                ? computeSlaDueDate(authDate, row.severity as Severity, cfg)
                : row.slaDueDate,
            updatedAt: now,
          })
          .where(eq(advisories.id, row.id));
      }
      const res: SyncResultSummary = {
        source: "cveorg",
        status: "success",
        itemsFetched: map.size,
        itemsUpserted: updated,
        durationMs: Date.now() - t0,
        message: `Fetched ${map.size} CVE.org CNA records (enriched ${updated} advisories pending NVD analysis or with version/CPE data).`,
      };
      emit(res);
      await logSync(res, started);
    } catch (err) {
      const res: SyncResultSummary = {
        source: "cveorg",
        status: "error",
        itemsFetched: 0,
        itemsUpserted: 0,
        durationMs: Date.now() - t0,
        message: err instanceof Error ? err.message : "CVE.org lookup failed",
      };
      emit(res);
      await logSync(res, started);
    }
  }

  // 11. VulDB Optional Enrichment (skips cleanly with single notice when VULDB_API_KEY is unset)
  if (targets.has("vuldb")) {
    const started = new Date().toISOString();
    const t0 = Date.now();
    try {
      const db = await getDb();
      const allRows = await db.select().from(advisories);
      const priorityCves = allRows
        .filter((r) => r.isKev || r.severity === "Critical")
        .flatMap((r) => safeJsonParse<string[]>(r.cvesJson, []));
      const { skipped, message, map } = await fetchVulDbEnrichment(priorityCves);
      let updated = 0;
      if (!skipped) {
        const now = new Date().toISOString();
        for (const row of allRows) {
          const cves = safeJsonParse<string[]>(row.cvesJson, []);
          const hit = cves.map((c) => map.get(c.toUpperCase())).find(Boolean);
          if (!hit) continue;
          const cur = safeJsonParse<AdvisoryEnrichment>(row.enrichmentJson, {});
          const nextEnr: AdvisoryEnrichment = {
            ...cur,
            vuldbId: hit.vuldbId,
            vuldbRisk: hit.riskName ?? (hit.riskValue !== null ? String(hit.riskValue) : null),
          };
          await db
            .update(advisories)
            .set({ enrichmentJson: JSON.stringify(nextEnr), updatedAt: now })
            .where(eq(advisories.id, row.id));
          updated++;
        }
      }
      const res: SyncResultSummary = {
        source: "vuldb",
        status: skipped ? "skipped" : "success",
        itemsFetched: map.size,
        itemsUpserted: updated,
        durationMs: Date.now() - t0,
        message,
      };
      emit(res);
      await logSync(res, started);
    } catch (err) {
      const res: SyncResultSummary = {
        source: "vuldb",
        status: "error",
        itemsFetched: 0,
        itemsUpserted: 0,
        durationMs: Date.now() - t0,
        message: err instanceof Error ? err.message : "VulDB enrichment failed",
      };
      emit(res);
      await logSync(res, started);
    }
  }

  // 12. Automated Patch Tuesday Cycle Rollup (compact summary table)
  if (targets.has("patch_tuesday")) {
    const started = new Date().toISOString();
    const t0 = Date.now();
    try {
      const { report, isNewCycle } = await generatePatchTuesdayReport({
        kevPrimary: cfg.kevSourcePrimary,
      });
      if (isNewCycle) {
        alertCandidates.push({
          externalId: report.id,
          vendor: "msrc",
          title: `${report.cycleLabel}: ${report.summary.totalCves} CVEs (${report.summary.severityCounts.Critical} Critical, ${report.summary.kevCount} KEV, ${report.summary.oobCveCount} OOB)`,
          severity: "Critical",
          patchTuesdayCycle: report.id,
        });
      }
      const res: SyncResultSummary = {
        source: "patch_tuesday",
        status: "success",
        itemsFetched: report.summary.totalCves,
        itemsUpserted: report.kbs.length,
        durationMs: Date.now() - t0,
        message: `Generated ${report.cycleLabel} rollup (${report.summary.totalCves} CVEs, ${report.kbs.length} priority KBs).`,
      };
      emit(res);
      await logSync(res, started);
    } catch (err) {
      const res: SyncResultSummary = {
        source: "patch_tuesday",
        status: "error",
        itemsFetched: 0,
        itemsUpserted: 0,
        durationMs: Date.now() - t0,
        message: err instanceof Error ? err.message : "Patch Tuesday rollup failed",
      };
      emit(res);
      await logSync(res, started);
    }
  }

  // 13. Lightweight Bundled Webhook Digest (at most 1 POST per sync run; <1ms skip when unset)
  const enabledKeys = new Set<AlertEventKey>(
    ((cfg.alertEvents && cfg.alertEvents.length > 0)
      ? cfg.alertEvents
      : cfg.alertEvents === undefined
      ? DEFAULT_ALERT_EVENTS
      : []) as AlertEventKey[]
  );
  const enabledWebhooks = (await resolveAllWebhooks()).filter((w) => w.enabled);
  if (enabledWebhooks.length > 0 && enabledKeys.size > 0 && alertCandidates.length > 0) {
    const started = new Date().toISOString();
    const t0 = Date.now();
    const lines = matchAlertLines(alertCandidates, enabledKeys);
    if (lines.length > 0) {
      const digest = await sendAlertWebhooks({
        title: `CVEPatchRadar Digest — ${new Date().toISOString().slice(0, 10)}`,
        lines,
        meta: { candidateCount: alertCandidates.length },
        targets: enabledWebhooks,
      });
      const res: SyncResultSummary = {
        source: "alerts",
        status: digest.sent ? "success" : digest.skipped ? "skipped" : "error",
        itemsFetched: alertCandidates.length,
        itemsUpserted: digest.sentCount,
        durationMs: Date.now() - t0,
        message: digest.reason,
      };
      emit(res);
      await logSync(res, started);
    }
  }

  return results;
}
