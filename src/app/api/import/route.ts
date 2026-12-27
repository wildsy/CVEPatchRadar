import { NextRequest, NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { getDb, getAppSettings } from "@/db";
import { advisories, syncLogs } from "@/db/schema";
import {
  normalizeSeverity,
  computeSlaDueDate,
  slugId,
  buildTenableLookupUrl,
} from "@/lib/utils";
import {
  extractCvesFromText,
  extractKbFromText,
  inferVendorFromTenable,
} from "@/lib/adapters/tenable";
import type { VendorKey } from "@/lib/types";
import { requireAuthenticated } from "@/lib/auth";
import { sanitizeUrl, safeErrorMessage } from "@/lib/security";

const MAX_IMPORT_BYTES = 2 * 1024 * 1024;
const MAX_IMPORT_ROWS = 1000;

function parseCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === "," && !inQuotes) {
      out.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  out.push(cur.trim());
  return out;
}

function parseCsv(text: string): Array<Record<string, string>> {
  const lines = text
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .split("\n")
    .filter((l) => l.trim().length > 0);
  if (lines.length < 2) return [];
  const headers = parseCsvLine(lines[0]).map((h) => h.trim().toLowerCase());
  const rows: Array<Record<string, string>> = [];
  for (let i = 1; i < lines.length; i++) {
    const vals = parseCsvLine(lines[i]);
    const obj: Record<string, string> = {};
    headers.forEach((h, idx) => {
      obj[h] = vals[idx] ?? "";
    });
    rows.push(obj);
  }
  return rows;
}

export async function POST(request: NextRequest) {
  const auth = await requireAuthenticated(request, { requireAdmin: true });
  if (!auth.ok) return auth.response;

  const started = new Date().toISOString();
  try {
    const contentLength = Number(request.headers.get("content-length") || "0");
    if (contentLength > MAX_IMPORT_BYTES) {
      return NextResponse.json(
        { error: "Import payload exceeds 2 MB limit" },
        { status: 413 }
      );
    }

    const body = (await request.json()) as {
      format: "csv" | "json";
      content: string;
      defaultVendor?: VendorKey;
      customVendorName?: string;
    };

    const rawText = (body.content ?? "").trim();
    if (!rawText) {
      return NextResponse.json({ error: "Import payload is empty" }, { status: 400 });
    }
    if (rawText.length > MAX_IMPORT_BYTES) {
      return NextResponse.json(
        { error: "Import payload exceeds 2 MB limit" },
        { status: 413 }
      );
    }

    const db = await getDb();
    const cfg = await getAppSettings();
    const now = new Date().toISOString();

    let records: Array<Record<string, unknown>> = [];
    if (body.format === "json") {
      const parsed = JSON.parse(rawText);
      records = Array.isArray(parsed)
        ? parsed
        : Array.isArray(parsed.advisories)
        ? parsed.advisories
        : [parsed];
    } else {
      records = parseCsv(rawText);
    }

    if (records.length === 0) {
      return NextResponse.json({ error: "No valid rows found in payload" }, { status: 400 });
    }
    if (records.length > MAX_IMPORT_ROWS) {
      return NextResponse.json(
        { error: `Import exceeds maximum of ${MAX_IMPORT_ROWS} rows per batch` },
        { status: 400 }
      );
    }

    let upserted = 0;
    let detectedTenable = false;

    for (const r of records) {
      const get = (...keys: string[]): string => {
        for (const k of keys) {
          const val = r[k] ?? r[k.toLowerCase()];
          if (val !== undefined && val !== null && String(val).trim() !== "") {
            return String(val).trim();
          }
        }
        return "";
      };

      const isTenableRow = Boolean(
        get("plugin id", "plugin_id", "tenablepluginid") && get("name", "plugin name")
      );
      if (isTenableRow) detectedTenable = true;

      const externalId =
        get("externalid", "external_id", "id", "advisory", "advisory_id") ||
        (get("plugin id", "plugin_id") ? `TENABLE-${get("plugin id", "plugin_id")}` : "") ||
        slugId("IMP").toUpperCase();

      const title =
        get("title", "name", "plugin name", "synopsis") || `Imported Advisory ${externalId}`;
      const summary = get("summary", "description", "synopsis", "solution") || title;
      const cvssRaw = get("cvss", "cvssscore", "cvss_score", "cvss v3.0 base score");
      const cvss = cvssRaw ? Number.parseFloat(cvssRaw) : null;
      const sevRaw = get("severity", "risk", "tenableseverity");
      const severity = normalizeSeverity(sevRaw, cvss !== null && !Number.isNaN(cvss) ? cvss : null);

      const cveRaw = get("cves", "cve");
      const cves = Array.isArray(r.cves)
        ? (r.cves as string[]).map((c) => String(c).toUpperCase())
        : Array.from(
            new Set([
              ...extractCvesFromText(cveRaw),
              ...extractCvesFromText(`${title} ${summary}`),
            ])
          );

      const pluginIdRaw = get("tenablepluginid", "plugin id", "plugin_id") || null;
      const pluginId = pluginIdRaw && /^\d+$/.test(pluginIdRaw) ? pluginIdRaw : null;
      const pluginFamily = get("tenablefamily", "plugin family", "family") || null;
      const vendorRaw = get("vendor").toLowerCase();
      let vendor: VendorKey = body.defaultVendor || "custom";
      if (
        ["msrc", "redhat", "oracle_elsa", "oracle_solaris", "edb", "custom"].includes(vendorRaw)
      ) {
        vendor = vendorRaw as VendorKey;
      } else if (isTenableRow) {
        vendor = inferVendorFromTenable(pluginFamily ?? "", title, summary);
      }

      const kbId =
        get("kbid", "kb_id", "kb") || extractKbFromText(`${title} ${summary}`) || null;
      const patchVersion = get("patchversion", "patch_version", "version", "sru") || null;
      const productsRaw = get("affectedproducts", "affected_products", "products", "host");
      const affectedProducts = Array.isArray(r.affectedProducts)
        ? (r.affectedProducts as string[]).map(String)
        : productsRaw
        ? productsRaw.split(/[;|]/).map((s) => s.trim()).filter(Boolean)
        : [];
      const pkgsRaw = get("affectedpackages", "affected_packages", "packages");
      const affectedPackages = Array.isArray(r.affectedPackages)
        ? (r.affectedPackages as string[]).map(String)
        : pkgsRaw
        ? pkgsRaw.split(/[;|]/).map((s) => s.trim()).filter(Boolean)
        : [];

      const publishedRaw = get("publishedat", "published_at", "published", "date");
      const publishedAt =
        publishedRaw && !Number.isNaN(new Date(publishedRaw).getTime())
          ? new Date(publishedRaw).toISOString()
          : now;

      const rebootRaw = get("rebootrequired", "reboot_required", "reboot").toLowerCase();
      const rebootRequired = rebootRaw === "true" || rebootRaw === "yes" || rebootRaw === "1";

      const isKevRaw = get("iskev", "is_kev", "kev").toLowerCase();
      const isKev = isKevRaw === "true" || isKevRaw === "yes" || isKevRaw === "1";

      const sourceUrl = sanitizeUrl(get("sourceurl", "source_url", "url", "see also"));
      const customVendorName =
        get("customvendorname", "custom_vendor_name") ||
        (vendor === "custom" ? body.customVendorName || "Imported Vendor" : null);

      const tenableUrl = pluginId
        ? `https://www.tenable.com/plugins/nessus/${pluginId}`
        : cves[0]
        ? buildTenableLookupUrl(cves[0])
        : null;

      const existingRows = await db
        .select()
        .from(advisories)
        .where(eq(advisories.externalId, externalId))
        .limit(1);
      const existing = existingRows[0];

      if (existing) {
        await db
          .update(advisories)
          .set({
            title,
            summary,
            severity,
            cvssScore: cvss !== null && !Number.isNaN(cvss) ? cvss : existing.cvssScore,
            cvesJson: JSON.stringify(Array.from(new Set(cves))),
            affectedProductsJson:
              affectedProducts.length > 0
                ? JSON.stringify(affectedProducts)
                : existing.affectedProductsJson,
            affectedPackagesJson:
              affectedPackages.length > 0
                ? JSON.stringify(affectedPackages)
                : existing.affectedPackagesJson,
            kbId: kbId ?? existing.kbId,
            patchVersion: patchVersion ?? existing.patchVersion,
            tenablePluginId: pluginId ?? existing.tenablePluginId,
            tenablePluginName: isTenableRow ? title : existing.tenablePluginName,
            tenableFamily: pluginFamily ?? existing.tenableFamily,
            tenableSeverity: isTenableRow ? sevRaw : existing.tenableSeverity,
            tenableUrl: tenableUrl ?? existing.tenableUrl,
            sourceUrl: sourceUrl ?? existing.sourceUrl,
            isKev: isKev || existing.isKev,
            sourceType: "imported",
            updatedAt: now,
          })
          .where(eq(advisories.id, existing.id));
      } else {
        await db.insert(advisories).values({
          id: slugId("adv"),
          externalId,
          vendor,
          customVendorName,
          title,
          summary,
          severity,
          cvssScore: cvss !== null && !Number.isNaN(cvss) ? cvss : null,
          epssScore: null,
          epssPercentile: null,
          cvesJson: JSON.stringify(cves),
          affectedProductsJson: JSON.stringify(affectedProducts),
          affectedPackagesJson: JSON.stringify(affectedPackages),
          remediationsJson: "[]",
          kbId,
          patchVersion,
          rebootRequired,
          publishedAt,
          cvePublishedAt: publishedAt,
          patchPublishedAt: null,
          updatedAt: now,
          sourceUrl,
          sourceType: "imported",
          isKev,
          kevDateAdded: isKev ? now : null,
          kevDueDate: null,
          kevRansomware: null,
          tenablePluginId: pluginId,
          tenablePluginName: isTenableRow ? title : null,
          tenableFamily: pluginFamily,
          tenableSeverity: isTenableRow ? sevRaw : null,
          tenableUrl,
          triageStatus: "New",
          assignee: null,
          slaDueDate: computeSlaDueDate(publishedAt, severity, cfg),
          plannedDate: null,
          patchedAt: null,
          environmentTagsJson: "[]",
          createdAt: now,
        });
      }
      upserted++;
    }

    await db.insert(syncLogs).values({
      id: slugId("sync"),
      source: detectedTenable ? "tenable_import" : "manual_import",
      status: "success",
      itemsFetched: records.length,
      itemsUpserted: upserted,
      message: `Imported ${upserted} advisories (${(body.format || "csv").toUpperCase()}${
        detectedTenable ? ", auto-detected Tenable CSV" : ""
      }).`,
      startedAt: started,
      finishedAt: new Date().toISOString(),
    });

    return NextResponse.json({
      ok: true,
      imported: upserted,
      detectedTenable,
    });
  } catch (err) {
    return NextResponse.json(
      { error: safeErrorMessage(err, "Import failed") },
      { status: 400 }
    );
  }
}
