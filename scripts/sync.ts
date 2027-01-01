import { runHybridSync } from "../src/lib/adapters/sync";
import { closeDb } from "../src/db";

async function main() {
  const rawWindow = Number(process.env.SYNC_WINDOW_DAYS || "90");
  const windowDays = [30, 90, 180, 365].includes(rawWindow) ? rawWindow : 90;
  const rawSources = process.env.SYNC_SOURCES?.trim();
  const sources = rawSources
    ? rawSources.split(",").map((s) => s.trim()).filter(Boolean)
    : undefined;

  console.log(
    `[CVEPatchRadar] Starting scheduled sync (windowDays=${windowDays}, sources=${
      sources ? sources.join(",") : "all"
    })`
  );

  const results = await runHybridSync({
    sources,
    windowDays,
    onProgress: (r) => {
      console.log(
        `  - ${r.source}: ${r.status.toUpperCase()} (${r.itemsFetched} fetched, ${r.itemsUpserted} upserted, ${r.durationMs}ms) — ${r.message}`
      );
    },
  });
  const hadError = results.some((r) => r.status === "error");

  await closeDb();
  if (hadError) {
    process.exitCode = 1;
  }
}

main().catch(async (err) => {
  console.error("[CVEPatchRadar] Sync script failed:", err);
  await closeDb();
  process.exit(1);
});
