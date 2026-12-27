import type { PostgresJsDatabase } from "drizzle-orm/postgres-js";
import type * as schema from "./schema";
import { customVendors, settings } from "./schema";

/**
 * Initializes default settings and corporate vendor definitions only.
 * No sample/mock advisories or sample assets are seeded.
 */
export async function seedDatabase(db: PostgresJsDatabase<typeof schema>) {
  const now = new Date().toISOString();

  const defaultSettings: Record<string, string> = {
    defaultTheme: "dark",
    syncWindowDays: "90",
    autoSyncIntervalHours: "0",
    slaCriticalDays: "7",
    slaImportantDays: "30",
    slaModerateDays: "60",
    slaLowDays: "90",
    analystName: "Security Ops Team",
    authEnabled: "true",
    kevSourcePrimary: "github",
  };

  for (const [key, value] of Object.entries(defaultSettings)) {
    await db
      .insert(settings)
      .values({ key, value, updatedAt: now })
      .onConflictDoNothing();
  }

  const defaultVendors = [
    {
      id: "cv-as400",
      name: "IBM i (AS/400)",
      platform: "IBM i / AS400 PTFs",
      feedUrl: "https://www.ibm.com/support/pages/",
      feedType: "manual",
      color: "#38bdf8",
      enabled: true,
      createdAt: now,
    },
    {
      id: "cv-tandem",
      name: "HPE NonStop (Guardian/Tandem)",
      platform: "L24.08.00 / SPR / IPM",
      feedUrl: "https://support.hpe.com/",
      feedType: "manual",
      color: "#34d399",
      enabled: true,
      createdAt: now,
    },
    {
      id: "cv-vmware",
      name: "VMware Broadcom",
      platform: "ESXi / vCenter",
      feedUrl: "https://support.broadcom.com/",
      feedType: "manual",
      color: "#0ea5e9",
      enabled: true,
      createdAt: now,
    },
    {
      id: "cv-fortinet",
      name: "Fortinet",
      platform: "FortiOS / FortiGate",
      feedUrl: "https://filestore.fortinet.com/fortiguard/rss/ir.xml",
      feedType: "rss",
      color: "#ef4444",
      enabled: true,
      createdAt: now,
    },
    {
      id: "cv-cisco",
      name: "Cisco PSIRT",
      platform: "IOS XE / NX-OS / ASA",
      feedUrl:
        "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
      feedType: "rss",
      color: "#06b6d4",
      enabled: true,
      createdAt: now,
    },
  ];

  for (const v of defaultVendors) {
    await db.insert(customVendors).values(v).onConflictDoNothing();
  }
}
