"use client";

import React, { useState } from "react";
import { Terminal, Sparkles } from "lucide-react";
import { CORE_VENDORS, type PatchGuidance, type VendorKey } from "@/lib/types";
import { generatePatchGuidance } from "@/lib/patch-guidance";
import { PatchGuidancePanel } from "@/components/PatchGuidancePanel";

const PRESETS: Record<
  VendorKey,
  {
    externalId: string;
    kbId: string;
    patchVersion: string;
    packages: string;
    reboot: boolean;
  }
> = {
  msrc: {
    externalId: "MSRC-KB5051979",
    kbId: "KB5051979",
    patchVersion: "20348.3207",
    packages: "KB5051979",
    reboot: true,
  },
  redhat: {
    externalId: "RHSA-2025:1422",
    kbId: "",
    patchVersion: "8.7p1-43.el9_5",
    packages: "openssh, openssh-server",
    reboot: false,
  },
  oracle_elsa: {
    externalId: "ELSA-2025-20412",
    kbId: "",
    patchVersion: "5.15.0-305.176.4.el9uek",
    packages: "kernel-uek, kernel-uek-core",
    reboot: true,
  },
  oracle_solaris: {
    externalId: "SRU-11.4.76.182.2",
    kbId: "Doc ID 2433412.1",
    patchVersion: "11.4.76.182.2",
    packages: "pkg://solaris/entire@11.4-11.4.76.0.1.182.2",
    reboot: true,
  },
  edb: {
    externalId: "EDB-EPAS-16.6.1",
    kbId: "EDB-SA-2025-02",
    patchVersion: "16.6.1",
    packages: "edb-as16-server, edb-as16-server-core",
    reboot: false,
  },
  custom: {
    externalId: "VMSA-2025-0004",
    kbId: "KB389276",
    patchVersion: "8.0 U3d",
    packages: "ESXi80U3d-24585383",
    reboot: true,
  },
};

export default function PatchGuidePage() {
  const [vendor, setVendor] = useState<VendorKey>("msrc");
  const [externalId, setExternalId] = useState(PRESETS.msrc.externalId);
  const [kbId, setKbId] = useState(PRESETS.msrc.kbId);
  const [patchVersion, setPatchVersion] = useState(PRESETS.msrc.patchVersion);
  const [packages, setPackages] = useState(PRESETS.msrc.packages);
  const [rebootRequired, setRebootRequired] = useState(PRESETS.msrc.reboot);
  const [customVendorName, setCustomVendorName] = useState("VMware Broadcom");

  const handleSelectVendor = (v: VendorKey) => {
    setVendor(v);
    const p = PRESETS[v];
    setExternalId(p.externalId);
    setKbId(p.kbId);
    setPatchVersion(p.patchVersion);
    setPackages(p.packages);
    setRebootRequired(p.reboot);
  };

  const guidance: PatchGuidance = generatePatchGuidance({
    vendor,
    externalId: externalId || PRESETS[vendor].externalId,
    kbId: kbId || null,
    patchVersion: patchVersion || null,
    affectedPackages: packages
      .split(/[,\s]+/)
      .map((s) => s.trim())
      .filter(Boolean),
    rebootRequired,
    customVendorName: vendor === "custom" ? customVendorName : null,
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="flex items-center gap-2 text-xl font-bold tracking-tight text-fg">
          <Terminal className="h-5 w-5 text-accent" />
          Patch Deployment &amp; Execution Guidance
        </h1>
        <p className="mt-1 text-sm text-fg-muted">
          Generate copy-ready installation, verification, and rollback commands for WSUS, DISM, UI `.msu` / `.exe`, `dnf`, `yum`, Solaris `pkg` / `beadm`, and EDB Postgres.
        </p>
      </div>

      {/* Platform Selector */}
      <div className="flex flex-wrap gap-2">
        {CORE_VENDORS.map((v) => (
          <button
            key={v.key}
            type="button"
            onClick={() => handleSelectVendor(v.key)}
            className={`inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-medium transition-colors ${
              vendor === v.key
                ? "border-border-strong bg-surface-elevated text-fg"
                : "border-border bg-surface text-fg-muted hover:text-fg hover:border-border-strong"
            }`}
          >
            <span
              className="h-2.5 w-2.5 rounded-full"
              style={{ backgroundColor: v.color }}
            />
            {v.label}
          </button>
        ))}
      </div>

      {/* Interactive Command Generator Inputs */}
      <div className="card p-4">
        <div className="mb-3 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-fg-subtle">
          <Sparkles className="h-3.5 w-3.5 text-accent" />
          Customize Target Advisory / KB / Packages
        </div>
        <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label className="mb-1 block text-fg-muted">Advisory ID</label>
            <input
              value={externalId}
              onChange={(e) => setExternalId(e.target.value)}
              className="input-field font-mono"
            />
          </div>
          <div>
            <label className="mb-1 block text-fg-muted">KB / Doc ID</label>
            <input
              value={kbId}
              onChange={(e) => setKbId(e.target.value)}
              className="input-field font-mono"
              placeholder="KB5051979"
            />
          </div>
          <div>
            <label className="mb-1 block text-fg-muted">Target Version / SRU</label>
            <input
              value={patchVersion}
              onChange={(e) => setPatchVersion(e.target.value)}
              className="input-field font-mono"
            />
          </div>
          <div>
            <label className="mb-1 block text-fg-muted">Packages (comma separated)</label>
            <input
              value={packages}
              onChange={(e) => setPackages(e.target.value)}
              className="input-field font-mono"
            />
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-4 text-xs">
          {vendor === "custom" && (
            <div className="flex items-center gap-2">
              <span className="text-fg-muted">Vendor Name:</span>
              <input
                value={customVendorName}
                onChange={(e) => setCustomVendorName(e.target.value)}
                className="input-field w-48"
              />
            </div>
          )}
          <label className="flex items-center gap-2 text-fg-muted">
            <input
              type="checkbox"
              checked={rebootRequired}
              onChange={(e) => setRebootRequired(e.target.checked)}
            />
            Expect reboot required
          </label>
        </div>
      </div>

      {/* Rendered Guidance Panel */}
      <div className="card p-5">
        <PatchGuidancePanel guidance={guidance} />
      </div>
    </div>
  );
}
