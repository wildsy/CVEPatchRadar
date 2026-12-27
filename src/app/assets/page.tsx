"use client";

import React, { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import { Server, Plus, Trash2, Info, Lock } from "lucide-react";
import { CORE_VENDORS, ENVIRONMENT_TIERS, type EnvironmentTier } from "@/lib/types";
import { VendorBadge } from "@/components/Badges";

interface AssetItem {
  id: string;
  name: string;
  hostname: string | null;
  environment: string;
  vendor: string;
  osVersion: string;
  owner: string | null;
  notes: string | null;
  linkedAdvisoryCount: number;
}

export default function AssetsPage() {
  const [items, setItems] = useState<AssetItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [unauthorized, setUnauthorized] = useState(false);
  const [name, setName] = useState("");
  const [hostname, setHostname] = useState("");
  const [environment, setEnvironment] = useState<EnvironmentTier>("Prod");
  const [vendor, setVendor] = useState("msrc");
  const [osVersion, setOsVersion] = useState("");
  const [owner, setOwner] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/assets", { cache: "no-store" });
      if (res.status === 401 || res.status === 403) {
        setUnauthorized(true);
        setItems([]);
      } else if (res.ok) {
        setUnauthorized(false);
        const d = await res.json();
        setItems(d.items ?? []);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    const res = await fetch("/api/assets", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name,
        hostname: hostname || null,
        environment,
        vendor,
        osVersion,
        owner: owner || null,
      }),
    });
    if (res.ok) {
      setName("");
      setHostname("");
      setOsVersion("");
      setOwner("");
      load();
    }
  };

  const handleDelete = async (id: string) => {
    if (!confirm("Remove this optional asset entry?")) return;
    await fetch(`/api/assets/${id}`, { method: "DELETE" });
    load();
  };

  if (unauthorized) {
    return (
      <div className="card mx-auto max-w-lg p-8 text-center space-y-3">
        <div className="mx-auto flex h-10 w-10 items-center justify-center rounded-xl border border-border bg-surface-elevated text-accent">
          <Lock className="h-5 w-5" />
        </div>
        <h1 className="text-lg font-semibold text-fg">Admin sign-in required</h1>
        <p className="text-sm text-fg-muted">
          Asset inventory is private in public read-only mode so internal hostnames and environments are never exposed.
        </p>
        <div className="pt-2">
          <Link href="/login" className="btn-primary inline-flex">
            Sign in as Admin
          </Link>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div>
        <h1 className="flex items-center gap-2 text-xl font-bold tracking-tight text-fg">
          <Server className="h-5 w-5 text-accent" />
          Assets &amp; Environment Mapping
          <span className="rounded-md border border-border bg-surface-elevated px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-fg-subtle">
            Optional
          </span>
        </h1>
        <p className="mt-1 text-sm text-fg-muted">
          Completely optional workspace module. Leave empty or remove sample entries if you use CVEPatchRadar without corporate inventory mapping.
        </p>
      </div>

      <div className="flex items-start gap-2.5 rounded-xl border border-sky-500/20 bg-sky-500/5 p-3.5 text-xs text-fg-muted">
        <Info className="h-4 w-4 shrink-0 text-sky-400 mt-0.5" />
        <span>
          Advisories, Patch Execution Guidance, KEV/EPSS enrichment, and Reports work fully without adding any assets here.
        </span>
      </div>

      <form onSubmit={handleAdd} className="card p-4 space-y-3 text-xs">
        <div className="font-semibold text-fg">Add Optional Host / Group</div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-6">
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="input-field"
            placeholder="Name (e.g. APP-RHEL02)"
          />
          <input
            value={hostname}
            onChange={(e) => setHostname(e.target.value)}
            className="input-field"
            placeholder="Hostname (optional)"
          />
          <select
            value={environment}
            onChange={(e) => setEnvironment(e.target.value as EnvironmentTier)}
            className="input-field"
          >
            {ENVIRONMENT_TIERS.map((env) => (
              <option key={env} value={env}>
                {env}
              </option>
            ))}
          </select>
          <select
            value={vendor}
            onChange={(e) => setVendor(e.target.value)}
            className="input-field"
          >
            {CORE_VENDORS.map((v) => (
              <option key={v.key} value={v.key}>
                {v.shortLabel}
              </option>
            ))}
          </select>
          <input
            value={osVersion}
            onChange={(e) => setOsVersion(e.target.value)}
            className="input-field"
            placeholder="OS / Version"
          />
          <button type="submit" className="btn-primary text-xs">
            <Plus className="h-3.5 w-3.5" /> Add
          </button>
        </div>
      </form>

      <div className="card overflow-hidden">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-border bg-surface-elevated text-[11px] uppercase tracking-wider text-fg-subtle">
            <tr>
              <th className="px-4 py-2.5">Asset Name</th>
              <th className="px-3 py-2.5">Env</th>
              <th className="px-3 py-2.5">Platform</th>
              <th className="px-3 py-2.5">OS Version</th>
              <th className="px-3 py-2.5">Linked Advisories</th>
              <th className="px-4 py-2.5 text-right">Remove</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border-subtle">
            {loading ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-fg-subtle">
                  Loading…
                </td>
              </tr>
            ) : items.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-fg-subtle">
                  No assets configured.
                </td>
              </tr>
            ) : (
              items.map((a) => (
                <tr key={a.id} className="hover:bg-surface-elevated/40">
                  <td className="px-4 py-2.5">
                    <div className="font-semibold text-fg">{a.name}</div>
                    {a.hostname && (
                      <div className="font-mono text-[10px] text-fg-subtle">
                        {a.hostname}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2.5">
                    <span className="rounded border border-border bg-surface-elevated px-2 py-0.5 font-medium">
                      {a.environment}
                    </span>
                  </td>
                  <td className="px-3 py-2.5">
                    <VendorBadge vendor={a.vendor} />
                  </td>
                  <td className="px-3 py-2.5 text-fg-muted">{a.osVersion || "—"}</td>
                  <td className="px-3 py-2.5 font-mono text-fg">
                    {a.linkedAdvisoryCount}
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    <button
                      type="button"
                      onClick={() => handleDelete(a.id)}
                      className="text-fg-subtle hover:text-rose-400"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
