"use client";

import React, { useState, useEffect } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  LayoutDashboard,
  ShieldAlert,
  Terminal,
  KanbanSquare,
  CalendarClock,
  Server,
  FileSpreadsheet,
  Database,
  Settings,
  RefreshCw,
  Sun,
  Moon,
  Menu,
  X,
  LogOut,
  LogIn,
} from "lucide-react";
import { useTheme } from "./ThemeProvider";
import { AskDrawer } from "./AskDrawer";
import { cn } from "@/lib/utils";

interface NavGroup {
  title: string;
  items: Array<{
    href: string;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    badge?: string;
  }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    title: "Workspace",
    items: [
      { href: "/", label: "Overview", icon: LayoutDashboard },
      { href: "/advisories", label: "Advisories", icon: ShieldAlert },
      { href: "/patch-guide", label: "Patch Guide", icon: Terminal },
    ],
  },
  {
    title: "Operations",
    items: [
      { href: "/triage", label: "Triage Board", icon: KanbanSquare },
      { href: "/calendar", label: "Calendar & SLAs", icon: CalendarClock },
      { href: "/assets", label: "Assets", icon: Server, badge: "Opt" },
      { href: "/reports", label: "Reports", icon: FileSpreadsheet },
    ],
  },
  {
    title: "System",
    items: [
      { href: "/sources", label: "Sources & Import", icon: Database },
      { href: "/settings", label: "Settings", icon: Settings },
    ],
  },
];

const PAGE_LABELS: Record<string, string> = {
  "/": "Overview",
  "/advisories": "Advisories",
  "/patch-guide": "Patch Guide",
  "/triage": "Triage Board",
  "/calendar": "Calendar & SLAs",
  "/assets": "Assets (Optional)",
  "/reports": "Reports & Exports",
  "/sources": "Sources & Import",
  "/settings": "Settings & Auth",
};

interface AuthState {
  authEnabled: boolean;
  publicReadOnly: boolean;
  user: { username: string; displayName: string; role: string } | null;
  loaded: boolean;
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { theme, toggleTheme } = useTheme();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [syncBanner, setSyncBanner] = useState<string | null>(null);
  const [auth, setAuth] = useState<AuthState>({
    authEnabled: true,
    publicReadOnly: true,
    user: null,
    loaded: false,
  });

  // Close mobile drawer on Escape & lock background scroll while open
  useEffect(() => {
    if (!mobileOpen) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMobileOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener("keydown", onKey);
    };
  }, [mobileOpen]);

  useEffect(() => {
    let active = true;
    fetch("/api/auth/status")
      .then((r) => r.json())
      .then((d) => {
        if (!active) return;
        const nextPublic = d.publicReadOnly !== false;
        setAuth({
          authEnabled: Boolean(d.authEnabled),
          publicReadOnly: nextPublic,
          user: d.user ?? null,
          loaded: true,
        });
        // In hybrid public mode, only gate private admin routes; keep showcase public
        const isPrivateRoute =
          pathname.startsWith("/assets") || pathname.startsWith("/settings");
        if (
          d.authEnabled &&
          !d.user &&
          pathname !== "/login" &&
          (!nextPublic || isPrivateRoute)
        ) {
          // Do not hard-redirect /settings or /assets from shell if user clicks nav; let page render sign-in prompt
          if (!nextPublic) router.replace("/login");
        }
      })
      .catch(() => {
        if (active) setAuth((s) => ({ ...s, loaded: true }));
      });
    return () => {
      active = false;
    };
  }, [pathname, router]);

  if (pathname === "/login" || pathname.endsWith("/report")) {
    return <>{children}</>;
  }

  const handleQuickSync = async () => {
    setSyncing(true);
    setSyncBanner(null);
    try {
      const res = await fetch("/api/sync", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      const data = await res.json();
      if (!res.ok) {
        setSyncBanner(data.error || "Sync failed");
      } else {
        const okCount = (data.results ?? []).filter(
          (r: { status: string }) => r.status === "success"
        ).length;
        setSyncBanner(`Synced ${okCount}/${data.results?.length ?? 0} feeds`);
        router.refresh();
        window.dispatchEvent(new CustomEvent("patchwatch-synced"));
      }
    } catch {
      setSyncBanner("Network error during sync");
    } finally {
      setSyncing(false);
      setTimeout(() => setSyncBanner(null), 5000);
    }
  };

  const handleLogout = async () => {
    await fetch("/api/auth/logout", { method: "POST" });
    setAuth((s) => ({ ...s, user: null }));
    if (auth.authEnabled && !auth.publicReadOnly) {
      router.replace("/login");
    } else {
      router.refresh();
    }
  };

  if (auth.loaded && auth.authEnabled && !auth.publicReadOnly && !auth.user) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-bg text-sm text-fg-muted">
        Redirecting to login…
      </div>
    );
  }

  const isAdmin = auth.user?.role === "admin";

  const currentSection =
    PAGE_LABELS[pathname] ??
    (pathname.startsWith("/advisories/") ? "Advisory Detail" : "Workspace");

  const SidebarContent = (
    <div className="flex h-full flex-col bg-surface">
      {/* Official CVEPatchRadar brand lockup */}
      <div className="flex h-14 items-center border-b border-border px-4">
        <Link href="/" className="flex items-center min-w-0">
          <img
            src="/brand/logo-full-dark.svg"
            alt="CVEPatchRadar"
            className="hidden h-9 w-auto max-w-[190px] dark:block"
          />
          <img
            src="/brand/logo-full-light.svg"
            alt="CVEPatchRadar"
            className="block h-9 w-auto max-w-[190px] dark:hidden"
          />
        </Link>
      </div>

      {/* Navigation groups — Google AI Studio quiet rail */}
      <nav className="flex-1 space-y-6 overflow-y-auto px-3 py-5" aria-label="Primary navigation">
        {NAV_GROUPS.map((group) => (
          <div key={group.title}>
            <div className="mb-1.5 px-3 text-[11px] font-medium tracking-wide text-fg-subtle">
              {group.title}
            </div>
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const active =
                  item.href === "/"
                    ? pathname === "/"
                    : pathname === item.href ||
                      pathname.startsWith(item.href + "/");
                const Icon = item.icon;
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    onClick={() => setMobileOpen(false)}
                    className={cn(
                      "flex items-center justify-between rounded-lg px-3 py-2 text-[13px] transition-colors duration-150",
                      active
                        ? "bg-surface-elevated font-medium text-fg"
                        : "font-normal text-fg-muted hover:bg-surface-elevated/60 hover:text-fg"
                    )}
                  >
                    <span className="flex items-center gap-2.5">
                      <Icon
                        className={cn(
                          "h-4 w-4 shrink-0 transition-colors",
                          active ? "text-accent" : "text-fg-subtle"
                        )}
                      />
                      {item.label}
                    </span>
                    {item.badge && (
                      <span className="rounded border border-border px-1.5 py-0.5 text-[10px] font-medium text-fg-subtle">
                        {item.badge}
                      </span>
                    )}
                  </Link>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      {/* Quiet footer caption */}
      <div className="border-t border-border px-5 py-3.5">
        <div className="flex items-center justify-between text-[11px] text-fg-muted">
          <span className="flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
            Hybrid feeds ready
          </span>
          <span className="font-mono text-[10px] text-fg-subtle">Postgres</span>
        </div>
        <p className="mt-1.5 text-[11px] leading-relaxed text-fg-subtle">
          MSRC · RHEL · ELSA · Solaris · EDB
        </p>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-bg text-fg">
      {/* Desktop Sidebar */}
      <aside className="sticky top-0 hidden h-screen w-[236px] shrink-0 border-r border-border lg:block">
        {SidebarContent}
      </aside>

      {/* Mobile Drawer — always mounted for smooth GPU slide & backdrop fade */}
      <div
        className={cn(
          "fixed inset-0 z-50 flex lg:hidden transition-opacity duration-300 ease-out",
          mobileOpen
            ? "pointer-events-auto opacity-100"
            : "pointer-events-none opacity-0"
        )}
        aria-hidden={!mobileOpen}
      >
        <div
          className={cn(
            "fixed inset-0 bg-black/55 backdrop-blur-[2px] transition-opacity duration-300 ease-out",
            mobileOpen ? "opacity-100" : "opacity-0"
          )}
          onClick={() => setMobileOpen(false)}
        />
        <aside
          className={cn(
            "relative z-10 flex h-full w-64 max-w-[82vw] flex-col border-r border-border bg-surface shadow-2xl will-change-transform transition-transform duration-300 ease-[cubic-bezier(0.22,1,0.36,1)]",
            mobileOpen ? "translate-x-0" : "-translate-x-full"
          )}
        >
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="absolute right-3 top-3.5 rounded-md p-1.5 text-fg-muted transition-all duration-150 hover:bg-surface-elevated hover:text-fg active:scale-95"
            aria-label="Close navigation"
          >
            <X className="h-4 w-4" />
          </button>
          {SidebarContent}
        </aside>
      </div>

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Minimal Hairline Topbar (Google AI Studio style) */}
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-border bg-bg/95 px-4 backdrop-blur-sm lg:px-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded-lg border border-border bg-surface p-1.5 text-fg-muted transition-all duration-150 hover:border-border-strong hover:bg-surface-elevated hover:text-fg active:scale-95 lg:hidden"
              aria-label="Open menu"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-2 text-[13px]">
              <span className="hidden text-fg-subtle sm:inline">CVEPatchRadar</span>
              <span className="hidden text-border-strong sm:inline">/</span>
              <span className="font-medium text-fg truncate">
                {currentSection}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {syncBanner && (
              <span className="hidden rounded-md border border-border bg-surface-elevated px-2.5 py-1 text-[12px] text-fg-muted sm:inline-flex">
                {syncBanner}
              </span>
            )}

            {(!auth.publicReadOnly || isAdmin) && (
              <button
                type="button"
                onClick={handleQuickSync}
                disabled={syncing}
                className="btn-secondary h-8 px-3 py-0 text-[12px]"
              >
                <RefreshCw
                  className={cn(
                    "h-3.5 w-3.5",
                    syncing && "animate-spin text-accent"
                  )}
                />
                {syncing ? "Syncing…" : "Sync"}
              </button>
            )}

            <button
              type="button"
              onClick={toggleTheme}
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-border bg-surface text-fg-muted transition-colors duration-150 hover:border-border-strong hover:bg-surface-elevated hover:text-fg"
              title={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
              aria-label="Toggle theme"
            >
              {theme === "dark" ? (
                <Sun className="h-3.5 w-3.5" />
              ) : (
                <Moon className="h-3.5 w-3.5" />
              )}
            </button>

            {auth.user ? (
              <button
                type="button"
                onClick={handleLogout}
                className="btn-secondary h-8 px-2.5 py-0 text-[12px]"
                title={`Signed in as ${auth.user.displayName}`}
              >
                <span className="hidden sm:inline">{auth.user.displayName}</span>
                <LogOut className="h-3.5 w-3.5" />
              </button>
            ) : (
              <Link
                href="/login"
                className="btn-secondary h-8 px-2.5 py-0 text-[12px]"
              >
                <LogIn className="h-3.5 w-3.5" />
                <span>Admin Sign In</span>
              </Link>
            )}
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1280px] flex-1 px-4 py-7 pb-20 lg:px-8 lg:py-9 lg:pb-24">
          <div key={pathname} className="animate-fade-up">
            {children}
          </div>
        </main>
      </div>

      {/* Dual-mode § Ask a question drawer (deterministic guest / admin AI RAG) */}
      <AskDrawer />
    </div>
  );
}
