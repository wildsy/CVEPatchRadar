import type { Metadata } from "next";
import "./globals.css";
import { ThemeProvider } from "@/components/ThemeProvider";
import { AppShell } from "@/components/AppShell";

const appOrigin = process.env.APP_ORIGIN?.startsWith("http")
  ? process.env.APP_ORIGIN
  : "https://radar.wildsydev.com";

export const metadata: Metadata = {
  metadataBase: new URL(appOrigin),
  title: "CVEPatchRadar — CVE & Patch Advisories Dashboard",
  description:
    "Unified CVE & patch intelligence dashboard for Windows MSRC, Microsoft SQL Server, Red Hat Errata, Oracle Linux OVAL/ELSA, Oracle Solaris 11.4, Oracle Database, WebLogic, Java/JDK, PostgreSQL/EDB, Debian Security, NIST NVD, CVE.org, and CISA KEV.",
  manifest: "/site.webmanifest",
  icons: {
    icon: [
      { url: "/favicon.ico", sizes: "any" },
      { url: "/favicon-32x32.png", sizes: "32x32", type: "image/png" },
      { url: "/favicon-16x16.png", sizes: "16x16", type: "image/png" },
    ],
    apple: [{ url: "/apple-touch-icon.png", sizes: "180x180" }],
  },
  openGraph: {
    title: "CVEPatchRadar — CVE & Patch Advisories Dashboard",
    description:
      "Multi-vendor CVE, KB, CVSS v3, CWE, Patch Tuesday & Client Assessment intelligence.",
    images: [{ url: "/brand/og-dark.png", width: 1200, height: 630, alt: "CVEPatchRadar" }],
  },
  twitter: {
    card: "summary_large_image",
    title: "CVEPatchRadar",
    description: "Unified CVE & Patch Advisories Dashboard",
    images: ["/brand/og-dark.png"],
  },
};

export const viewport = {
  themeColor: "#0C0F1B",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link
          rel="preconnect"
          href="https://fonts.gstatic.com"
          crossOrigin="anonymous"
        />
        <link
          href="https://fonts.googleapis.com/css2?family=Google+Sans:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap"
          rel="stylesheet"
        />
      </head>
      <body className="min-h-screen bg-bg font-sans text-fg antialiased selection:bg-accent/20 selection:text-fg">
        <ThemeProvider>
          <AppShell>{children}</AppShell>
        </ThemeProvider>
      </body>
    </html>
  );
}
