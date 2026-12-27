<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/social-preview-light.png" />
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/social-preview.png" />
    <img src="docs/screenshots/social-preview.png" alt="CVEPatchRadar — Unified CVE & Patch Advisories Dashboard" width="100%" />
  </picture>
</p>

<h1 align="center">CVEPatchRadar</h1>

<p align="center">
  Unified enterprise CVE &amp; patch advisories dashboard built with <strong>Next.js 15</strong>, <strong>Tailwind CSS</strong>, <strong>Drizzle ORM</strong>, and <strong>PostgreSQL (Neon)</strong>.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-0B192C?style=flat-square" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/Next.js-15.5.31-111318?style=flat-square&logo=next.js" alt="Next.js 15.5" />
  <img src="https://img.shields.io/badge/PostgreSQL-Neon%20Ready-1D4ED8?style=flat-square&logo=postgresql&logoColor=white" alt="PostgreSQL Neon" />
  <img src="https://img.shields.io/badge/Sync-GitHub%20Actions-141413?style=flat-square&logo=githubactions&logoColor=white" alt="GitHub Actions Sync" />
</p>

---

## Showcase

### Launch Preview
![CVEPatchRadar Demo Preview](docs/screenshots/demo.gif)

*(Full 1080p audio-mixed launch video at [`brag-output/brag.mp4`](brag-output/brag.mp4) with poster [`brag-output/brag.jpg`](brag-output/brag.jpg).)*

### Overview Dashboard
Live multi-vendor KPIs, CISA KEV & SLA posture, Patch Tuesday / Oracle CPU countdowns, vendor distribution, and 8-week publication trend.

![CVEPatchRadar Overview Dashboard](docs/screenshots/overview.png)

### Unified Advisories Table
Scannable product & version chips (`Windows Server 2016–2025`, `SQL Server 2016–2025`, `RHEL 7–10`, `OL 7–9 / UEK 6–8`, `PG 15–18`, `Debian DSA`, `.NET Framework`), severity, CVSS, EPSS, KEV, reboot flags, and SLA countdowns.

![CVEPatchRadar Unified Advisories Table](docs/screenshots/advisories.png)

### Advisory Detail — Exact CVE & Patch Dates + OOB Matrix
Tracks **CVE Published Date**, **Patch / KB Published Date**, per-KB `OOB` / `Preview` / `Hotpatch` tags, NVD/CVE.org/VulDB enrichment, copy-ready pre-patch/install/verify/rollback commands, and one-click client assessment exports.

![CVEPatchRadar Advisory Detail](docs/screenshots/advisory-detail.png)

### Sources & Monitored Infrastructure Stack
Per-source health, response latency, and status (`OK`, `SKIP`, `READY`) across official vendor APIs and enrichment feeds.

![CVEPatchRadar Sources & Monitored Stack](docs/screenshots/sources.png)

### Client-Ready Assessment Exports (`.pdf`, `.docx`, `.xlsx`, `.md`, `.json`, Printable HTML)
Styled in **Google Sans** with a clean **Midnight Blue · White · Black** executive palette — stripped of internal notes, assets, and assignees for anonymous visitors. Supports **two assessment approaches**:
1. **By CVE / Advisory** (`/advisories/[id]/report`) — executive summary, CVSS v3.1 Base/Temporal/Environmental breakdown, CWE weaknesses, per-OS patch matrix, and runbook commands.
2. **By Patch Advisory** (`/patches/[ref]/report`) — groups every CVE remediated by a single `KB*`, `RHSA-*`, `ELSA-*`, `DSA-*`, or `SRU-*` into one unified client report.

![CVEPatchRadar Client CVE Assessment Report](docs/screenshots/assessment-report.png)

### Patch Advisory Assessment & Automated Patch Tuesday Cycle Rollups
Every sync run (or admin trigger) computes the latest Microsoft Patch Tuesday cycle window (`[prevPT, latestPT]`, e.g., **Nov 10 → Dec 8, 2026**) across MSRC CVRF documents including Out-of-Band releases, storing one compact rollup in `patch_tuesday_reports` with priority Server/SQL/`.NET`/IIS KB matrices.

![CVEPatchRadar Reports & Patch Advisory Hub](docs/screenshots/reports.png)

![CVEPatchRadar Automated Patch Tuesday Cycle Rollup](docs/screenshots/patch-tuesday-report.png)

![CVEPatchRadar KB5143584 Patch Advisory Assessment](docs/screenshots/patch-assessment-report.png)

---

## Supported Feeds & Enrichment Sources

| Source | Role | Notes |
|---|---|---|
| **Windows MSRC CVRF v3.0** | Windows Server 2016–2025, OOB, `.NET`, IIS, SQL Server | Captures real `RevisionHistory` CVE dates + Microsoft Support KB publish dates & `Out-of-band` tags |
| **Red Hat Security Data API** | `RHSA` / `RHBA` / `RHEA` errata | Includes direct KEV & kernel CVE lookup |
| **Oracle Linux OVAL / ELSA** | OL 7/8/9, UEK 6/7/8 | Uses `com.oracle.elsa-<year>.xml.bz2` via `bzip2` in GitHub Actions / Docker |
| **Oracle Security Alerts (CSAF)** | Oracle Database CSPU, WebLogic, Java SE, Solaris 11.4 | Official CSAF + Solaris RSS awareness |
| **PostgreSQL Security** | PG 15–18 upstream advisories | Supports EDB Postgres patching awareness |
| **Debian Security (DSA)** | Debian Linux packages | Lightweight `dsa-long` feed linking to `security-tracker.debian.org` |
| **CISA KEV** | Known Exploited Vulnerabilities | `cisagov/kev-data` primary with `cisa.gov` fallback |
| **FIRST EPSS** | Exploitation forecast | Enriches probability & percentile across stored CVEs |
| **NIST NVD CVE API v2.0** | CWEs, analysis status, CVSS, CPE counts | Fast (`50 req/30s`) with `NVD_API_KEY`; safely throttled (`5 req/30s`) without it |
| **CVE.org (CNA Fallback)** | Pre-NVD CNA records & affected versions/CPEs | Official `cveawg.mitre.org` lookup when NVD analysis is pending |
| **VulDB** *(Optional)* | Independent vulnerability risk enrichment | Active with `VULDB_API_KEY`; otherwise skips cleanly and notes once that VulDB was not asked |

*(Manual CSV/JSON import is built in for gated portals such as Solaris MOS, AS/400 IBM i, HPE NonStop Guardian/Tandem, VMware Broadcom, and Tenable Nessus scans.)*

---

## Security & Hybrid Access Model

- **Public Read-Only Showcase (`PUBLIC_READ_ONLY=true`)**: Visitors browse advisories, KB matrices, patch guidance, calendars, and download **sanitized** assessment exports (no internal `notes`, `linkedAssets`, or `assignee` exposed).
- **Admin-Only Mutations & Private Data**: `sync`, `import`, `triage`, `notes`, `assets`, `settings`, vendor writes, and advisory edits/deletes strictly require an authenticated admin session + same-origin CSRF check.
- **Hardened Against Automated Attacks**:
  - `Next.js 15.5.31` & `React 19.0.9` (patched for `CVE-2025-66478` / `CVE-2025-55182`), `drizzle-orm@^0.45.4`, `zod@^4.6.7`, `pdfkit@^0.21.0` (drops `crypto-js` / `jpeg-exif`), plus `postcss@^8.5.35`, `unzipper@^0.12.5`, & `uuid@^11.1.1` overrides (**0 vulnerabilities** in `npm audit`)
  - `scrypt` password hashing, `timingSafeEqual`, constant-time dummy verification for unknown usernames, **SHA-256 hashed DB session tokens**, and `HttpOnly; Secure; SameSite=Lax` cookies
  - Open `/api/auth/register` disabled; admin account bootstrapped exclusively from env vars (`ADMIN_USERNAME` + `ADMIN_PASSWORD_HASH`)
  - **Postgres-backed rate limiting & progressive lockout** (persists across Vercel serverless cold starts)
  - **Dual-Mode `Ask a question` Drawer**: guests are **hard-gated server-side** into deterministic PostgreSQL lookups (`10 req / 15m`, zero LLM calls, non-bypassable); authenticated admins get **AI-Assisted RAG** grounded strictly in Postgres advisories wrapped in `<UNTRUSTED_ADVISORY_DATA>` delimiters (plain-text React rendering, env-var API keys only for Gemini, OpenAI, Anthropic, OpenRouter, or custom/local Ollama/LM Studio/vLLM)
  - **SSRF-Guarded Webhook Digest Alerts**: single optional `ALERT_WEBHOOK_URL` (`Discord` / `Slack` / `Teams` / generic JSON), 12 customizable event checkboxes in Settings, `4s` timeout, DNS check blocking loopback/private/link-local/metadata IPs, redirects disabled, `<1ms` no-op when unset
  - Strict `Origin` / `Sec-Fetch-Site` CSRF validation, `http(s)://` URL sanitization, parameterized Drizzle queries, CSV formula-injection neutralization, sanitized error messages, and CSP / HSTS / `X-Frame-Options: DENY` headers
  - Least-privilege GitHub Actions workflows (`permissions: contents: read`)

---

## Deploy to Vercel + Neon Postgres + GitHub Actions

1. **Create a Neon Postgres Database** (via [Vercel Marketplace](https://vercel.com/marketplace/neon) or Neon Console) and copy the pooled `DATABASE_URL` (`?sslmode=require`).
2. **Generate an Admin Password Hash** locally:
   ```bash
   node -e "const c=require('crypto');const s=c.randomBytes(16).toString('hex');console.log(s+':'+c.scryptSync('YOUR_STRONG_PASSWORD',s,64).toString('hex'))"
   ```
3. **Configure Vercel Environment Variables** (see [`.env.example`](.env.example)):
   - `DATABASE_URL` — Neon pooled connection string
   - `PUBLIC_READ_ONLY` — `true` (public showcase + admin login) or `false` (private workspace)
   - `APP_ORIGIN` — your production URL (e.g., `https://cvepatchradar.vercel.app`)
   - `ADMIN_USERNAME` / `ADMIN_DISPLAY_NAME` / `ADMIN_PASSWORD_HASH`
   - `NVD_API_KEY` *(optional)* — NIST NVD API key for higher enrichment rate limits
   - `VULDB_API_KEY` *(optional)* — enables VulDB enrichment; skipped with notice when unset
   - `ALERT_WEBHOOK_URL` / `ALERT_WEBHOOK_TYPE` *(optional)* — single digest webhook (`discord`, `slack`, `teams`, or `generic`)
   - `GEMINI_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `OPENROUTER_API_KEY` / `CUSTOM_AI_BASE_URL` + `CUSTOM_AI_MODEL` *(optional, admin-only RAG)* — leave blank to disable LLM mode; `ALLOW_LOCAL_AI_URL=true` allows local Ollama/LM Studio off Vercel
4. **Configure GitHub Actions Feed Sync**:
   - Add `DATABASE_URL` (and optional `NVD_API_KEY`, `VULDB_API_KEY`) under **Settings → Secrets and variables → Actions**.
   - [`.github/workflows/sync-feeds.yml`](.github/workflows/sync-feeds.yml) runs every 6 hours on Ubuntu (with native `bzip2` for Oracle Linux OVAL) and can be triggered manually via **Actions → Sync CVE Feeds → Run workflow**.
5. **GitHub Social Preview** *(optional)*:
   - Upload `docs/screenshots/social-preview.png` (`1280×640`) under **Repo Settings → General → Social preview**.
6. **Edge Protection** *(recommended on Vercel)*:
   - Enable **Vercel Firewall / Attack Challenge Mode** for extra edge-level bot & DDoS protection.

---

## Local Development (Docker Compose + Postgres 16)

```bash
cp .env.example .env
# Set ADMIN_PASSWORD_HASH (or ADMIN_PASSWORD) and optional NVD_API_KEY in .env
docker compose up --build -d
```

Open **http://localhost:3000**.

---

## Author & License

Built by **Wildan Syaifullah** ([@wildsy](https://github.com/wildsy)).

Released under the [MIT License](LICENSE).
