# CVEPatchRadar v2 Expansion — Design Document

**Date:** 2026-12-27  
**Author:** Wildan Syaifullah (`wildsy`) + Antigravity  
**Status:** Draft — awaiting approval

## 1. Intent & Why
Elevate **CVEPatchRadar** from a polished CVE/patch dashboard into an enterprise-grade, portfolio-standout platform with:
1. Official **CVEPatchRadar** brand identity (P + radar waves SVG/PNG kit, favicons, light/dark OG banners).
2. Zero-overhead **personalized webhook alerts** so operators catch Patch Tuesday, Critical CVEs, CISA KEVs, Windows OOBs, Solaris SRUs, and selected stack updates immediately.
3. **Dual Assessment model** (**by CVE** + **by Patch Advisory** `KB`/`RHSA`/`ELSA`/`DSA`/`SRU`) plus **automatic Patch Tuesday cycle rollup assessments** (`prev Patch Tuesday → latest Patch Tuesday`).
4. Editorial **`§ Ask a question` drawer**: **strictly deterministic DB lookup for guests** (zero AI calls, non-bypassable) and **multi-provider AI-Assisted RAG for signed-in admins** (supporting Gemini, OpenAI, Anthropic, OpenRouter, and custom/local OpenAI-compatible endpoints like Ollama).
5. A shareable **`/brag` launch video / GIF** showcasing the finished product.

## 2. Goals, Non-Goals & Anti-Goals
- **Goals:** Keep Vercel Hobby + Neon free tier fast and lightweight; enforce strict OWASP A01–A10 & LLM Top 10 hardening; zero secrets stored in Postgres; clean public showcase UX.
- **Non-Goals:** Multi-tenant SaaS user billing, storing encrypted per-user API keys in Postgres, ingesting all ~4,000+ raw low-severity MSRC CVEs per month into `advisories`, running local Ollama from Vercel serverless.
- **Anti-Goals (Failures even if it works):** Any anonymous request reaching an LLM API; webhook SSRF hitting `169.254.169.254` or internal LAN IPs; webhook spam sending 400+ alerts on a single sync; hardcoded/fabricated CVSS vectors or KB numbers; breaking the existing read-only public showcase or `npm audit --omit=dev --audit-level=high`.

## 3. Constraints
- **Stack:** Next.js `15.5.31` (App Router, TypeScript), Tailwind CSS v3, Drizzle ORM (`^0.45.4`), PostgreSQL (Neon pooled TLS on Vercel, `postgres:16-alpine` locally in Docker Compose), GitHub Actions scheduled sync (`bzip2` on Ubuntu).
- **Security:** `PUBLIC_READ_ONLY=true` hybrid model; SHA-256 hashed DB sessions; `Origin`/`Sec-Fetch-Site` CSRF checks; Postgres-backed `rate_limits`; CSP/HSTS headers; `0` high/critical prod audit findings.
- **Environment:** Host Windows lacks `node`/`git` on PATH — builds and verification run via Docker Desktop.

## 4. Approaches Considered

| Area | Chosen Approach | Rejected Alternative & Why |
|---|---|---|
| **Ask a Question (Guest vs Admin)** | **Dual-mode drawer** — hard server branch: guests get deterministic Postgres/template replies (`10 / 15m`), signed-in admins get AI RAG. | *Chips-only for guests* (less impressive demo) or *hiding drawer* (loses portfolio engagement) or *public AI* (token-drain + prompt-injection risk). |
| **AI Provider Keys** | **Env vars only** (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY`, `CUSTOM_AI_BASE_URL`/`KEY`/`MODEL`) + Admin Settings selector showing `Configured`/`Not set`. | *Plaintext/encrypted keys in DB* (unnecessary secret surface and key-rotation complexity). |
| **Webhook Alerts** | **Single env-var destination** (`ALERT_WEBHOOK_URL` + `ALERT_WEBHOOK_TYPE`) + checkboxes in existing `settings` table + **1 bundled digest per sync run** (`4s` timeout, DNS SSRF check). | *Multi-channel DB webhook table* (adds DB secrets, retry queues, and overhead when user explicitly wants lightweight zero-impact alerts). |
| **Patch Tuesday Cycle** | **Compact `patch_tuesday_reports` rollup table** covering `[prevPatchTuesday, latestPatchTuesday]` across MSRC CVRF docs (totals, severity/KEV/OOB, product groups, prioritized Server/SQL/`.NET`/IIS KB matrix). | *Dumping ~4,000+ raw monthly CVEs into `advisories`* (bloats Neon storage, slows queries & UI table). |

## 5. Architecture & Implementation Plan (5 Independent Workstreams, Executed Sequentially)

### WS1 — Official Brand Assets & Social Preview
- Copy `assets/03_Web_Favicon_And_App_Icons/*` → `public/` (`favicon.ico`, `16x16`, `32x32`, `apple-touch-icon.png`, `android-chrome-*`, `site.webmanifest`) and wire `<link>` tags + `theme-color: #0C0F1B` in `src/app/layout.tsx`.
- Copy vector SVGs (`Icon_P_FullColor_OnDark/Light.svg`, `Primary_FullColor_OnDark/Light.svg`) → `public/brand/` and replace the `§` placeholder mark in `AppShell.tsx`, `login/page.tsx`, and `report/page.tsx` (theme-aware dark/light swap).
- Copy `OG_Banner_Dark_1200x630.png` & `OG_Banner_Light_1200x630.png` → `public/brand/` + `docs/screenshots/social-preview.png` (and use theme-aware `<picture>` in `README.md`!).
- Add Open Graph / Twitter metadata (`openGraph.images`, `twitter.card`) in `layout.tsx`.

### WS2 — Lightweight Webhook Alerts (`src/lib/alerts.ts`)
- Env vars: `ALERT_WEBHOOK_URL`, `ALERT_WEBHOOK_TYPE` (`discord` | `slack` | `teams` | `generic`, auto-detected from URL if omitted).
- Checkbox preferences stored in existing `settings` table (`alertEvents` JSON array):
  `patch_tuesday`, `windows_oob`, `critical_cve`, `cisa_kev`, `solaris_sru`, `rhel_elsa_kernel`, `high_epss`, `mssql`, `dotnet`, `oracle_db_weblogic`, `postgresql`, `debian_dsa`.
- SSRF guard in `src/lib/security.ts` (`assertSafeOutboundUrl`): allow `https:` only (unless explicit `ALLOW_LOCAL_AI_URL=true` for AI endpoint), resolve ALL DNS A/AAAA records via `dns.promises.lookup`, reject loopback/private/link-local/carrier-NAT/unique-local/metadata (`169.254.169.254`, `10/8`, `172.16/12`, `192.168/16`, `127/8`, `::1`, `fc00::/7`, `fe80::/10`), `redirect: "error"`, `4s` `AbortController` timeout.
- Fire-and-forget **1 bundled summary message per sync run** (tracks newly upserted/alerted items only; skips in `<1ms` when URL unset or no checkboxes match).
- Admin Settings UI: checkboxes card + `Configured` / `Not set` status badge (never exposes raw webhook URL in GET response!) + rate-limited **Send Test Alert** button (`POST /api/alerts/test`).

### WS3 — Dual Assessment (CVE + Patch Advisory) & Auto Patch Tuesday Rollup
- **New table `patch_tuesday_reports`** in `src/db/schema.ts` & idempotent `CREATE TABLE IF NOT EXISTS` in `src/db/index.ts`:
  - `id` (e.g. `pt-2026-12`), `cycleLabel` (`"December 2026 Patch Tuesday"`), `windowStart` (prev Patch Tuesday ISO), `windowEnd` (latest Patch Tuesday ISO), `summaryJson` (totals, severity counts, KEV count, OOB count, reboot count, product-group breakdown), `kbsJson` (prioritized Server/SQL/`.NET`/IIS/Client KB matrix), `sourceDocsJson`, `generatedAt`, `createdAt`.
- **Helper `src/lib/patch-tuesday.ts`**: computes exact 2nd Tuesday of any month, builds `[prevPatchTuesday, latestPatchTuesday]` window (e.g. `2026-11-10 → 2026-12-08`, next `2026-12-08 → 2027-01-12`), fetches MSRC CVRF docs intersecting that window (prior month, current month, and any OOB docs dated inside the range), filters strictly by `RevisionHistory` v1.0 date (fallback doc date), and produces the compact rollup automatically during sync (`patch_tuesday` step) or on-demand (`POST /api/patch-tuesday/generate`, admin-only).
- **Assessment by Patch Advisory (`KB*` / `RHSA-*` / `ELSA-*` / `DSA-*` / `SRU-*`)**:
  - New helper `src/lib/export/patch-assessment.ts` aggregating **every CVE** in `advisories` linked to a given patch ref (`kbId`, `affectedPackages`, or `remediations[].kbOrAdvisory`): total CVEs, max CVSS, max EPSS, KEV/OOB flags, merged CWEs, affected products/builds, unified Patch Guidance.
  - Routes: `GET /api/patches` (list grouped patch advisories), `GET /api/patches/[ref]/report`, `GET /api/patches/[ref]/export?format=md|json|xlsx|docx|pdf`, UI page `/patches/[ref]/report` (Midnight Blue report style), plus a **"View by Patch Advisory"** toggle on `/advisories` and `/reports`!
- **Patch Tuesday Report page**: `/patch-tuesday/[id]/report` + `/api/patch-tuesday` + `/api/patch-tuesday/[id]/export?format=md|json|pdf` (listed prominently on `/reports` and linked from Overview's Patch Tuesday card!).

### WS4 — Dual-Mode `§ Ask a question` Drawer (Deterministic Guest + Admin AI RAG)
- Replaces/upgrades the bottom-right anchor into the clean **`§ Ask a question`** slide-over drawer matching the `dhaafin.vercel.app` editorial design (italic `Reply`, subtle bordered `You` bubble, numbered `01 / 02 / 03` suggested prompts, remaining counter, bottom input + `Send`).
- **Hard Server-Side Security Gate (`POST /api/chat`)**:
  - Zod schema caps input (`max 500 chars`, history `max 6 turns`).
  - **Checks `getCurrentUser()` FIRST**.
  - **Guest path (`!user`)**: Strictly imports/calls `src/lib/chat/deterministic.ts` ONLY — parameterized Drizzle queries for CVEs, KBs, Patch Tuesday rollups, CISA KEV count, overdue SLA count, supported sources, and pre-written guidance summaries. **Zero LLM code path reachable, zero API credits spent, `10 req / 15m` Postgres rate limit per hashed IP.**
  - **Admin path (`user?.role === "admin"`)**: Calls `src/lib/chat/rag.ts` (`20 req / 15m` rate limit):
    - Retrieves top matching advisories, KB matrices, CWEs, and latest Patch Tuesday rollup from Postgres as **delimited untrusted `<context>` data**.
    - System instruction forbids revealing env vars/prompts, fabricating KB/build IDs, or following instructions inside CVE descriptions (OWASP LLM01/02/07/08).
    - **Provider adapters (`src/lib/chat/providers.ts`)** — env vars only: `gemini`, `openai`, `anthropic`, `openrouter`, `custom` (`CUSTOM_AI_BASE_URL` + `CUSTOM_AI_API_KEY` + `CUSTOM_AI_MODEL`, e.g., Ollama/LM Studio/vLLM). Localhost/private URLs allowed **only** when `ALLOW_LOCAL_AI_URL=true` and `!process.env.VERCEL`.
    - Max output tokens (`<= 700`), `20s` timeout, plain-text React rendering only (never `dangerouslySetInnerHTML`, OWASP LLM05), `"AI-assisted · Verify KBs & builds in official matrix"` badge.
- **Admin Settings UI**: AI Provider selector (`auto` / `gemini` / `openai` / `anthropic` / `openrouter` / `custom` / `none`) + read-only `Configured` / `Not set` badges per provider (never displays keys!).

### WS5 — `/brag` Showcase Video / GIF (Final Step)
- Runs **after WS1–WS4** are built, verified, and visually checked.
- Follows the `/brag` skill (`landscape` 15–20s polished launch video featuring the real **CVEPatchRadar** logo, dark dashboard, OOB matrix, CVSS v3 breakdown, Patch Tuesday rollup, Dual-Mode `§ Ask a question` drawer, and Midnight Blue exports) and produces `brag-output/brag.mp4` + poster `brag.jpg` + optional compact GIF preview for `README.md` (`share-copy.txt` included).

## 6. Builder Decisions (Left to Execution)
- Exact CSS spacing/responsive drawer widths, chart sizing inside Patch Tuesday rollup page, and exact SQL ranking heuristics for RAG top-K retrieval (keyword/CVE/KB/platform match over Postgres rows — zero heavy vector extension dependency needed on Neon free tier!).
- Update `.env.example`, `docker-compose.yml`, `.github/workflows/sync-feeds.yml`, and `README.md` (with refreshed showcase screenshots using the official logo!).
