# CVEPatchRadar — Production-Ready Logo Package (v1.0)

Paket aset logo resmi untuk **CVEPatchRadar** yang siap pakai untuk kebutuhan web, aplikasi, media sosial, presentasi, dan cetak.

## Struktur Folder

- `00_Brand_Guidelines/` — Panduan penggunaan logo (`CVEPatchRadar_Logo_Usage_Guide.pdf`) dan dokumentasi ini.
- `01_Primary_Lockup_Full_Logo/` — Logo utama horizontal (`CVEPatchRadar`).
  - `Vector_SVG/` — File vektor skalabel untuk website, React/Next.js, Figma, dan desain UI.
  - `Transparent_PNG/` — PNG tanpa background (transparan) ukuran 2048px, 1024px, dan 512px dalam 4 variasi warna (`FullColor_OnDark`, `FullColor_OnLight`, `Mono_White`, `Mono_Black`).
  - `Print_PDF/` — File vektor PDF siap cetak.
- `02_Logomark_P_Icon_Only/` — Alternatif ikon monogram huruf **"P"** + gelombang radar (tanpa teks lain), ideal untuk favicon, app icon, watermark, dan avatar.
  - Tersedia dalam `Vector_SVG/`, `Transparent_PNG/` (1024px, 512px, 256px), dan `Print_PDF/`.
- `03_Web_Favicon_And_App_Icons/` — Siap pasang di folder `/public` project web (`favicon.ico`, `favicon-16x16.png`, `favicon-32x32.png`, `apple-touch-icon.png`, `android-chrome-192x192.png`, `android-chrome-512x512.png`, `site.webmanifest`).
- `04_Social_Media_Kit/` — Avatar 1024×1024 (GitHub, LinkedIn, X, Instagram) dan Open Graph Banner 1200×630 (Dark & Light).

## Palet Warna Resmi (Muted Midnight)

| Nama Warna | HEX | RGB | CMYK (Approx.) | Kegunaan |
| :--- | :--- | :--- | :--- | :--- |
| **Midnight Void** | `#0C0F1B` | `12, 15, 27` | `56, 44, 0, 89` | Background dark mode & Mono Black |
| **Deep Midnight** | `#0F172A` | `15, 23, 42` | `64, 45, 0, 84` | Teks logo pada background terang |
| **Muted Slate Radar** | `#596C84` | `89, 108, 132` | `33, 18, 0, 48` | Aksen gelombang radar & ikon patch |
| **Crisp Off-White** | `#F1F5F9` | `241, 245, 249` | `3, 2, 0, 2` | Teks logo pada background gelap |
| **Pure White** | `#FFFFFF` | `255, 255, 255` | `0, 0, 0, 0` | Variasi monochrome putih & light surface |

## Snippet HTML untuk Favicon (`<head>`)

```html
<link rel="icon" href="/favicon.ico" sizes="any" />
<link rel="icon" type="image/png" sizes="32x32" href="/favicon-32x32.png" />
<link rel="icon" type="image/png" sizes="16x16" href="/favicon-16x16.png" />
<link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png" />
<link rel="manifest" href="/site.webmanifest" />
<meta name="theme-color" content="#0C0F1B" />
```
