import PDFDocument from "pdfkit";
import * as pdfkitRuntime from "pdfkit";
import Helvetica from "pdfkit/standard-fonts/Helvetica";
import HelveticaBold from "pdfkit/standard-fonts/HelveticaBold";
import HelveticaOblique from "pdfkit/standard-fonts/HelveticaOblique";
import Courier from "pdfkit/standard-fonts/Courier";
import CourierBold from "pdfkit/standard-fonts/CourierBold";
import { formatDate, formatDateTime } from "@/lib/utils";
import {
  REPORT_PALETTE,
  getSeverityColors,
  type AssessmentBundle,
} from "./assessment";

// Register standard fonts statically so PDF generation works when bundled on Vercel serverless
let stdFontsRegistered = false;
function unwrapFont(mod: unknown): unknown {
  if (mod && typeof mod === "object" && "default" in mod && (mod as { default?: unknown }).default) {
    return (mod as { default: unknown }).default;
  }
  return mod;
}
function ensureStdFonts() {
  if (stdFontsRegistered) return;
  const reg = (pdfkitRuntime as unknown as { registerStdFonts?: (...fonts: unknown[]) => void })
    .registerStdFonts;
  if (typeof reg === "function") {
    reg(
      unwrapFont(Helvetica),
      unwrapFont(HelveticaBold),
      unwrapFont(HelveticaOblique),
      unwrapFont(Courier),
      unwrapFont(CourierBold)
    );
  }
  stdFontsRegistered = true;
}

const c = (hex: string) => `#${hex}`;

export function renderPdfAssessment(b: AssessmentBundle): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    ensureStdFonts();
    const { advisory: a, guidance } = b;
    const sev = getSeverityColors(a.severity);

    const doc = new PDFDocument({
      size: "A4",
      margins: { top: 40, bottom: 48, left: 40, right: 40 },
      bufferPages: true,
      info: {
        Title: `CVEPatchRadar — ${b.primaryId} Assessment`,
        Author: "CVEPatchRadar",
        Subject: a.title,
      },
    });

    const chunks: Buffer[] = [];
    doc.on("data", (chunk: Buffer) => chunks.push(chunk));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);

    const pageW = doc.page.width - doc.page.margins.left - doc.page.margins.right;
    const leftX = doc.page.margins.left;
    const bottomLimit = doc.page.height - doc.page.margins.bottom - 16;

    const ensureSpace = (needed: number) => {
      if (doc.y + needed > bottomLimit) {
        doc.addPage();
      }
    };

    const drawSectionHeader = (title: string) => {
      ensureSpace(34);
      doc.moveDown(0.7);
      const y = doc.y;
      doc
        .font("Helvetica-Bold")
        .fontSize(9.5)
        .fillColor(c(REPORT_PALETTE.midnight))
        .text(title.toUpperCase(), leftX, y, { width: pageW });
      const lineY = doc.y + 2;
      doc
        .moveTo(leftX, lineY)
        .lineTo(leftX + pageW, lineY)
        .lineWidth(1.2)
        .strokeColor(c(REPORT_PALETTE.midnight))
        .stroke();
      doc.y = lineY + 8;
    };

    const drawCommandBlock = (label: string, command: string, description?: string) => {
      doc.font("Courier").fontSize(7.4);
      const cmdH = doc.heightOfString(command, { width: pageW - 22, lineGap: 1.5 });
      const boxH = cmdH + 14;
      ensureSpace(boxH + 28);

      doc
        .font("Helvetica-Bold")
        .fontSize(8.2)
        .fillColor(c(REPORT_PALETTE.black))
        .text(label, leftX, doc.y, { width: pageW });
      if (description) {
        doc
          .font("Helvetica")
          .fontSize(7.3)
          .fillColor(c(REPORT_PALETTE.muted))
          .text(description, leftX, doc.y + 1, { width: pageW });
      }
      const boxY = doc.y + 3;
      doc
        .roundedRect(leftX, boxY, pageW, boxH, 3)
        .fillColor(c(REPORT_PALETTE.codeLightBg))
        .fill();
      doc
        .rect(leftX, boxY, 3, boxH)
        .fillColor(c(REPORT_PALETTE.midnight))
        .fill();
      doc
        .font("Courier")
        .fontSize(7.4)
        .fillColor(c(REPORT_PALETTE.black))
        .text(command, leftX + 11, boxY + 7, { width: pageW - 22, lineGap: 1.5 });
      doc.y = boxY + boxH + 7;
    };

    // 1. Midnight Blue Header Banner (edge-to-edge on page 1)
    const bannerH = 92;
    doc.rect(0, 0, doc.page.width, bannerH).fillColor(c(REPORT_PALETTE.midnight)).fill();
    doc.rect(0, bannerH, doc.page.width, 3).fillColor(c(REPORT_PALETTE.royal)).fill();

    doc
      .font("Helvetica-Bold")
      .fontSize(8)
      .fillColor("#93C5FD")
      .text("CVEPATCHRADAR  ·  CLIENT CVE ASSESSMENT REPORT", leftX, 22, { width: pageW });
    doc
      .font("Helvetica-Bold")
      .fontSize(15)
      .fillColor(c(REPORT_PALETTE.white))
      .text(`${b.primaryId} — ${a.title}`, leftX, 36, {
        width: pageW,
        height: 36,
        ellipsis: true,
      });
    doc
      .font("Helvetica")
      .fontSize(8)
      .fillColor("#CBD5E1")
      .text(
        `Advisory: ${a.externalId}  ·  ${b.productLabel}${
          b.versionChips.length ? ` (${b.versionChips.join(", ")})` : ""
        }  ·  Generated ${b.generatedLabel}${b.selectedRef ? `  ·  Target: ${b.selectedRef}` : ""}`,
        leftX,
        74,
        { width: pageW, ellipsis: true }
      );

    doc.y = bannerH + 16;

    // 2. KPI Strip (4 crisp cards)
    const kpis: Array<[string, string, string, string]> = [
      ["SEVERITY", a.severity.toUpperCase(), sev.fg, sev.bg],
      ["CVSS SCORE", a.cvssScore !== null ? a.cvssScore.toFixed(1) : "N/A", REPORT_PALETTE.black, REPORT_PALETTE.iceBg],
      [
        "EPSS PROBABILITY",
        a.epssScore !== null ? `${(a.epssScore * 100).toFixed(1)}%` : "N/A",
        REPORT_PALETTE.black,
        REPORT_PALETTE.iceBg,
      ],
      [
        "CISA KEV",
        a.isKev ? "EXPLOITED" : "NO",
        a.isKev ? REPORT_PALETTE.kev.fg : REPORT_PALETTE.slate,
        a.isKev ? REPORT_PALETTE.kev.bg : REPORT_PALETTE.iceBg,
      ],
    ];
    const gap = 8;
    const cardW = (pageW - gap * 3) / 4;
    const kpiY = doc.y;
    kpis.forEach(([label, val, fgHex, bgHex], i) => {
      const x = leftX + i * (cardW + gap);
      doc.rect(x, kpiY, cardW, 44).fillColor(c(bgHex)).fill();
      doc
        .rect(x, kpiY, cardW, 44)
        .lineWidth(0.5)
        .strokeColor(c(REPORT_PALETTE.iceBorderSoft))
        .stroke();
      doc.rect(x, kpiY, cardW, 2.5).fillColor(c(fgHex)).fill();
      doc
        .font("Helvetica-Bold")
        .fontSize(6.8)
        .fillColor(c(REPORT_PALETTE.muted))
        .text(label, x + 6, kpiY + 9, { width: cardW - 12, align: "center" });
      doc
        .font("Helvetica-Bold")
        .fontSize(12)
        .fillColor(c(fgHex))
        .text(val, x + 6, kpiY + 21, { width: cardW - 12, align: "center" });
    });
    doc.y = kpiY + 54;

    // 3. Executive Summary & Recommendation
    drawSectionHeader("1. Executive Summary & Action");
    doc
      .font("Helvetica")
      .fontSize(8.8)
      .fillColor(c(REPORT_PALETTE.black))
      .text(a.summary || "No additional vendor summary provided.", leftX, doc.y, {
        width: pageW,
        lineGap: 2,
      });

    doc.moveDown(0.5);
    doc.font("Helvetica-Bold").fontSize(8.2);
    const recTextH = doc.heightOfString(b.executiveRecommendation, {
      width: pageW - 22,
      lineGap: 1.5,
    });
    const recH = recTextH + 22;
    ensureSpace(recH + 6);
    const recY = doc.y;
    doc.rect(leftX, recY, pageW, recH).fillColor(c(REPORT_PALETTE.iceBg)).fill();
    doc.rect(leftX, recY, 3, recH).fillColor(c(REPORT_PALETTE.royal)).fill();
    doc
      .font("Helvetica-Bold")
      .fontSize(6.8)
      .fillColor(c(REPORT_PALETTE.royal))
      .text("RECOMMENDED CLIENT ACTION", leftX + 11, recY + 6, { width: pageW - 22 });
    doc
      .font("Helvetica-Bold")
      .fontSize(8.2)
      .fillColor(c(REPORT_PALETTE.midnight))
      .text(b.executiveRecommendation, leftX + 11, recY + 16, {
        width: pageW - 22,
        lineGap: 1.5,
      });
    doc.y = recY + recH + 8;

    // Metadata 2x2 grid
    const metaItems: Array<[string, string]> = [
      ["CVE Published", a.cvePublishedAt ? formatDate(a.cvePublishedAt) : a.cves.length > 1 ? "Multi-CVE (see list)" : "Pending CNA / NVD"],
      ["Patch / KB Published", a.patchPublishedAt ? formatDate(a.patchPublishedAt) : "Not published yet"],
      ["Reboot Required", a.rebootRequired ? "Yes" : "No / Service Restart"],
      ["Triage Status", a.triageStatus],
      [b.patchScopeLabel, b.patchRefSummary],
      ["SLA Posture", b.slaSummary],
      ["Referenced CVEs", a.cves.slice(0, 6).join(", ") || "—"],
      ["Data Source", a.sourceType.toUpperCase()],
    ];
    const halfW = pageW / 2;
    metaItems.forEach(([label, val], idx) => {
      if (idx % 2 === 0) ensureSpace(18);
      const col = idx % 2;
      const x = leftX + col * halfW;
      const y = col === 0 ? doc.y : doc.y - 16;
      doc
        .font("Helvetica-Bold")
        .fontSize(7.4)
        .fillColor(c(REPORT_PALETTE.muted))
        .text(`${label}: `, x, y, { continued: true, width: halfW - 6 });
      doc
        .font("Helvetica")
        .fontSize(7.4)
        .fillColor(c(REPORT_PALETTE.black))
        .text(val, { width: halfW - 6, ellipsis: true });
      if (col === 1) doc.y = y + 16;
      else doc.y = y + 16;
    });

    // 3b. CVSS v3 Score Breakdown & CWE Weaknesses
    if (b.cvssBreakdown) {
      ensureSpace(170);
      doc.moveDown(0.35);
      const cvssCols = [
        { label: "METRIC", w: pageW * 0.34 },
        { label: "BASE", w: pageW * 0.22 },
        { label: "TEMPORAL", w: pageW * 0.22 },
        { label: "ENVIRONMENTAL", w: pageW * 0.22 },
      ];
      const chY = doc.y;
      doc.rect(leftX, chY, pageW, 17).fillColor(c(REPORT_PALETTE.midnight)).fill();
      doc
        .font("Helvetica-Bold")
        .fontSize(7.2)
        .fillColor(c(REPORT_PALETTE.white))
        .text(`CVSS v${b.cvssBreakdown.version} SCORE BREAKDOWN`, leftX + 6, chY + 5, {
          width: pageW - 12,
        });
      doc.y = chY + 17;

      const thY = doc.y;
      doc.rect(leftX, thY, pageW, 15).fillColor(c(REPORT_PALETTE.iceBg)).fill();
      let cx = leftX;
      cvssCols.forEach((col) => {
        doc
          .font("Helvetica-Bold")
          .fontSize(6.5)
          .fillColor(c(REPORT_PALETTE.muted))
          .text(col.label, cx + 6, thY + 4.5, { width: col.w - 10 });
        cx += col.w;
      });
      doc.y = thY + 15;

      b.cvssBreakdown.rows.forEach((row, idx) => {
        const ry = doc.y;
        const rowH = 14.5;
        if (idx === 0 || idx % 2 === 0) {
          doc.rect(leftX, ry, pageW, rowH).fillColor(c(REPORT_PALETTE.iceBg)).fill();
        }
        let x = leftX;
        [row.metric, row.base, row.temporal, row.environmental].forEach((val, ci) => {
          doc
            .font(ci === 0 ? (idx === 0 ? "Helvetica-Bold" : "Helvetica") : idx === 0 ? "Courier-Bold" : "Courier")
            .fontSize(6.9)
            .fillColor(
              c(ci <= 1 ? REPORT_PALETTE.black : REPORT_PALETTE.muted)
            )
            .text(val, x + 6, ry + 4, { width: cvssCols[ci].w - 10 });
          x += cvssCols[ci].w;
        });
        doc
          .moveTo(leftX, ry + rowH)
          .lineTo(leftX + pageW, ry + rowH)
          .lineWidth(0.35)
          .strokeColor(c(REPORT_PALETTE.iceBorderSoft))
          .stroke();
        doc.y = ry + rowH;
      });

      const vy = doc.y;
      doc.rect(leftX, vy, pageW, 16).fillColor(c(REPORT_PALETTE.codeLightBg)).fill();
      doc
        .font("Courier-Bold")
        .fontSize(6.7)
        .fillColor(c(REPORT_PALETTE.muted))
        .text("Vector: ", leftX + 6, vy + 5, { continued: true })
        .font("Courier")
        .fillColor(c(REPORT_PALETTE.midnight))
        .text(b.cvssBreakdown.vectorString, { width: pageW - 14, ellipsis: true });
      doc.y = vy + 18;
    }

    if (b.cweList.length > 0) {
      ensureSpace(22);
      const cweText = b.cweList.map((item) => item.label).join("  ·  ");
      doc
        .font("Helvetica-Bold")
        .fontSize(7.2)
        .fillColor(c(REPORT_PALETTE.muted))
        .text("CWE Weaknesses: ", leftX, doc.y, { continued: true })
        .font("Courier")
        .fillColor(c(REPORT_PALETTE.midnight))
        .text(cweText, { width: pageW });
      doc.moveDown(0.3);
    }

    // 4. Per-Product Patch / KB Matrix
    drawSectionHeader("2. Per-Product Patch / KB Matrix");
    if (a.remediations.length > 0) {
      const cols = [
        { label: "PRODUCT / OS", w: pageW * 0.34 },
        { label: "KB / ADVISORY", w: pageW * 0.19 },
        { label: "FIXED BUILD / PKG", w: pageW * 0.23 },
        { label: "KB PUBLISHED", w: pageW * 0.14 },
        { label: "RESTART", w: pageW * 0.10 },
      ];
      const drawTableHeader = () => {
        const hy = doc.y;
        doc.rect(leftX, hy, pageW, 18).fillColor(c(REPORT_PALETTE.midnight)).fill();
        let cx = leftX;
        cols.forEach((col) => {
          doc
            .font("Helvetica-Bold")
            .fontSize(6.6)
            .fillColor(c(REPORT_PALETTE.white))
            .text(col.label, cx + 4, hy + 6, { width: col.w - 8 });
          cx += col.w;
        });
        doc.y = hy + 18;
      };
      ensureSpace(40);
      drawTableHeader();

      a.remediations.forEach((rem, idx) => {
        const rowH = 18;
        if (doc.y + rowH > bottomLimit) {
          doc.addPage();
          drawTableHeader();
        }
        const ry = doc.y;
        if (idx % 2 === 1) {
          doc.rect(leftX, ry, pageW, rowH).fillColor(c(REPORT_PALETTE.iceBg)).fill();
        }
        let cx = leftX;
        const kbDisplay = rem.releaseType
          ? `${rem.kbOrAdvisory} (${rem.releaseType === "Out-of-band" ? "OOB" : rem.releaseType})`
          : rem.kbOrAdvisory;
        const vals = [
          rem.product,
          kbDisplay,
          rem.fixedBuild || "—",
          rem.publishedDate ? formatDate(rem.publishedDate) : "—",
          rem.restartRequired || "—",
        ];
        vals.forEach((v, ci) => {
          doc
            .font(ci === 1 || ci === 2 ? "Courier" : "Helvetica")
            .fontSize(ci === 1 || ci === 2 ? 6.6 : 7)
            .fillColor(
              c(
                ci === 1
                  ? REPORT_PALETTE.royal
                  : ci === 0
                  ? REPORT_PALETTE.black
                  : REPORT_PALETTE.slate
              )
            )
            .text(v, cx + 4, ry + 5, { width: cols[ci].w - 8, height: 11, ellipsis: true });
          cx += cols[ci].w;
        });
        doc
          .moveTo(leftX, ry + rowH)
          .lineTo(leftX + pageW, ry + rowH)
          .lineWidth(0.4)
          .strokeColor(c(REPORT_PALETTE.iceBorderSoft))
          .stroke();
        doc.y = ry + rowH;
      });
    } else {
      doc
        .font("Helvetica-Oblique")
        .fontSize(8.2)
        .fillColor(c(REPORT_PALETTE.slate))
        .text(
          a.kbId || a.patchVersion
            ? `Primary patch target: ${a.kbId || a.patchVersion}. Packages: ${a.affectedPackages.join(", ") || "—"}.`
            : "No official vendor patch is published in this feed yet. Monitor the advisory and apply compensating controls.",
          leftX,
          doc.y,
          { width: pageW }
        );
    }

    // 5. Patch Deployment & Execution Guidance
    drawSectionHeader("3. Patch Deployment & Execution Guidance");
    doc
      .font("Helvetica")
      .fontSize(7.8)
      .fillColor(c(REPORT_PALETTE.slate))
      .text(
        `Platform: ${guidance.platform}  ·  Target: ${guidance.advisoryRef}  ·  Window: ${guidance.estimatedDowntime}`,
        leftX,
        doc.y,
        { width: pageW }
      );
    doc.moveDown(0.4);

    for (const chk of guidance.preChecks.slice(0, 3)) {
      drawCommandBlock(`Pre-Check: ${chk.label}`, chk.command, chk.description);
    }
    for (const m of guidance.methods) {
      ensureSpace(22);
      doc
        .font("Helvetica-Bold")
        .fontSize(8.5)
        .fillColor(c(REPORT_PALETTE.midnightMid))
        .text(`Method: ${m.name} [${m.badge}]`, leftX, doc.y, { width: pageW });
      doc.moveDown(0.2);
      for (const cmd of m.commands) {
        drawCommandBlock(cmd.label, cmd.command, cmd.description);
      }
    }
    for (const v of guidance.verification.slice(0, 2)) {
      drawCommandBlock(`Verify: ${v.label}`, v.command, v.description);
    }
    for (const rb of guidance.rollback.slice(0, 2)) {
      drawCommandBlock(`Rollback: ${rb.label}`, rb.command, rb.description);
    }

    // 6. Notes & References
    if (b.notes.length > 0) {
      drawSectionHeader("4. Analyst Notes");
      for (const n of b.notes) {
        ensureSpace(22);
        doc
          .font("Helvetica-Bold")
          .fontSize(7.8)
          .fillColor(c(REPORT_PALETTE.midnight))
          .text(`${n.author} (${formatDateTime(n.createdAt)}): `, leftX, doc.y, {
            continued: true,
            width: pageW,
          });
        doc
          .font("Helvetica")
          .fillColor(c(REPORT_PALETTE.black))
          .text(n.content, { width: pageW });
        doc.moveDown(0.25);
      }
    }

    drawSectionHeader(b.notes.length > 0 ? "5. References" : "4. References");
    for (const ref of b.referenceLinks.slice(0, 10)) {
      ensureSpace(14);
      doc
        .font("Helvetica-Bold")
        .fontSize(7.4)
        .fillColor(c(REPORT_PALETTE.slate))
        .text(`${ref.label}: `, leftX, doc.y, { continued: true, width: pageW });
      doc
        .font("Helvetica")
        .fillColor(c(REPORT_PALETTE.royal))
        .text(ref.url, { width: pageW, link: ref.url, underline: true });
    }

    // Add running page footers across all buffered pages
    const range = doc.bufferedPageRange();
    for (let i = range.start; i < range.start + range.count; i++) {
      doc.switchToPage(i);
      const fy = doc.page.height - 28;
      doc
        .moveTo(leftX, fy - 5)
        .lineTo(leftX + pageW, fy - 5)
        .lineWidth(0.5)
        .strokeColor(c(REPORT_PALETTE.iceBorderSoft))
        .stroke();
      doc
        .font("Helvetica")
        .fontSize(7)
        .fillColor(c(REPORT_PALETTE.muted))
        .text(
          `Confidential  ·  CVEPatchRadar Assessment (${b.primaryId})  ·  ${b.generatedLabel}`,
          leftX,
          fy,
          { width: pageW * 0.78, lineBreak: false }
        );
      doc.text(`Page ${i + 1} of ${range.count}`, leftX + pageW * 0.78, fy, {
        width: pageW * 0.22,
        align: "right",
        lineBreak: false,
      });
    }

    doc.end();
  });
}
