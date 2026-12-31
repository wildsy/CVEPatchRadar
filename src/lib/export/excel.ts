import ExcelJS from "exceljs";
import { formatDate, formatDateTime } from "@/lib/utils";
import {
  REPORT_PALETTE,
  getSeverityColors,
  type AssessmentBundle,
} from "./assessment";

const FONT_NAME = "Google Sans";

function argb(hex: string): string {
  return `FF${hex.replace("#", "").toUpperCase()}`;
}

const THIN_BORDER: Partial<ExcelJS.Borders> = {
  top: { style: "thin", color: { argb: argb(REPORT_PALETTE.iceBorderSoft) } },
  left: { style: "thin", color: { argb: argb(REPORT_PALETTE.iceBorderSoft) } },
  bottom: { style: "thin", color: { argb: argb(REPORT_PALETTE.iceBorderSoft) } },
  right: { style: "thin", color: { argb: argb(REPORT_PALETTE.iceBorderSoft) } },
};

export async function renderExcelAssessment(b: AssessmentBundle): Promise<Buffer> {
  const { advisory: a, guidance } = b;
  const sev = getSeverityColors(a.severity);

  const wb = new ExcelJS.Workbook();
  wb.creator = "CVEPatchRadar";
  wb.created = new Date(b.generatedAt);
  wb.title = `CVE Assessment — ${b.primaryId}`;

  // =========================================================
  // SHEET 1: EXECUTIVE SUMMARY
  // =========================================================
  const ws = wb.addWorksheet("Executive Summary", {
    views: [{ showGridLines: false }],
  });
  ws.columns = [
    { width: 28 },
    { width: 34 },
    { width: 26 },
    { width: 34 },
  ];

  // Top Midnight Blue Banner
  ws.mergeCells("A1:D1");
  const titleCell = ws.getCell("A1");
  titleCell.value = `CVEPATCHRADAR  |  CVE ASSESSMENT REPORT`;
  titleCell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(REPORT_PALETTE.midnight) } };
  titleCell.font = { name: FONT_NAME, size: 11, bold: true, color: { argb: argb("93C5FD") } };
  titleCell.alignment = { vertical: "middle", horizontal: "left", indent: 1 };
  ws.getRow(1).height = 26;

  ws.mergeCells("A2:D2");
  const idCell = ws.getCell("A2");
  idCell.value = `${b.primaryId} — ${a.title}`;
  idCell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(REPORT_PALETTE.midnight) } };
  idCell.font = { name: FONT_NAME, size: 15, bold: true, color: { argb: argb(REPORT_PALETTE.white) } };
  idCell.alignment = { vertical: "middle", horizontal: "left", wrapText: true, indent: 1 };
  ws.getRow(2).height = 42;

  ws.mergeCells("A3:D3");
  const subCell = ws.getCell("A3");
  subCell.value = `Advisory: ${a.externalId}  ·  Generated: ${b.generatedLabel}${b.selectedRef ? `  ·  Focused KB/Ref: ${b.selectedRef}` : ""}`;
  subCell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(REPORT_PALETTE.midnightMid) } };
  subCell.font = { name: FONT_NAME, size: 10, color: { argb: argb("CBD5E1") } };
  subCell.alignment = { vertical: "middle", horizontal: "left", indent: 1 };
  ws.getRow(3).height = 22;

  ws.getRow(4).height = 10;

  // Risk Snapshot KPI Header Row
  const kpiPairs: Array<[string, string, string, string]> = [
    ["SEVERITY", a.severity.toUpperCase(), sev.fg, sev.bg],
    ["CVSS BASE SCORE", a.cvssScore !== null ? a.cvssScore.toFixed(1) : "N/A", REPORT_PALETTE.black, REPORT_PALETTE.iceBg],
    [
      "EPSS PROBABILITY",
      a.epssScore !== null ? `${(a.epssScore * 100).toFixed(1)}% (P${Math.round((a.epssPercentile ?? 0) * 100)})` : "N/A",
      REPORT_PALETTE.black,
      REPORT_PALETTE.iceBg,
    ],
    [
      "CISA KEV",
      a.isKev ? `YES${a.kevRansomware === "Known" ? " (Ransomware)" : ""}` : "NO",
      a.isKev ? REPORT_PALETTE.kev.fg : REPORT_PALETTE.slate,
      a.isKev ? REPORT_PALETTE.kev.bg : REPORT_PALETTE.iceBg,
    ],
  ];

  kpiPairs.forEach(([label, val, fgHex, bgHex], i) => {
    const col = i + 1;
    const lc = ws.getCell(5, col);
    lc.value = label;
    lc.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(bgHex) } };
    lc.font = { name: FONT_NAME, size: 9, bold: true, color: { argb: argb(REPORT_PALETTE.muted) } };
    lc.alignment = { horizontal: "center", vertical: "bottom" };
    lc.border = {
      top: { style: "medium", color: { argb: argb(fgHex) } },
      left: THIN_BORDER.left,
      right: THIN_BORDER.right,
    };

    const vc = ws.getCell(6, col);
    vc.value = val;
    vc.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(bgHex) } };
    vc.font = { name: FONT_NAME, size: 14, bold: true, color: { argb: argb(fgHex) } };
    vc.alignment = { horizontal: "center", vertical: "middle", wrapText: true };
    vc.border = {
      bottom: { style: "thin", color: { argb: argb(REPORT_PALETTE.iceBorder) } },
      left: THIN_BORDER.left,
      right: THIN_BORDER.right,
    };
  });
  ws.getRow(5).height = 20;
  ws.getRow(6).height = 30;
  ws.getRow(7).height = 10;

  // Section helper
  let r = 8;
  const addSectionHeader = (sheet: ExcelJS.Worksheet, text: string, cols = 4) => {
    sheet.mergeCells(r, 1, r, cols);
    const cell = sheet.getCell(r, 1);
    cell.value = text;
    cell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(REPORT_PALETTE.midnight) } };
    cell.font = { name: FONT_NAME, size: 10.5, bold: true, color: { argb: argb(REPORT_PALETTE.white) } };
    cell.alignment = { vertical: "middle", horizontal: "left", indent: 1 };
    sheet.getRow(r).height = 24;
    r++;
  };

  addSectionHeader(ws, "ASSESSMENT DETAILS");
  const details: Array<[string, string, string, string]> = [
    ["Product & Versions", `${b.productLabel}${b.versionChips.length ? ` (${b.versionChips.join(", ")})` : ""}`, "CVE Published Date", a.cvePublishedAt ? formatDate(a.cvePublishedAt) : a.cves.length > 1 ? "Multi-CVE (see list)" : "Pending CNA / NVD"],
    [b.patchScopeLabel, b.patchRefSummary, "Patch / KB Published", a.patchPublishedAt ? formatDate(a.patchPublishedAt) : "Not published yet"],
    ["Triage Status", a.triageStatus, "Reboot Required", a.rebootRequired ? "Yes" : "No / Service Restart"],
    ["Assignee / Team", a.assignee || "Unassigned", "SLA Posture", b.slaSummary],
    ["Referenced CVEs", a.cves.join(", ") || "—", "Data Source", a.sourceType.toUpperCase()],
  ];

  details.forEach(([l1, v1, l2, v2], idx) => {
    const zebra = idx % 2 === 1 ? REPORT_PALETTE.iceBg : REPORT_PALETTE.white;
    const row = ws.getRow(r);
    row.getCell(1).value = l1;
    row.getCell(1).font = { name: FONT_NAME, size: 9.5, bold: true, color: { argb: argb(REPORT_PALETTE.slate) } };
    row.getCell(1).fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(REPORT_PALETTE.iceBg) } };
    row.getCell(2).value = v1;
    row.getCell(2).font = { name: FONT_NAME, size: 9.5, color: { argb: argb(REPORT_PALETTE.black) } };
    row.getCell(2).fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(zebra) } };
    row.getCell(3).value = l2;
    row.getCell(3).font = { name: FONT_NAME, size: 9.5, bold: true, color: { argb: argb(REPORT_PALETTE.slate) } };
    row.getCell(3).fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(REPORT_PALETTE.iceBg) } };
    row.getCell(4).value = v2;
    row.getCell(4).font = { name: FONT_NAME, size: 9.5, color: { argb: argb(REPORT_PALETTE.black) } };
    row.getCell(4).fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(zebra) } };
    for (let c = 1; c <= 4; c++) {
      row.getCell(c).alignment = { vertical: "middle", wrapText: true, indent: 1 };
      row.getCell(c).border = THIN_BORDER;
    }
    row.height = 24;
    r++;
  });

  r++;
  addSectionHeader(ws, "VULNERABILITY SUMMARY");
  ws.mergeCells(r, 1, r, 4);
  const sumCell = ws.getCell(r, 1);
  sumCell.value = a.summary || "No additional summary provided.";
  sumCell.font = { name: FONT_NAME, size: 10, color: { argb: argb(REPORT_PALETTE.black) } };
  sumCell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(REPORT_PALETTE.white) } };
  sumCell.alignment = { wrapText: true, vertical: "top" };
  sumCell.border = THIN_BORDER;
  ws.getRow(r).height = Math.max(48, Math.min(120, Math.ceil((a.summary.length || 60) / 110) * 18 + 16));
  r += 2;

  addSectionHeader(ws, "RECOMMENDED CLIENT ACTION");
  ws.mergeCells(r, 1, r, 4);
  const recCell = ws.getCell(r, 1);
  recCell.value = b.executiveRecommendation;
  recCell.font = { name: FONT_NAME, size: 10, bold: true, color: { argb: argb(REPORT_PALETTE.midnight) } };
  recCell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(REPORT_PALETTE.iceBg) } };
  recCell.alignment = { wrapText: true, vertical: "middle" };
  recCell.border = {
    top: THIN_BORDER.top,
    right: THIN_BORDER.right,
    bottom: THIN_BORDER.bottom,
    left: { style: "thick", color: { argb: argb(REPORT_PALETTE.royal) } },
  };
  ws.getRow(r).height = 46;
  r += 2;

  if (b.cvssBreakdown) {
    addSectionHeader(ws, `CVSS v${b.cvssBreakdown.version} SCORE BREAKDOWN`);
    const cvssHeader = ws.getRow(r);
    ["Metric", "Base", "Temporal", "Environmental"].forEach((h, i) => {
      const cell = cvssHeader.getCell(i + 1);
      cell.value = h;
      cell.font = { name: FONT_NAME, size: 9.5, bold: true, color: { argb: argb(REPORT_PALETTE.midnight) } };
      cell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(REPORT_PALETTE.iceBg) } };
      cell.alignment = { vertical: "middle", indent: 1 };
      cell.border = THIN_BORDER;
    });
    cvssHeader.height = 21;
    r++;
    b.cvssBreakdown.rows.forEach((item, idx) => {
      const row = ws.getRow(r);
      const fillHex = idx === 0 || idx % 2 === 1 ? REPORT_PALETTE.iceBg : REPORT_PALETTE.white;
      [item.metric, item.base, item.temporal, item.environmental].forEach((val, i) => {
        const cell = row.getCell(i + 1);
        cell.value = val;
        cell.font = {
          name: i === 0 ? FONT_NAME : "Consolas",
          size: 9.5,
          bold: idx === 0,
          color: { argb: argb(i <= 1 ? REPORT_PALETTE.black : REPORT_PALETTE.muted) },
        };
        cell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(fillHex) } };
        cell.alignment = { vertical: "middle", indent: 1 };
        cell.border = THIN_BORDER;
      });
      row.height = 20;
      r++;
    });
    ws.mergeCells(r, 1, r, 4);
    const vecCell = ws.getCell(r, 1);
    vecCell.value = `Vector: ${b.cvssBreakdown.vectorString}`;
    vecCell.font = { name: "Consolas", size: 9, color: { argb: argb(REPORT_PALETTE.midnight) } };
    vecCell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(REPORT_PALETTE.codeLightBg) } };
    vecCell.alignment = { vertical: "middle", indent: 1 };
    vecCell.border = THIN_BORDER;
    ws.getRow(r).height = 22;
    r += 2;
  }

  if (b.cweList.length > 0) {
    addSectionHeader(ws, "CWE WEAKNESSES");
    ws.mergeCells(r, 1, r, 4);
    const cweCell = ws.getCell(r, 1);
    cweCell.value = b.cweList.map((c) => c.label).join("  |  ");
    cweCell.font = { name: "Consolas", size: 9.5, color: { argb: argb(REPORT_PALETTE.black) } };
    cweCell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(REPORT_PALETTE.white) } };
    cweCell.alignment = { vertical: "middle", wrapText: true, indent: 1 };
    cweCell.border = THIN_BORDER;
    ws.getRow(r).height = 24;
    r += 2;
  }

  addSectionHeader(ws, "REFERENCE LINKS");
  for (const ref of b.referenceLinks) {
    ws.getCell(r, 1).value = ref.label;
    ws.getCell(r, 1).font = { name: FONT_NAME, size: 9.5, bold: true, color: { argb: argb(REPORT_PALETTE.slate) } };
    ws.mergeCells(r, 2, r, 4);
    const linkCell = ws.getCell(r, 2);
    linkCell.value = { text: ref.url, hyperlink: ref.url };
    linkCell.font = { name: FONT_NAME, size: 9.5, color: { argb: argb(REPORT_PALETTE.royal) }, underline: true };
    for (let c = 1; c <= 4; c++) ws.getCell(r, c).border = THIN_BORDER;
    ws.getRow(r).height = 20;
    r++;
  }

  // =========================================================
  // SHEET 2: KB & PATCH MATRIX
  // =========================================================
  const ws2 = wb.addWorksheet("KB & Patch Matrix");
  ws2.columns = [
    { header: "Product / OS", key: "product", width: 42 },
    { header: "KB / Advisory", key: "kb", width: 24 },
    { header: "Fixed Build / Package", key: "build", width: 30 },
    { header: "KB Published", key: "pubDate", width: 18 },
    { header: "Release Type", key: "relType", width: 16 },
    { header: "Restart Required", key: "restart", width: 16 },
    { header: "Reference / Download URL", key: "url", width: 52 },
  ];

  const h2 = ws2.getRow(1);
  h2.eachCell((cell) => {
    cell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(REPORT_PALETTE.midnight) } };
    cell.font = { name: FONT_NAME, size: 10, bold: true, color: { argb: argb(REPORT_PALETTE.white) } };
    cell.alignment = { vertical: "middle", horizontal: "left", indent: 1 };
    cell.border = THIN_BORDER;
  });
  h2.height = 26;

  if (a.remediations.length > 0) {
    a.remediations.forEach((rem, idx) => {
      const row = ws2.addRow({
        product: rem.product,
        kb: rem.kbOrAdvisory,
        build: rem.fixedBuild || "—",
        pubDate: rem.publishedDate ? formatDate(rem.publishedDate) : "—",
        relType: rem.releaseType || "Standard",
        restart: rem.restartRequired || "—",
        url: rem.url ? { text: rem.url, hyperlink: rem.url } : "—",
      });
      const fillHex = idx % 2 === 1 ? REPORT_PALETTE.iceBg : REPORT_PALETTE.white;
      row.eachCell((cell, colNumber) => {
        cell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(fillHex) } };
        cell.font = {
          name: colNumber === 2 || colNumber === 3 ? "Consolas" : FONT_NAME,
          size: 9.5,
          bold: colNumber === 2,
          color: {
            argb: argb(
              colNumber === 7 && rem.url
                ? REPORT_PALETTE.royal
                : colNumber === 2
                ? REPORT_PALETTE.midnight
                : REPORT_PALETTE.black
            ),
          },
          underline: colNumber === 7 && Boolean(rem.url),
        };
        cell.alignment = { vertical: "middle", wrapText: true, indent: 1 };
        cell.border = THIN_BORDER;
      });
      row.height = 24;
    });
  } else {
    const row = ws2.addRow({
      product: a.affectedProducts.join("; ") || b.productLabel,
      kb: a.kbId || "Pending vendor patch",
      build: a.patchVersion || "—",
      pubDate: "—",
      relType: "Pending",
      restart: a.rebootRequired ? "Yes" : "—",
      url: a.sourceUrl ? { text: a.sourceUrl, hyperlink: a.sourceUrl } : "—",
    });
    row.eachCell((cell) => {
      cell.font = { name: FONT_NAME, size: 9.5, color: { argb: argb(REPORT_PALETTE.slate) } };
      cell.border = THIN_BORDER;
    });
    row.height = 26;
  }
  ws2.autoFilter = "A1:G1";

  // =========================================================
  // SHEET 3: PATCH EXECUTION PLAN
  // =========================================================
  const ws3 = wb.addWorksheet("Patch Execution Plan");
  ws3.columns = [
    { header: "Phase", key: "phase", width: 18 },
    { header: "Method", key: "method", width: 28 },
    { header: "Step", key: "step", width: 38 },
    { header: "Command", key: "cmd", width: 70 },
    { header: "Notes", key: "notes", width: 38 },
  ];

  const h3 = ws3.getRow(1);
  h3.eachCell((cell) => {
    cell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(REPORT_PALETTE.midnight) } };
    cell.font = { name: FONT_NAME, size: 10, bold: true, color: { argb: argb(REPORT_PALETTE.white) } };
    cell.alignment = { vertical: "middle", horizontal: "left", indent: 1 };
    cell.border = THIN_BORDER;
  });
  h3.height = 26;

  const execRows: Array<{ phase: string; method: string; step: string; cmd: string; notes: string }> = [];
  for (const c of guidance.preChecks) {
    execRows.push({ phase: "1. Pre-Check", method: guidance.platform, step: c.label, cmd: c.command, notes: c.description || "" });
  }
  for (const m of guidance.methods) {
    for (const c of m.commands) {
      execRows.push({ phase: "2. Deploy", method: `${m.name} (${m.badge})`, step: c.label, cmd: c.command, notes: c.description || m.bestFor });
    }
  }
  for (const c of guidance.verification) {
    execRows.push({ phase: "3. Verify", method: guidance.platform, step: c.label, cmd: c.command, notes: c.description || "" });
  }
  for (const c of guidance.rollback) {
    execRows.push({ phase: "4. Rollback", method: guidance.platform, step: c.label, cmd: c.command, notes: c.description || "" });
  }

  execRows.forEach((er, idx) => {
    const row = ws3.addRow(er);
    const fillHex = idx % 2 === 1 ? REPORT_PALETTE.iceBg : REPORT_PALETTE.white;
    row.eachCell((cell, colNumber) => {
      cell.fill = {
        type: "pattern",
        pattern: "solid",
        fgColor: { argb: argb(colNumber === 4 ? REPORT_PALETTE.codeLightBg : fillHex) },
      };
      cell.font = {
        name: colNumber === 4 ? "Consolas" : FONT_NAME,
        size: colNumber === 4 ? 8.5 : 9.5,
        bold: colNumber === 1,
        color: { argb: argb(colNumber === 1 ? REPORT_PALETTE.midnight : REPORT_PALETTE.black) },
      };
      cell.alignment = { vertical: "top", wrapText: true };
      cell.border = THIN_BORDER;
    });
    const lineCount = Math.max(er.cmd.split("\n").length, Math.ceil(er.notes.length / 40), 2);
    row.height = Math.min(200, Math.max(28, lineCount * 13 + 8));
  });
  ws3.autoFilter = "A1:E1";

  // =========================================================
  // SHEET 4: NOTES & METADATA
  // =========================================================
  const ws4 = wb.addWorksheet("Notes & Metadata");
  ws4.columns = [
    { header: "Type", key: "type", width: 18 },
    { header: "Author / Env", key: "author", width: 24 },
    { header: "Content / Detail", key: "content", width: 64 },
    { header: "Timestamp", key: "time", width: 24 },
  ];
  const h4 = ws4.getRow(1);
  h4.eachCell((cell) => {
    cell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: argb(REPORT_PALETTE.midnight) } };
    cell.font = { name: FONT_NAME, size: 10, bold: true, color: { argb: argb(REPORT_PALETTE.white) } };
    cell.alignment = { vertical: "middle", horizontal: "left", indent: 1 };
    cell.border = THIN_BORDER;
  });
  h4.height = 24;

  ws4.addRow({
    type: "Report Meta",
    author: "CVEPatchRadar",
    content: `Advisory ${a.externalId} (${b.primaryId}) · Source: ${a.sourceType.toUpperCase()}`,
    time: b.generatedLabel,
  });
  for (const n of b.notes) {
    ws4.addRow({
      type: "Triage Note",
      author: n.author,
      content: n.content,
      time: formatDateTime(n.createdAt),
    });
  }
  for (const as of b.linkedAssets) {
    ws4.addRow({
      type: "Optional Asset",
      author: as.environment,
      content: `${as.name} (${as.hostname || "no hostname"}) · ${as.osVersion}`,
      time: "—",
    });
  }
  for (const opNote of guidance.notes) {
    ws4.addRow({
      type: "Ops Note",
      author: guidance.platform,
      content: opNote,
      time: "—",
    });
  }
  ws4.eachRow((row, rn) => {
    if (rn === 1) return;
    row.eachCell((cell) => {
      cell.font = { name: FONT_NAME, size: 9.5, color: { argb: argb(REPORT_PALETTE.black) } };
      cell.alignment = { vertical: "top", wrapText: true };
      cell.border = THIN_BORDER;
    });
  });

  const out = await wb.xlsx.writeBuffer();
  return Buffer.from(out);
}
