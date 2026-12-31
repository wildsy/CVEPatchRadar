import {
  AlignmentType,
  BorderStyle,
  Document,
  ExternalHyperlink,
  Footer,
  Header,
  Packer,
  PageNumber,
  Paragraph,
  ShadingType,
  Table,
  TableCell,
  TableRow,
  TextRun,
  WidthType,
} from "docx";
import { formatDate, formatDateTime } from "@/lib/utils";
import {
  REPORT_PALETTE,
  getSeverityColors,
  type AssessmentBundle,
} from "./assessment";

const FONT = "Google Sans";
const MONO = "Consolas";

const HAIRLINE = {
  style: BorderStyle.SINGLE,
  size: 4,
  color: REPORT_PALETTE.iceBorderSoft,
};

const NO_BORDER = { style: BorderStyle.NONE, size: 0, color: REPORT_PALETTE.white };

function sectionHeading(text: string): Paragraph {
  return new Paragraph({
    spacing: { before: 260, after: 100 },
    border: {
      bottom: { style: BorderStyle.SINGLE, size: 12, color: REPORT_PALETTE.midnight },
    },
    children: [
      new TextRun({
        text: text.toUpperCase(),
        font: FONT,
        size: 19,
        bold: true,
        color: REPORT_PALETTE.midnight,
      }),
    ],
  });
}

function subHeading(text: string): Paragraph {
  return new Paragraph({
    spacing: { before: 160, after: 60 },
    children: [
      new TextRun({
        text,
        font: FONT,
        size: 19,
        bold: true,
        color: REPORT_PALETTE.midnightMid,
      }),
    ],
  });
}

function codeBox(command: string): Table {
  const lines = command.split("\n");
  return new Table({
    width: { size: 100, type: WidthType.PERCENTAGE },
    borders: {
      top: { style: BorderStyle.SINGLE, size: 4, color: REPORT_PALETTE.iceBorder },
      bottom: { style: BorderStyle.SINGLE, size: 4, color: REPORT_PALETTE.iceBorder },
      right: { style: BorderStyle.SINGLE, size: 4, color: REPORT_PALETTE.iceBorder },
      left: { style: BorderStyle.SINGLE, size: 16, color: REPORT_PALETTE.midnight },
    },
    rows: [
      new TableRow({
        children: [
          new TableCell({
            shading: { type: ShadingType.SOLID, color: REPORT_PALETTE.codeLightBg },
            margins: { top: 90, bottom: 90, left: 140, right: 120 },
            children: lines.map(
              (line) =>
                new Paragraph({
                  spacing: { before: 10, after: 10 },
                  children: [
                    new TextRun({
                      text: line || " ",
                      font: MONO,
                      size: 15,
                      color: REPORT_PALETTE.black,
                    }),
                  ],
                })
            ),
          }),
        ],
      }),
    ],
  });
}

export async function renderWordAssessment(b: AssessmentBundle): Promise<Buffer> {
  const { advisory: a, guidance } = b;
  const sev = getSeverityColors(a.severity);

  const children: Array<Paragraph | Table> = [];

  // 1. Midnight Blue Cover Header Banner
  children.push(
    new Table({
      width: { size: 100, type: WidthType.PERCENTAGE },
      borders: {
        top: NO_BORDER,
        bottom: { style: BorderStyle.SINGLE, size: 24, color: REPORT_PALETTE.royal },
        left: NO_BORDER,
        right: NO_BORDER,
      },
      rows: [
        new TableRow({
          children: [
            new TableCell({
              shading: { type: ShadingType.SOLID, color: REPORT_PALETTE.midnight },
              margins: { top: 240, bottom: 220, left: 260, right: 260 },
              children: [
                new Paragraph({
                  spacing: { after: 60 },
                  children: [
                    new TextRun({
                      text: "CVEPATCHRADAR  ·  CLIENT CVE ASSESSMENT REPORT",
                      font: FONT,
                      size: 16,
                      bold: true,
                      color: "93C5FD",
                    }),
                  ],
                }),
                new Paragraph({
                  spacing: { after: 80 },
                  children: [
                    new TextRun({
                      text: `${b.primaryId} — ${a.title}`,
                      font: FONT,
                      size: 30,
                      bold: true,
                      color: REPORT_PALETTE.white,
                    }),
                  ],
                }),
                new Paragraph({
                  children: [
                    new TextRun({
                      text: `Advisory: ${a.externalId}  ·  ${b.productLabel}${
                        b.versionChips.length ? ` (${b.versionChips.join(", ")})` : ""
                      }  ·  Generated ${b.generatedLabel}${
                        b.selectedRef ? `  ·  Target KB/Ref: ${b.selectedRef}` : ""
                      }`,
                      font: FONT,
                      size: 17,
                      color: "CBD5E1",
                    }),
                  ],
                }),
              ],
            }),
          ],
        }),
      ],
    })
  );

  children.push(new Paragraph({ spacing: { before: 120, after: 40 }, children: [] }));

  // 2. Executive KPI Grid (4 columns)
  const kpis: Array<[string, string, string, string]> = [
    ["SEVERITY", a.severity.toUpperCase(), sev.fg, sev.bg],
    ["CVSS SCORE", a.cvssScore !== null ? a.cvssScore.toFixed(1) : "N/A", REPORT_PALETTE.black, REPORT_PALETTE.iceBg],
    [
      "EPSS",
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

  children.push(
    new Table({
      width: { size: 100, type: WidthType.PERCENTAGE },
      borders: {
        top: HAIRLINE,
        bottom: HAIRLINE,
        left: HAIRLINE,
        right: HAIRLINE,
        insideVertical: HAIRLINE,
      },
      rows: [
        new TableRow({
          children: kpis.map(
            ([label, value, fg, bg]) =>
              new TableCell({
                width: { size: 25, type: WidthType.PERCENTAGE },
                shading: { type: ShadingType.SOLID, color: bg },
                borders: {
                  top: { style: BorderStyle.SINGLE, size: 18, color: fg },
                  bottom: HAIRLINE,
                  left: HAIRLINE,
                  right: HAIRLINE,
                },
                margins: { top: 100, bottom: 100, left: 100, right: 100 },
                children: [
                  new Paragraph({
                    alignment: AlignmentType.CENTER,
                    spacing: { after: 40 },
                    children: [
                      new TextRun({
                        text: label,
                        font: FONT,
                        size: 14,
                        bold: true,
                        color: REPORT_PALETTE.muted,
                      }),
                    ],
                  }),
                  new Paragraph({
                    alignment: AlignmentType.CENTER,
                    children: [
                      new TextRun({
                        text: value,
                        font: FONT,
                        size: 24,
                        bold: true,
                        color: fg,
                      }),
                    ],
                  }),
                ],
              })
          ),
        }),
      ],
    })
  );

  // 3. Executive Summary & Metadata Table
  children.push(sectionHeading("1. Executive Summary"));
  children.push(
    new Paragraph({
      spacing: { after: 120 },
      children: [
        new TextRun({
          text: a.summary || "No additional vendor summary provided.",
          font: FONT,
          size: 19,
          color: REPORT_PALETTE.black,
        }),
      ],
    })
  );

  // Recommended Action Callout
  children.push(
    new Table({
      width: { size: 100, type: WidthType.PERCENTAGE },
      borders: {
        top: HAIRLINE,
        bottom: HAIRLINE,
        right: HAIRLINE,
        left: { style: BorderStyle.SINGLE, size: 24, color: REPORT_PALETTE.royal },
      },
      rows: [
        new TableRow({
          children: [
            new TableCell({
              shading: { type: ShadingType.SOLID, color: REPORT_PALETTE.iceBg },
              margins: { top: 110, bottom: 110, left: 160, right: 160 },
              children: [
                new Paragraph({
                  spacing: { after: 40 },
                  children: [
                    new TextRun({
                      text: "RECOMMENDED CLIENT ACTION",
                      font: FONT,
                      size: 15,
                      bold: true,
                      color: REPORT_PALETTE.royal,
                    }),
                  ],
                }),
                new Paragraph({
                  children: [
                    new TextRun({
                      text: b.executiveRecommendation,
                      font: FONT,
                      size: 18,
                      color: REPORT_PALETTE.midnight,
                    }),
                  ],
                }),
              ],
            }),
          ],
        }),
      ],
    })
  );

  children.push(new Paragraph({ spacing: { after: 80 }, children: [] }));

  const metaRows: Array<[string, string, string, string]> = [
    ["CVE Published", a.cvePublishedAt ? formatDate(a.cvePublishedAt) : a.cves.length > 1 ? "Multi-CVE (see list)" : "Pending CNA / NVD", "Patch / KB Published", a.patchPublishedAt ? formatDate(a.patchPublishedAt) : "Not published yet"],
    ["Reboot Required", a.rebootRequired ? "Yes" : "No / Service Restart", "Triage Status", a.triageStatus],
    [b.patchScopeLabel, b.patchRefSummary, "SLA Posture", b.slaSummary],
    ["Referenced CVEs", a.cves.join(", ") || "—", "Data Source", a.sourceType.toUpperCase()],
  ];

  children.push(
    new Table({
      width: { size: 100, type: WidthType.PERCENTAGE },
      borders: {
        top: HAIRLINE,
        bottom: HAIRLINE,
        left: HAIRLINE,
        right: HAIRLINE,
        insideHorizontal: HAIRLINE,
        insideVertical: HAIRLINE,
      },
      rows: metaRows.map(
        ([l1, v1, l2, v2]) =>
          new TableRow({
            children: [
              new TableCell({
                width: { size: 20, type: WidthType.PERCENTAGE },
                shading: { type: ShadingType.SOLID, color: REPORT_PALETTE.iceBg },
                margins: { top: 65, bottom: 65, left: 100, right: 80 },
                children: [new Paragraph({ children: [new TextRun({ text: l1, font: FONT, size: 16, bold: true, color: REPORT_PALETTE.slate })] })],
              }),
              new TableCell({
                width: { size: 30, type: WidthType.PERCENTAGE },
                margins: { top: 65, bottom: 65, left: 100, right: 80 },
                children: [new Paragraph({ children: [new TextRun({ text: v1, font: FONT, size: 16, color: REPORT_PALETTE.black })] })],
              }),
              new TableCell({
                width: { size: 20, type: WidthType.PERCENTAGE },
                shading: { type: ShadingType.SOLID, color: REPORT_PALETTE.iceBg },
                margins: { top: 65, bottom: 65, left: 100, right: 80 },
                children: [new Paragraph({ children: [new TextRun({ text: l2, font: FONT, size: 16, bold: true, color: REPORT_PALETTE.slate })] })],
              }),
              new TableCell({
                width: { size: 30, type: WidthType.PERCENTAGE },
                margins: { top: 65, bottom: 65, left: 100, right: 80 },
                children: [new Paragraph({ children: [new TextRun({ text: v2, font: FONT, size: 16, color: REPORT_PALETTE.black })] })],
              }),
            ],
          })
      ),
    })
  );

  // 3b. CVSS v3 Score Breakdown & CWE Weaknesses
  if (b.cvssBreakdown) {
    children.push(
      new Paragraph({
        spacing: { before: 180, after: 80 },
        children: [
          new TextRun({
            text: `CVSS v${b.cvssBreakdown.version} Score Breakdown`,
            font: FONT,
            size: 20,
            bold: true,
            color: REPORT_PALETTE.midnight,
          }),
        ],
      }),
      new Table({
        width: { size: 100, type: WidthType.PERCENTAGE },
        borders: {
          top: HAIRLINE,
          bottom: HAIRLINE,
          left: HAIRLINE,
          right: HAIRLINE,
          insideHorizontal: HAIRLINE,
          insideVertical: HAIRLINE,
        },
        rows: [
          new TableRow({
            tableHeader: true,
            children: ["Metric", "Base", "Temporal", "Environmental"].map(
              (h, i) =>
                new TableCell({
                  width: { size: [34, 22, 22, 22][i], type: WidthType.PERCENTAGE },
                  shading: { type: ShadingType.SOLID, color: REPORT_PALETTE.midnight },
                  margins: { top: 70, bottom: 70, left: 90, right: 70 },
                  children: [
                    new Paragraph({
                      children: [
                        new TextRun({
                          text: h,
                          font: FONT,
                          size: 16,
                          bold: true,
                          color: REPORT_PALETTE.white,
                        }),
                      ],
                    }),
                  ],
                })
            ),
          }),
          ...b.cvssBreakdown.rows.map(
            (row, idx) =>
              new TableRow({
                children: [row.metric, row.base, row.temporal, row.environmental].map(
                  (val, ci) =>
                    new TableCell({
                      width: { size: [34, 22, 22, 22][ci], type: WidthType.PERCENTAGE },
                      shading:
                        idx === 0 || idx % 2 === 0
                          ? { type: ShadingType.SOLID, color: REPORT_PALETTE.iceBg }
                          : undefined,
                      margins: { top: 55, bottom: 55, left: 90, right: 70 },
                      children: [
                        new Paragraph({
                          children: [
                            new TextRun({
                              text: val,
                              font: ci === 0 ? FONT : MONO,
                              size: 16,
                              bold: idx === 0,
                              color:
                                ci <= 1 ? REPORT_PALETTE.black : REPORT_PALETTE.muted,
                            }),
                          ],
                        }),
                      ],
                    })
                ),
              })
          ),
        ],
      }),
      new Paragraph({
        shading: { type: ShadingType.SOLID, color: REPORT_PALETTE.codeLightBg },
        spacing: { before: 60, after: 80 },
        children: [
          new TextRun({
            text: "Vector: ",
            font: MONO,
            size: 15,
            bold: true,
            color: REPORT_PALETTE.slate,
          }),
          new TextRun({
            text: b.cvssBreakdown.vectorString,
            font: MONO,
            size: 15,
            color: REPORT_PALETTE.midnight,
          }),
        ],
      })
    );
  }

  if (b.cweList.length > 0) {
    children.push(
      new Paragraph({
        spacing: { before: 80, after: 100 },
        children: [
          new TextRun({
            text: "CWE Weaknesses: ",
            font: FONT,
            size: 17,
            bold: true,
            color: REPORT_PALETTE.slate,
          }),
          new TextRun({
            text: b.cweList.map((c) => c.label).join("  ·  "),
            font: MONO,
            size: 16,
            color: REPORT_PALETTE.midnight,
          }),
        ],
      })
    );
  }

  // 4. Per-Product KB / Patch Matrix
  children.push(sectionHeading("2. Per-Product Patch / KB Matrix"));
  if (a.remediations.length > 0) {
    children.push(
      new Table({
        width: { size: 100, type: WidthType.PERCENTAGE },
        borders: {
          top: HAIRLINE,
          bottom: HAIRLINE,
          left: HAIRLINE,
          right: HAIRLINE,
          insideHorizontal: HAIRLINE,
          insideVertical: HAIRLINE,
        },
        rows: [
          new TableRow({
            tableHeader: true,
            children: ["Product / OS", "KB / Advisory", "Fixed Build / Pkg", "KB Published", "Restart"].map(
              (h, i) =>
                new TableCell({
                  width: { size: [33, 18, 25, 14, 10][i], type: WidthType.PERCENTAGE },
                  shading: { type: ShadingType.SOLID, color: REPORT_PALETTE.midnight },
                  margins: { top: 80, bottom: 80, left: 80, right: 70 },
                  children: [
                    new Paragraph({
                      children: [
                        new TextRun({
                          text: h,
                          font: FONT,
                          size: 15,
                          bold: true,
                          color: REPORT_PALETTE.white,
                        }),
                      ],
                    }),
                  ],
                })
            ),
          }),
          ...a.remediations.map(
            (rem, idx) =>
              new TableRow({
                children: [
                  new TableCell({
                    shading: { type: ShadingType.SOLID, color: idx % 2 === 1 ? REPORT_PALETTE.iceBg : REPORT_PALETTE.white },
                    margins: { top: 60, bottom: 60, left: 80, right: 70 },
                    children: [new Paragraph({ children: [new TextRun({ text: rem.product, font: FONT, size: 15, color: REPORT_PALETTE.black })] })],
                  }),
                  new TableCell({
                    shading: { type: ShadingType.SOLID, color: idx % 2 === 1 ? REPORT_PALETTE.iceBg : REPORT_PALETTE.white },
                    margins: { top: 60, bottom: 60, left: 80, right: 70 },
                    children: [
                      new Paragraph({
                        children: [
                          new TextRun({ text: rem.kbOrAdvisory, font: MONO, size: 14.5, bold: true, color: REPORT_PALETTE.royal }),
                          ...(rem.releaseType
                            ? [new TextRun({ text: ` (${rem.releaseType === "Out-of-band" ? "OOB" : rem.releaseType})`, font: FONT, size: 13, bold: true, color: "92400E" })]
                            : []),
                        ],
                      }),
                    ],
                  }),
                  new TableCell({
                    shading: { type: ShadingType.SOLID, color: idx % 2 === 1 ? REPORT_PALETTE.iceBg : REPORT_PALETTE.white },
                    margins: { top: 60, bottom: 60, left: 80, right: 70 },
                    children: [new Paragraph({ children: [new TextRun({ text: rem.fixedBuild || "—", font: MONO, size: 14, color: REPORT_PALETTE.slate })] })],
                  }),
                  new TableCell({
                    shading: { type: ShadingType.SOLID, color: idx % 2 === 1 ? REPORT_PALETTE.iceBg : REPORT_PALETTE.white },
                    margins: { top: 60, bottom: 60, left: 80, right: 70 },
                    children: [new Paragraph({ children: [new TextRun({ text: rem.publishedDate ? formatDate(rem.publishedDate) : "—", font: FONT, size: 14.5, color: REPORT_PALETTE.slate })] })],
                  }),
                  new TableCell({
                    shading: { type: ShadingType.SOLID, color: idx % 2 === 1 ? REPORT_PALETTE.iceBg : REPORT_PALETTE.white },
                    margins: { top: 60, bottom: 60, left: 80, right: 70 },
                    children: [new Paragraph({ children: [new TextRun({ text: rem.restartRequired || "—", font: FONT, size: 14.5, color: REPORT_PALETTE.slate })] })],
                  }),
                ],
              })
          ),
        ],
      })
    );
  } else {
    children.push(
      new Paragraph({
        spacing: { after: 80 },
        children: [
          new TextRun({
            text:
              a.kbId || a.patchVersion
                ? `Primary patch target: ${a.kbId || a.patchVersion}. Packages: ${a.affectedPackages.join(", ") || "—"}.`
                : "No official vendor patch is published in this feed yet. Continue monitoring and apply compensating controls.",
            font: FONT,
            size: 18,
            italics: true,
            color: REPORT_PALETTE.slate,
          }),
        ],
      })
    );
  }

  // 5. Patch Deployment & Execution Guidance
  children.push(sectionHeading("3. Patch Deployment & Execution Guidance"));
  children.push(
    new Paragraph({
      spacing: { after: 80 },
      children: [
        new TextRun({ text: `Platform: `, font: FONT, size: 17, bold: true, color: REPORT_PALETTE.midnight }),
        new TextRun({ text: `${guidance.platform}   ·   Target: ${guidance.advisoryRef}   ·   Est. Window: ${guidance.estimatedDowntime}`, font: FONT, size: 17, color: REPORT_PALETTE.slate }),
      ],
    })
  );

  children.push(subHeading("3.1 Pre-Patch Checks"));
  for (const c of guidance.preChecks) {
    children.push(new Paragraph({ spacing: { before: 80, after: 30 }, children: [new TextRun({ text: c.label, font: FONT, size: 17, bold: true, color: REPORT_PALETTE.black })] }));
    children.push(codeBox(c.command));
  }

  children.push(subHeading("3.2 Deployment Methods"));
  for (const m of guidance.methods) {
    children.push(
      new Paragraph({
        spacing: { before: 110, after: 30 },
        children: [
          new TextRun({ text: `${m.name} `, font: FONT, size: 17.5, bold: true, color: REPORT_PALETTE.midnight }),
          new TextRun({ text: `[${m.badge}] — ${m.bestFor}`, font: FONT, size: 15.5, color: REPORT_PALETTE.muted }),
        ],
      })
    );
    for (const c of m.commands) {
      children.push(new Paragraph({ spacing: { before: 50, after: 25 }, children: [new TextRun({ text: c.label, font: FONT, size: 16, bold: true, color: REPORT_PALETTE.slate })] }));
      children.push(codeBox(c.command));
    }
  }

  children.push(subHeading("3.3 Post-Patch Verification"));
  for (const c of guidance.verification) {
    children.push(new Paragraph({ spacing: { before: 70, after: 25 }, children: [new TextRun({ text: c.label, font: FONT, size: 16.5, bold: true, color: REPORT_PALETTE.black })] }));
    children.push(codeBox(c.command));
  }

  children.push(subHeading("3.4 Rollback Plan"));
  for (const c of guidance.rollback) {
    children.push(new Paragraph({ spacing: { before: 70, after: 25 }, children: [new TextRun({ text: c.label, font: FONT, size: 16.5, bold: true, color: REPORT_PALETTE.black })] }));
    children.push(codeBox(c.command));
  }

  // 6. Notes & References
  if (b.notes.length > 0) {
    children.push(sectionHeading("4. Analyst Notes"));
    for (const n of b.notes) {
      children.push(
        new Paragraph({
          spacing: { before: 50, after: 50 },
          children: [
            new TextRun({ text: `${n.author} (${formatDateTime(n.createdAt)}): `, font: FONT, size: 17, bold: true, color: REPORT_PALETTE.midnight }),
            new TextRun({ text: n.content, font: FONT, size: 17, color: REPORT_PALETTE.black }),
          ],
        })
      );
    }
  }

  children.push(sectionHeading(b.notes.length > 0 ? "5. References" : "4. References"));
  for (const ref of b.referenceLinks) {
    children.push(
      new Paragraph({
        spacing: { before: 30, after: 30 },
        children: [
          new TextRun({ text: `${ref.label}: `, font: FONT, size: 16.5, bold: true, color: REPORT_PALETTE.slate }),
          new ExternalHyperlink({
            link: ref.url,
            children: [
              new TextRun({
                text: ref.url,
                font: FONT,
                size: 16,
                color: REPORT_PALETTE.royal,
                underline: {},
              }),
            ],
          }),
        ],
      })
    );
  }

  const doc = new Document({
    styles: {
      default: {
        document: {
          run: { font: FONT, size: 19, color: REPORT_PALETTE.black },
        },
      },
    },
    sections: [
      {
        properties: {
          page: { margin: { top: 720, bottom: 720, left: 720, right: 720 } },
        },
        headers: {
          default: new Header({
            children: [
              new Paragraph({
                alignment: AlignmentType.RIGHT,
                children: [
                  new TextRun({
                    text: `CVEPatchRadar  ·  ${b.primaryId} Assessment`,
                    font: FONT,
                    size: 14,
                    color: REPORT_PALETTE.muted,
                  }),
                ],
              }),
            ],
          }),
        },
        footers: {
          default: new Footer({
            children: [
              new Paragraph({
                alignment: AlignmentType.CENTER,
                children: [
                  new TextRun({ text: `Confidential  ·  Generated ${b.generatedLabel}  ·  Page `, font: FONT, size: 14, color: REPORT_PALETTE.muted }),
                  new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: 14, color: REPORT_PALETTE.muted }),
                  new TextRun({ text: " of ", font: FONT, size: 14, color: REPORT_PALETTE.muted }),
                  new TextRun({ children: [PageNumber.TOTAL_PAGES], font: FONT, size: 14, color: REPORT_PALETTE.muted }),
                ],
              }),
            ],
          }),
        },
        children,
      },
    ],
  });

  return await Packer.toBuffer(doc);
}
