// A self-contained SVG badge: no web fonts or external references, so it renders
// the same inside a README image proxy.

const ENTITIES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&apos;",
};
const escape = (text: string) => text.replace(/[&<>"']/g, (c) => ENTITIES[c] ?? c);

export function gradeColor(grade: string): string {
  if (grade.startsWith("A")) return "#157F4A";
  if (grade === "B" || grade === "C") return "#B45309";
  if (grade === "D" || grade === "F") return "#B9380D";
  return "#585A61";
}

export interface BadgeScan {
  grade: string;
  score: number;
  partial: boolean;
  scanned_at: string;
  findings: { severity: string }[];
}

/**
 * What a stored scan supports saying: a static pass on a date. "No findings" is
 * not a certificate, so a clean scan is never shown as a grade.
 */
export function badgeValue(scan: BadgeScan): { value: string; color: string } {
  const clean = scan.findings.every((f) => f.severity === "info");
  const parts = [
    clean ? "Static · 0 findings" : `${scan.grade} ${scan.score}/100`,
    scan.scanned_at.slice(0, 10),
    ...(scan.partial ? ["partial"] : []),
  ];
  const color = !clean ? gradeColor(scan.grade) : gradeColor(scan.partial ? "C" : "A");
  return { value: parts.join(" · "), color };
}

/** `textLength` pins the layout whatever font renders it. */
export function badgeSvg(value: string, color: string = gradeColor("?")): string {
  const left = 52;
  const valueWidth = value.length * 7;
  const right = valueWidth + 18;
  const width = left + right;
  const label = escape(`tenon: ${value}`);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="22" role="img" aria-label="${label}">
<title>${label}</title>
<rect width="${width}" height="22" rx="3" fill="#16171A"/>
<rect x="${left}" width="${right}" height="22" rx="3" fill="${color}"/>
<rect x="${left}" width="4" height="22" fill="${color}"/>
<g fill="#FFFFFF" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="11">
<text x="9" y="15" textLength="34">tenon</text>
<text x="${left + 9}" y="15" textLength="${valueWidth}" lengthAdjust="spacingAndGlyphs">${escape(value)}</text>
</g>
</svg>`;
}
