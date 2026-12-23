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

/** `tenon | A+ 100/100`. `textLength` pins the layout whatever font renders it. */
export function badgeSvg(grade: string, detail: string): string {
  const value = `${grade} ${detail}`.trim();
  const left = 52;
  const valueWidth = value.length * 7;
  const right = valueWidth + 18;
  const width = left + right;
  const label = escape(`tenon: ${value}`);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="22" role="img" aria-label="${label}">
<title>${label}</title>
<rect width="${width}" height="22" rx="3" fill="#16171A"/>
<rect x="${left}" width="${right}" height="22" rx="3" fill="${gradeColor(grade)}"/>
<rect x="${left}" width="4" height="22" fill="${gradeColor(grade)}"/>
<g fill="#FFFFFF" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="11">
<text x="9" y="15" textLength="34">tenon</text>
<text x="${left + 9}" y="15" textLength="${valueWidth}" lengthAdjust="spacingAndGlyphs">${escape(value)}</text>
</g>
</svg>`;
}
