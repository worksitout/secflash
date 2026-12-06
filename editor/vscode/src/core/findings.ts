// Turns check_file's answer into findings the add-on can show: line, code, category, severity,
// what, fix and confidence per place, plus whether the check was complete. Anything malformed is
// dropped, and every text is cut to a sane length. Keys already come back masked from SecFlash.
// Uses: nothing. Used by: src/checker.ts, src/diagnostics.ts, src/test/unit/findings.test.ts.

export interface Finding {
  line: number | null; // 1-based, or null when the finding is about the whole file
  code: string; // the SF code, such as SF-SEC-704
  category: string;
  severity: string; // critical, high, medium, low or info
  what: string;
  fix: string;
  confidence: string;
}

export interface CheckAnswer {
  findings: Finding[];
  complete: boolean; // false when the Opengrep part did not run: an empty list is then no proof
  inScope: boolean;
  opengrep: string;
  language: string;
  note: string;
}

export type Level = 'error' | 'warning' | 'information';

const MAX_FINDINGS = 200;
const MAX_TEXT = 1000;

function text(v: unknown, max = MAX_TEXT): string {
  return typeof v === 'string' ? v.slice(0, max) : '';
}

/** How a severity shows in the editor; null for one that isn't a problem (ok). */
export function levelOf(severity: string): Level | null {
  switch (severity.toLowerCase()) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
    case 'info':
      return 'information';
    default:
      return null;
  }
}

function finding(row: unknown): Finding | null {
  if (!row || typeof row !== 'object') return null;
  const r = row as Record<string, unknown>;
  const severity = text(r.severity, 20);
  const what = text(r.what);
  if (!what || levelOf(severity) === null) return null;
  const line = typeof r.line === 'number' && Number.isInteger(r.line) && r.line > 0 ? r.line : null;
  return {
    line,
    code: text(r.code, 40),
    category: text(r.category, 200),
    severity: severity.toLowerCase(),
    what,
    fix: text(r.fix),
    confidence: text(r.confidence, 40),
  };
}

/** check_file's value as a CheckAnswer; throws when it isn't an object. */
export function parseAnswer(data: unknown): CheckAnswer {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error("SecFlash sent an answer to check_file this add-on doesn't understand.");
  }
  const d = data as Record<string, unknown>;
  const rows = Array.isArray(d.findings) ? d.findings : [];
  const findings = rows.map(finding).filter((f): f is Finding => f !== null).slice(0, MAX_FINDINGS);
  return {
    findings,
    complete: d.complete !== false,
    inScope: d.in_scope !== false,
    opengrep: text(d.opengrep, 40),
    language: text(d.language, 40),
    note: text(d.note, 2000),
  };
}
