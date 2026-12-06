// Confidence levels of an issue (how sure it is true): their order, words and numbers, the issue
// order every list shares (most severe first, then most confident), the level filter's URL value
// (?confidence=weak,plausible) and the count line of a report ("3 proven, 6 strong").
// Uses: nothing. Used by: components/Confidence, lib/issueFilters, pages/app/PrivacySection,
// components/report (Overview, FindingBody), pages/render/CustomerReport, demo fixtures.

/** Strongest first, the order they are listed and counted in. */
export const CONFIDENCE_LEVELS = ['proven', 'strong', 'plausible', 'weak'] as const
export type ConfidenceLevel = (typeof CONFIDENCE_LEVELS)[number]

const BARS: Record<ConfidenceLevel, number> = { proven: 4, strong: 3, plausible: 2, weak: 1 }
const SEVERITY_RANK: Record<string, number> = { critical: 0, medium: 1, info: 2 }

export function isConfidence(v: unknown): v is ConfidenceLevel {
  return typeof v === 'string' && (CONFIDENCE_LEVELS as readonly string[]).includes(v)
}

/** How many of the four bars are filled; 0 for a value that isn't a level. */
export function confidenceBars(level: string | null | undefined): number {
  return isConfidence(level) ? BARS[level] : 0
}

export function confidenceLabel(level: string): string {
  return level ? level[0].toUpperCase() + level.slice(1) : ''
}

/** Most severe first and, within one severity, most confident first. Equal ones keep their order. */
export function byIssueOrder(
  a: { severity: string; confidence?: string | null },
  b: { severity: string; confidence?: string | null },
): number {
  const sev = (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9)
  return sev || confidenceBars(b.confidence) - confidenceBars(a.confidence)
}

/** The levels picked in the URL value, in the fixed order, unknown words dropped. */
export function readConfidence(value: string | null | undefined): ConfidenceLevel[] {
  const asked = (value ?? '').toLowerCase().split(',')
  return CONFIDENCE_LEVELS.filter((l) => asked.includes(l))
}

export function writeConfidence(levels: readonly string[]): string {
  return CONFIDENCE_LEVELS.filter((l) => levels.includes(l)).join(',')
}

/** "3 proven, 6 strong, 3 plausible" for counts per level; "" when there is nothing to count. */
export function confidenceCounts(counts: Partial<Record<string, number>> | undefined): string {
  return CONFIDENCE_LEVELS.filter((l) => (counts?.[l] ?? 0) > 0)
    .map((l) => `${counts?.[l]} ${l}`)
    .join(', ')
}

/** Counts per level of a list of issues or report rows. */
export function countConfidence(rows: { confidence?: string | null }[]): Record<string, number> {
  const out: Record<string, number> = {}
  for (const r of rows) if (isConfidence(r.confidence)) out[r.confidence] = (out[r.confidence] ?? 0) + 1
  return out
}
