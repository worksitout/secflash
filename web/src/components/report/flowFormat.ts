// A code finding's data flows, read from its evidence: per place (the line of the dangerous call),
// the ordered steps from where request data comes in to where it ends up, each a file and line.
// A step in the finding's own file gets the link to its line at the scanned commit on the repo's
// host (GitHub, GitLab or Bitbucket: lib/repoHost), built
// from the finding's own link (the code scan follows data inside one file only). flowText() is the
// same flow as plain lines, the way the API's evidence text writes it.
// Uses: lib/repoHost. Used by: report (Flow, Evidence), demo/fixtures/report-rows.
import { isFileLink, lineLink } from '@/lib/repoHost'

export type FlowKind = 'source' | 'step' | 'sink'

export interface FlowStep {
  kind: FlowKind
  file: string
  line: number
  /** The line on GitHub, when the step is in the finding's file. */
  href?: string
}

export interface PlaceFlow {
  /** The place: the line of the dangerous call. */
  line: number
  steps: FlowStep[]
  /** Places the data passes through that weren't stored. */
  skipped: number
}

export const FLOW_LABEL: Record<FlowKind, string> = {
  source: 'Comes in',
  step: 'Passes through',
  sink: 'Ends up',
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const isKind = (v: unknown): v is FlowKind => typeof v === 'string' && v in FLOW_LABEL

export function skippedText(n: number): string {
  return `${n} more step${n === 1 ? '' : 's'} not listed`
}

/** The flows stored in a finding's evidence; anything malformed is left out. */
export function placeFlows(evidence: unknown): PlaceFlow[] {
  if (!isRecord(evidence) || !Array.isArray(evidence.flows)) return []
  const link = typeof evidence.link === 'string' ? evidence.link : ''
  const base = isFileLink(link) ? link : ''
  const out: PlaceFlow[] = []
  for (const flow of evidence.flows) {
    if (!isRecord(flow) || !Array.isArray(flow.steps)) continue
    const steps: FlowStep[] = []
    for (const s of flow.steps) {
      if (!isRecord(s) || !isKind(s.kind) || typeof s.file !== 'string') continue
      if (typeof s.line !== 'number') continue
      const href = base && s.file === evidence.file ? lineLink(base, s.line) : undefined
      steps.push({ kind: s.kind, file: s.file, line: s.line, href })
    }
    if (steps.length === 0) continue
    out.push({
      line: typeof flow.line === 'number' ? flow.line : 0,
      steps,
      skipped: typeof flow.skipped === 'number' ? flow.skipped : 0,
    })
  }
  return out
}

/** The flows as plain lines, one step per line under the place they lead to. */
export function flowText(evidence: unknown): string {
  return placeFlows(evidence)
    .flatMap((f) => [
      `flow to line ${f.line}:`,
      ...f.steps.map((s) => `  ${FLOW_LABEL[s.kind]}: ${s.file}:${s.line}`),
      ...(f.skipped ? [`  (${skippedText(f.skipped)})`] : []),
    ])
    .join('\n')
}
