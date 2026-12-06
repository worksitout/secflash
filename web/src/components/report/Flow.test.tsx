// Tests for a code finding's data flow (report/flowFormat, report/Flow, inside report/Evidence):
// the steps show in order with their labels, each a link to its line on GitHub at the scanned
// commit; the raw "flows" key never shows; a place without a flow adds nothing; malformed flows
// are left out; and the demo has a code finding with a flow.
// Uses: vitest, @testing-library/react, report (Evidence, evidenceFormat, flowFormat), demo seeds.
// Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import { SHOP_SEEDS } from '@/demo/fixtures/seeds-shop'
import { type EvidenceRow, EvidenceBlock } from './Evidence'
import { formatEvidence } from './evidenceFormat'
import { flowText, placeFlows } from './flowFormat'

const FILE = 'src/routes/users.js'
const BLOB = `https://github.com/me/shop/blob/abc123def4567890/${FILE}`
const step = (kind: string, line: number, file = FILE) => ({ kind, file, line })

function row(evidence: Record<string, unknown>): EvidenceRow {
  return { evidence, check_id: 'code.pattern.sql', source: 'code_scan', locations: [], count: 1 }
}

const evidence = {
  tool: 'opengrep',
  file: FILE,
  line: 16,
  lines: [16, 30],
  link: `${BLOB}#L16`,
  flows: [{ line: 16, steps: [step('source', 20), step('step', 15), step('sink', 16)] }],
}

describe('Flow', () => {
  it('reads the steps in order and links each to its line', () => {
    const [flow] = placeFlows(evidence)
    expect(flow.line).toBe(16)
    expect(flow.steps.map((s) => [s.kind, s.line, s.href])).toEqual([
      ['source', 20, `${BLOB}#L20`],
      ['step', 15, `${BLOB}#L15`],
      ['sink', 16, `${BLOB}#L16`],
    ])
  })

  it('leaves out what it cannot read, and links only inside the finding’s file', () => {
    expect(placeFlows(null)).toEqual([])
    expect(placeFlows({ flows: 'x' })).toEqual([])
    expect(
      placeFlows({ flows: [1, { steps: 'x' }, { line: 3, steps: [step('other', 1)] }] }),
    ).toEqual([])
    const [other] = placeFlows({
      ...evidence,
      flows: [{ line: 9, steps: [step('source', 2, 'src/other.js'), step('sink', 9)] }],
    })
    expect(other.steps.map((s) => s.href)).toEqual([undefined, `${BLOB}#L9`])
    const [plain] = placeFlows({ ...evidence, link: 'javascript:alert(1)' })
    expect(plain.steps.every((s) => s.href === undefined)).toBe(true)
  })

  it('shows the flow as labelled steps, not as a raw key', () => {
    render(<EvidenceBlock row={row(evidence)} />)
    const place = document.querySelector('[data-flow] [data-flow-place="16"]') as HTMLElement
    expect(within(place).getByText('Line 16')).toBeInTheDocument()
    const steps = [...place.querySelectorAll('[data-flow-step]')]
    expect(steps.map((s) => s.textContent)).toEqual([
      `Comes in${FILE}:20`,
      `Passes through${FILE}:15`,
      `Ends up${FILE}:16`,
    ])
    const link = within(place).getByRole('link', { name: `${FILE}:20` })
    expect(link).toHaveAttribute('href', `${BLOB}#L20`)
    expect(link).toHaveAttribute('rel', 'noopener noreferrer')
    expect(link).toHaveClass('font-mono')
    expect(screen.queryByText('Flows')).not.toBeInTheDocument()
    expect(JSON.stringify(formatEvidence(row(evidence)))).not.toContain('"kind"')
  })

  it('is a group of the Evidence container, not a card inside it', () => {
    const two = {
      ...evidence,
      flows: [...evidence.flows, { line: 30, steps: [step('source', 28), step('sink', 30)] }],
    }
    const { container } = render(<EvidenceBlock row={row(two)} flat />)
    const box = container.querySelector('[data-evidence]') as HTMLElement
    const flow = box.querySelector('[data-flow]') as HTMLElement
    expect(flow).not.toBeNull()
    for (const el of [flow, ...flow.querySelectorAll('*')]) {
      expect(el).not.toHaveClass('border')
      expect(el).not.toHaveClass('rounded-md')
      expect(el.className).not.toMatch(/\bbg-/)
    }
    // Two places: a hairline between them.
    const places = flow.querySelectorAll('[data-flow-place]')
    expect(places).toHaveLength(2)
    expect(places[0].parentElement!.className).toContain('[&>*+*]:border-t')
  })

  it('says how many steps a long flow left out, before the end', () => {
    const long = { ...evidence, flows: [{ ...evidence.flows[0], skipped: 4 }] }
    render(<EvidenceBlock row={row(long)} />)
    const place = document.querySelector('[data-flow-place="16"]') as HTMLElement
    const items = [...place.querySelectorAll('li')]
    expect(items[items.length - 1].textContent).toBe(
      `4 more steps not listed` + `Ends up${FILE}:16`,
    )
  })

  it('adds nothing to a finding without a flow', () => {
    const noFlow = { ...evidence, flows: undefined }
    render(<EvidenceBlock row={row(noFlow)} />)
    expect(document.querySelector('[data-flow]')).toBeNull()
    expect(screen.getByText('File')).toBeInTheDocument()
  })

  it('writes the flow as plain lines for the fix prompt', () => {
    expect(flowText({ ...evidence, flows: [{ ...evidence.flows[0], skipped: 1 }] })).toBe(
      [
        'flow to line 16:',
        `  Comes in: ${FILE}:20`,
        `  Passes through: ${FILE}:15`,
        `  Ends up: ${FILE}:16`,
        '  (1 more step not listed)',
      ].join('\n'),
    )
  })

  it('the demo has a code finding with a flow', () => {
    const seed = SHOP_SEEDS.find((s) => s.check_id === 'code.pattern.sql')!
    const [flow] = placeFlows(seed.evidence)
    expect(flow.steps[0].kind).toBe('source')
    expect(flow.steps[flow.steps.length - 1]).toMatchObject({ kind: 'sink', line: 42 })
    expect(flow.steps.every((s) => s.href?.startsWith('https://github.com/'))).toBe(true)
  })
})
