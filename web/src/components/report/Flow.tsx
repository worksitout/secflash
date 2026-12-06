// FlowBlock: a code finding's data flows, a group inside the Evidence container (no box of its own;
// places are divided by a hairline). Per place a short vertical list, in order: Comes in, Passes
// through, Ends up, each a mono file:line that opens that line on GitHub. The dots and the connector
// are drawn with borders, so they also show in the report's PDF (browsers drop backgrounds in print).
// Uses: report/flowFormat. Used by: report/Evidence, pages/issues/IssuePage.
import { FLOW_LABEL, type FlowStep, type PlaceFlow, skippedText } from './flowFormat'

const ROW = 'flex min-w-0 gap-3'
// A row that has another under it is taller than its text, and its line runs on to the next dot.
const JOINED = `${ROW} min-h-7`
const LABEL = 'w-28 shrink-0 text-xs leading-[1.375rem] text-muted'

function Rail({ joined }: { joined: boolean }) {
  return (
    <span aria-hidden className="flex w-1.5 shrink-0 flex-col items-center">
      <span className="mt-2 size-1.5 shrink-0 rounded-full border-[3px] border-muted" />
      {joined && <span className="mt-1 -mb-1 w-0 flex-1 border-l border-line" />}
    </span>
  )
}

function Where({ step }: { step: FlowStep }) {
  const text = `${step.file}:${step.line}`
  const cls = 'min-w-0 font-mono text-[0.7812rem] leading-[1.375rem] [overflow-wrap:anywhere]'
  if (!step.href) return <span className={cls}>{text}</span>
  return (
    <a
      href={step.href}
      target="_blank"
      rel="noopener noreferrer"
      className={`${cls} text-link underline underline-offset-2 hover:text-fg`}
    >
      {text}
    </a>
  )
}

function Place({ flow }: { flow: PlaceFlow }) {
  const last = flow.steps.length - 1
  return (
    <div className="min-w-0" data-flow-place={flow.line}>
      <div className="mb-1 text-[0.8125rem] font-semibold text-fg">Line {flow.line}</div>
      <ol>
        {flow.steps.map((step, i) => (
          <li key={i}>
            {/* What was left out sits between the last listed step and the end. */}
            {i === last && flow.skipped > 0 && (
              <div className={JOINED}>
                <span aria-hidden className="flex w-1.5 shrink-0 justify-center">
                  <span className="-mb-1 w-0 border-l border-line" />
                </span>
                <span className="text-xs leading-[1.375rem] text-muted">
                  {skippedText(flow.skipped)}
                </span>
              </div>
            )}
            <div className={i === last ? ROW : JOINED} data-flow-step={step.kind}>
              <Rail joined={i !== last} />
              <span className={LABEL}>{FLOW_LABEL[step.kind]}</span>
              <Where step={step} />
            </div>
          </li>
        ))}
      </ol>
    </div>
  )
}

export function FlowBlock({ flows }: { flows: PlaceFlow[] }) {
  if (flows.length === 0) return null
  return (
    <div className="min-w-0 break-inside-avoid" data-evidence-block data-flow>
      <div className="mb-1 text-xs text-muted">Data flow</div>
      <div className="grid gap-3 [&>*+*]:border-t [&>*+*]:border-line [&>*+*]:pt-3">
        {flows.map((flow) => (
          <Place key={flow.line} flow={flow} />
        ))}
      </div>
    </div>
  )
}
