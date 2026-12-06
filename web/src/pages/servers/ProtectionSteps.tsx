// ProtectionSteps: a numbered list of commands to copy and run yourself, each with its one-line
// label. One step shows no number; a step with no command is only its label.
// Uses: CopyButton (CodeBlock). Used by: ProtectionCards ("How to turn on"), WatchParts (the
// restore test), the Protections page's pop-up (ToolDialog).
import { CopyButton } from '@/components/CodeBlock'

export type Step = { label: string; cmd: string }

export function ProtectionSteps({ steps }: { steps: Step[] }) {
  return (
    <ol className="mt-2 space-y-3">
      {steps.map((step, i) => (
        <li key={step.label + step.cmd}>
          <div className="text-sm text-fg">
            {steps.length > 1 && <span className="text-muted">{i + 1}. </span>}
            {step.label}
          </div>
          {step.cmd && (
            <div className="mt-1 flex items-start gap-2">
              <pre className="min-w-0 flex-1 overflow-x-auto rounded-md bg-raised px-2 py-1.5 font-mono text-xs whitespace-pre-wrap break-all text-fg">
                {step.cmd}
              </pre>
              <CopyButton text={step.cmd} />
            </div>
          )}
        </li>
      ))}
    </ol>
  )
}
