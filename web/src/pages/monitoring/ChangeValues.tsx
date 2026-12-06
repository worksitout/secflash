// ChangeValues: the panel body of a change the hourly look saw on an app itself: the value at the
// last look and the value now, in mono, one per line as the API sends them.
// Uses: codes/CodeGuide (Part). Used by: MonitorRows.
import { Part } from '@/components/codes/CodeGuide'

function Value({ text }: { text: string }) {
  return (
    <pre className="overflow-x-auto rounded-md border border-line bg-raised p-4 font-mono text-[0.8125rem] leading-relaxed break-words whitespace-pre-wrap">
      {text}
    </pre>
  )
}

export function ChangeValues({ change }: { change: { old: string; new: string } }) {
  return (
    <div className="grid gap-6">
      <Part title="Before">
        <Value text={change.old} />
      </Part>
      <Part title="Now">
        <Value text={change.new} />
      </Part>
    </div>
  )
}
