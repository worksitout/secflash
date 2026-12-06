// DetectionParts: what a Detections row adds to the Monitoring row and panel (MonitorRows `parts`):
// Mark as expected or Bring back, and the panel's body: what happened, how sure that kind of
// detection is, the ATT&CK technique linking to MITRE's page, then the code's guide (why it
// matters, what to check, when it's your own work).
// Uses: api/expected, MarkExpected, codes/CodeGuide, report/Codes (AttackChip), lib/detections
// (SURE), lib/issueCodes, MonitorRows (RowParts). Used by: DetectionsPage.
import { setDetectionExpected } from '@/api/expected'
import { CodeGuide, Part } from '@/components/codes/CodeGuide'
import { bringBack, markWithUndo, RowAction } from '@/components/MarkExpected'
import { AttackChip } from '@/components/report/Codes'
import { SURE } from '@/lib/detections'
import { codeInfo } from '@/lib/issueCodes'
import type { RowParts } from './MonitorRows'

export const DETECTION_PARTS: RowParts = {
  action: (row, onGone, labelled) => {
    const d = row.detection
    if (!d) return null
    const set = (expected: boolean) => setDetectionExpected(d.id, expected)
    const back = d.status === 'expected'
    return (
      <RowAction
        back={back}
        labelled={labelled}
        onClick={() => (back ? bringBack(set, onGone) : markWithUndo(set, onGone))}
      />
    )
  },
  body: (row) => {
    const d = row.detection
    if (!d) return null
    return (
      <div className="grid gap-6" data-detection={d.id}>
        <Part title="What happened">
          <p className="text-sm leading-relaxed">{d.detail}</p>
          <p className="font-mono text-xs text-muted [overflow-wrap:anywhere]">{d.item}</p>
        </Part>
        <Part title="How sure">
          <p className="text-sm leading-relaxed">
            <span className="font-medium">{SURE[d.confidence] ?? d.confidence}.</span>{' '}
            {d.confidence_note}
          </p>
        </Part>
        {d.techniques.length > 0 && (
          <Part title="Technique">
            <ul className="grid gap-1.5 text-sm">
              {d.techniques.map((t) => (
                <li key={t.id} className="flex items-center gap-2">
                  <AttackChip id={t.id} />
                  {t.name}
                </li>
              ))}
            </ul>
          </Part>
        )}
        <CodeGuide c={codeInfo(d.code)} stepsTitle="What to check" />
      </div>
    )
  },
}
