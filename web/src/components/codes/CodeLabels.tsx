// The Labels section of an issue: the labels its SF code carries as chips (OWASP Top 10, CWE, NIST
// SP 800-53, MITRE ATT&CK), then one line per label with its id, its name and the list it comes
// from. Nothing when the code has no label.
// Uses: lib/issueCodes, report/Codes (the chips). Used by: pages/issues/IssuePage.
import {
  ATTACK_TITLE,
  ATTACK_VERSION,
  attackInfo,
  codeInfo,
  CWE_TITLE,
  CWE_VERSION,
  cweInfo,
  NIST_TITLE,
  nistInfo,
  OWASP_EDITION,
  OWASP_TITLE,
  owaspInfo,
} from '@/lib/issueCodes'
import { AttackChip, CweChip, NistChip, OwaspChip } from '@/components/report/Codes'

/** The chips here are a step larger than in a list, in the accent colour. */
const LABEL_CHIP =
  'h-6 border-accent-line bg-accent-surface px-2 text-accent hover:border-accent hover:text-accent'

interface Line {
  key: string
  id: string
  name: string
  list: string
}

/** One line per label of the code, in chip order. */
export function labelLines(code: string): Line[] {
  const c = codeInfo(code)
  if (!c) return []
  const lines: Line[] = []
  for (const id of c.owasp) {
    const o = owaspInfo(id)
    if (o)
      lines.push({
        key: `o${id}`,
        id: `OWASP ${o.id}:${OWASP_EDITION}`,
        name: o.name,
        list: OWASP_TITLE,
      })
  }
  for (const n of c.cwe) {
    const w = cweInfo(n)
    if (w)
      lines.push({
        key: `c${n}`,
        id: `CWE-${n}`,
        name: w.name,
        list: `${CWE_TITLE} ${CWE_VERSION}`,
      })
  }
  for (const id of c.nist) {
    const x = nistInfo(id)
    if (x) lines.push({ key: `n${id}`, id, name: x.name, list: NIST_TITLE })
  }
  for (const id of c.attack) {
    const t = attackInfo(id)
    if (t)
      lines.push({ key: `a${id}`, id, name: t.name, list: `${ATTACK_TITLE} ${ATTACK_VERSION}` })
  }
  return lines
}

export function CodeLabels({ code, heading }: { code: string; heading: string }) {
  const c = codeInfo(code)
  const lines = labelLines(code)
  if (!c || lines.length === 0) return null
  return (
    <section className="grid grid-cols-[minmax(0,1fr)] gap-2.5" aria-label="Labels">
      <h2 className={heading}>Labels</h2>
      <div className="flex flex-wrap items-center gap-2">
        {c.owasp.map((id) => (
          <OwaspChip key={id} id={id} cwe={c.cwe} className={LABEL_CHIP} />
        ))}
        {c.cwe.map((n) => (
          <CweChip key={n} id={n} className={LABEL_CHIP} />
        ))}
        {c.nist.map((id) => (
          <NistChip key={id} id={id} className={LABEL_CHIP} />
        ))}
        {c.attack.map((id) => (
          <AttackChip key={id} id={id} className={LABEL_CHIP} />
        ))}
      </div>
      <table className="mt-1 w-full text-left text-sm">
        <tbody>
          {lines.map((l) => (
            <tr key={l.key} className="border-t border-line align-top">
              <td className="w-40 py-2 font-mono text-xs text-muted">{l.id}</td>
              <td className="py-2">{l.name}</td>
              <td className="w-56 py-2 text-xs text-muted">{l.list}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  )
}
