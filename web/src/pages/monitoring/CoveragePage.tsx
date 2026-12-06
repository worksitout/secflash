// Coverage (/monitoring/coverage): what SecFlash watches across MITRE ATT&CK, and what it can't see.
// Map is the full matrix under its limits (a thin tinted note) and a strip that counts Live and
// Planned apart; the Hit rule sits under the map's legend. By tactic is a table whose rows open to
// their techniques; What's tracked is a plain table. A technique, on the map or under its tactic,
// opens one panel (TechniqueSheet). Hit marks come only from real detections of the last 30 days
// that aren't marked as expected. No percentage score, and no Live versus Planned chart: there's
// no history of it yet, so any line would be made up.
// Uses: hooks-detections, StatStrip, EmptyState (StateNote), ui/card, CoverageMap, CoverageTactics,
// TechniqueSheet, TechniqueCell (types), MonitoringLayout (MonitoringFrame), lib/attackCoverage,
// lib/detections, useMonitorView.
// Used by: src/App.tsx routes.
import { useRef, useState } from 'react'
import { useDetections } from '@/api/hooks-detections'
import { StateNote } from '@/components/EmptyState'
import { StatCell, StatStrip } from '@/components/StatStrip'
import { Card } from '@/components/ui/card'
import { TRACKED, coverageCounts } from '@/lib/attackCoverage'
import { coverageHits } from '@/lib/detections'
import { CoverageMap, NO_SEARCH_MATCH } from './CoverageMap'
import { CoverageTactics } from './CoverageTactics'
import { MonitoringFrame } from './MonitoringLayout'
import type { PickTechnique, Picked } from './TechniqueCell'
import { TechniqueSheet } from './TechniqueSheet'
import { useMonitorView } from './useMonitorView'

const TH = 'px-5 py-2.5 text-xs font-medium text-muted'
const TD = 'border-t border-line px-5 py-2.5'

function Tracked({ q }: { q: string }) {
  const text = q.trim().toLowerCase()
  const rows = TRACKED.filter((t) => `${t.name} ${t.examples}`.toLowerCase().includes(text))
  if (rows.length === 0) return <StateNote tone="neutral">{NO_SEARCH_MATCH}</StateNote>
  return (
    <Card>
      <table className="w-full text-left text-sm">
        <thead>
          <tr>
            {['Tracked', 'Examples', 'How often', 'Reads', 'Status'].map((h) => (
              <th key={h} scope="col" className={TH}>
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((t) => (
            <tr key={t.name}>
              <th scope="row" className={`${TD} font-medium`}>
                {t.name}
              </th>
              <td className={TD}>{t.examples}</td>
              <td className={`${TD} font-mono text-xs`}>{t.every}</td>
              <td className={`${TD} text-xs text-muted`}>{t.reads}</td>
              <td className={TD}>
                {t.live ? (
                  'Live'
                ) : (
                  <span className="rounded-full border border-dashed border-muted px-2 py-0.5 text-xs text-muted">
                    Planned
                  </span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  )
}

export default function CoveragePage() {
  const view = useMonitorView('coverage')
  const { tab, filters } = view
  const detections = useDetections()
  const { hits, landed } = coverageHits(detections.data?.items ?? [])
  const counts = coverageCounts(hits)
  const [picked, setPicked] = useState<Picked | null>(null)
  const opener = useRef<HTMLElement | null>(null)
  const pick: PickTechnique = (technique, from) => {
    opener.current = from
    setPicked(technique)
  }
  return (
    <MonitoringFrame view={view}>
      {tab === 'map' && (
        <>
          <StateNote tone="info" strip>
            SecFlash polls, so it can miss something that starts and ends between two looks. An
            attacker with root on the box can tamper with what it reads. It sees Linux servers and
            websites, not laptops, Windows or Active Directory.
          </StateNote>
          <StatStrip>
            <StatCell
              label="Live"
              value={counts.live}
              unit={`${counts.watching} watching, ${counts.partly} partly`}
              severity="ok"
            />
            <StatCell label="Planned" value={counts.planned} unit="not built yet" severity={null} />
            <StatCell label="Can't see" value={counts.cantSee} severity={null} />
            <StatCell
              label="Hit"
              value={counts.hit}
              unit="last 30 days"
              severity={counts.hit ? 'critical' : null}
            />
          </StatStrip>
          <CoverageMap
            q={filters.q}
            hits={hits}
            onPick={pick}
            legendNote={
              <>
                A Hit mark shows only when a real detection of the last 30 days lands on a
                technique.
                {detections.data?.state.running === false &&
                  ' The host watch isn’t running, so nothing can show as hit.'}
              </>
            }
          />
        </>
      )}
      {tab === 'tactics' && <CoverageTactics q={filters.q} hits={hits} onPick={pick} />}
      {tab === 'tracked' && <Tracked q={filters.q} />}
      <TechniqueSheet
        picked={picked}
        hits={hits}
        landed={landed}
        returnFocus={opener}
        onClose={() => setPicked(null)}
      />
      <p className="text-xs text-muted">
        MITRE ATT&CK® © 2026 The MITRE Corporation. This work is reproduced and distributed with the
        permission of The MITRE Corporation. MITRE doesn't endorse SecFlash.
      </p>
    </MonitoringFrame>
  )
}
