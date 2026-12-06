// ThreatsLine: the one Home line about threats, linking into Monitoring: "3 packages to update
// (12 advisories), 1 exploited in the wild", that nothing matched, or that matching is off (so "nothing matched" isn't
// read as a real answer). With no inventory there is nothing to say yet.
// Uses: hooks-threats, react-router, threatText. Used by: HomePage.
import { Link } from 'react-router'
import { useThreatSummary } from '@/api/hooks-threats'
import { MATCHING_OFF, threatHeadline } from './threatText'

export function ThreatsLine() {
  const { data } = useThreatSummary()
  if (!data) return null
  const off = data.sync_off
  if (!off && !data.inventory_items) return null
  const any = data.affects + data.may_affect > 0
  const idle = off ? '/monitoring/schedules' : '/monitoring/overview'
  return (
    <p className="text-sm">
      <Link
        to={any ? '/monitoring/threats' : idle}
        className={any ? 'font-medium text-fg' : 'text-muted'}
      >
        {off ? MATCHING_OFF : threatHeadline(data)}
      </Link>
    </p>
  )
}
