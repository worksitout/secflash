// FeedNotes: one line per threat feed whose last read failed (what's on the page stays, and the feed
// picks up where it stopped), and a line when threat matching is turned off, so an empty list isn't
// read as nothing being wrong. Nothing shows while it all runs fine. FeedCapNote: a line when the
// feed of changes came back full, so a list that stops short isn't read as the whole story.
// DriftNotes: a line when the hourly app checks are off, and one per app whose last look couldn't
// read something, so a quiet list isn't read as nothing having changed.
// Uses: react-router, EmptyState (StateNote), src/api/types, hooks-monitoring (type),
// lib/monitorFeed.
// Used by: ThreatsPage, ChangesPage, RepoUpdatesPage.
import { Link } from 'react-router'
import type { DriftStatus } from '@/api/hooks-monitoring'
import type { ThreatSummary } from '@/api/types'
import { StateNote } from '@/components/EmptyState'
import { FEED_MAX } from '@/lib/monitorFeed'

export function FeedCapNote({ count }: { count: number }) {
  if (count < FEED_MAX) return null
  return (
    <StateNote tone="info">
      This stops at the newest {FEED_MAX} changes, so older ones from the last 30 days may be
      missing.
    </StateNote>
  )
}

/** The API's part names, as they read inside a sentence. */
const PART_WORDS: Record<string, string> = {
  DNS: 'DNS',
  Certificate: 'the certificate',
  'Home page': 'the home page',
  Scripts: 'some scripts',
}
const UNREAD_SHOWN = 3

const listed = (parts: string[]) =>
  new Intl.ListFormat('en', { type: 'conjunction' }).format(parts.map((p) => PART_WORDS[p] ?? p))

export function DriftNotes({ status }: { status?: DriftStatus }) {
  if (!status) return null
  const more = status.unread.length - UNREAD_SHOWN
  return (
    <>
      {status.off && (
        <StateNote tone="attention">
          Hourly app checks are off, so a changed DNS record, certificate, header or script goes
          unnoticed between reports. Turn them on under{' '}
          <Link to="/monitoring/schedules">Schedules</Link>.
        </StateNote>
      )}
      {status.unread.slice(0, UNREAD_SHOWN).map((u) => (
        <StateNote key={u.app_id} tone="attention">
          The last look at {u.app_name} couldn’t read {listed(u.parts)}. Nothing was recorded for
          it, and it doesn’t count as a change.
        </StateNote>
      ))}
      {more > 0 && (
        <StateNote tone="attention">
          The last look couldn’t read something on {more} more {more === 1 ? 'app' : 'apps'}.
        </StateNote>
      )}
    </>
  )
}

export function FeedNotes({ summary }: { summary?: ThreatSummary }) {
  const failed = summary?.feeds.filter((f) => f.status === 'failed') ?? []
  const off = summary?.sync_off
  if (!failed.length && !off) return null
  return (
    <div className="mb-4 space-y-1">
      {off && (
        <StateNote tone="attention">
          Threat matching is off, so nothing is looking for new holes in what you run. Turn it back
          on under <Link to="/monitoring/schedules">Schedules</Link>.
        </StateNote>
      )}
      {failed.map((f) => (
        <StateNote key={f.name} tone="error">
          {f.label} couldn’t be read: {f.error} What’s here stays, and the next check picks up where
          this one stopped.
        </StateNote>
      ))}
    </div>
  )
}
