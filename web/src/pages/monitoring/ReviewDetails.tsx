// ReviewDetails: the panel body of a pull request review on Repo updates: how it ended (or why it
// couldn't run), what the change added (severity, SF code, title, the file and line on GitHub, how
// to fix) and what it did to the packages. Says what wasn't checked and what didn't reach GitHub,
// so a quiet review isn't read as a clean one.
// Uses: lucide-react, hooks-monitoring (types), codes/CodeGuide (Part), EmptyState (StateNote),
// IssueLine (SeverityWord), report/Codes (CodeChip), SeverityBadge (ExposureBadge).
// Used by: MonitorRows.
import { ExternalLink } from 'lucide-react'
import type { ReviewItem, ReviewPackage, ReviewRow } from '@/api/hooks-monitoring'
import { Part } from '@/components/codes/CodeGuide'
import { StateNote } from '@/components/EmptyState'
import { SeverityWord } from '@/components/IssueLine'
import { CodeChip } from '@/components/report/Codes'
import { ExposureBadge } from '@/components/SeverityBadge'

const PACKAGES_SHOWN = 20

function Where({ item }: { item: ReviewItem }) {
  if (!item.file) return null
  const text = item.line ? `${item.file}:${item.line}` : item.file
  if (!item.link) return <span className="font-mono text-xs text-muted">{text}</span>
  return (
    <a
      href={item.link}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex items-center gap-1 font-mono text-xs text-muted underline underline-offset-2"
    >
      {text} <ExternalLink className="size-3" aria-hidden />
    </a>
  )
}

function Item({ item }: { item: ReviewItem }) {
  return (
    <li className="grid gap-1.5 py-3 first:pt-0 last:pb-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <CodeChip code={item.code} />
        <SeverityWord severity={item.severity} />
        {item.known_exploited && <span className="text-xs text-muted">Known exploited</span>}
        {item.epss_percent != null && (
          <span className="text-xs text-muted">EPSS {item.epss_percent}%</span>
        )}
        <ExposureBadge evidence={{ dev_only: item.dev_only, on_live_site: item.on_live_site }} />
      </div>
      <p className="text-sm font-medium">{item.title}</p>
      <Where item={item} />
      {item.fix && <p className="text-sm leading-relaxed text-muted">{item.fix}</p>}
    </li>
  )
}

function Packages({ title, rows }: { title: string; rows: ReviewPackage[] }) {
  if (rows.length === 0) return null
  const more = rows.length - PACKAGES_SHOWN
  return (
    <Part title={title}>
      <ul className="grid gap-1 font-mono text-[0.8125rem]">
        {rows.slice(0, PACKAGES_SHOWN).map((p) => (
          <li key={`${p.ecosystem}:${p.name}@${p.version}`}>
            {p.name} {p.was ? `${p.was} → ${p.version}` : p.version}
            <span className="font-sans text-xs text-muted">
              {' '}
              {[p.ecosystem, p.major && 'major jump', p.dev && 'dev only']
                .filter(Boolean)
                .join(' · ')}
            </span>
          </li>
        ))}
      </ul>
      {more > 0 && <p className="text-xs text-muted">And {more} more.</p>}
    </Part>
  )
}

export function ReviewDetails({ review }: { review: ReviewRow }) {
  const done = review.status === 'done'
  return (
    <div className="grid gap-6" data-review-details>
      {review.status === 'failed' && <StateNote tone="error">{review.error}</StateNote>}
      {!done && review.status !== 'failed' && (
        <StateNote tone="info">The review of commit {review.commit} hasn’t finished.</StateNote>
      )}
      {review.unchecked.length > 0 && (
        <StateNote tone="attention">Not checked: {review.unchecked.join(', ')}.</StateNote>
      )}
      {review.not_posted && <StateNote tone="attention">{review.not_posted}</StateNote>}
      {done && (
        <Part title="What this change added">
          {review.items.length === 0 ? (
            <p className="text-sm text-muted">Nothing.</p>
          ) : (
            <ul className="divide-y divide-line">
              {review.items.map((item, i) => (
                <Item key={`${item.code}:${item.file}:${item.line}:${i}`} item={item} />
              ))}
            </ul>
          )}
          {review.more_items > 0 && (
            <p className="text-xs text-muted">And {review.more_items} more.</p>
          )}
        </Part>
      )}
      <Packages title="Packages added" rows={review.added} />
      <Packages title="Packages changed" rows={review.changed} />
      <Packages title="Packages removed" rows={review.removed} />
    </div>
  )
}
