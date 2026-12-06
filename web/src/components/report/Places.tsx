// PlacesBlock: the places one leaked key was committed in, a group inside the Evidence container
// (rows divided by hairlines, no box of its own). Shown when
// the finding's evidence lists more than one (`places`): per place the file and line (mono, a
// link to that line on GitHub), the short commit, the date, and whether the key is still in the
// newest commit. keyPlaces() reads the list and leaves out what it can't read; a link that isn't
// an https address is dropped. The list can be shorter than the count (`places_count`).
// shownPlace() is such a finding's location for people: its main file, not the key's id.
// Uses: nothing. Used by: report/Evidence, IssueRow, issues/IssuePage, tests.

export interface KeyPlace {
  file: string
  line?: number
  commit?: string
  /** The commit's day, YYYY-MM-DD. */
  date?: string
  href?: string
  /** Still in the newest commit; undefined when the scan couldn't tell. */
  inNewest?: boolean
}

export interface KeyPlaces {
  places: KeyPlace[]
  /** How many places there are; more than places.length when the list was cut. */
  count: number
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

const text = (v: unknown) => (typeof v === 'string' && v ? v : undefined)

export function keyPlaces(evidence: unknown): KeyPlaces {
  const ev = isRecord(evidence) ? evidence : {}
  const places: KeyPlace[] = []
  for (const p of Array.isArray(ev.places) ? ev.places : []) {
    if (!isRecord(p) || typeof p.file !== 'string' || !p.file) continue
    const link = text(p.link)
    places.push({
      file: p.file,
      line: typeof p.line === 'number' ? p.line : undefined,
      commit: text(p.commit),
      date: text(p.date)?.slice(0, 10),
      href: link?.startsWith('https://') ? link : undefined,
      inNewest: typeof p.in_newest_commit === 'boolean' ? p.in_newest_commit : undefined,
    })
  }
  const stored = typeof ev.places_count === 'number' ? ev.places_count : 0
  return { places, count: Math.max(stored, places.length) }
}

/** A grouped key's location is "<repo>#key:<id>"; people see "<repo>/<file>". */
export function shownPlace(location: string, evidence: unknown): string {
  const file = isRecord(evidence) ? text(evidence.file) : undefined
  const repo = location.replace(/#key:[0-9a-f]{16}$/, '')
  return file && repo !== location ? `${repo}/${file}` : location
}

const MONO = 'font-mono text-[0.7812rem] leading-[1.375rem]'

function Where({ place }: { place: KeyPlace }) {
  const where = place.line ? `${place.file}:${place.line}` : place.file
  const cls = `min-w-0 flex-1 ${MONO} [overflow-wrap:anywhere]`
  if (!place.href) return <span className={cls}>{where}</span>
  return (
    <a
      href={place.href}
      target="_blank"
      rel="noopener noreferrer"
      className={`${cls} text-link underline underline-offset-2 hover:text-fg`}
    >
      {where}
    </a>
  )
}

export function PlacesBlock({ evidence }: { evidence: unknown }) {
  const { places, count } = keyPlaces(evidence)
  if (places.length < 2) return null
  const left = count - places.length
  return (
    <div className="min-w-0" data-evidence-block data-places>
      <div className="mb-1 text-xs text-muted">Found in {count} places</div>
      <ul className="[&>*+*]:border-t [&>*+*]:border-line">
        {places.map((p, i) => (
          <li key={i} className="flex min-w-0 items-baseline gap-4 py-1.5" data-place>
            <Where place={p} />
            <span className={`shrink-0 text-muted ${MONO}`}>{p.commit}</span>
            <span className="w-20 shrink-0 text-xs text-muted">{p.date}</span>
            <span className="w-44 shrink-0 text-xs">
              {p.inNewest === undefined ? (
                ''
              ) : p.inNewest ? (
                'Still in the newest commit'
              ) : (
                <span className="text-muted">Only in the history</span>
              )}
            </span>
          </li>
        ))}
      </ul>
      {left > 0 && (
        <div className="mt-1 text-xs text-muted">
          {left} more place{left === 1 ? '' : 's'} not listed
        </div>
      )}
    </div>
  )
}
