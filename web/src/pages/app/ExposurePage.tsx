// ExposurePage (/apps/:id/exposure; the old /re redirects): how much of the app a reverse engineer
// can pull out. Shows the exposure score, what an attacker gets today (yes / no / not checked per giveaway), which scripts were too
// obfuscated to read, the API calls and routes the JavaScript reveals, and the fix plan, biggest
// giveaway first, each with a Copy fix prompt button and Mark as expected on hover or focus. The
// search box filters the fix plan by title or location. When the site's firewall blocked the
// newest look, VisitBlocked says so and every answer not proven reads "Couldn't check", never "No".
// A repo-only app (no website) gets NoWebsite instead.
// Uses: NoWebsite, hooks.useReExposure, CopyButton, SeverityBadge, scoreSeverity, EmptyState, QueryError,
// IssueSearch, MarkExpected, NewScanButton.
// Used by: src/App.tsx routes.
import { ScanEye } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { useReExposure } from '@/api/hooks'
import type { components } from '@/api/schema'
import { CopyButton } from '@/components/CodeBlock'
import { EmptyState, StateNote } from '@/components/EmptyState'
import { IssueSearch, matchesSearch } from '@/components/IssueSearch'
import { IssueExpectedAction } from '@/components/MarkExpected'
import { NewScanButton } from '@/components/NewScanDialog'
import { appLabel } from '@/components/AppAddress'
import { PageHeader } from '@/components/PageHeader'
import { QueryError } from '@/components/QueryError'
import { scoreSeverity } from '@/components/ScoreTile'
import { SeverityBadge } from '@/components/SeverityBadge'
import { VisitBlocked } from '@/components/VisitBlocked'
import { CardSkeleton } from '@/components/skeletons'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { cn } from '@/lib/utils'
import { useAppContext } from './AppLayout'
import { NoWebsite } from './NoWebsite'

type Giveaway = components['schemas']['Giveaway']
type PlanItem = components['schemas']['PlanItem']
type Endpoint = components['schemas']['RevealedEndpoint']
type Route = components['schemas']['RevealedRoute']

const SHOWN = 50

const SCORE_TEXT = { ok: 'text-ok', medium: 'text-medium', critical: 'text-critical' } as const

function framework(name: string | null): string | null {
  return name && name.toLowerCase() !== 'plain' ? name : null
}

export default function ExposurePage() {
  const app = useAppContext()
  if (!app.url) return <NoWebsite app={app} title="Exposure" />
  return <ExposurePageContent />
}

function ExposurePageContent() {
  const app = useAppContext()
  const re = useReExposure(app.id)
  const data = re.data
  const score = data?.score ?? null
  const built = framework(data?.framework ?? null)
  const sev = score === null ? null : scoreSeverity(score)
  const [search, setSearch] = useState('')
  const plan = data?.plan.filter((p) => matchesSearch(p, search)) ?? []

  return (
    <div className="max-w-5xl space-y-6">
      <PageHeader
        title="Exposure"
        subtitle={appLabel(app)}
        actions={<NewScanButton appId={app.id} disabled={app.status !== 'active'} />}
      />

      {re.isLoading && <CardSkeleton lines={5} />}
      <QueryError query={re} what="the exposure checks" />

      {data && (
        <div className="flex items-baseline gap-4">
          {score === null ? (
            <span className="font-heading text-xl font-extrabold text-muted">
              {data.blocked ? 'Couldn’t check' : 'Not checked yet'}
            </span>
          ) : (
            <span
              data-testid="re-score"
              className={cn(
                'font-heading text-5xl font-extrabold',
                SCORE_TEXT[sev as keyof typeof SCORE_TEXT],
              )}
            >
              {score}
            </span>
          )}
          {score !== null && <span className="text-sm text-muted">out of 100</span>}
          {built && <span className="text-sm text-muted">Built with {built}</span>}
        </div>
      )}

      {data && data.unreadable_files.length > 0 && (
        <p data-testid="re-unreadable" className="max-w-3xl text-sm">
          {data.unreadable_files.length === 1
            ? '1 script is obfuscated'
            : `${data.unreadable_files.length} scripts are obfuscated`}
          , so SecFlash couldn&apos;t read what&apos;s inside and the score only covers the rest.
          Obfuscation slows a reader down, but free tools like webcrack undo it in seconds, so keys,
          routes and addresses inside can still leak.
        </p>
      )}

      {data && (
        <VisitBlocked
          block={data.blocked}
          shown="The score and the answers that say Yes are"
          className="max-w-3xl"
        />
      )}

      {data && !data.checked && !data.blocked && (
        <EmptyState
          icon={ScanEye}
          title="The RE checks haven't run yet"
          text="Run a report with the RE exposure checks (in the Pages group). They read the JavaScript your pages load and look for API docs and debug pages."
          action={<NewScanButton appId={app.id} disabled={app.status !== 'active'} />}
        />
      )}

      {data && (
        <Card>
          <CardHeader>
            <CardTitle>What an attacker gets today</CardTitle>
          </CardHeader>
          <CardBody className="grid grid-cols-2 divide-x divide-line p-0">
            {halves(data.gives_away).map((half, i) => (
              <ul key={i}>
                {half.map((g) => (
                  <GiveawayRow key={g.key} item={g} />
                ))}
              </ul>
            ))}
          </CardBody>
        </Card>
      )}

      {data && (data.endpoints.length > 0 || data.routes.length > 0) && (
        <Revealed endpoints={data.endpoints} routes={data.routes} />
      )}

      {data?.checked && (
        <section className="space-y-3">
          <h2 className="text-heading">Fix plan</h2>
          {data.plan.length > 0 && (
            <IssueSearch
              value={search}
              onChange={setSearch}
              shown={plan.length}
              total={data.plan.length}
            />
          )}
          {data.plan.length === 0 ? (
            <StateNote tone="good">Nothing worth stealing found.</StateNote>
          ) : plan.length === 0 ? (
            <p className="text-sm text-muted">No issue matches &ldquo;{search.trim()}&rdquo;.</p>
          ) : (
            <ol className="space-y-3">
              {plan.map((p, i) => (
                <PlanRow key={p.id} item={p} n={i + 1} />
              ))}
            </ol>
          )}
        </section>
      )}

      {data && (
        <p className="text-sm text-muted">
          Reverse engineering can&apos;t be stopped completely: anything that runs in the browser
          can be read. <Link to="/docs/re-exposure">Read the guides</Link>
        </p>
      )}
    </div>
  )
}

/** A list as two columns read top to bottom: the first half, then the rest. */
function halves<T>(items: T[]): [T[], T[]] {
  const cut = Math.ceil(items.length / 2)
  return [items.slice(0, cut), items.slice(cut)]
}

function GiveawayRow({ item }: { item: Giveaway }) {
  return (
    <li className="flex items-center justify-between border-b border-line px-5 py-2.5 text-sm last:border-b-0">
      <span>{item.label}</span>
      {item.exposed === true ? (
        <span className="font-medium text-critical">Yes</span>
      ) : item.exposed === false ? (
        <span className="font-medium text-ok">No</span>
      ) : item.note ? (
        <span className="text-muted" title={item.note}>
          Couldn&apos;t check
        </span>
      ) : (
        <span className="text-muted">Not checked</span>
      )}
    </li>
  )
}

function fileName(url: string): string {
  return url.split('#')[0].split('?')[0].split('/').pop() || url
}

function Revealed({ endpoints, routes }: { endpoints: Endpoint[]; routes: Route[] }) {
  return (
    <Card data-testid="re-revealed">
      <CardHeader>
        <CardTitle>What your JavaScript reveals</CardTitle>
      </CardHeader>
      <CardBody className="space-y-4 text-sm">
        <p className="text-muted">
          Read straight from your scripts, the way an attacker&apos;s tools read them. Normal for a
          web app; check every one of these enforces login and roles on the server.{' '}
          <span className="font-mono">{'{x}'}</span> is a part filled in at run time.
        </p>
        {endpoints.length > 0 && (
          <div>
            <h3 className="mb-2 font-heading font-extrabold">API calls ({endpoints.length})</h3>
            <ul className="space-y-1">
              {endpoints.slice(0, SHOWN).map((e) => (
                <li key={`${e.method} ${e.url}`} className="flex gap-3 font-mono text-xs">
                  <span className="w-14 shrink-0 text-muted">{e.method}</span>
                  <span className="min-w-0 flex-1 break-all">{e.url}</span>
                  <span className="shrink-0 text-muted">{fileName(e.file)}</span>
                </li>
              ))}
            </ul>
            {endpoints.length > SHOWN && (
              <p className="mt-1 text-muted">
                and {endpoints.length - SHOWN} more (all of them over MCP)
              </p>
            )}
          </div>
        )}
        {routes.length > 0 && (
          <div>
            <h3 className="mb-2 font-heading font-extrabold">Routes ({routes.length})</h3>
            <ul className="space-y-1">
              {routes.slice(0, SHOWN).map((r) => (
                <li key={r.path} className="flex gap-3 font-mono text-xs">
                  <span className="min-w-0 flex-1 break-all">{r.path}</span>
                  <span className="shrink-0 text-muted">{fileName(r.file)}</span>
                </li>
              ))}
            </ul>
            {routes.length > SHOWN && (
              <p className="mt-1 text-muted">
                and {routes.length - SHOWN} more (all of them over MCP)
              </p>
            )}
          </div>
        )}
      </CardBody>
    </Card>
  )
}

/** Where it was seen, in the link colour: a web address opens in a new tab, a file path is text. */
function Where({ location }: { location: string }) {
  const cls = 'break-all font-mono text-xs text-accent'
  if (!/^https?:\/\//.test(location)) return <div className={cls}>{location}</div>
  return (
    <a
      href={location}
      target="_blank"
      rel="noopener noreferrer"
      className={`${cls} block w-fit underline underline-offset-2 hover:text-fg`}
    >
      {location}
    </a>
  )
}

function PlanRow({ item, n }: { item: PlanItem; n: number }) {
  const [gone, setGone] = useState(false)
  if (gone) return null
  return (
    <li className="group/row">
      <Card>
        <CardBody className="space-y-3">
          <div className="flex items-center gap-3">
            <span className="grid h-6 min-w-6 shrink-0 place-items-center rounded-sm bg-brand px-1.5 font-mono text-xs font-bold text-brand-ink">
              {n}
            </span>
            <SeverityBadge severity={item.severity} />
            <h3 className="min-w-0 flex-1 font-heading text-base font-extrabold text-fg">
              {item.title}
            </h3>
          </div>
          {item.location && <Where location={item.location} />}
          <p className="text-sm">{item.summary}</p>
          <p className="whitespace-pre-line text-sm">{item.fix}</p>
          <div className="flex items-center gap-4">
            <CopyButton text={item.fix_prompt} label="Copy fix prompt" />
            <Link to={`/issues/${item.id}`} className="text-sm">
              Open issue
            </Link>
            <IssueExpectedAction ids={[item.id]} status="open" onGone={setGone} />
          </div>
        </CardBody>
      </Card>
    </li>
  )
}
