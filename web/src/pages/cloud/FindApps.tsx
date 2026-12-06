// FindApps: on the Cloud page, what the connected accounts hold that SecFlash has no app or server
// for yet. An admin ticks addresses and adds them as normal apps, in the project picked as in Add
// app; nothing is added until then, and one line by the button says what adding starts (uptime
// checks, no report). A refused address says why on its own
// row (the server checks each like any new app). A long list shows a page at a time (Load more).
// Servers are listed with a link to the Servers
// page, where one is added with its login. Shows nothing when there is nothing left to add.
// Uses: hooks-cloud, AddAppForm (the project picker), AdminOnly, loadMore, ui/button, ui/card,
// sonner. Used by: AccountList.
import { Plus } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { type CloudProvider, type FoundEntry, useImportFound } from '@/api/hooks-cloud'
import { ProjectField, useTargetProject } from '@/components/AddAppForm'
import { AdminOnlyHint, useIsAdmin } from '@/components/AdminOnly'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { errorText } from '@/lib/utils'
import { useLoadMore } from '@/components/useLoadMore'

/** One thing an account holds that isn't in SecFlash yet, with the account it is in. */
export interface FoundRow extends FoundEntry {
  provider: string
  providerName: string
}

const ADDRESS = 'min-w-0 flex-1 truncate font-mono text-xs'
/** What adding does, beside the button: the import runs no report (create_site_app starts no scan). */
export const NEXT = 'Uptime checks start now. The first report runs when you start it on the app.'
const keyOf = (row: { provider: string; address: string }) => `${row.provider}|${row.address}`

/** What's left to add, across every connected account. */
export function foundRows(providers: CloudProvider[]): FoundRow[] {
  return providers
    .filter((p) => p.connected)
    .flatMap((p) =>
      (p.found ?? [])
        .filter((e) => !e.added)
        .map((e) => ({ ...e, provider: p.provider, providerName: p.name })),
    )
}

function Where({ row }: { row: FoundRow }) {
  return (
    <span className="shrink-0 text-xs text-muted">
      {row.name} <span aria-hidden>·</span> {row.providerName}
    </span>
  )
}

function Servers({ rows }: { rows: FoundRow[] }) {
  if (rows.length === 0) return null
  return (
    <div>
      <h3 className="mb-1 flex items-baseline justify-between gap-3 text-xs text-muted">
        Servers
        <Link to="/servers" className="text-fg underline underline-offset-2">
          Add on the Servers page
        </Link>
      </h3>
      <ul aria-label="Servers found" className="divide-y divide-line rounded-lg border border-line">
        {rows.map((row) => (
          <li key={keyOf(row)} className="flex items-center gap-3 px-3 py-1.5">
            <span className={ADDRESS}>{row.address}</span>
            <Where row={row} />
          </li>
        ))}
      </ul>
    </div>
  )
}

function Apps({ rows }: { rows: FoundRow[] }) {
  const admin = useIsAdmin()
  const add = useImportFound()
  const project = useTargetProject()
  const [ticked, setTicked] = useState<string[]>([])
  const [refused, setRefused] = useState<Record<string, string>>({})
  const [error, setError] = useState('')
  const { shown, footer } = useLoadMore(rows)
  const picked = rows.filter((row) => ticked.includes(keyOf(row)))
  const toggle = (key: string) =>
    setTicked((keys) => (keys.includes(key) ? keys.filter((k) => k !== key) : [...keys, key]))

  function submit(e: React.FormEvent) {
    e.preventDefault()
    setError('')
    add.mutate(
      {
        items: picked.map(({ provider, address }) => ({ provider, address })),
        projectId: project.target,
      },
      {
        onSuccess: (results) => {
          const added = results.filter((r) => r.app_id !== null).length
          setRefused(
            Object.fromEntries(results.filter((r) => r.error).map((r) => [keyOf(r), r.error])),
          )
          setTicked([])
          if (added) toast.success(`${added} ${added === 1 ? 'app' : 'apps'} added`)
        },
        onError: (err) => setError(errorText(err, 'Could not add these apps')),
      },
    )
  }

  if (rows.length === 0) return null
  return (
    <form onSubmit={submit} className="space-y-3">
      <div className="overflow-hidden rounded-lg border border-line">
        <ul aria-label="Apps found" className="divide-y divide-line">
          {shown.map((row) => {
            const key = keyOf(row)
            const id = `found-${key}`
            return (
              <li key={key} className="flex flex-wrap items-center gap-x-3 px-3 py-1.5">
                {admin ? (
                  <>
                    <input
                      id={id}
                      type="checkbox"
                      className="size-4 accent-brand"
                      checked={ticked.includes(key)}
                      onChange={() => toggle(key)}
                    />
                    <label htmlFor={id} className={ADDRESS}>
                      {row.address}
                    </label>
                  </>
                ) : (
                  <span className={ADDRESS}>{row.address}</span>
                )}
                <Where row={row} />
                {refused[key] && (
                  <p role="alert" className="basis-full pt-1 text-xs text-critical">
                    {refused[key]}
                  </p>
                )}
              </li>
            )
          })}
        </ul>
        {footer}
      </div>
      {admin ? (
        <>
          {error && (
            <p role="alert" className="text-sm text-critical">
              {error}
            </p>
          )}
          <div className="flex items-end justify-between gap-3">
            <div className="w-64">
              <ProjectField id="found-project" state={project} />
            </div>
            <div className="flex items-center gap-3">
              <p id="found-next" className="text-xs text-muted">
                {NEXT}
              </p>
              <Button
                type="submit"
                aria-describedby="found-next"
                disabled={add.isPending || picked.length === 0}
              >
                <Plus aria-hidden /> {picked.length > 1 ? `Add ${picked.length} apps` : 'Add app'}
              </Button>
            </div>
          </div>
        </>
      ) : (
        <AdminOnlyHint />
      )}
    </form>
  )
}

export function FindApps({ rows }: { rows: FoundRow[] }) {
  return (
    <Card role="region" aria-label="Find your apps" className="mb-4">
      <CardHeader>
        <CardTitle>Find your apps</CardTitle>
      </CardHeader>
      <CardBody className="space-y-4">
        <Apps rows={rows.filter((row) => row.kind === 'app')} />
        <Servers rows={rows.filter((row) => row.kind === 'server')} />
      </CardBody>
    </Card>
  )
}
