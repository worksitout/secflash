// ProviderDetail: what one connected account's check says, shared by its card under "Hosting
// accounts" and the pop-up a connected row in "What your repos use" opens. ProviderActions: when
// it was last checked and Run check (which keeps reading until the result lands). ProviderBody:
// why a check failed, the parts that weren't read (with the permission they need), GitHub's repo
// settings, what's been marked as expected, then the findings worst first, one row per kind: a
// kind found once is a one-line row that opens the issue panel, a kind found many times is one
// row that opens in place to its findings (FindingKind). A page of rows at a time, with the Load
// more strip as the last row. ProviderDialog wraps a row's button and opens both in a pop-up, with
// "Update the token" always in its header.
// Uses: hooks-cloud, Ago, EmptyState (StateNote), FindingKind, findingKinds, GithubRepos,
// IntegrationsLink, Logo, ResultRow, loadMore, ui/button, ui/dialog.
// Used by: AccountList, RepoScanSection.
import { Play } from 'lucide-react'
import { type ReactNode, useMemo, useState } from 'react'
import { toast } from 'sonner'
import { type CloudProvider, useCloudCheckWait, useRunCloudCheck } from '@/api/hooks-cloud'
import { Ago } from '@/components/Ago'
import { StateNote } from '@/components/EmptyState'
import { IntegrationsLink } from '@/components/IntegrationsLink'
import { Logo } from '@/components/Logo'
import { ExpectedResults, ResultRow, resultKey } from '@/components/ResultRow'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogCloseButton,
  DialogContent,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog'
import { errorText } from '@/lib/utils'
import { FindingKind } from './FindingKind'
import { isKind, kindRows } from './findingKinds'
import { GithubRepos } from './GithubRepos'
import { useLoadMore } from '@/components/useLoadMore'

const STRIP = 'px-5 py-3'

function TokenLink({
  row,
  className,
  onClick,
}: {
  row: CloudProvider
  className: string
  onClick?: () => void
}) {
  return (
    <IntegrationsLink id={row.provider} className={className} onClick={onClick}>
      Update the token
    </IntegrationsLink>
  )
}

/** When the account was last checked, and Run check. `tokenLink` adds "Update the token". */
export function ProviderActions({
  row,
  tokenLink = false,
  onLeave,
}: {
  row: CloudProvider
  tokenLink?: boolean
  /** The token link was followed (the pop-up closes, so two pop-ups never stack). */
  onLeave?: () => void
}) {
  const run = useRunCloudCheck()
  const { waiting, wait } = useCloudCheckWait(row)
  const running = row.status === 'running' || run.isPending || waiting
  return (
    <div className="flex items-center gap-3">
      {row.checked_at && (
        <span className="text-xs text-muted">
          <Ago iso={row.checked_at} prefix="Checked " />
        </span>
      )}
      {tokenLink && (
        <TokenLink
          row={row}
          onClick={onLeave}
          className="text-xs text-muted underline underline-offset-2 hover:text-fg"
        />
      )}
      <Button
        variant="secondary"
        size="sm"
        disabled={running}
        onClick={() =>
          run.mutate(row.provider, {
            onSuccess: () => {
              wait()
              toast.success(`${row.name} check started`)
            },
            onError: (e) => toast.error(errorText(e)),
          })
        }
      >
        <Play aria-hidden /> {running ? 'Checking…' : 'Run check'}
      </Button>
    </div>
  )
}

/** The parts of the newest check that weren't read: those the token lacks a permission for, and
 * those that failed for another reason. Their earlier findings stay below. */
function NotRead({ row, tokenLink }: { row: CloudProvider; tokenLink: boolean }) {
  const parts = row.skipped ?? []
  const locked = parts.filter((p) => p.needs)
  const failed = parts.filter((p) => !p.needs)
  return (
    <div className={`${STRIP} space-y-1 text-sm text-muted`}>
      {locked.length > 0 && (
        <p>
          Needs more permission: {locked.map((p) => `${p.check} (${p.needs})`).join(', ')}.
          {tokenLink && (
            <>
              {' '}
              <TokenLink row={row} className="text-fg underline underline-offset-2" />
            </>
          )}
        </p>
      )}
      {failed.length > 0 && (
        <p>Couldn’t read this time: {failed.map((p) => p.check).join(', ')}.</p>
      )}
    </div>
  )
}

/** The findings, one row per kind, a page of rows at a time; the Load more strip is the block's
 * last row and counts rows, so a kind with 142 findings counts once. */
function Findings({ row }: { row: CloudProvider }) {
  const rows = useMemo(() => kindRows(row.findings), [row.findings])
  const { shown, footer } = useLoadMore(rows)
  const scope = `cloud:${row.provider}`
  if (!row.findings.length) {
    if (row.status === 'failed') return null
    return (
      <div className="px-5 py-4">
        {row.status === 'done' ? (
          <StateNote tone="good">
            {row.expected?.length ? 'Nothing else found.' : 'Nothing found.'}
          </StateNote>
        ) : (
          <p className="text-sm text-muted">No check has finished yet.</p>
        )}
      </div>
    )
  }
  return (
    <div>
      <div className="divide-y divide-line">
        {shown.map((f) =>
          isKind(f) ? (
            <FindingKind key={`kind:${f.kind}`} scope={scope} row={f} />
          ) : (
            <ResultRow key={resultKey(f)} scope={scope} item={f} />
          ),
        )}
      </div>
      {footer}
    </div>
  )
}

/** Everything under the name: full width, no padding of its own, the findings last so their
 * footer is the last strip of whatever holds this (the card or the pop-up). */
export function ProviderBody({
  row,
  tokenLink = true,
}: {
  row: CloudProvider
  /** "Update the token" beside the permissions a part needs. Off where the header has it. */
  tokenLink?: boolean
}) {
  const expected = row.expected ?? []
  return (
    <div className="divide-y divide-line">
      {row.status === 'failed' && (
        <div className={STRIP}>
          <StateNote tone="error">The last check failed: {row.error}</StateNote>
        </div>
      )}
      {(row.skipped ?? []).length > 0 && <NotRead row={row} tokenLink={tokenLink} />}
      {row.data?.repos && (
        <div className="px-5 py-4">
          <GithubRepos repos={row.data.repos} />
        </div>
      )}
      <ExpectedResults
        scope={`cloud:${row.provider}`}
        items={expected}
        className="mt-0 border-t-0 px-5 py-3"
      />
      <Findings row={row} />
    </div>
  )
}

/** The pop-up for one account. `children` is the button that opens it. */
export function ProviderDialog({ row, children }: { row: CloudProvider; children: ReactNode }) {
  const [open, setOpen] = useState(false)
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>{children}</DialogTrigger>
      {/* Pinned near the top like Add app, so it doesn't jump as rows load; the list scrolls
          inside. An issue's panel opens over it and gives the focus back to its row. */}
      <DialogContent
        hideClose
        aria-describedby={undefined}
        // A click on a toast (Undo after Mark as expected) is not a click away from the pop-up.
        onInteractOutside={(e) => {
          if ((e.target as Element | null)?.closest?.('[data-sonner-toaster]')) e.preventDefault()
        }}
        className="top-[8vh] flex max-h-[84vh] max-w-4xl translate-y-0 flex-col overflow-hidden p-0"
      >
        <div className="flex items-center justify-between gap-3 border-b border-line px-5 py-3">
          <span className="flex min-w-0 items-center gap-3">
            <Logo name={row.name} kind="hosting" />
            <DialogTitle className="truncate pr-0">{row.name}</DialogTitle>
          </span>
          <div className="flex shrink-0 items-center gap-3">
            <ProviderActions row={row} tokenLink onLeave={() => setOpen(false)} />
            <DialogCloseButton />
          </div>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto">
          <ProviderBody row={row} tokenLink={false} />
        </div>
      </DialogContent>
    </Dialog>
  )
}
