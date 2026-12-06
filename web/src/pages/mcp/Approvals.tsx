// Approvals (MCP page, #approvals): the calls an assistant made to tools set to Ask first. Each
// waiting one shows exactly what will run (the token, the tool, every argument) with Approve and
// Deny; approving runs it now as that token, with its limits and rules. Below, the recent answered
// ones with how each went (ran, failed and why, denied, expired) and the start of the result.
// Above them, when there are any: the apps a danger-zone token approved over MCP, each with Confirm.
// Uses: hooks (useMe), hooks-mcp (useMcpApprovals, useAnswerApproval, useConfirmMcpApp), ui/card,
// ui/button, sonner, lib/utils. Used by: McpPage.
import { Hand } from 'lucide-react'
import { toast } from 'sonner'
import { useMe } from '@/api/hooks'
import type { components } from '@/api/schema'
import {
  type McpApproval,
  useAnswerApproval,
  useConfirmMcpApp,
  useMcpApprovals,
} from '@/api/hooks-mcp'

type McpApprovedApp = components['schemas']['McpApprovedApp']
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { ago, cn, errorText } from '@/lib/utils'

const STATUS: Record<McpApproval['status'], string> = {
  pending: 'Waiting',
  running: 'Running',
  done: 'Approved, ran',
  failed: 'Approved, didn’t run',
  denied: 'Denied',
  expired: 'Expired',
}

/** One argument's value as it will be sent. */
const shown = (v: unknown) => (typeof v === 'string' ? v : JSON.stringify(v))

function Args({ args }: { args: Record<string, unknown> }) {
  const entries = Object.entries(args)
  if (!entries.length) return <p className="text-xs text-muted">No arguments.</p>
  return (
    <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-0.5 rounded-md bg-raised px-3 py-2 font-mono text-xs">
      {entries.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-muted">{k}</dt>
          <dd className="break-all text-fg">{shown(v)}</dd>
        </div>
      ))}
    </dl>
  )
}

function Waiting({ a }: { a: McpApproval }) {
  const answer = useAnswerApproval()
  const send = (approve: boolean) =>
    answer.mutate(
      { id: a.id, approve },
      {
        onSuccess: (out) =>
          out.status === 'done'
            ? toast.success(`${a.tool} ran for ${a.token_name}`)
            : out.status === 'denied'
              ? toast.success(`Denied ${a.tool}`)
              : toast.error(out.error ?? `${a.tool} didn’t run`),
        onError: (err) => toast.error(errorText(err)),
      },
    )
  return (
    <li className="flex items-start gap-4 border-b border-line px-5 py-4 last:border-b-0">
      <Hand className="mt-0.5 size-4 shrink-0 text-muted" aria-hidden />
      <div className="min-w-0 flex-1 space-y-2">
        <div>
          <div className="text-sm">
            <span className="font-medium">{a.token_name}</span> asks to run{' '}
            <span className="font-mono">{a.tool}</span>
            {a.tool_label && <span className="text-muted"> · {a.tool_label}</span>}
          </div>
          <div className="text-xs text-muted">
            Asked {ago(a.created_at)} · expires {ago(a.expires_at)}
            {a.note && ` · ${a.note}`}
          </div>
        </div>
        <Args args={a.arguments} />
      </div>
      <div className="flex shrink-0 gap-2">
        <Button size="sm" disabled={answer.isPending} onClick={() => send(true)}>
          Approve
        </Button>
        <Button
          size="sm"
          variant="secondary"
          disabled={answer.isPending}
          onClick={() => send(false)}
        >
          Deny
        </Button>
      </div>
    </li>
  )
}

function Answered({ a }: { a: McpApproval }) {
  return (
    <li className="border-b border-line px-5 py-3 last:border-b-0">
      <div className="flex items-baseline gap-4">
        <div className="min-w-0 flex-1 truncate text-sm">
          <span className="font-mono">{a.tool}</span>
          <span className="text-muted"> for {a.token_name}</span>
        </div>
        <span className={cn('shrink-0 text-xs', a.status === 'done' ? 'text-fg' : 'text-muted')}>
          {STATUS[a.status]}
        </span>
        <span className="w-28 shrink-0 text-right text-xs text-muted">
          {ago(a.decided_at ?? a.expires_at)}
        </span>
      </div>
      {a.error && <p className="mt-1 text-xs text-muted">{a.error}</p>}
      {a.result_preview && (
        <details className="mt-1 text-xs">
          <summary className="cursor-pointer text-muted">Result</summary>
          <pre className="mt-1 max-h-48 overflow-auto rounded-md bg-raised px-3 py-2 font-mono whitespace-pre-wrap">
            {a.result_preview}
          </pre>
        </details>
      )}
    </li>
  )
}

export function Approvals() {
  const me = useMe()
  // Admins answer them (like managing tokens); the list isn't shown to members.
  if (!me.data?.is_admin) return null
  return <ApprovalList />
}

/** Apps a danger-zone token approved over MCP: each until an admin confirms it here. */
function McpApprovedApps({ apps }: { apps: McpApprovedApp[] }) {
  const confirm = useConfirmMcpApp()
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          Approved over MCP<span className="ml-2 text-muted">{apps.length}</span>
        </CardTitle>
      </CardHeader>
      <CardBody className="p-0">
        <ul aria-label="Apps approved over MCP">
          {apps.map((a) => (
            <li
              key={a.id}
              className="flex items-center gap-4 border-b border-line px-5 py-3 last:border-b-0"
            >
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm font-medium">{a.name}</div>
                <div className="truncate text-xs text-muted">
                  {a.url && <span className="font-mono">{a.url} · </span>}
                  approved by {a.token_name}
                  {a.approved_at && ` ${ago(a.approved_at)}`}
                </div>
                <div className="text-xs text-muted">
                  No attack-style checks over MCP until confirmed.
                </div>
              </div>
              <Button
                size="sm"
                variant="secondary"
                disabled={confirm.isPending}
                onClick={() =>
                  confirm.mutate(a.id, {
                    onSuccess: () => toast.success(`${a.name} confirmed`),
                    onError: (err) => toast.error(errorText(err)),
                  })
                }
              >
                Confirm
              </Button>
            </li>
          ))}
        </ul>
      </CardBody>
    </Card>
  )
}

function ApprovalList() {
  const list = useMcpApprovals()
  const pending = list.data?.pending ?? []
  const recent = list.data?.recent ?? []
  const approved = list.data?.mcp_approved_apps ?? []
  return (
    <div className="space-y-6">
      {approved.length > 0 && <McpApprovedApps apps={approved} />}
      <AskFirstCard list={list} pending={pending} recent={recent} />
    </div>
  )
}

function AskFirstCard({
  list,
  pending,
  recent,
}: {
  list: ReturnType<typeof useMcpApprovals>
  pending: McpApproval[]
  recent: McpApproval[]
}) {
  return (
    <Card id="approvals">
      <CardHeader>
        <CardTitle>
          Approvals{pending.length > 0 && <span className="ml-2 text-muted">{pending.length}</span>}
        </CardTitle>
        <span className="text-xs text-muted">Calls to tools set to Ask first wait here.</span>
      </CardHeader>
      <CardBody className="p-0">
        {list.isLoading && <CardSkeleton lines={2} />}
        {list.isError && (
          <p className="px-5 py-4 text-sm text-muted">{errorText(list.error, 'Could not load')}</p>
        )}
        {list.data && pending.length === 0 && (
          <p className="px-5 py-4 text-sm text-muted">
            Nothing is waiting. When a token&apos;s tool is set to Ask first, its calls wait here
            for your OK and you get an alert.
          </p>
        )}
        {pending.length > 0 && (
          <ul aria-label="Waiting for your OK">
            {pending.map((a) => (
              <Waiting key={a.id} a={a} />
            ))}
          </ul>
        )}
        {recent.length > 0 && (
          <>
            <h3 className="border-t border-line px-5 pt-4 pb-1 text-xs font-medium text-muted">
              Answered
            </h3>
            <ul aria-label="Answered">
              {recent.map((a) => (
                <Answered key={a.id} a={a} />
              ))}
            </ul>
          </>
        )}
      </CardBody>
    </Card>
  )
}
