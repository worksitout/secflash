// McpAuthorizePage (/mcp/authorize?request=…): the OAuth consent screen an MCP client (the Claude
// app, claude.ai) sends you to. Shows which app asks and where the answer goes, lets you set each
// tool to Allow, Ask first or Block (starting from the MCP defaults, read only unless an admin
// changed them, a member's without the admin-only tools; Careful and Full access presets), then
// sends the browser back to the app with the answer. The token is yours, so a member's never runs
// admin-only tools. It has no sidebar, so every state has its own Back to dashboard. Uses: hooks-mcp (useOAuthRequest, useAnswerOAuth, useMcpCatalogue,
// useMcpDefaults), AdminOnly (useIsAdmin), ToolPermissions, AuthLayout, ui/*.
// Used by: src/App.tsx routes.
import { useState } from 'react'
import { useSearchParams } from 'react-router'
import {
  type McpModes,
  useAnswerOAuth,
  useMcpCatalogue,
  useMcpDefaults,
  useOAuthRequest,
} from '@/api/hooks-mcp'
import { useIsAdmin } from '@/components/AdminOnly'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { errorText } from '@/lib/utils'
import { AuthLayout } from '@/pages/auth/AuthLayout'
import { ToolPermissions, accessOf, presetModes } from './ToolPermissions'

export default function McpAuthorizePage() {
  const [params] = useSearchParams()
  const id = params.get('request') ?? ''
  const request = useOAuthRequest(id)
  const catalogue = useMcpCatalogue()
  const defaults = useMcpDefaults()
  const answer = useAnswerOAuth(id)
  const admin = useIsAdmin()
  // null until the owner changes something: approving then gives the defaults' mix for this
  // person (read only when they can't be loaded).
  const [modes, setModes] = useState<McpModes | null>(null)
  const [error, setError] = useState('')

  if (!id || request.isError)
    return (
      <AuthLayout
        back
        title="Can't connect"
        intro="This sign-in link has expired or was already used."
      >
        <p className="text-sm text-muted">
          {request.isError ? errorText(request.error) : 'No sign-in request in the link.'} Start
          again from your AI app.
        </p>
      </AuthLayout>
    )
  if (!request.data || catalogue.isLoading || defaults.isLoading)
    return (
      <AuthLayout back title="Connect an AI app">
        <CardSkeleton lines={4} />
      </AuthLayout>
    )

  const r = request.data
  const cat = catalogue.data
  const send = (body: Parameters<typeof answer.mutate>[0]) =>
    answer.mutate(body, {
      onSuccess: (out) => window.location.assign(out.redirect),
      onError: (err) => setError(errorText(err)),
    })
  const start = defaults.data?.preselect.modes as McpModes | undefined
  const shown = modes ?? start
  const access = shown && cat ? accessOf(shown, cat) : { scope: 'read' as const }

  return (
    <AuthLayout
      wide
      back
      title={`Connect ${r.client_name}?`}
      intro="It will use SecFlash over MCP with the tools you allow. You can change or revoke that any time in MCP → Connect → Tokens."
    >
      <div className="space-y-5">
        <div className="text-sm">
          <div className="text-muted">Sends the answer to</div>
          <div className="mt-0.5 font-mono text-xs break-all">{r.redirect_uri}</div>
          <p className="mt-1.5 text-muted">
            Only approve if you just started this from {r.client_name} and you trust{' '}
            <span className="font-mono text-xs">{r.redirect_host}</span>.
          </p>
        </div>
        <div>
          <p className="mb-1.5 text-sm font-medium">Permissions</p>
          {cat ? (
            <ToolPermissions
              catalogue={cat}
              modes={shown ?? presetModes(cat, 'read')}
              onChange={setModes}
              member={!admin}
            />
          ) : (
            <p className="text-sm text-muted">
              {errorText(catalogue.error, 'Could not load the tools')}. Approving gives read only.
            </p>
          )}
          {r.wants_full && (
            <p className="mt-2 text-xs text-muted">
              The app asked for more than reading. Read only still works; Careful lets it ask first
              for the rest.
            </p>
          )}
        </div>
        {error && <p className="text-sm text-critical">{error}</p>}
        <div className="flex gap-2">
          <Button disabled={answer.isPending} onClick={() => send({ approve: true, ...access })}>
            Approve
          </Button>
          <Button
            variant="ghost"
            disabled={answer.isPending}
            onClick={() => send({ approve: false })}
          >
            Deny
          </Button>
        </div>
      </div>
    </AuthLayout>
  )
}
