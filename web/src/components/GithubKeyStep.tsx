// GithubGate: where a repo has to be picked and no GitHub token is saved, the token step shows
// in place of the picker. An admin pastes a token; "Save and test" stores it and tests it the way
// the GitHub card does. A refused token is removed again and its reason shown; a working one
// moves on to the children. A member sees who can add it. The token is never shown or logged.
// Uses: hooks-alerts (settings, integration test), lib/integrations (the GitHub card's words),
// AdminOnly, Logo, ui/*. Used by: AddAppForm (Repo only), RepoLink (New report pop-up).
import { ExternalLink, Lock } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { toast } from 'sonner'
import { useIntegrationTest, useSaveSettings, useSettings } from '@/api/hooks-alerts'
import { useIsAdmin } from '@/components/AdminOnly'
import { Logo } from '@/components/Logo'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/input'
import { PasswordInput } from '@/components/ui/password-input'
import { INTEGRATIONS } from '@/lib/integrations'
import { errorText } from '@/lib/utils'

const CARD = INTEGRATIONS.find((i) => i.id === 'github')
export const TOKEN_LINK = CARD?.keyLink ?? {
  label: 'Create a token',
  href: 'https://github.com/settings/personal-access-tokens/new',
}

/** What to set on GitHub's token page: the least the code scan needs, all read-only. */
export const TOKEN_SETTINGS: [string, string][] = [
  ['Repository access', 'Only select repositories: your apps’ repos'],
  ['Contents', 'Read-only'],
  ['Metadata', 'Read-only (turns on by itself)'],
]

/** Whether a repo can be picked: the GitHub token is saved (Integrations → GitHub), or another
 * repo host's is (GitLab, Bitbucket), in which case nobody is asked for a GitHub token. */
export function useGithubConnected(): { connected: boolean; loading: boolean } {
  const settings = useSettings()
  const set = settings.data?.secrets_set
  return {
    connected: Boolean(set?.github_token || set?.gitlab_token || set?.bitbucket_token),
    loading: settings.isLoading,
  }
}

export function GithubGate({
  children,
  footer,
  autoFocus = false,
}: {
  /** What needs the token (the repo picker). */
  children: ReactNode
  /** Extra buttons left of Save and test (a pop-up's Back). */
  footer?: ReactNode
  /** Put the cursor in the token field (when the step is the whole pop-up). */
  autoFocus?: boolean
}) {
  const github = useGithubConnected()
  const admin = useIsAdmin()
  // From Save to the end of the test the step stays, though the token already counts as saved.
  const [testing, setTesting] = useState(false)
  if (github.connected && !testing) return <>{children}</>
  if (!admin) {
    return (
      <div className="space-y-4">
        <p className="flex items-start gap-2 text-body text-muted">
          <Lock className="mt-0.5 size-4 shrink-0" aria-hidden />
          <span>GitHub isn’t connected. An admin has to add the token.</span>
        </p>
        {footer && <div>{footer}</div>}
      </div>
    )
  }
  if (github.loading) return <p className="text-body text-muted">Checking GitHub...</p>
  return <GithubKeyStep footer={footer} autoFocus={autoFocus} onTesting={setTesting} />
}

function GithubKeyStep({
  footer,
  autoFocus,
  onTesting,
}: {
  footer?: ReactNode
  autoFocus: boolean
  onTesting: (testing: boolean) => void
}) {
  const [token, setToken] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const save = useSaveSettings()
  const test = useIntegrationTest()

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    e.stopPropagation()
    const value = token.trim()
    if (!value || busy) return
    setError('')
    setBusy(true)
    onTesting(true)
    try {
      await save.mutateAsync({ github_token: value })
      const result = await test.mutateAsync('github')
      if (!result.ok) {
        // Refused: take it out again, so nothing half-working stays saved.
        await save.mutateAsync({ github_token: '' })
        setError(result.message || 'GitHub refused this token.')
        return
      }
      toast.success('GitHub connected')
    } catch (err) {
      setError(errorText(err, 'Could not save the token'))
    } finally {
      setBusy(false)
      onTesting(false)
    }
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <span className="flex items-center gap-2.5 text-body font-medium">
          <Logo name="GitHub" size="sm" />
          Connect GitHub
        </span>
        <a
          href={TOKEN_LINK.href}
          target="_blank"
          rel="noreferrer noopener"
          className="inline-flex items-center gap-1.5 text-table text-fg underline underline-offset-2"
        >
          {TOKEN_LINK.label}
          <ExternalLink className="size-3.5 text-muted" aria-hidden />
        </a>
      </div>
      <dl
        aria-label="Set on GitHub"
        className="divide-y divide-line rounded-md border border-line text-table"
      >
        {TOKEN_SETTINGS.map(([name, value]) => (
          <div key={name} className="grid grid-cols-[9.5rem_1fr] gap-3 px-3 py-2">
            <dt className="text-muted">{name}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      <div className="space-y-1.5">
        <Label htmlFor="github-key">{CARD?.keyLabel ?? 'Token'}</Label>
        <PasswordInput
          id="github-key"
          what="token"
          autoFocus={autoFocus}
          autoComplete="off"
          spellCheck={false}
          placeholder={CARD?.placeholder ?? 'github_pat_...'}
          value={token}
          onChange={(e) => setToken(e.target.value)}
          aria-invalid={error ? true : undefined}
          aria-describedby={error ? 'github-key-error' : undefined}
          className="font-mono"
        />
        {error && (
          <p id="github-key-error" role="alert" className="text-table text-critical">
            {error}
          </p>
        )}
      </div>
      <div className="flex items-center justify-between gap-2">
        <div>{footer}</div>
        <Button type="submit" disabled={busy || !token.trim()}>
          {busy ? 'Testing...' : 'Save and test'}
        </Button>
      </div>
    </form>
  )
}
