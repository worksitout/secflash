// DeepScanSettings (App settings blocks): optional config the deep scan (ZAP) and load test use.
// The test login (to scan pages behind a login), the API files (an OpenAPI file and a GraphQL
// endpoint, to reach API endpoints the crawler misses) and the load test defaults the New scan
// pop-up starts from (capped at 200 visitors and 120 seconds here).
// Each tells the page's unsaved-changes guard while it holds edits. API files has an anchor
// (#api-files) the New report pop-up links to.
// Uses: hooks (useUpdateApp), SecretField, settingsLayout, lib/unsaved, ui/*. Used by: AppSettingsPage.
import { useState } from 'react'
import { toast } from 'sonner'
import type { App } from '@/api/types'
import { useUpdateApp } from '@/api/hooks'
import { SecretField } from '@/components/SecretField'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { useUnsaved } from '@/lib/unsaved'
import { errorText } from '@/lib/utils'
import { Field, SettingsBlock } from './settingsLayout'

type Body = Parameters<ReturnType<typeof useUpdateApp>['mutate']>[0]

/** Save some fields; resolves false when the save failed, so a form can keep what was typed. */
function useSave(appId: number) {
  const update = useUpdateApp(appId)
  async function put(body: Body, done: string): Promise<App | null> {
    try {
      const saved = await update.mutateAsync(body)
      toast.success(done)
      return saved
    } catch (e) {
      toast.error(errorText(e))
      return null
    }
  }
  return { put, busy: update.isPending }
}

export function TestLoginBlock({ app }: { app: App }) {
  const { put, busy } = useSave(app.id)
  const [url, setUrl] = useState(app.test_login_url ?? '')
  const [user, setUser] = useState(app.test_login_user ?? '')
  const [type, setType] = useState(app.test_login_type ?? 'form')
  const dirty =
    url !== (app.test_login_url ?? '') ||
    user !== (app.test_login_user ?? '') ||
    type !== (app.test_login_type ?? 'form')
  useUnsaved('Test account', dirty)

  return (
    <SettingsBlock
      title="Test account"
      hint="A login ZAP's active scan can use to test pages behind a login. Use a throwaway test account, never a real user."
    >
      <div className="grid grid-cols-[1fr_10rem] gap-4">
        <Field label="Login URL" htmlFor="tl-url">
          <Input
            id="tl-url"
            placeholder="https://app.example/login"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
        </Field>
        <Field label="Form type" htmlFor="tl-type">
          <Select id="tl-type" value={type} onValueChange={(v) => setType(v)}>
            <option value="form">Form</option>
            <option value="json">JSON</option>
            <option value="header">Header</option>
          </Select>
        </Field>
      </div>
      <div className="grid grid-cols-2 gap-4">
        <Field
          label={type === 'header' ? 'Header name' : 'Username'}
          htmlFor="tl-user"
          hint={
            type === 'header'
              ? "The password below is sent as this header's value, only to this app."
              : undefined
          }
        >
          <Input
            id="tl-user"
            placeholder={type === 'header' ? 'Authorization' : undefined}
            value={user}
            onChange={(e) => setUser(e.target.value)}
          />
        </Field>
      </div>
      <Button
        disabled={busy || !dirty}
        onClick={() =>
          put(
            { test_login_url: url, test_login_user: user, test_login_type: type },
            'Test account saved',
          )
        }
      >
        Save
      </Button>
      <div className="border-t border-line pt-4">
        <SecretField
          id="tl-pass"
          label="Password"
          isSet={app.test_login_set}
          busy={busy}
          onSave={async (v) => (await put({ test_login_pass: v }, 'Password saved')) !== null}
          onClear={() => void put({ test_login_pass: '' }, 'Password cleared')}
        />
      </div>
    </SettingsBlock>
  )
}

export function ApiFilesBlock({ app }: { app: App }) {
  const { put, busy } = useSave(app.id)
  const [path, setPath] = useState(app.openapi_path ?? '')
  const [endpoint, setEndpoint] = useState(app.graphql_url ?? '')
  const dirty = path !== (app.openapi_path ?? '') || endpoint !== (app.graphql_url ?? '')
  useUnsaved('API files', dirty)
  return (
    <SettingsBlock
      id="api-files"
      title="API files"
      hint="Let ZAP's active scan test API endpoints it can't find by crawling."
      more="Leave a field empty if the app has no such API."
    >
      <div className="grid grid-cols-2 gap-4">
        <Field label="OpenAPI file" htmlFor="oapi" hint="A path in the repo, or a URL.">
          <Input
            id="oapi"
            placeholder="openapi.yaml"
            value={path}
            onChange={(e) => setPath(e.target.value)}
          />
        </Field>
        <Field
          label="GraphQL endpoint"
          htmlFor="gql"
          hint={`A path on this app, or a full URL on ${app.host}.`}
        >
          <Input
            id="gql"
            placeholder="/graphql"
            value={endpoint}
            onChange={(e) => setEndpoint(e.target.value)}
          />
        </Field>
      </div>
      <Button
        disabled={busy || !dirty}
        onClick={async () => {
          const saved = await put({ openapi_path: path, graphql_url: endpoint }, 'Saved')
          if (saved) {
            setPath(saved.openapi_path ?? '')
            setEndpoint(saved.graphql_url ?? '')
          }
        }}
      >
        Save
      </Button>
    </SettingsBlock>
  )
}

export function LoadDefaultsBlock({ app }: { app: App }) {
  const { put, busy } = useSave(app.id)
  const [users, setUsers] = useState(app.load_max_users)
  const [seconds, setSeconds] = useState(app.load_seconds)
  const dirty = users !== app.load_max_users || seconds !== app.load_seconds
  useUnsaved('Load test defaults', dirty)
  return (
    <SettingsBlock
      title="Load test defaults"
      hint="The New report pop-up's load test starts from these; you can still change them for one report."
    >
      <div className="grid grid-cols-2 gap-4">
        <Field label="Peak visitors" htmlFor="lu" hint="1 to 200">
          <Input
            id="lu"
            type="number"
            min={1}
            max={200}
            value={users}
            onChange={(e) => setUsers(Number(e.target.value))}
          />
        </Field>
        <Field label="Seconds" htmlFor="ls" hint="10 to 120">
          <Input
            id="ls"
            type="number"
            min={10}
            max={120}
            value={seconds}
            onChange={(e) => setSeconds(Number(e.target.value))}
          />
        </Field>
      </div>
      <Button
        disabled={busy || !dirty}
        onClick={() => put({ load_max_users: users, load_seconds: seconds }, 'Saved')}
      >
        Save
      </Button>
    </SettingsBlock>
  )
}
