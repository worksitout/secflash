// The ZAP row's form in the New report modal: two nested checkboxes (passive scan, and active attacks
// on top of it), then ZAP's options (speed, tech stack, report sensitivity, and when attacks are
// ticked: strength, what to test for, login, OpenAPI and GraphQL imports). Values go out as the
// options of zap_baseline or zap_full, never both, and are checked again in core/zap_options.py.
// The login and import ticks stay locked until the app has what they need; their hint then links
// to that block of App settings and closes the pop-up.
// Uses: api/types (App), NewScanOptions (Range), react-router, lib/utils. Used by: NewScanDialog.
import { useId } from 'react'
import { Link } from 'react-router'
import type { App } from '@/api/types'
import { Range } from '@/components/NewScanOptions'
import { cn } from '@/lib/utils'

/** [id, label, one-line hint]. Ids match core/zap_options.py. */
type Choice = [string, string, string]

const SPEEDS: Choice[] = [
  ['gentle', 'Gentle', 'Few requests at a time with a pause between them. Safe for a live site.'],
  ['normal', 'Normal', 'A few more at once. Fine for most sites.'],
  ['fast', 'Fast', 'As fast as this server allows. For a staging copy.'],
]

const SENSITIVITY: Choice[] = [
  ['sure', 'Only sure findings', 'Fewer alerts, hides the ones ZAP is unsure about.'],
  ['normal', 'Normal', 'The usual balance; guesses are marked as possible.'],
  ['all', 'Show everything', 'Also the weakest signals. Expect more false alarms.'],
]

/** Tech stack groups. ZAP has no CMS tags (WordPress etc.), so there's no CMS group. */
const TECH: { label: string; items: [string, string][] }[] = [
  {
    label: 'Languages',
    items: [
      ['php', 'PHP'],
      ['java', 'Java'],
      ['asp', 'ASP.NET'],
      ['python', 'Python'],
      ['ruby', 'Ruby'],
      ['javascript', 'JavaScript / Node'],
    ],
  },
  {
    label: 'Databases',
    items: [
      ['mysql', 'MySQL'],
      ['mariadb', 'MariaDB'],
      ['postgresql', 'PostgreSQL'],
      ['mssql', 'SQL Server'],
      ['oracle', 'Oracle'],
      ['sqlite', 'SQLite'],
      ['mongodb', 'MongoDB'],
    ],
  },
  {
    label: 'Web servers',
    items: [
      ['apache', 'Apache'],
      ['iis', 'IIS'],
      ['tomcat', 'Tomcat'],
    ],
  },
  {
    label: 'Systems',
    items: [
      ['linux', 'Linux'],
      ['windows', 'Windows'],
    ],
  },
]
export const ALL_TECH = TECH.flatMap((g) => g.items.map(([id]) => id))

const TESTS: Choice[] = [
  ['database', 'Database injection', 'SQL and NoSQL injection.'],
  ['xss', 'Cross-site scripting', 'Scripts slipped into your pages through inputs.'],
  ['code', 'Command and code injection', 'Running commands or code on your server.'],
  ['files', 'Files and folders', 'Path traversal, file inclusion, hidden and backup files.'],
  ['ssrf', 'Server-side request forgery', 'Making your server fetch addresses it should not.'],
]
export const ALL_TESTS = TESTS.map(([id]) => id)

/** ZAP options collected in the modal. Checked again on the server (core/zap_options.py). */
export interface ZapOpts {
  max_minutes: number
  ajax: boolean
  speed: string
  tech: string[]
  sensitivity: string
  strength: string
  tests: string[]
  logged_in: boolean
  import_api: boolean
  import_graphql: boolean
}
export const DEFAULT_ZAP: ZapOpts = {
  max_minutes: 10,
  ajax: false,
  speed: 'gentle',
  tech: ALL_TECH,
  sensitivity: 'normal',
  strength: 'medium',
  tests: ALL_TESTS,
  logged_in: false,
  import_api: false,
  import_graphql: false,
}

/** The options sent for the run the ZAP row queues: the passive run gets only what applies to it. */
export function zapPayload(zap: ZapOpts, active: boolean): Record<string, unknown> {
  const common = {
    max_minutes: zap.max_minutes,
    ajax: zap.ajax,
    speed: zap.speed,
    tech: zap.tech,
    sensitivity: zap.sensitivity,
  }
  if (!active) return common
  return {
    ...common,
    strength: zap.strength,
    tests: zap.tests,
    logged_in: zap.logged_in,
    import_api: zap.import_api,
    import_graphql: zap.import_graphql,
  }
}

/** Toggle `id` in `list`, never leaving it empty (at least one stays ticked). */
function toggled(list: string[], id: string): string[] {
  const next = list.includes(id) ? list.filter((x) => x !== id) : [...list, id]
  return next.length ? next : list
}

export function ZapForm({
  zap,
  setZap,
  on,
  active,
  attacksOff = false,
  setRun,
  app,
  onLeave,
}: {
  zap: ZapOpts
  setZap: (z: ZapOpts) => void
  /** ZAP is ticked in the list. */
  on: boolean
  /** Active attacks are ticked (implies the passive scan). */
  active: boolean
  /** The plan leaves attack-style checks out: only the passive scan can run. */
  attacksOff?: boolean
  /** Set whether ZAP runs and whether it attacks. */
  setRun: (on: boolean, active: boolean) => void
  app: App | undefined
  /** A link leaves the pop-up for App settings. */
  onLeave?: () => void
}) {
  const allTech = zap.tech.length === ALL_TECH.length
  /** "<what> in App settings first.", the App settings part a link to the block that sets it. */
  const setFirst = (what: string, anchor: string) => (
    <>
      {what} in{' '}
      {app ? (
        <Link
          to={`/apps/${app.id}/settings#${anchor}`}
          onClick={onLeave}
          className="text-fg underline underline-offset-2"
        >
          App settings
        </Link>
      ) : (
        'App settings'
      )}{' '}
      first.
    </>
  )
  return (
    <div className="grid gap-4 p-4">
      <div className="grid gap-2.5">
        <Tick
          label="Passive scan"
          hint={
            active
              ? 'Included in the active scan.'
              : 'Crawls the site and reads its pages and traffic. Sends nothing harmful.'
          }
          checked={on}
          disabled={active}
          onChange={(v) => setRun(v, false)}
        />
        <Tick
          label="Also run active attacks"
          hint={
            attacksOff
              ? 'Not part of this plan.'
              : 'Sends crafted requests such as SQL injection and cross-site scripting. Best on a staging copy.'
          }
          checked={on && active}
          disabled={attacksOff}
          onChange={(v) => setRun(v || on, v)}
        />
      </div>

      {on && (
        <>
          <div className="border-t border-line" />
          <Range
            label="Max minutes"
            value={zap.max_minutes}
            min={2}
            max={20}
            unit=" min"
            onChange={(v) => setZap({ ...zap, max_minutes: v })}
          />
          <Field label="Speed" hint={hintOf(SPEEDS, zap.speed)}>
            <Segmented
              choices={SPEEDS}
              value={zap.speed}
              onChange={(v) => setZap({ ...zap, speed: v })}
            />
          </Field>
          <Field label="Report sensitivity" hint={hintOf(SENSITIVITY, zap.sensitivity)}>
            <Segmented
              choices={SENSITIVITY}
              value={zap.sensitivity}
              onChange={(v) => setZap({ ...zap, sensitivity: v })}
            />
          </Field>
          <Field
            label="Tech stack"
            hint="Untick what the app doesn't use: ZAP skips checks that can't apply."
          >
            <div className="grid gap-2">
              <Tick
                label="Everything (not sure)"
                checked={allTech}
                disabled={allTech}
                onChange={() => setZap({ ...zap, tech: ALL_TECH })}
              />
              {TECH.map((g) => (
                <fieldset key={g.label} className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
                  <legend className="sr-only">{g.label}</legend>
                  <span aria-hidden className="w-24 text-xs text-muted">
                    {g.label}
                  </span>
                  {g.items.map(([id, label]) => (
                    <Tick
                      key={id}
                      label={label}
                      checked={zap.tech.includes(id)}
                      onChange={() => setZap({ ...zap, tech: toggled(zap.tech, id) })}
                    />
                  ))}
                </fieldset>
              ))}
            </div>
          </Field>
          <Tick
            label="Also drive a real browser"
            hint="The AJAX spider finds pages built by JavaScript. Slower, finds more."
            checked={zap.ajax}
            onChange={(v) => setZap({ ...zap, ajax: v })}
          />
        </>
      )}

      {on && active && (
        <>
          <div className="border-t border-line" />
          <div className="text-xs font-medium tracking-wider text-muted uppercase">
            Active attacks
          </div>
          <Field label="Attack strength" hint="Higher tries more variations per input: slower.">
            <Segmented
              choices={[
                ['low', 'Low', ''],
                ['medium', 'Medium', ''],
                ['high', 'High', ''],
              ]}
              value={zap.strength}
              onChange={(v) => setZap({ ...zap, strength: v })}
            />
          </Field>
          <Field label="What to test for" hint="Untick what you don't need; the rest still runs.">
            <div className="grid gap-2">
              {TESTS.map(([id, label, hint]) => (
                <Tick
                  key={id}
                  label={label}
                  hint={hint}
                  checked={zap.tests.includes(id)}
                  onChange={() => setZap({ ...zap, tests: toggled(zap.tests, id) })}
                />
              ))}
            </div>
          </Field>
          <Tick
            label="Scan behind login with the test account"
            hint={app?.test_login_set ? undefined : setFirst('Add a test account', 'test-login')}
            checked={zap.logged_in}
            disabled={!app?.test_login_set}
            onChange={(v) => setZap({ ...zap, logged_in: v })}
          />
          <Tick
            label="Import the OpenAPI file"
            hint={
              app?.openapi_path
                ? 'Tests API routes ZAP cannot find by crawling.'
                : setFirst('Set an OpenAPI file', 'api-files')
            }
            checked={zap.import_api}
            disabled={!app?.openapi_path}
            onChange={(v) => setZap({ ...zap, import_api: v })}
          />
          <Tick
            label="Import the GraphQL schema"
            hint={
              app?.graphql_url
                ? `Reads the schema from ${app.graphql_url} and tests its queries.`
                : setFirst('Set a GraphQL endpoint', 'api-files')
            }
            checked={zap.import_graphql}
            disabled={!app?.graphql_url}
            onChange={(v) => setZap({ ...zap, import_graphql: v })}
          />
        </>
      )}
    </div>
  )
}

function hintOf(choices: Choice[], value: string): string {
  return choices.find(([id]) => id === value)?.[2] ?? ''
}

/** A label column, the control, and a one-line hint under the control. */
function Field({
  label,
  hint,
  children,
}: {
  label: string
  hint?: string
  children: React.ReactNode
}) {
  return (
    <div className="grid grid-cols-[9rem_1fr] items-start gap-x-3">
      <span className="pt-1.5 text-sm text-muted">{label}</span>
      <div className="min-w-0">
        {children}
        {hint && <p className="mt-1 text-xs text-muted">{hint}</p>}
      </div>
    </div>
  )
}

function Segmented({
  choices,
  value,
  onChange,
}: {
  choices: Choice[]
  value: string
  onChange: (v: string) => void
}) {
  return (
    <div className="inline-flex overflow-hidden rounded-md border border-line">
      {choices.map(([id, label]) => (
        <button
          key={id}
          type="button"
          aria-pressed={value === id}
          onClick={() => onChange(id)}
          className={cn(
            'border-line px-3 py-1.5 text-sm not-first:border-l',
            value === id ? 'state-on' : 'hover:bg-active-hover active:bg-active-press',
          )}
        >
          {label}
        </button>
      ))}
    </div>
  )
}

/** A labelled checkbox with an optional one-line hint under it (its description, not its name). */
export function Tick({
  label,
  hint,
  checked,
  disabled,
  onChange,
}: {
  label: string
  hint?: React.ReactNode
  checked: boolean
  disabled?: boolean
  onChange: (v: boolean) => void
}) {
  const hintId = useId()
  // Only the box and its name fade when locked: a hint's App settings link stays readable.
  const faded = disabled && !checked && 'opacity-50'
  return (
    <div className="grid grid-cols-[auto_1fr] gap-x-2.5 text-sm">
      <input
        id={`${hintId}-box`}
        type="checkbox"
        className={cn('mt-0.5 size-4 accent-brand', faded)}
        checked={checked}
        disabled={disabled}
        aria-describedby={hint ? hintId : undefined}
        onChange={(e) => onChange(e.target.checked)}
      />
      <label
        htmlFor={`${hintId}-box`}
        className={cn(disabled ? 'cursor-not-allowed' : 'cursor-pointer', faded)}
      >
        {label}
      </label>
      {hint && (
        <span id={hintId} className="col-start-2 text-xs text-muted">
          {hint}
        </span>
      )}
    </div>
  )
}
