// The shape of a service in the Integrations pop-up (the list itself is lib/integrations) and what
// is worked out from it: is it connected, and Telegram's address.
// Uses: simple-icons (the logo's type), src/api/types.
// Used by: lib/integrations, lib/emailProviders, lib/channelRules, api/hooks-alerts,
// pages/integrations, pages/settings, tests.
import type { SimpleIcon } from 'simple-icons'
import type { SettingsData } from '@/api/types'

export type IntegrationId =
  | 'google'
  | 'github'
  | 'github-webhook'
  | 'email'
  | 'ntfy'
  | 'telegram'
  | 'webhook'
  | 'slack'
  | 'discord'
  | 'teams'
  | 'pagerduty'
  | 'linear'
  | 'jira'
  | 'hetzner'
  | 'cloudflare'
  | 'supabase'
  | 'vercel'
  | 'digitalocean'
  | 'heartbeat'
  | 'netlify'
  | 'render'
  | 'fly'
  | 'railway'
  | 'firebase'
  | 'coolify'
  | 'neon'
  | 'stripe'
  | 'tailscale'
  | 'github-issues'
  | 'gitlab'
  | 'bitbucket'
  | 'matrix'
  | 'googlechat'
  | 'plane'
  | 'asana'
export type AlertChannel =
  | 'email'
  | 'ntfy'
  | 'telegram'
  | 'webhook'
  | 'slack'
  | 'discord'
  | 'teams'
  | 'matrix'
  | 'googlechat'
  | 'pagerduty'

export interface Step {
  text: string
  /** A link shown after the text. */
  href?: string
  /** Something to type or copy, shown in the mono font. */
  code?: string
}

export interface PlainField {
  key: string
  label: string
  placeholder?: string
  help?: string
  /** Optional: the card counts as connected without it. */
  optional?: boolean
}

export interface Integration {
  id: IntegrationId
  name: string
  /** null: no company logo (a generic service), the card keeps an empty logo space. */
  logo: SimpleIcon | null
  group: 'speed' | 'code' | 'tracking' | 'chat' | 'paging' | 'alerts' | 'cloud' | 'server'
  /** One short line for the card in the grid. */
  tagline: string
  purpose: string
  /** Services that share this card's one key: the card is wide, one half per service. */
  services?: { name: string; purpose: string }[]
  /** One plain line above the steps: what the whole setup is, when it has more than one part. */
  intro?: string
  /** The intro's detail, behind a "How it works" disclosure. */
  introMore?: string
  steps: Step[]
  note?: string
  /** The page where the key itself is made, shown next to the field it goes in. */
  keyLink?: { label: string; href: string }
  /** The secret setting this card fills (write-only), when it has exactly one. */
  secretKey?:
    | 'google_api_key'
    | 'github_token'
    | 'ntfy_url'
    | 'telegram_url'
    | 'webhook_url'
    | 'slack_webhook_url'
    | 'discord_webhook_url'
    | 'teams_webhook_url'
    | 'pagerduty_key'
    | 'linear_api_key'
    | 'jira_api_token'
    | 'hetzner_token'
    | 'cloudflare_token'
    | 'supabase_token'
    | 'vercel_token'
    | 'digitalocean_token'
    | 'github_webhook_secret'
    | 'heartbeat_url'
    | 'netlify_token'
    | 'render_token'
    | 'fly_token'
    | 'railway_token'
    | 'firebase_key'
    | 'coolify_token'
    | 'neon_token'
    | 'stripe_key'
    | 'tailscale_token'
    | 'gitlab_token'
    | 'bitbucket_token'
    | 'matrix_access_token'
    | 'googlechat_webhook_url'
    | 'plane_api_key'
    | 'asana_token'
  placeholder?: string
  /** What the key field is called; URL when not set. */
  keyLabel?: string
  /** Plain settings the card needs besides its key. */
  fields?: PlainField[]
  test:
    | { kind: 'google' }
    | { kind: 'github' }
    | { kind: 'linear' }
    | { kind: 'jira' }
    | { kind: 'plane' }
    | { kind: 'asana' }
    | { kind: 'github-issues' }
    | { kind: 'gitlab' }
    | { kind: 'bitbucket' }
    | { kind: 'heartbeat' }
    | { kind: 'alert'; channel: AlertChannel }
    | { kind: 'cloud'; provider: string }
    | { kind: 'none' }
}

/** Is this service set up enough to be used? */
export function isConnected(it: Integration, s: SettingsData): boolean {
  if (it.id === 'email') return Boolean(s.values.smtp_host && s.values.alert_email_to)
  if (!it.secretKey || !s.secrets_set[it.secretKey]) return false
  return (it.fields ?? []).every((f) => f.optional || Boolean(s.values[f.key]))
}

/** The Telegram sendMessage address SecFlash posts to, from the bot token and chat ID. */
export function telegramUrl(token: string, chatId: string): string {
  const t = token.trim().replace(/^bot/, '')
  return `https://api.telegram.org/bot${t}/sendMessage?chat_id=${encodeURIComponent(chatId.trim())}`
}
