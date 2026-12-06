// The demo's confidence levels: the rules of core/confidence.py for the kinds of finding the demo
// seeds hold, so the demo shows the same mix of levels, reasons and hints a real install would.
// The server is the source of the rules; this mirror only has to be right for the demo's seeds.
// Uses: lib/confidence (the level type). Used by: demo/fixtures (findings, cloud-overview).
import type { ConfidenceLevel } from '@/lib/confidence'

export interface DemoConfidence {
  confidence: ConfidenceLevel
  confidence_reason: string
  confidence_hint: string
}

const NOT_LIVE = 'Not seen on the live site.'
const NOT_STORED = 'The request that was sent and the answer are not stored with the issue.'
const RE_GUESSED = ['overexposed_response', 'client_side_signing', 'suspicious_links', 'dev_build']
// Kinds read off the site's real answer, by the start of their check id.
const SEEN: [string, string][] = [
  ['headers.', "Read from the site's own answer."],
  ['tls.', 'Read from the certificate the site presents.'],
  ['email.', 'Read from the public DNS records.'],
  ['dns.', 'Read from the public DNS records.'],
  ['cookies.', 'Seen during the page visit.'],
  ['scripts.', 'Seen during the page visit.'],
  ['privacy.', 'Seen during the page visit.'],
  ['libs.', 'The library and its version were read from a script the live site loads.'],
  ['speed.', 'Measured by PageSpeed Insights.'],
  ['crux.', 'Measured from real visits to the site.'],
  ['surface.', "Read from public DNS, certificate logs or the port's own answer."],
  ['re.', 'Read from what the site sends to every visitor.'],
]

const level = (confidence: ConfidenceLevel, confidence_reason: string, confidence_hint = '') => ({
  confidence,
  confidence_reason,
  confidence_hint,
})

function dependency(ev: Record<string, unknown>): DemoConfidence {
  const lock = typeof ev.lockfile === 'string' ? ev.lockfile : 'the lockfile'
  const where = Array.isArray(ev.imported_in) ? String(ev.imported_in[0]) : 'your code'
  if (ev.on_live_site === true)
    return level('proven', 'The same package and version loads on the live site.')
  if (ev.code_use === 'none') return level('weak', `In ${lock}, but nothing in the app imports it.`)
  if (ev.code_use === 'imported')
    return level('strong', `Exact version in ${lock}; imported in ${where}.`, NOT_LIVE)
  return level(
    'plausible',
    `Exact version in ${lock}; whether your code imports it is not known.`,
    'No import was found for it, and it was not seen on the live site.',
  )
}

function zap(ev: Record<string, unknown>): DemoConfidence {
  const said = String(ev.confidence ?? '')
  if (said === '1' || ev.possible === true) return level('weak', 'ZAP reports Low confidence.')
  if (said === '3' || said === '4')
    return level(
      'strong',
      'ZAP reports High confidence.',
      'A look-only scan reads answers. It does not reproduce the issue.',
    )
  return level('plausible', 'ZAP reports Medium confidence.')
}

export function demoConfidence(check_id: string, ev: Record<string, unknown> = {}): DemoConfidence {
  const file = typeof ev.file === 'string' ? ev.file : 'the repo'
  if (check_id === 'code.dependency' || check_id === 'code.exploited') return dependency(ev)
  if (check_id.startsWith('zap.')) return zap(ev)
  if (check_id.startsWith('code.pattern.'))
    return Array.isArray(ev.flows) && ev.flows.length > 0
      ? level(
          'strong',
          `Input was followed from the request to the dangerous call in ${file}.`,
          'Not confirmed by an attack-style check on the running app.',
        )
      : level(
          'plausible',
          'The pattern is in app code, but no path from the request was traced.',
          'No path from the request to this line was traced.',
        )
  if (check_id.startsWith('code.secret.generic'))
    return level(
      'plausible',
      'A long random value under a name that sounds like a key. No provider format.',
      "It does not have a provider's own key format.",
    )
  if (check_id.startsWith('code.license.'))
    return level('strong', "The licence is read from the package's own files.")
  if (check_id.startsWith('code.'))
    return level('strong', `The setting is in ${file}, which is not a development or example file.`)
  if (check_id.startsWith('api.'))
    return level('strong', "The API test saw the failure in the API's own answer.", NOT_STORED)
  if (check_id === 'waf.none')
    return level(
      'plausible',
      "No sign of a web firewall in the site's answers.",
      'A firewall that leaves no trace in the answers would not be seen.',
    )
  if (check_id.startsWith('lookalike.'))
    return Number(ev.with_mail) > 0
      ? level(
          'plausible',
          `The domains exist and ${ev.with_mail} of them can receive email.`,
          'A similar name is not proof of bad intent.',
        )
      : level('weak', 'The domains are only registered. A similar name is not proof of bad intent.')
  if (check_id === 're.api_no_rate_limit')
    return level(
      'plausible',
      'A short burst of requests was not slowed down.',
      'A limit that starts later would not be seen.',
    )
  if (RE_GUESSED.some((name) => check_id === `re.${name}`))
    return level(
      'plausible',
      'Read from what the site sends, but what it means is judged by a pattern.',
    )
  const seen = SEEN.find(([prefix]) => check_id.startsWith(prefix))
  return seen
    ? level('proven', seen[1])
    : level('plausible', 'No confidence rules exist for this kind of finding yet.')
}
