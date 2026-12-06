// What the email and domain checks found. All three apps share harborgoods.example, so each app's
// reports show the same findings, as they would on a real install.
// Uses: demo/fixtures (seed, world). Used by: demo/fixtures (seeds-shop, seeds-docs, seeds-api).
import { DOMAIN } from './world'
import type { Seed } from './seed'

export const LOOKALIKES = ['harb0rgoods.example', 'harborgoods-shop.example', 'harborgood.example']

export function domainSeeds(app: number, firstId: number, site: string): Seed[] {
  return [
    {
      id: firstId,
      app,
      code: 'SF-EML-103',
      check_id: 'email.dmarc_none',
      source: 'email_dns',
      category: 'email',
      severity: 'medium',
      title: 'DMARC is in watch-only mode (p=none)',
      location: `_dmarc.${DOMAIN}`,
      summary:
        'Your DMARC policy is p=none: receiving servers report spoofed mail but still deliver it.',
      evidence: { record: `v=DMARC1; p=none; rua=mailto:dmarc@${DOMAIN}` },
      first: 'r11',
    },
    {
      id: firstId + 1,
      app,
      code: 'SF-EML-111',
      check_id: 'email.mta_sts_missing',
      source: 'email_dns',
      category: 'email',
      severity: 'info',
      title: 'No MTA-STS',
      location: DOMAIN,
      summary: 'Email coming to you can be downgraded to unencrypted in transit.',
      fix: `Publish an MTA-STS policy (_mta-sts TXT record plus https://mta-sts.${DOMAIN}/.well-known/mta-sts.txt).`,
      first: 'r11',
    },
    {
      id: firstId + 2,
      app,
      code: 'SF-EML-202',
      check_id: 'lookalike.registered',
      source: 'lookalike',
      category: 'security',
      severity: 'medium',
      title: `${LOOKALIKES.length} look-alike domains are registered`,
      location: `${site}/`,
      summary: `${LOOKALIKES.length} look-alike domains are registered, and one of them can receive email.`,
      evidence: { count: LOOKALIKES.length, with_mail: 1, domains: LOOKALIKES },
      first: 'r4',
    },
    {
      id: firstId + 3,
      app,
      code: 'SF-EML-203',
      check_id: 'dns.caa_missing',
      source: 'dns_hygiene',
      category: 'email',
      severity: 'info',
      title: 'No CAA record',
      location: DOMAIN,
      summary: 'Any certificate authority may issue certificates for your domain.',
      first: 'r11',
    },
    {
      id: firstId + 4,
      app,
      code: 'SF-EML-204',
      check_id: 'dns.dnssec_off',
      source: 'dns_hygiene',
      category: 'email',
      severity: 'info',
      title: 'DNSSEC not turned on',
      location: DOMAIN,
      summary: 'DNS answers for this domain aren’t signed.',
      first: 'r11',
      marked: { status: 'expected', at: 'r10' },
    },
  ]
}
