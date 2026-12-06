// Docs page "Every check, by surface": each check of the New report pop-up, what it looks for and
// the issue codes it can open. Rows follow lib/scanChecks.ts (titles and order), core/checks.py
// and core/codes (each code's check, from its `sources` and `match`).
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

const HEAD = ['Check', 'What it looks for', 'Issue codes']

export const EVERY_CHECK_PAGE: DocPage = {
  id: 'every-check',
  label: 'Every check, by surface',
  summary: 'Each check a report can run, what it looks for and the issue codes it opens.',
  keywords:
    'checks list all every surface site pages code issue codes sf-sec sf-exp sf-spd sf-eml security headers certificate email cors dns hygiene lighthouse attack surface lookalike web firewall zap api testing load test known-exploited page visit keys libraries re exposure exposed files admin panels logged-in visit code scan mobile build uptime site content watch',
  blocks: [
    {
      id: 'site',
      title: 'Website: Site',
      level: 2,
      body: [
        {
          p: 'The checks of the **New report** pop-up, in its order. A code that ends in 99 (SF-SEC-199, SF-SEC-699) is the "other" row of its group, for a finding with no code of its own.',
        },
        {
          table: {
            head: HEAD,
            rows: [
              [
                'Security headers',
                'HTTPS and its redirect, the headers that tell a browser how to protect your pages ([[HSTS]], content security policy, framing, caching), how strong the policy is, and whether your domain is on the browsers’ HTTPS-only list',
                'SF-SEC-101 to 110, 115 to 118, 201, 202; SF-SPD-103, 105',
              ],
              [
                'Certificate & domain',
                'Whether the [[certificate]] is valid, when it and the domain expire, and which TLS versions and ciphers the server accepts',
                'SF-SEC-203 to 205, 207, 208; SF-EML-201',
              ],
              [
                'Email domain',
                'SPF, DKIM and DMARC records: can someone send email in your name',
                'SF-EML-101 to 111',
              ],
              [
                'CORS',
                'Whether another website can read your answers, with your visitors logged in',
                'SF-SEC-111 to 114',
              ],
              [
                'DNS hygiene',
                'CAA (who may issue your certificates), DNSSEC, and for a domain with mail the MTA-STS policy file and TLS reporting',
                'SF-EML-112 to 114, 203, 204',
              ],
              [
                'Lighthouse report',
                'Performance, accessibility and best practices from Google, plus numbers from real visitors',
                'SF-SPD-101 to 399; real visitors SF-SPD-401 to 403',
              ],
              [
                'Attack surface',
                'Your subdomains and which are live, open ports, and DNS records that point at a name that no longer exists',
                'SF-SEC-302 to 306, 308, 309',
              ],
              ['Lookalike domains', 'Domains registered to look like yours', 'SF-EML-202'],
              ['Web firewall', 'Whether a web firewall sits in front of the site', 'SF-SEC-301'],
              [
                'ZAP, passive scan',
                'OWASP ZAP follows the site’s links and reads every page and answer',
                'SF-SEC-601 to 659',
              ],
              [
                'ZAP, active attacks (attack-style)',
                'The same, plus active attacks such as SQL injection',
                'SF-SEC-601 to 659',
              ],
              [
                'API testing (attack-style)',
                'Unusual inputs to every operation in your OpenAPI file',
                'SF-SEC-681',
              ],
              [
                'Load test (attack-style)',
                'Many visitors at once, to see when the app slows or errors',
                'SF-SPD-501, 502',
              ],
              [
                'Known-exploited holes (attack-style)',
                'Holes on CISA’s list, tested with real exploit requests',
                'SF-SEC-682',
              ],
            ],
          },
        },
      ],
    },
    {
      id: 'pages',
      title: 'Website: Pages',
      level: 2,
      table: {
        head: HEAD,
        rows: [
          [
            'Page visit',
            'Opens your pages in a browser: third-party scripts, cookies set before consent, mixed content, browser storage, which company gets which kind of visitor data, and keys, tokens and leftover notes in the page itself',
            'SF-SEC-206, 401, 402, 501 to 508; SF-EXP-304 to 306, 401, 403 to 409',
          ],
          [
            'Keys & outdated libraries',
            'Leaked keys and libraries with known holes in the JavaScript your pages load',
            'SF-EXP-301 to 303; SF-SEC-403, 404',
          ],
          [
            'What the JavaScript gives away',
            'Public [[source map|source maps]], readable code, internal addresses, hidden admin routes and logic that belongs on the server',
            'SF-EXP-101 to 103, 107, 201, 202, 209, 212, 402, 410, 411',
          ],
          [
            'API docs, debug pages and limits',
            'Public API docs, GraphQL introspection, debug pages, stack traces in error pages, an API that sends extra user data or has no rate limit, open Supabase tables and public storage buckets',
            'SF-EXP-203 to 208, 213, 214',
          ],
          [
            'Exposed files',
            'Files that should never be public, such as `.env` or a `.git` folder',
            'SF-EXP-104 to 106, 210, 211, 307, 308, 412 to 414; SF-SEC-307',
          ],
          [
            'Admin panels',
            '17 well-known addresses of admin pages and AI tools. Reported when the page is clearly that product',
            'SF-SEC-310',
          ],
          [
            'Logged-in visit',
            'Signs in as two test accounts and asks for one account’s pages as the other. It only reads. Added to a full report once both accounts are set under **App settings**, **Test login**, **Accounts for the logged-in visit**',
            'SF-EXP-501 to 504',
          ],
        ],
      },
    },
    {
      id: 'code',
      title: 'Code',
      level: 2,
      table: {
        head: HEAD,
        rows: [
          [
            'Code scan',
            'Packages with known holes, keys in the git history, Docker and config files, risky patterns in your code, AI agent config files, AI model files, MCP tool text, SQL files, mobile project settings, JavaScript libraries copied into the repo',
            'SF-SEC-701 to 763, 775 to 780, 785 to 792',
          ],
          [
            'Code scan: CI pipelines',
            'Unsafe settings in GitHub workflow files, GitLab CI, Azure Pipelines and Tekton files',
            'SF-SEC-801 to 811',
          ],
          [
            'Code scan: store rules',
            'App store rules read from a mobile project',
            'SF-SEC-901 to 906',
          ],
          [
            'Mobile build',
            'An uploaded `.apk` or `.ipa`, unpacked and read, never run',
            'SF-EXP-601 to 613, 620 to 623',
          ],
        ],
      },
    },
    {
      id: 'always-on',
      title: 'Always on, outside reports',
      level: 2,
      table: {
        head: HEAD,
        rows: [
          ['Uptime', 'Whether the app answers', 'SF-UPT-101'],
          [
            'Site content watch',
            'A changed home page that looks hijacked or defaced',
            'SF-DET-601 to 610',
          ],
        ],
      },
    },
  ],
}
