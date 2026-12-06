// Docs page "What leaves your server": every outside service SecFlash talks to and what it gets
// (the services the checks ask, the accounts you connect, the downloads and the visitor data map).
// Uses: the DocPage type. Used by: ./index (Reference).
import type { DocPage } from '../types'

export const DATA_PAGE: DocPage = {
  id: 'data-leaving',
  label: 'What leaves your server',
  summary: 'Every outside service SecFlash talks to, when, and what it sends.',
  keywords:
    'privacy data outside services google shodan send leaves gdpr osv cisa kev epss download npm pypi registry ssl labs rdap gitlab bitbucket linear jira plane asana slack discord teams matrix google chat pagerduty hetzner cloudflare vercel supabase docker hub urlhaus trivy leaked keys vulnrichment metasploit go module proxy',
  blocks: [
    {
      id: 'stays',
      title: 'What stays on your server',
      level: 2,
      paras: [
        'Findings, [[evidence]], reports, keys and settings stay in SecFlash’s database on your server. Keys are stored encrypted. SecFlash sends no usage data to anyone.',
        'Everything below is a request your server makes to someone else.',
      ],
    },
    {
      id: 'checks',
      title: 'Services the checks ask',
      level: 2,
      table: {
        head: ['Service', 'When', 'What is sent'],
        rows: [
          [
            'Google PageSpeed API and Chrome UX Report',
            'A speed test',
            'The page addresses, with your own Google key',
          ],
          ['Mozilla Observatory', 'The headers check', 'Your domain'],
          [
            'Qualys SSL Labs',
            'The certificate and domain check',
            'Your app’s host name. If SSL Labs has no grade for it yet, it starts its own test of your site',
          ],
          ['rdap.org', 'The domain expiry check', 'Your domain'],
          ['Your server’s [[DNS]] service', 'Every domain lookup', 'The names looked up'],
          [
            'Cloudflare (1.1.1.1) and Quad9 (9.9.9.9)',
            'The lookalike domains check',
            'Misspelled versions of your domain',
          ],
          [
            'crt.sh and Shodan InternetDB',
            'The subdomain and open ports checks, and the daily look for new subdomains (crt.sh only, while that alert is on)',
            'Your domain and its IP addresses',
          ],
          [
            'GitHub',
            'With a token',
            'Downloads the repos you picked and reads their settings. Writes GitHub issues and pull request reviews where you turned them on',
          ],
          [
            'GitLab and Bitbucket',
            'With a token',
            'Lists your projects and downloads the branch it scans. Read-only',
          ],
          [
            'Container registries such as Docker Hub and ghcr.io',
            'A code scan',
            'The names and tags of up to five images from your Dockerfiles and compose files, and of up to two newer tags, with no login',
          ],
          [
            'The service that issued a key found in your code',
            'A code scan, with **Settings**, **Advanced**, **Leaked keys** ticked',
            'The found key, to ask whether it still works',
          ],
          [
            'A Supabase project or storage bucket your own frontend names',
            'The RE exposure check',
            'A few plain requests that ask whether anyone can read it',
          ],
          [
            'npm and PyPI',
            'Once a day',
            'The names of your apps’ packages, private ones included, with no version and no app. Switch it off under **Monitoring**, **Schedules**, **Newest package versions**',
          ],
          ['OSV.dev (Google)', 'A code scan and the threat check', 'Package names and versions'],
          [
            'GitHub, for CISA’s Vulnrichment notes',
            'A code scan and the threat check',
            'The CVE numbers of holes found in your packages, one file each',
          ],
          [
            'Go’s module proxy (Google)',
            'A code scan of a Go repo',
            'The names and versions of the Go modules your code uses, to check which broken functions it calls',
          ],
          [
            'Have I Been Pwned',
            'When you set a password',
            'The first 5 characters of the password’s SHA-1 hash',
          ],
        ],
      },
    },
    {
      id: 'accounts',
      title: 'Accounts you connect',
      level: 2,
      body: [
        {
          p: 'Each is off until you save its key in **Integrations**, or for the sign-in provider under **Settings**, **Users**. The key goes to that service and nowhere else.',
        },
        {
          table: {
            head: ['Service', 'What happens'],
            rows: [
              [
                'Hosting accounts (Hetzner Cloud, DigitalOcean, Cloudflare, Vercel, Supabase, Netlify, Render, Fly.io, Railway, Firebase)',
                'Once a day SecFlash reads the account’s settings with your read-only key',
              ],
              [
                'Linear, Jira, Plane and Asana',
                'One issue per finding: the problem, where it is and how to fix it, with secret values and personal data left out',
              ],
              [
                'Your sign-in provider',
                'A login goes through it. It learns that the person signed in to SecFlash',
              ],
              [
                'Alert channels (email, ntfy, Telegram, Slack, Discord, Microsoft Teams, Matrix, Google Chat, PagerDuty, a webhook)',
                'Each alert: its title, message, the app’s address and a link back to SecFlash',
              ],
              ['Healthchecks.io', 'A ping that says SecFlash is alive'],
            ],
          },
        },
      ],
    },
    {
      id: 'downloads',
      title: 'Downloads',
      level: 2,
      body: [
        { p: 'A download sends nothing about your apps.' },
        {
          table: {
            head: ['What', 'From', 'How often'],
            rows: [
              ['Nuclei templates', 'GitHub', 'Weekly'],
              ['Country and network databases', 'DB-IP', 'Monthly'],
              [
                'Metasploit’s module list (CVE numbers and module names are kept)',
                'GitHub',
                'Weekly',
              ],
              [
                'Trivy’s database of known holes, and its index of Java libraries',
                'The Trivy project',
                'When a check needs a fresh one',
              ],
              [
                'Known Exploited Vulnerabilities catalogue',
                'cisa.gov, or CISA’s copy on GitHub',
                'Hourly',
              ],
              ['[[EPSS]] scores', 'epss.empiricalsecurity.com', 'Daily'],
              [
                'Changed advisories',
                'OSV’s public storage at Google',
                'Hourly, or as set under **Monitoring**, **Schedules**',
              ],
              [
                'List of malware addresses',
                'The address in `SITE_LIST_URL` in `.env`',
                'With the threat check, once the address is set',
              ],
            ],
          },
        },
        {
          p: 'Diun and CrowdSec are separate tools you can switch on. Diun asks the registries about the images SecFlash runs. CrowdSec talks to its own service.',
        },
      ],
    },
    {
      id: 'data-map',
      title: 'The visitor data map',
      level: 2,
      paras: [
        'The page visit reads what your pages send to other companies, inside a browser on your server. Request contents are read in memory and dropped. SecFlash stores the kind of data, the script’s address and the company.',
        'To measure consent, the visit clicks your banner’s reject button in one browser and its accept button in another. Your consent tool may record those two choices like any visitor’s.',
      ],
    },
  ],
}
