// Docs page "What is inside": the open-source tools, services, libraries, fonts and data SecFlash
// uses, each with what SecFlash uses it for and its licence (from NOTICE.md).
// Uses: the DocPage type. Used by: ./index (Reference).
import type { DocPage } from '../types'

const TOOL_HEAD = ['Tool', 'SecFlash uses it for', 'Licence']

export const WHATS_INSIDE_PAGE: DocPage = {
  id: 'whats-inside',
  label: 'What is inside',
  summary: 'The open-source tools, services and data SecFlash uses, and their licences.',
  keywords:
    'licence license warranty disclaimer liability open source notice tools nuclei zap playwright chromium osv-scanner betterleaks gitleaks trivy bandit gosec eslint opengrep zizmor poutine picklescan yara-x reversinglabs malware tlsx csp evaluator schemathesis locust dnstwist wafw00f ssh-audit lynis aide androguard jadx openjdk postgres caddy gatus restic crowdsec diun mit apache gpl',
  blocks: [
    {
      id: 'licences',
      title: 'Licences',
      level: 2,
      paras: [
        'SecFlash itself is released under the MIT licence. It uses the software below, each under its own licence. `NOTICE.md` in the [[repo]] is the full list, with every library and its licence.',
      ],
    },
    {
      id: 'no-warranty',
      title: 'No warranty',
      level: 2,
      paras: [
        'SecFlash is free software, given as it is, with no warranty, under the MIT licence. Its authors are not liable for what happens when you use it, as far as the law allows.',
        'A finding is a lead to check, and a clean result means the checks found nothing. Neither is a promise about how safe a system is.',
        'You are responsible for what you point SecFlash at. Only scan systems you own or are clearly allowed to test. Attack-style checks (the ZAP attack scan and the load test) send real attacks or heavy traffic, so running one is your decision.',
      ],
    },
    {
      id: 'scan-tools',
      title: 'Scan tools',
      level: 2,
      body: [
        { p: 'SecFlash runs these as separate programs.' },
        {
          table: {
            head: TOOL_HEAD,
            rows: [
              ['Nuclei and nuclei-templates', 'Exposed files and misconfigurations', 'MIT'],
              ['OWASP ZAP', 'The deep security scan', 'Apache-2.0'],
              [
                'Playwright and Chromium',
                'Page visits and report PDFs',
                'Apache-2.0 (Chromium: BSD-3-Clause and others)',
              ],
              ['OSV-Scanner', 'Packages with known holes', 'Apache-2.0'],
              [
                'Betterleaks',
                'Keys in [[git history]] and in uploaded files, and whether a found key still works',
                'MIT',
              ],
              ['gitleaks', 'The same key scan, where Betterleaks is not the one that runs', 'MIT'],
              [
                'Trivy',
                'Dockerfile and config mistakes, licences, the [[SBOM]], base images',
                'Apache-2.0',
              ],
              ['Bandit', 'Risky Python code', 'Apache-2.0'],
              ['gosec 2.30, with the Go toolchain', 'Risky Go code', 'Apache-2.0, BSD-3-Clause'],
              [
                'ESLint with eslint-plugin-security, on Node.js',
                'Risky JavaScript and TypeScript code',
                'MIT, Apache-2.0',
              ],
              ['Opengrep', 'Request data that reaches a dangerous call', 'LGPL-2.1'],
              ['zizmor', 'GitHub workflow files', 'MIT'],
              ['poutine', 'GitLab CI, Azure Pipelines and Tekton files', 'Apache-2.0'],
              ['picklescan', 'AI model files that would run code when loaded', 'MIT'],
              [
                'YARA-X, with the rules of Cisco’s MCP Scanner and a few of SecFlash’s own',
                'Hidden instructions and tricks in MCP tool text',
                'BSD-3-Clause, Apache-2.0',
              ],
              [
                'YARA-X, with ReversingLabs’ YARA rules',
                'Known malware in the folders the malware watch reads',
                'BSD-3-Clause, MIT',
              ],
              ['tlsx', 'The TLS versions and ciphers a server accepts', 'MIT'],
              ['Google’s CSP Evaluator', 'How strong a content security policy is', 'Apache-2.0'],
              ['Schemathesis', 'API testing', 'MIT'],
              ['Locust', 'The load test', 'MIT'],
              ['dnstwist', 'Lookalike domains', 'Apache-2.0'],
              ['wafw00f', 'Which web firewall is in front of a site', 'BSD-3-Clause'],
              ['ssh-audit', 'Weak SSH settings, from outside', 'MIT'],
              ['OpenSSH client', 'Which SSH login methods a server offers', 'BSD'],
              ['Lynis', 'The server hardening score', 'GPL-3.0'],
              ['AIDE', 'System files changed since the last audit', 'GPL-2.0'],
              ['androguard', 'Reading an uploaded Android build', 'Apache-2.0'],
              [
                'jadx, on the OpenJDK 21 Java runtime',
                'Turning an uploaded Android build back into source, so the code checks read it',
                'Apache-2.0, GPL-2.0 with the Classpath Exception',
              ],
              ['git', 'Cloning the app’s repo', 'GPL-2.0'],
              ['PostgreSQL client 16', 'Making the backup files', 'PostgreSQL License'],
            ],
          },
        },
      ],
    },
    {
      id: 'services',
      title: 'Services next to the app',
      level: 2,
      table: {
        head: ['Service', 'SecFlash uses it for', 'Licence'],
        rows: [
          ['PostgreSQL 16', 'The database and the job queue', 'PostgreSQL License'],
          ['Caddy', 'HTTPS and the dashboard’s web server', 'Apache-2.0'],
          ['Gatus', 'Uptime checks', 'Apache-2.0'],
          ['restic', 'Encrypted backups to outside storage', 'BSD-2-Clause'],
          [
            'CrowdSec and its firewall bouncer (optional)',
            'Banning addresses that attack SSH',
            'MIT',
          ],
          ['Diun (optional)', 'Notices of newer container images', 'MIT'],
        ],
      },
    },
    {
      id: 'libraries-and-fonts',
      title: 'Libraries and fonts',
      level: 2,
      paras: [
        'The backend is written in Python with FastAPI, SQLAlchemy and the MCP Python SDK. The dashboard is built with React, Vite, Tailwind CSS and Radix UI. Icons are from Lucide, and company logos from Simple Icons (the logos are trademarks of their owners). The fonts Plus Jakarta Sans, Space Grotesk and JetBrains Mono (OFL-1.1) are served from your install.',
      ],
    },
    {
      id: 'data',
      title: 'Data',
      level: 2,
      table: {
        head: ['Data', 'SecFlash uses it for', 'Licence'],
        rows: [
          ['third-party-web', 'Who owns a script or a domain', 'MIT'],
          [
            'gitleaks rules, with extra rules after MongoDB Kingfisher and Google osv-scalibr',
            'Finding leaked keys',
            'MIT, Apache-2.0',
          ],
          [
            'retire.js signatures',
            'Outdated JavaScript libraries, on the live site and copied into a repo',
            'Apache-2.0',
          ],
          [
            'Library call lists from the data files of CodeQL and Pysa',
            'Which library calls take request data and which are dangerous to pass it to',
            'MIT',
          ],
          ['Chromium’s HSTS preload list', 'The browsers’ HTTPS-only list', 'BSD-3-Clause'],
          ['DB-IP IP to Country Lite', 'The country of a server on the data map', 'CC BY 4.0'],
          [
            'DB-IP IP to ASN Lite',
            'The network that owns a server’s address, on the data map',
            'CC BY 4.0',
          ],
          ['Open Cookie Database', 'What a cookie is for and who sets it', 'Apache-2.0'],
          [
            'cdncheck address lists by ProjectDiscovery',
            'Whether an address belongs to a CDN, a firewall service or a cloud',
            'MIT',
          ],
          ['CISA Known Exploited Vulnerabilities', 'Holes attackers are using', 'Public domain'],
          [
            'CISA Vulnrichment',
            'Whether attack code for a hole is public, and what an attacker would get',
            'CC0',
          ],
          [
            'Metasploit’s module list, names only',
            'Holes a free attack tool has a ready-made module for',
            'BSD-3-Clause',
          ],
          [
            'EPSS by FIRST',
            'How likely a hole is to be exploited',
            'Free to use, credited as FIRST asks',
          ],
          [
            'OSV.dev',
            'Advisories and malicious packages',
            'Per record: CC-BY-4.0, CC0-1.0, Apache-2.0 or MIT',
          ],
          ['endoflife.date', 'When an operating system release stops getting updates', 'MIT'],
          [
            'MITRE ATT&CK',
            'Tactic and technique names on the coverage matrix',
            'MITRE’s terms of use, with the notice kept',
          ],
        ],
      },
    },
    {
      id: 'outside-services',
      title: 'Outside services, with your own key',
      level: 2,
      table: {
        head: ['Service', 'SecFlash uses it for', 'Terms'],
        rows: [
          ['PageSpeed API and Chrome UX Report API (Google)', 'Speed tests', 'Google API terms'],
        ],
      },
    },
  ],
}
