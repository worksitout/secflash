// Docs page "Attack-style checks": the four checks that send real attacks or heavy traffic, their
// options and caps, and who can start them. Facts follow core/checks.py, NewScanZap,
// NewScanOptions, worker/jobs (load_test, api_test, security/nuclei) and api/app/mcptools/danger.py.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const ATTACK_SCANS_PAGE: DocPage = {
  id: 'attack-scans',
  label: 'Attack-style checks',
  summary: 'The four checks that send real attacks or heavy traffic, and who can start them.',
  keywords:
    'attack attack-style zap active full scan load test locust api testing fuzz schemathesis known-exploited holes kev nuclei sends attacks warning authorized responsibility staging danger zone mcp',
  blocks: [
    {
      id: 'the-four',
      title: 'The four checks',
      level: 2,
      body: [
        {
          p: 'Four checks send real attacks or heavy traffic. They can change data, trip alarms or slow a site down. They are never ticked by default, carry a red **sends attacks** mark, and show a warning before they run.',
        },
        {
          note: {
            tone: 'warning',
            title: 'Before you run them',
            text: 'Point them only at systems you own or are clearly authorized to test. Responsibility for how these checks are used is yours. Run them against a [[staging copy]] or a preview where you can, so real visitors never feel the test.',
          },
        },
        {
          table: {
            head: ['Check', 'What it sends', 'Options and caps'],
            rows: [
              [
                '**ZAP** with **Also run active attacks**',
                'OWASP ZAP follows the site’s links and sends crafted attacks such as [[SQL injection]] (database commands hidden in input) and [[XSS]] (script injected into a page).',
                '**Attack strength** low, medium or high, and **What to test for**. Up to 20 minutes. Can scan behind the login with the app’s test account and import the app’s [[OpenAPI file]] (both set in App settings).',
              ],
              [
                '**Load test**',
                'Many simulated visitors at once to the pages you picked.',
                '**Peak visitors** up to 2000, **For** up to 15 minutes, and **Added per second**. Always runs last in a report.',
              ],
              [
                '**API testing**',
                'Unusual inputs to every operation in your OpenAPI file, to find ones that crash or leak data.',
                'Reads the file from **App settings**, **API files**, **OpenAPI file** when that is a URL, otherwise from `/openapi.json` on the app. Up to 3 minutes.',
              ],
              [
                '**Known-exploited holes**',
                'Real exploit requests for holes on CISA’s list of those attackers use.',
                '10 requests a second, up to 15 minutes. To confirm a fix, run it again from New report.',
              ],
            ],
          },
        },
        {
          p: 'The load test opens an issue when more than 5% of requests fail or the slowest 5% take over 3 seconds.',
        },
      ],
    },
    {
      id: 'who',
      title: 'Who can start them',
      level: 2,
      paras: [
        'A person starts each one, from the **New report** pop-up. They never run on a schedule, after a commit or after a deploy.',
        'A coding agent over [[MCP]] can start ZAP with active attacks, the load test and API testing once an admin switched on that danger-zone permission for its token, and then on apps approved in the dashboard. See [Your coding agent](/docs/mcp).',
        'Note: hosts with a firewall at the edge, such as Vercel and Cloudflare, often block these checks. See [When a host blocks the scanner](/docs/host-firewall-blocks).',
      ],
    },
  ],
}
