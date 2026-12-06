// Docs page "Is this finding real?": what an issue already says about itself, then one short check
// per kind of finding that the reader runs against their own site, and what to do with a false
// alarm. Facts follow core/confidence_rules.py, components/codes/CodeGuide, components/report
// (Evidence, KeyStatus), worker/jobs/security (cors.py, admin_panels.py) and core/checks.py.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const IS_IT_REAL_PAGE: DocPage = {
  id: 'is-it-real',
  label: 'Is this finding real?',
  summary: 'Check a finding yourself in a few minutes, one kind at a time.',
  keywords:
    'false positive false alarm verify confirm real curl dig nc git log npm ls header exposed file key package cors port admin panel dmarc spf caa evidence reproduce',
  blocks: [
    {
      id: 'first',
      title: 'What the issue already says',
      level: 2,
      body: [
        {
          list: [
            'The confidence bars. Click them for the reason and what would raise the level. See [Confidence](/docs/confidence).',
            '**Evidence**: the address, [[header]], file and line or record the check read.',
            '**Might be a false alarm:** a line on the issue for the kinds where a known harmless case exists.',
          ],
        },
        {
          p: 'Then check it yourself. Each check below takes a few minutes. Paste the command into a [[terminal]], with your own address in place of `example.com`. Run them against your own site and no other.',
        },
      ],
    },
    {
      id: 'header',
      title: 'A missing or weak header',
      level: 2,
      fold: true,
      body: [
        { code: 'curl -sI https://example.com | grep -i content-security-policy' },
        {
          p: 'No output means the header is missing on that page. Use the page address from the issue’s Evidence, since a header can be set on one page and missing on another. A [[firewall]] or [[CDN]] in front of the site can add or remove headers, so test the public address.',
        },
      ],
    },
    {
      id: 'exposed-file',
      title: 'A file that should not be public',
      level: 2,
      fold: true,
      body: [
        { code: 'curl -s -o /dev/null -w "%{http_code}\\n" https://example.com/.env' },
        {
          p: '`200` means the file is served. Open the address in a browser to see what comes back. These issues are proven: the check downloaded the file and found the content that kind of file must have.',
        },
      ],
    },
    {
      id: 'key-in-js',
      title: 'A key in public JavaScript',
      level: 2,
      fold: true,
      paras: [
        'Open the script address from Evidence in a browser and search for the first characters of the key. Then check what kind of key it is. Publishable keys (Stripe `pk_`, a Supabase anon or `sb_publishable_` key) are made for the browser. A secret key (Stripe `sk_`, a Supabase `service_role` key) is real, and you should replace it at once.',
      ],
    },
    {
      id: 'key-in-repo',
      title: 'A key in the repo',
      level: 2,
      fold: true,
      body: [
        {
          p: 'Evidence lists the files and commits the key was found in. With **Leaked keys** on under **Settings**, **Advanced**, it also has a **Key** line: **Still works**, **Revoked** or **Not checked**, from the service that issued the key. To see the commits yourself:',
        },
        { code: 'git log --oneline -S "first-characters-of-the-key"' },
        {
          p: 'If the value is a placeholder or a test value, mark the issue as expected. If it is or was a real key, replace it at the provider. Deleting the line leaves the key in the [[git history]].',
        },
      ],
    },
    {
      id: 'package',
      title: 'A package with a known hole',
      level: 2,
      fold: true,
      body: [
        {
          p: 'The confidence reason says whether your code imports the package and in which file. To see what pulled the package in:',
        },
        { code: 'npm ls package-name' },
        {
          p: 'A hole in a package nothing imports, or in a dev-only package, is real but hard to reach. Updating is still the fix. See [Dependency risk](/docs/dependency-risk).',
        },
      ],
    },
    {
      id: 'code-pattern',
      title: 'A risky code pattern',
      level: 2,
      fold: true,
      paras: [
        'Open the file at the line in Evidence. Check whether a visitor can control the value that reaches this line. When the issue shows a flow, the first step is where the request data comes in, and [Visuals](/docs/visuals#paths) draws the same path. With no flow, follow the value back by hand. A constant or a value your own code builds is harmless. Anything from a request, a form or a URL is a risk.',
      ],
    },
    {
      id: 'dns',
      title: 'An email or DNS record',
      level: 2,
      fold: true,
      body: [
        {
          code: 'dig +short TXT _dmarc.example.com\ndig +short TXT example.com\ndig +short CAA example.com',
        },
        {
          p: 'The first prints the [[DMARC]] record, the second the [[SPF]] record among the domain’s TXT records, the third the CAA record. No output means there is none. These issues are proven from public [[DNS]], so a difference usually means the record was added after the scan. Press **Re-check**.',
        },
      ],
    },
    {
      id: 'cors',
      title: 'CORS',
      level: 2,
      fold: true,
      body: [
        {
          code: 'curl -sI -H "Origin: https://secflash-cors-check.example" https://example.com/ | grep -i access-control',
        },
        {
          p: 'If `access-control-allow-origin` comes back holding that made-up origin, the site echoes any origin. With `access-control-allow-credentials: true` next to it, another website can read answers meant for a logged-in visitor. [[CORS]] is the browser rule behind both headers.',
        },
      ],
    },
    {
      id: 'port',
      title: 'An open port',
      level: 2,
      fold: true,
      body: [
        { p: 'From a computer other than the server:' },
        { code: 'nc -vz 203.0.113.10 5432' },
        {
          p: '“succeeded” or “open” means the [[port]] answers from the internet. A database port should stay closed to it.',
        },
      ],
    },
    {
      id: 'admin-panel',
      title: 'An admin panel',
      level: 2,
      fold: true,
      paras: [
        'Open the address in a private browser window. If you see the login page of that product, the finding is real. For a WordPress, Joomla, Django or Strapi login at its usual address this is normal, which is why those are info.',
      ],
    },
    {
      id: 'attack-findings',
      title: 'A ZAP, API testing or known-exploited finding',
      level: 2,
      fold: true,
      paras: [
        'Run that check again from **New report** against a [[staging copy]], or reproduce it with the address and parameter named in Evidence. See [Attack-style checks](/docs/attack-scans).',
      ],
    },
    {
      id: 'false-alarm',
      title: 'When it is a false alarm',
      level: 2,
      paras: [
        'Use **Mark as expected** on the issue. It stops counting in scores, counts and alerts, and later scans keep it that way. See [Issues and their states](/docs/issues#expected).',
      ],
    },
  ],
}
