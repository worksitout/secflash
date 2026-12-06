// Docs page "When a host blocks the scanner": how a report shows a host firewall's block, what to
// do, and the steps per host. The first three steps of the Vercel and Cloudflare blocks are the
// words of _VERCEL and _CLOUDFLARE in worker/jobs/host_blocks.py (content.test.ts compares them),
// so the docs and the issue's fix say the same. Vendors follow core/host_block.py.
// Uses: the DocPage type. Used by: ./index (which re-exports HOST_BLOCK_PAGE).
import type { DocPage } from '../types'

/** Slug of the host-block page, for links from the New report pop-up and the report. */
export const HOST_BLOCK_PAGE = 'host-firewall-blocks'

export const HOST_BLOCK_DOC: DocPage = {
  id: HOST_BLOCK_PAGE,
  label: 'When a host blocks the scanner',
  summary:
    'How a report shows that a host’s firewall stopped a check, and how to let SecFlash through.',
  keywords:
    'blocked firewall waf vercel cloudflare aws akamai imperva sucuri datadome fastly netlify challenge 429 rate limit bot fight mode system bypass attack mode skip rule ip access rule let secflash through load test preview staging deployment protection',
  blocks: [
    {
      id: 'why',
      title: 'Why a host blocks a scan',
      level: 2,
      paras: [
        'Hosts such as Vercel and Cloudflare put a [[firewall]] in front of every site. It stops traffic that looks like a bot or an attack. A scan can look like that, because every request comes from one [[IP address]] (your SecFlash server) and some checks send many requests in a short time. The load test trips it most often.',
      ],
    },
    {
      id: 'in-the-report',
      title: 'How a report shows it',
      level: 2,
      paras: [
        'SecFlash recognises the block pages of Vercel, Cloudflare, AWS WAF, Akamai, Imperva, Sucuri, DataDome, Fastly and Netlify. The report then has a note at the top, such as "Vercel’s firewall blocked SecFlash", with the check that saw it and the exact sign (for example `x-vercel-mitigated: challenge`). Its **How to let SecFlash through** button opens this page. Issues on the blocked pages stay as they were.',
        'The load test stops after 10 blocked answers in a row. If the block decided the test, you get one info issue in place of speed numbers, such as "Vercel’s firewall blocked the load test after 40 requests". A block can last a while, so a report started soon after may be blocked too.',
      ],
    },
    {
      id: 'what-to-do',
      title: 'What to do',
      level: 2,
      body: [
        { p: 'Pick one:' },
        {
          list: [
            '**Go gently.** Wait until the block ends. Then run a report without the load test, or with fewer visitors and a slower ramp-up (**Peak visitors** and **Added per second** in the load test’s options).',
            '**Let your server’s IP address through** for the test, then remove the exception. Steps per host are below.',
            '**Scan a preview or staging copy** in place of production.',
          ],
        },
        {
          p: 'Your server’s IP address is shown in your hosting provider’s panel. On the server, this prints it:',
        },
        { code: 'curl -4 https://ifconfig.me' },
      ],
    },
    {
      id: 'vercel',
      title: 'Vercel',
      level: 3,
      fold: true,
      paras: ['A System Bypass rule lets one address through Vercel’s automatic protection.'],
      steps: [
        'Vercel Pro or Enterprise: open the project, then Firewall, then Add New > System Bypass. Enter the server’s IP address and the domain (or * for all of the project’s domains), then Create System Bypass. This skips Vercel’s automatic DDoS mitigation for that address only. On the Hobby plan System Bypass rules aren’t available, so the automatic mitigation can’t be lifted for one address.',
        'If your own WAF custom rules challenge or deny traffic, also add a custom rule for the same IP with the Bypass action (Firewall, then Configure, then Add New... > Rule), save it and publish it with Review Changes.',
        'Turn Attack Mode off for the test: System Bypass rules don’t skip it.',
        'Remove the rules after the test. Vercel asks you to coordinate large load tests with them first.',
      ],
      links: [
        { label: 'Vercel Firewall', url: 'https://vercel.com/docs/vercel-firewall' },
        {
          label: 'System Bypass rules',
          url: 'https://vercel.com/docs/vercel-firewall/vercel-waf/system-bypass-rules',
        },
        {
          label: 'Vercel: how to load test your app',
          url: 'https://vercel.com/kb/guide/how-to-effectively-load-test-your-vercel-application',
        },
      ],
    },
    {
      id: 'cloudflare',
      title: 'Cloudflare',
      level: 3,
      fold: true,
      steps: [
        'In the Cloudflare dashboard, open Security rules, then Create rule > Custom rules. Match the IP source address of this server, choose the Skip action and tick what it skips (the remaining custom rules, rate limiting rules, managed rules and Super Bot Fight Mode). Put the rule first in the list.',
        'Or add an IP Access rule with the Allow action for the address.',
        'Bot Fight Mode (the bot protection on the Free plan) can’t be skipped by a rule, so turn it off for the test if it is on.',
        'After the test, remove the rule and turn Bot Fight Mode back on.',
      ],
      links: [
        {
          label: 'Cloudflare: the Skip action',
          url: 'https://developers.cloudflare.com/waf/custom-rules/skip/',
        },
        {
          label: 'Cloudflare: IP Access rules',
          url: 'https://developers.cloudflare.com/waf/tools/ip-access-rules/',
        },
      ],
    },
    {
      id: 'aws-and-others',
      title: 'AWS WAF and other hosts',
      level: 3,
      fold: true,
      paras: [
        'On AWS WAF, add the address to an IP set. Add a rule to the web ACL that allows that IP set, with a higher priority (a lower number) than the rules that blocked the test. Remove it after the test.',
        'On another host, ask how to let one IP address through for a short test. It is often called an allow rule, a bypass rule or a trusted IP.',
      ],
    },
    {
      id: 'preview',
      title: 'Scan a preview or staging copy',
      level: 2,
      paras: [
        'Add the copy as a preview of the app (see [Previews and copies](/docs/app-copies#previews)) or as its own app.',
        'Vercel makes a [[preview deployment]] for every push to a branch other than the production branch, and for every `vercel deploy` run without `--prod`. Each one has its own URL and sits behind Vercel’s firewall, so the System Bypass steps apply to it too.',
        'A preview with Deployment Protection asks visitors to log in to Vercel. Turn on **Protection Bypass for Automation** in the project’s Deployment Protection settings and put its secret in **App settings**, **Scanning**, **Custom request header**, with the name `x-vercel-protection-bypass`.',
        'On other hosts, run a staging copy outside that protection, for example on its own subdomain.',
      ],
      links: [
        {
          label: 'Vercel: environments and preview deployments',
          url: 'https://vercel.com/docs/deployments/environments',
        },
        {
          label: 'Vercel: Deployment Protection',
          url: 'https://vercel.com/docs/deployment-protection',
        },
      ],
    },
  ],
}
