// Docs page "Common questions": short answers, one fold per question, each pointing at the page
// with the detail.
// Uses: the DocPage type. Used by: ./index (Reference).
import type { DocPage } from '../types'

export const FAQ_PAGE: DocPage = {
  id: 'faq',
  label: 'Common questions',
  summary: 'Short answers to the common questions.',
  keywords:
    'faq questions data privacy safe tools cost blocked scan report google key skipped colours colors green red orange re-check own apps',
  blocks: [
    {
      id: 'where-data-goes',
      title: 'Where does my data go?',
      level: 2,
      fold: true,
      paras: [
        'It stays in SecFlash’s database on your server. Some checks ask public services about your domain, and alerts go to the channels you set up. [What leaves your server](/docs/data-leaving) lists each one.',
      ],
    },
    {
      id: 'apps-you-own',
      title: 'Can I scan apps I don’t own?',
      level: 2,
      fold: true,
      paras: [
        'Scan what you own or are allowed to test. The responsibility is yours. This matters most for [attack-style checks](/docs/attack-scans), which send real attacks.',
      ],
    },
    {
      id: 'attack-checks-safe',
      title: 'Is it safe to run attack-style checks?',
      level: 2,
      fold: true,
      paras: [
        'They send real attacks or heavy traffic. Run them on a [[staging copy]] where you can, and on systems you control.',
      ],
    },
    {
      id: 'knowing-the-tools',
      title: 'Do I need to know the tools behind the checks?',
      level: 2,
      fold: true,
      paras: [
        'No. Each issue says in a few sentences what the problem is and why it matters, then how to fix it. [What is inside](/docs/whats-inside) names the tools.',
      ],
    },
    {
      id: 'speed-test-skipped',
      title: 'Why was the speed test skipped?',
      level: 2,
      fold: true,
      paras: [
        'Speed tests need your own Google [[API key]]. Add it on the Google card in **Integrations**.',
      ],
    },
    {
      id: 'firewall-blocked',
      title: 'Why does a report say a firewall blocked SecFlash?',
      level: 2,
      fold: true,
      paras: [
        'Your host’s [[firewall]] stopped some of the scan’s requests, so checks that ran after the block may have seen the block page in place of your app. See [When a host blocks the scanner](/docs/host-firewall-blocks).',
      ],
    },
    {
      id: 'protection-tools-cost',
      title: 'Are the tools on the Protections page free?',
      level: 2,
      fold: true,
      paras: [
        'Each tool’s guide says what it costs. You set each one up yourself. See [The Protections page](/docs/protections).',
      ],
    },
    {
      id: 're-check-cost',
      title: 'What does a re-check cost?',
      level: 2,
      fold: true,
      paras: ['It runs the one check that found the issue, to confirm that a fix landed.'],
    },
    {
      id: 'colours',
      title: 'What do the colours mean?',
      level: 2,
      fold: true,
      table: {
        head: ['Colour', 'Meaning'],
        rows: [
          ['Red', 'Critical, or failed'],
          ['Orange', 'Medium, or partly checked'],
          ['Blue', 'Info, or a hint'],
          ['Green', 'Nothing to fix, every check passed'],
          ['Grey', 'Nothing yet'],
          ['Teal', 'A tool such as a search field'],
          [
            'Yellow',
            'The main button, what is new, and the dot that shows where you are in the sidebar',
          ],
        ],
      },
    },
  ],
}
