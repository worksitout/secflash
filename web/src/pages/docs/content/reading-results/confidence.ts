// Docs pages "Confidence" (the four levels, one finding at each level, where they show) and
// "Severity" (the three levels, what moves a level, what severity changes, where to start). Facts
// follow core/confidence_rules.py, components/Confidence.tsx, core/scoring.py,
// worker/jobs/code_patterns/rating.py, worker/jobs/code_secrets.py and components/report.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const CONFIDENCE_PAGE: DocPage = {
  id: 'confidence',
  label: 'Confidence',
  summary: 'How sure SecFlash is that an issue is true, in four levels.',
  keywords:
    'confidence proven strong plausible weak bars sure true false positive false alarm reason why this level what would raise it order filter',
  blocks: [
    {
      id: 'levels',
      title: 'The four levels',
      level: 2,
      body: [
        {
          p: '[[Severity]] says how bad an issue is if it is true. Confidence says how sure SecFlash is that it is true. Each row shows four small bars, one to four filled. Hover them for the level. Click them for a pop-up with **Why this level** and **What would raise it**. The issue’s panel, its page and reports say the same in words.',
        },
        {
          table: {
            head: ['Level', 'Bars', 'Meaning'],
            rows: [
              ['Proven', '4', 'Seen directly on the live site, or reproduced.'],
              ['Strong', '3', 'A precise match with supporting evidence.'],
              ['Plausible', '2', 'A real match with one link assumed.'],
              ['Weak', '1', 'A hint. Look when you have time.'],
            ],
          },
        },
        {
          p: 'The level is set by fixed rules, with no AI model involved, so the same evidence always gives the same level. Anything read straight off your live site (headers, [[certificate]], [[DNS]] and email records, exposed files, a key in public JavaScript) is proven. Confidence leaves the severity and the scores as they are.',
        },
      ],
    },
    {
      id: 'example',
      title: 'One finding at each level',
      level: 2,
      fold: true,
      body: [
        {
          p: 'Take a package with a known hole, found in `package-lock.json`. The level depends on what else the scan knows.',
        },
        {
          table: {
            head: ['Level', 'The reason shown'],
            rows: [
              ['Weak', '“In package-lock.json, but nothing in the app imports it.”'],
              [
                'Plausible',
                '“Exact version in package-lock.json; whether your code imports it is not known.”',
              ],
              ['Strong', '“Exact version in package-lock.json; imported in src/api/upload.ts.”'],
              ['Proven', '“The same package and version loads on the live site.”'],
            ],
          },
        },
      ],
    },
    {
      id: 'where',
      title: 'Where you see it',
      level: 2,
      paras: [
        'Every list of issues is ordered most severe first and, within one severity, most confident first. On **Issues**, the **Confidence** buttons keep one or more levels. **Weak** by itself lists the likely [[false positive|false alarms]]. A report counts the levels under each severity count, such as “3 proven, 6 strong, 3 plausible”.',
        'To test a finding yourself, see [Is this finding real?](/docs/is-it-real).',
      ],
    },
  ],
}

export const SEVERITY_PAGE: DocPage = {
  id: 'severity',
  label: 'Severity',
  summary: 'How bad an issue is if it is true: critical, medium or info.',
  keywords:
    'severity critical medium info fix now fix soon good to know score points 25 8 1 worse data path sql shell template fix first next steps',
  blocks: [
    {
      id: 'levels',
      title: 'The three levels',
      level: 2,
      body: [
        {
          table: {
            head: ['Level', 'Reports call it', 'Meaning'],
            rows: [
              ['Critical', 'Fix now', 'Someone can likely use this against you today.'],
              ['Medium', 'Fix soon', 'A real gap that is harder to use.'],
              ['Info', 'Good to know', 'A small improvement or something to keep an eye on.'],
            ],
          },
        },
        {
          p: 'The check that finds the problem sets the level. How sure the finding is has its own scale, see [Confidence](/docs/confidence).',
        },
      ],
    },
    {
      id: 'moves',
      title: 'What moves a level',
      level: 2,
      paras: [
        'The same issue can change level between scans. With **Leaked keys** on under **Settings**, **Advanced**, a key found in your [[repo]] is critical when the service that issued it says it still works. When an issue rises to critical, the **Issue got worse** alert goes out.',
        'In the code scan, a risky pattern is critical when SecFlash followed data from a request all the way to an SQL query, a shell command, code run from text or a template, in your app’s own production code. Other code patterns are medium. [Visuals](/docs/visuals#paths) draws those paths.',
      ],
    },
    {
      id: 'changes',
      title: 'What severity changes',
      level: 2,
      paras: [
        'Lists show critical first. The Security score and the Email and domain score start at 100, and each open critical issue takes 25 points off, each medium 8 and each info 1. The Exposure score has its own weights, see [RE exposure](/docs/re-exposure#score). The Speed score is the one Google’s PageSpeed test gives.',
        'A new critical issue sends an alert, and gets a reminder while it stays open. Ignored, expected and snoozed issues take nothing off a score. See [What you get alerted about](/docs/alerts).',
      ],
    },
    {
      id: 'start',
      title: 'Where to start',
      level: 2,
      paras: [
        '**Fix first**, near the top of a report, lists up to three open issues that cost the most points. **Next steps**, under the groups, lists up to five: critical before medium, with holes on the [[known-exploited list]] ahead of the rest. Click a line to jump to its row. See [Reports](/docs/reports#finished).',
      ],
    },
  ],
}
