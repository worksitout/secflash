// Docs page "Issue codes": every SF code, generated from core/codes through lib/issueCodes (the
// single source). The blocks here are the page's headings for the TOC and the search (a group per
// h2, a code range per h3, then the OWASP Top 10 section); pages/docs/IssueCodesArticle renders
// the first and the last block's paragraphs and each code under its range, with an anchor per code.
// Uses: lib/issueCodes, ../types. Used by: ./index (Reference), IssueCodesArticle, DocsPage.
import { CODE_GROUPS, OWASP_EDITION, OWASP_TITLE, rangeId, rangeLabel } from '@/lib/issueCodes'
import type { DocBlock, DocPage } from '../types'

/** The anchor of the OWASP Top 10 section (/docs/issue-codes#owasp-top-10). */
export const OWASP_SECTION = 'owasp-top-10'

const blocks: DocBlock[] = [
  {
    id: 'how-codes-work',
    title: 'How the codes work',
    level: 2,
    paras: [
      'Every kind of finding has a fixed code, the same in every report, issue and MCP answer. A code keeps its meaning for good, so you can search for one or give it to your coding agent.',
      'A code has three parts. In SF-SEC-104, `SF` is SecFlash and `SEC` is the group, Security. In the number, the first digit is the part of the group (1xx is Security headers) and the last two digits are the kind of finding.',
      'Security (`SF-SEC`), Exposure (`SF-EXP`), Speed (`SF-SPD`) and Email and domain (`SF-EML`) findings show in reports. Threats (`SF-THR`) show under **Monitoring**, **Threats**, and detections (`SF-DET`) under **Monitoring**, **Detections**. Cloud and hosting findings (`SF-CLD`) show on the **Cloud** page, server findings (`SF-SRV`) on the **Servers** page, and uptime findings (`SF-UPT`) on the app’s **Uptime and SSL** page.',
      'A code that ends in 99, such as SF-SEC-199 or SF-SRV-099, is a catch-all: a finding that has no code of its own yet, shown with the text of the check that found it.',
      'Each code on this page has its own link, for example `/docs/issue-codes#SF-SEC-307`.',
      `Security and Exposure codes carry their ${OWASP_TITLE} category as a chip beside the code. [OWASP Top 10](/docs/issue-codes#${OWASP_SECTION}), at the end of this page, lists the codes per category.`,
    ],
  },
  ...CODE_GROUPS.flatMap((g): DocBlock[] => [
    { id: `group-${g.code}`, title: `${g.name} (SF-${g.code})`, level: 2 },
    ...g.subgroups.map((s): DocBlock => ({
      id: rangeId(g.code, s.number),
      title: `${s.name} · ${rangeLabel(g.code, s.number).replace(/–/, ' to ')}`,
      level: 3,
    })),
  ]),
  {
    id: OWASP_SECTION,
    title: 'OWASP Top 10',
    level: 2,
    paras: [
      `The [[OWASP]] Top 10 is the OWASP Foundation’s list of the ten most common kinds of web app risk. SecFlash uses the ${OWASP_EDITION} edition. Security and Exposure codes carry their category as a chip beside the code, written the way OWASP writes it, for example \`A05:${OWASP_EDITION} Injection\`. Hosting and server codes carry one where a category fits.`,
      'The category comes from OWASP’s own description of it and the kinds of weakness ([[CWE|CWEs]]) OWASP lists under it. Most missing security headers are Security Misconfiguration. A missing [[HSTS]] header is a Cryptographic Failure. A code can have two categories: a stack trace shown to visitors is both Security Misconfiguration and Mishandling of Exceptional Conditions.',
      'Hover a chip to see the closest CWE.',
    ],
  },
]

export const ISSUE_CODES_DOC: DocPage = {
  id: 'issue-codes',
  label: 'Issue codes',
  summary:
    'Every SecFlash issue code with what it means and how to fix it. Each code has its own link.',
  keywords:
    'SF code codes reference SF-SEC SF-EXP SF-SPD SF-EML SF-THR SF-CLD SF-SRV SF-UPT SF-DET hosting server uptime detection lookup issue code meaning OWASP Top 10 CWE category MITRE ATT&CK technique',
  blocks,
}
