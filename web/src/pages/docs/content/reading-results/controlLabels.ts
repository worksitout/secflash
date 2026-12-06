// Docs page "Control labels": the OWASP, CWE and NIST SP 800-53 labels on an issue's code, the
// Labels section of an issue, a report's By control table, the evidence pack PDF and CSV, the
// field in exports and over MCP, and where the names come from. Facts follow core/codes/controls,
// api/app/services/report_controls, components/codes/CodeLabels and components/report/ByControl.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const CONTROL_LABELS_PAGE: DocPage = {
  id: 'control-labels',
  label: 'Control labels',
  summary: 'Which CWE and NIST SP 800-53 control each issue belongs to, and the evidence pack.',
  keywords:
    'nist sp 800-53 control controls cwe weakness class owasp label labels evidence pack by control csv pdf audit',
  blocks: [
    {
      id: 'what',
      title: 'What the labels are',
      level: 2,
      paras: [
        'Every [issue code](/docs/issue-codes) can carry labels that say where its kind of finding sits in public lists: its [[OWASP Top 10]] category, its [[CWE]] weakness class and the [[NIST SP 800-53]] controls it is evidence about. The labels belong to the code, so every issue with that code has the same ones.',
        'A label is set where it clearly fits. Speed findings, and codes with no clear match, have none.',
      ],
    },
    {
      id: 'issue',
      title: 'On an issue',
      level: 2,
      paras: [
        'The issue page has a **Labels** section under what the issue is. The chips show each label; hover one for its name. Under the chips, one line per label gives its ID, its name and the list it comes from.',
        'A CWE chip opens the weakness on cwe.mitre.org, an OWASP chip opens the category on owasp.org.',
      ],
    },
    {
      id: 'by-control',
      title: 'By control, in a report',
      level: 2,
      body: [
        {
          p: 'A finished report has **By control** under **What ran**: one line for each NIST SP 800-53 control that a check in the report looks at.',
        },
        {
          table: {
            head: ['Column', 'What it shows'],
            rows: [
              ['**Control**, **Name**', 'The control’s ID and title, as NIST writes them.'],
              ['**Checks that ran**', 'The checks in this report that look at this control.'],
              ['**Findings**', 'Open issues labelled with the control.'],
              [
                '**Fixed in 30 days**',
                'Issues labelled with the control that were fixed in the 30 days before the report finished.',
              ],
              [
                '**Weakness classes**',
                'The CWE classes those checks look for: the first three, then how many more.',
              ],
            ],
          },
        },
        { p: 'An issue labelled with two controls counts on both lines.' },
      ],
    },
    {
      id: 'pack',
      title: 'The evidence pack',
      level: 2,
      paras: [
        '**Evidence pack, PDF** makes a PDF of the table. Under each control it lists every check that ran, with when it started, how long it took and what it saw, and every finding with its code, status, the day it was first seen and the day it was fixed. Times are in UTC.',
        'The PDF is made in the background, like the report’s other PDFs. The button turns into the download link when it is ready, and the file is kept for a day.',
        '**CSV** downloads the table: one row per control, with the codes of its open issues.',
      ],
    },
    {
      id: 'exports',
      title: 'In exports and over MCP',
      level: 2,
      paras: [
        'The Issues download, the report’s CSV and JSON exports and the issue answers over [[MCP]] carry `nist`, the control IDs, next to `owasp` and `cwe`.',
      ],
    },
    {
      id: 'sources',
      title: 'Where the names come from',
      level: 2,
      paras: [
        'Control IDs and titles come from NIST’s own machine-readable copy of SP 800-53 Rev. 5. CWE IDs and names come from MITRE’s CWE list. SecFlash ships only the IDs and short names.',
      ],
      links: [
        { label: 'NIST SP 800-53 in OSCAL', url: 'https://github.com/usnistgov/oscal-content' },
        { label: 'MITRE CWE', url: 'https://cwe.mitre.org/' },
      ],
    },
  ],
}
