// Docs page for an app's Visuals page: Data paths (the three stages and their shapes, the three
// splits, the numbered marks and the What to fix panel, the canvas), Code by folder (blocks, the
// panel, opening folders), Open issues over time (the time frame) and Code read. Facts follow
// pages/app/visuals, api/app/services (visuals, visual_folders, visual_languages) and
// worker/jobs/code_patterns (rating.py, flow_names.py, files.py).
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const VISUALS_PAGE: DocPage = {
  id: 'visuals',
  label: 'Visuals',
  summary:
    'Drawings of one app: where visitor data travels in the code, where the issues sit, and how the open issues changed.',
  keywords:
    'visuals data paths flow taint source sink entry enters passes through reaches what to fix canvas zoom code by folder treemap blocks open issues over time chart bars time frame top to bottom critical sql shell template',
  blocks: [
    {
      id: 'what',
      title: 'What it is',
      level: 2,
      paras: [
        'Every app has a **Visuals** page in its sidebar, under Reports. Pick a drawing with the buttons at the top: **Data paths**, **Code by folder**, **Open issues over time** or **Code read**. The address remembers the pick, so a link you share opens the same drawing.',
        '**Surface map** and **Data map**, next to the buttons, open the [maps in Inventory](/docs/inventory).',
      ],
    },
    {
      id: 'paths',
      title: 'Data paths',
      level: 2,
      body: [
        {
          p: 'When the [code scan](/docs/code-scan) follows something a visitor sends (a form field, a search term, an uploaded file) all the way to a risky call, it keeps the path. Data paths draws those paths for the open issues of the newest code scan, in three stages, each with its own shape.',
        },
        {
          defs: [
            [
              'Enters',
              'A rounded tab: where the visitor’s data comes into your code, with an icon for the kind of data. It shows the route, such as `/api/login`, when the code scan read one, and the file and line for the rest.',
            ],
            [
              'Passes through',
              'A sheet with a folded corner: the last file the data goes through before the risky call, and the line. “+2 files” names the other files on the way when you point at it.',
            ],
            [
              'Reaches',
              'A tinted block: the kind of call it ends up in (a database query, a shell command, a file path, a request to another server, a redirect, the page’s HTML, code run from text or a template), coloured by its worst issue.',
            ],
          ],
        },
        {
          p: 'A path is rated critical when the data reaches an SQL query, a shell command, code run from text or a template, in your app’s own production code. Paths to the other kinds of call are medium. See [Severity](/docs/severity#moves).',
        },
      ],
    },
    {
      id: 'paths-split',
      title: 'Three ways to split them',
      level: 2,
      body: [
        {
          defs: [
            ['By what it reaches', 'One wide card for each kind of call.'],
            [
              'By kind of data',
              'One card for each kind of data: sign-in data, personal data, payment data, uploaded files, addresses, search text. The kind comes from the name of the field the code reads (`password` is sign-in data, `q` is search text), then from the route, then from the words in the file’s path. Everything else is Other input.',
            ],
            ['All in one', 'Every path in one drawing, on a canvas you can move and zoom.'],
          ],
        },
        {
          p: '**Left to right** or **Top to bottom** lays out the same drawing.',
        },
      ],
    },
    {
      id: 'paths-use',
      title: 'Reading the drawing',
      level: 2,
      body: [
        {
          list: [
            'A line’s colour is its issue’s [[severity]]: red for critical, orange for medium, blue for info.',
            'A numbered mark sits on each line near the risky call. Click a mark, a line or a Reaches block and **What to fix** opens at the right of the card, with that issue marked. **Close**, or the Escape key, shuts it again.',
            'Each entry in What to fix gives the number from the drawing, the severity, the file and line of the call, and the first sentence of the fix. Click an entry to open the issue, the same panel as on the Issues page.',
            'Hover a line to see its issue and the file and line where the data starts and ends.',
            'Click a box or a line to focus on it: every path that goes elsewhere fades. Click an empty spot of the drawing to see all of them again.',
          ],
        },
        {
          shot: {
            id: 'visuals-data-paths',
            alt: 'Data paths for uploaded files: the data enters at /api/upload, passes through thumbs.ts and reaches a shell command and a file path, marked 1 and 2. What to fix is open at the right with both issues.',
          },
        },
      ],
    },
    {
      id: 'canvas',
      title: 'The canvas',
      level: 2,
      paras: [
        'All in one draws on a dotted canvas, and so does any card with more than eight boxes in a stage. Drag to move it and scroll to zoom where the pointer is. The control at the bottom right zooms, and **Fit** shows the whole drawing. With the canvas selected, the plus and minus keys zoom, 0 fits, and the arrow keys move it. Up to 200 paths are drawn, the worst first, and the line under the cards says when there are more.',
        'Paths appear after a report with the code scan. To give an app code to scan, see [Connect the repo](/docs/connect-repo).',
      ],
    },
    {
      id: 'folders',
      title: 'Code by folder',
      level: 2,
      paras: [
        'One block for each folder and file at the top of your code. A block’s size is the number of source files the newest code scan read there. More than two folders down, the size is the number of open issues, and the line under the blocks says which of the two it is. Small folders share one block. A block is red when it has a critical issue, orange when medium is its worst and blue for info alone.',
        'Click a block and **Issues in this folder** opens at the right, with **Open these in Issues** for the same list on the Issues page. **Close**, or the Escape key, shuts it. A name ending in `/` opens that folder, and the trail at the top right leads back to **All code**.',
      ],
    },
    {
      id: 'issues',
      title: 'Open issues over time',
      level: 2,
      paras: [
        'One bar for each report in the time frame, split by severity: how many issues were open when that report finished. Hover a piece of a bar for its number, or press **Show as table**.',
        'Pick the time frame from the list (**Last 30 days**, **Last 90 days**, **Last year**, **All time**) or change the from and to dates beside it, which turns the list to **Custom**.',
      ],
    },
    {
      id: 'languages',
      title: 'Code read',
      level: 2,
      paras: [
        'The source files the newest code scan read, by language. The bar shows each language’s share of the files, and the table under it lists the share, the number of files and the tools that read them.',
      ],
    },
  ],
}
