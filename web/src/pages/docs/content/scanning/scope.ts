// Docs page "Scope": which pages, paths and files a scan looks at, the custom request header and
// which addresses a scan reaches. Facts follow App settings (PagesCard, ScopeCard, RepoScopeCard,
// CustomHeaderBlock, ScheduleBlock), core/scope.py, core/repo_scope.py and core/targets.py.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const SCOPE_PAGE: DocPage = {
  id: 'scope',
  label: 'Scope',
  summary: 'Pick the pages, paths and files a scan looks at.',
  keywords:
    'scope include exclude paths pages to scan find pages sitemap website scan scope repo scan scope secflashignore ignore reset excludes custom request header bypass token x-vercel-protection-bypass extra allowed ports pending approve',
  blocks: [
    {
      id: 'pages',
      title: 'Pages to scan',
      level: 2,
      paras: [
        'Scope decides which pages and files a scan looks at. All of it is under **App settings**, **Scanning**.',
        '**Pages to scan** lists the pages the page visit, the headers check, speed tests and the load test use. **Find pages** reads the [[sitemap]] plus the links on the home page. Tick up to 20. With none ticked, the home page is scanned.',
        'ZAP starts at the home page and follows links by itself, inside the website scan scope.',
      ],
    },
    {
      id: 'website-scope',
      title: 'Website scan scope',
      level: 2,
      body: [
        {
          p: '**Website scan scope** has two boxes for paths, **Include** and **Exclude**. Leave Include empty to scan the whole app. A path that matches Exclude is left alone even if it also matches Include.',
        },
        { code: '# Include\n/app/*\n/api/*\n\n# Exclude\n/admin/billing\n/*/export' },
        {
          p: 'Write one pattern per line. A pattern matches the path, without the domain, and capital letters count. `*` matches any run of characters. `/admin` also covers everything under `/admin/`. A single `/` means the home page alone. Lines that start with `#` are comments.',
        },
        {
          p: 'The page visit, the headers check, speed tests, ZAP and the load test follow both boxes. The exposed files check always covers the whole site, because a leaked `.env` is leaked whatever page it sits under.',
        },
        {
          p: 'Note: issues on a path you take out of scope stay as they were. Ignore them if you no longer want them listed.',
        },
      ],
    },
    {
      id: 'repo-scope',
      title: 'Repo scan scope and .secflashignore',
      level: 2,
      body: [
        {
          p: '**Repo scan scope** decides which files the code scan reports on. Patterns work like `.gitignore`: a bare name matches that folder anywhere, a leading slash pins it to the top folder of the [[repo]], `*` stays in one folder and `**` crosses folders.',
        },
        {
          p: 'Left out by default: `node_modules`, `vendor`, `dist`, `build`, `test`, `tests`, `__tests__`, `spec`, `fixtures`, `fixture`, `testdata`, `__fixtures__`, `__mocks__`, and files named `*.test.*`, `*.spec.*`, `*_test.*` or `*_spec.*`. **Reset excludes** brings that list back.',
        },
        { p: 'A `.secflashignore` file in the top folder of the repo adds more excludes:' },
        { code: '# .secflashignore\nlegacy/\ndocs/examples\n*.min.js' },
        {
          p: 'Note: development folders (`.devcontainer`, `playwright`, `e2e`, `cypress`) and compose files and Dockerfiles named dev, test or local are left out too. To scan one, name it under **Include**.',
        },
      ],
    },
    {
      id: 'custom-header',
      title: 'Custom request header',
      level: 2,
      paras: [
        '**Custom request header** (admins only) is a [[header]] name and a secret value that the checks send with every request to the app’s own address. Use it for a host’s bypass token, such as Vercel’s `x-vercel-protection-bypass` for protected previews.',
        'The headers check, the page visit, exposed files, ZAP, the load test and the RE exposure checks send it, and it goes to the app’s own address alone. The value is stored encrypted and shown as set or not set.',
        'Note: speed tests run on Google’s servers and load the page as a normal visitor would, without the header.',
      ],
    },
    {
      id: 'addresses',
      title: 'Which addresses a scan reaches',
      level: 2,
      paras: [
        'A scan reaches public addresses on ports 80 and 443. To scan another [[port]], add it under **Schedule and ports**, **Extra allowed ports**.',
        'ZAP stays on the app’s host, plus its login and OpenAPI hosts. The page visit loads third-party scripts as a browser does.',
        'An app added by your coding agent stays pending until you approve it on the Apps page. Scanning starts after your approval.',
      ],
    },
  ],
}
