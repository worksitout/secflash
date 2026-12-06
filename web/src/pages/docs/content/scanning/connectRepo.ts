// Docs page "Connect the repo": the token and the repo link the code scan needs, per host
// (GitHub, GitLab, Bitbucket) or as an uploaded zip. Steps follow lib/integrations.ts (GitHub,
// Push webhook), lib/integrationsRepos.ts (GitLab, Bitbucket), AddAppDialog and core/uploads.py.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const CONNECT_REPO_PAGE: DocPage = {
  id: 'connect-repo',
  label: 'Connect the repo',
  summary: 'Give SecFlash read access to your code and link each app to its repo.',
  keywords:
    'github token fine-grained personal access token contents read-only link repo branch gitlab self-hosted read_api read_repository bitbucket atlassian api token workspace zip upload repo zip push webhook commit check looks like this one',
  blocks: [
    {
      id: 'two-parts',
      title: 'A token, then a repo per app',
      level: 2,
      paras: [
        'The code scan needs to know which [[repo]] belongs to an app. There are two parts: a [[token]] that lets SecFlash read your repos, then a repo linked to each app. Both need an admin.',
      ],
    },
    {
      id: 'github',
      title: 'GitHub',
      level: 3,
      fold: true,
      body: [
        {
          steps: [
            'On GitHub, open **Settings**, **Developer settings**, **Personal access tokens**, **Fine-grained tokens** and make a new token. Name it `secflash` and pick an expiry (90 days works).',
            '**Repository access**: **Only select repositories**. Pick the repos of your apps.',
            '**Repository permissions**: set **Contents** to **Read-only**. Metadata turns on by itself.',
            'Generate the token and copy it. It starts with `github_pat_`.',
            'In SecFlash, open **Integrations**, **Code**, **GitHub**. Paste the token, press **Save**, then **Test**.',
            'Link each app to its repo: in the card’s app list, in **App settings**, **Scanning**, **GitHub repo**, or in the **New report** pop-up under **Code**. SecFlash suggests the repo whose name or website matches the app ("Looks like this one") and links it when you press **Link** or **Save**.',
            'Optional: type a [[branch]] next to the repo in **App settings**. Otherwise the default branch is scanned.',
          ],
        },
        {
          p: 'One token covers every repo you picked. To see a repo that is missing from the list, add it to the token’s repository access on GitHub.',
        },
        { p: 'Three optional features need one more permission each:' },
        {
          table: {
            head: ['Feature', 'Extra permission'],
            rows: [
              [
                'Repo settings on the Cloud page',
                '**Administration** and **Code scanning alerts**: Read-only',
              ],
              ['GitHub issues for findings', '**Issues**: Read and write'],
              ['Pull request reviews', '**Commit statuses** and **Pull requests**: Read and write'],
            ],
          },
        },
        {
          p: 'SecFlash looks for new commits every 10 minutes by default. The **Push webhook** card makes GitHub start the code scan at each push.',
        },
        { p: 'Note: the push webhook needs SecFlash on a public address.' },
      ],
    },
    {
      id: 'gitlab',
      title: 'GitLab',
      level: 3,
      fold: true,
      body: [
        {
          steps: [
            'For your own GitLab, save its address first under **Integrations**, **Code**, **GitLab**. It must be `https` and reachable from the internet. Changing the address removes the saved token. For gitlab.com, leave the address empty.',
            'On GitLab, make a personal access token with the scopes `read_api` and `read_repository`. It starts with `glpat-`.',
            'Paste it on the card, **Save**, then **Test**.',
          ],
        },
        { p: 'GitLab projects then show in the same repo lists as GitHub’s, marked GitLab.' },
      ],
    },
    {
      id: 'bitbucket',
      title: 'Bitbucket',
      level: 3,
      fold: true,
      paras: [
        'Bitbucket Cloud, for the repos of one workspace. In **Integrations**, **Code**, **Bitbucket**, enter an Atlassian API token (not an app password) with the scopes `read:repository:bitbucket` and `read:workspace:bitbucket`, the account’s email and the workspace. **Save**, then **Test**.',
      ],
    },
    {
      id: 'zip',
      title: 'A zip',
      level: 3,
      fold: true,
      paras: [
        'For code that is on none of the three: **Add app**, **Repo zip**, and upload the zip. The normal code scan runs on it. Nothing in the zip is run, and its contents may be 500 MB at most.',
        'To scan a newer version, upload a new zip under **App settings**, **Scanning**, **Uploaded files**.',
      ],
    },
    {
      id: 'compared',
      title: 'GitHub compared with the others',
      level: 2,
      paras: [
        'On GitHub the code scan reads the whole [[git history]], so it also finds a key that was deleted in an earlier commit. On GitLab, Bitbucket and a zip it reads the newest commit of the branch, up to 500 MB.',
        'File links in issues open the line on GitLab or bitbucket.org, at the commit that was scanned.',
        'The push webhook, pull request reviews, repo settings on the Cloud page and issues in the linked repo are GitHub features. A GitLab or Bitbucket app can send its issues to Linear, Jira or a GitHub repo picked for them. See [Issues and pull requests](/docs/issue-trackers).',
      ],
    },
  ],
}
