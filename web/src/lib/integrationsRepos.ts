// The Integrations cards for GitHub Issues as an issue tracker (it reuses the GitHub card's token,
// with one more permission) and for the repo hosts besides GitHub.
// Uses: lib/logos (logoFor), lib/integrationTypes. Used by: lib/integrations.
import { logoFor } from './logos'
import type { Integration } from './integrationTypes'

export const REPO_INTEGRATIONS: Integration[] = [
  {
    id: 'github-issues',
    name: 'GitHub Issues',
    logo: logoFor('github'),
    group: 'tracking',
    tagline: 'A GitHub issue for each finding, closed once it’s fixed.',
    purpose:
      'Opens a GitHub issue for new findings, closes it when fixed and reopens it when it returns. Private repos only. Each app picks a tracker in App settings.',
    // The same token as the GitHub card: one token, with one more permission.
    secretKey: 'github_token',
    keyLabel: 'Token',
    placeholder: 'github_pat_...',
    test: { kind: 'github-issues' },
    keyLink: {
      label: 'Edit the token',
      href: 'https://github.com/settings/personal-access-tokens',
    },
    steps: [
      {
        text: 'Open your fine-grained tokens on GitHub and click the one SecFlash uses. No token yet: make one with the GitHub card first.',
        href: 'https://github.com/settings/personal-access-tokens',
      },
      { text: 'Repository access: include the private repo the issues go to.' },
      {
        text: 'Permissions → Repository permissions: set this, then Update:',
        code: 'Issues: Read and write',
      },
      { text: 'Back here, click Test. The token on the right is the GitHub card’s: the same one.' },
      {
        text: 'In each app: App settings → Issue tracker, pick GitHub, then under GitHub issues pick the repo and turn it on.',
      },
    ],
    note: 'Issues go to the app’s linked repo, or to any private repo you pick for them. A public repo is refused: its issues are public. Text never holds secret values or evidence.',
  },
  {
    id: 'gitlab',
    name: 'GitLab',
    logo: logoFor('gitlab'),
    group: 'code',
    tagline: 'Read-only access to your GitLab projects, for the code scan.',
    purpose:
      'Read-only access to the projects you are a member of, on gitlab.com or your own GitLab, so each app can have its code checked.',
    secretKey: 'gitlab_token',
    keyLabel: 'Token',
    placeholder: 'glpat-...',
    fields: [
      {
        key: 'gitlab_url',
        label: 'Address (self-hosted only)',
        placeholder: 'https://gitlab.com',
        help: 'Empty: gitlab.com. Your own GitLab: its https address, reachable from the internet. Changing it removes the saved token.',
        optional: true,
      },
    ],
    test: { kind: 'gitlab' },
    keyLink: {
      label: 'Create a token',
      href: 'https://gitlab.com/-/user_settings/personal_access_tokens?name=secflash&scopes=read_api,read_repository',
    },
    steps: [
      {
        text: 'Open your personal access tokens on GitLab (avatar → Edit profile → Access → Personal access tokens). On your own GitLab it is the same page under your address.',
        href: 'https://gitlab.com/-/user_settings/personal_access_tokens?name=secflash&scopes=read_api,read_repository',
      },
      {
        text: 'Generate token → Legacy token. Name it secflash and pick an expiry date; GitLab allows up to a year.',
      },
      { text: 'Tick only these two scopes:', code: 'read_api, read_repository' },
      { text: 'Create the token and copy it. It starts with:', code: 'glpat-' },
      {
        text: 'Your own GitLab only: save its address on the right first. For gitlab.com leave it empty.',
      },
      { text: 'Paste the token on the right, Save, then Test.' },
      {
        text: 'Link each app to its project: App settings → the repo block, or Add app → Repo only. GitLab projects show in the same list as GitHub repos.',
      },
    ],
    note: 'Read-only: SecFlash never writes to GitLab. The token reaches the projects its user is a member of. The code is read from GitLab’s archive of the newest commit, so a key deleted in an earlier commit isn’t seen. New commits are picked up by the commit check. Not built for GitLab: the push webhook, merge request comments and repo settings checks.',
  },
  {
    id: 'bitbucket',
    name: 'Bitbucket',
    logo: logoFor('bitbucket'),
    group: 'code',
    tagline: 'Read-only access to your Bitbucket Cloud repos, for the code scan.',
    purpose:
      'Read-only access to the repos of one Bitbucket Cloud workspace, so each app can have its code checked.',
    secretKey: 'bitbucket_token',
    keyLabel: 'API token',
    placeholder: 'ATATT...',
    fields: [
      {
        key: 'bitbucket_email',
        label: 'Email',
        placeholder: 'you@acme.com',
        help: 'The Atlassian account that made the token.',
      },
      {
        key: 'bitbucket_workspace',
        label: 'Workspace',
        placeholder: 'acme',
        help: 'The name in the workspace’s address: bitbucket.org/acme.',
      },
    ],
    test: { kind: 'bitbucket' },
    keyLink: {
      label: 'Create an API token',
      href: 'https://id.atlassian.com/manage-profile/security/api-tokens',
    },
    steps: [
      {
        text: 'Open your Atlassian API tokens and choose Create API token with scopes.',
        href: 'https://id.atlassian.com/manage-profile/security/api-tokens',
      },
      { text: 'Name it secflash, pick an expiry date, and pick Bitbucket as the app.' },
      {
        text: 'Tick only these two scopes, both read-only:',
        code: 'read:repository:bitbucket, read:workspace:bitbucket',
      },
      { text: 'Create the token and copy it. It is shown once.' },
      {
        text: 'Paste it on the right with your Atlassian email and the workspace. Save both, then Test.',
      },
      {
        text: 'Link each app to its repo: App settings → the repo block, or Add app → Repo only. Bitbucket repos show in the same list as GitHub repos.',
      },
    ],
    note: 'Read-only: SecFlash never writes to Bitbucket. An API token, not an app password: Atlassian is retiring app passwords. The code is read from Bitbucket’s zip of the newest commit, so a key deleted in an earlier commit isn’t seen. Bitbucket Cloud only, one workspace. Not built for Bitbucket: the push webhook, pull request comments and repo settings checks.',
  },
]
