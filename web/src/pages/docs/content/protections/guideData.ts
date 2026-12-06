// Docs pages "Guides: your data" (restic, Backblaze B2, Hetzner Storage Box, with the steps of
// infra/backup) and "Guides: your code, repo and domain" (Dependabot, Renovate, Push protection,
// the Gitleaks hook, DMARC reports, DNSSEC). Block ids are the tools' ids on the Protections page
// (core/protection_catalogue.py).
// Uses: the DocPage type. Used by: ./index (Protections group).
import type { DocPage } from '../types'

export const GUIDE_DATA_PAGE: DocPage = {
  id: 'guide-data',
  label: 'Guides: your data',
  summary: 'Nightly encrypted backups of SecFlash, and two places to send them.',
  keywords:
    'restic backup nightly encrypted backblaze b2 bucket application key hetzner storage box B2_ACCOUNT_ID B2_ACCOUNT_KEY restore',
  blocks: [
    {
      id: 'data',
      title: 'Your data',
      level: 2,
      paras: [
        '[[Restic|restic]] makes the backups, and Backblaze B2 or a Hetzner Storage Box is where they go. Commands that start with `cd /opt/secflash` assume SecFlash is installed in that folder.',
      ],
    },
    {
      id: 'restic',
      title: 'restic',
      level: 2,
      fold: true,
      body: [
        {
          p: 'Cost: fully free. The place it sends backups to has its own price: see Backblaze B2 and Hetzner Storage Box.',
        },
        {
          p: 'restic makes encrypted backups. SecFlash ships a script that copies SecFlash’s database every night, encrypts it with restic and sends it to another machine. If the server is lost, your apps, issues, settings and saved keys come back from there.',
        },
        {
          p: '1. Install restic and make the settings file. `infra/backup/README.md` has the full steps for the storage and the restic password.',
        },
        {
          code: 'sudo apt-get install -y restic && cd /opt/secflash && cp infra/backup/backup.env.example infra/backup/backup.env',
        },
        { p: '2. Run one backup by hand:' },
        { code: 'cd /opt/secflash && sudo ./infra/backup/backup.sh' },
        { p: '3. Turn on the nightly timer:' },
        {
          code: 'sudo cp /opt/secflash/infra/backup/secflash-backup.{service,timer} /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now secflash-backup.timer',
        },
        {
          p: 'Verify confirms the backup when the last one finished within the hours you set (36 unless you change it). Keep the restic password and a copy of `.env` in your password manager. [Updates and backup watch](/docs/updates-backup-watch#restore-test) has the restore test.',
        },
      ],
    },
    {
      id: 'b2',
      title: 'Backblaze B2',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: free plan. The first 10 GB are free.' },
        {
          p: 'B2 is storage on another company’s machines, as a place for restic to send backups. SecFlash’s backups are small, so the free amount is usually enough.',
        },
        {
          p: '1. Create an account at [www.backblaze.com/sign-up/cloud-storage](https://www.backblaze.com/sign-up/cloud-storage) and a private bucket.',
        },
        {
          p: '2. Create an application key for that bucket. Backblaze shows a key ID and the key itself.',
        },
        {
          p: '3. In `infra/backup/backup.env`, set the bucket as the repository and add the two parts of the key:',
        },
        {
          code: 'RESTIC_REPOSITORY=b2:your-bucket:secflash\nB2_ACCOUNT_ID=<the key ID>\nB2_ACCOUNT_KEY=<the application key>',
        },
        { p: '4. Make the file readable by root alone:' },
        { code: 'sudo chmod 600 /opt/secflash/infra/backup/backup.env' },
        {
          p: '5. Carry on with `infra/backup/README.md`, section “Backblaze B2 or S3 instead of a Storage Box”, for the restic password and the first `restic init`.',
        },
        {
          p: 'Once restic sends there, the **Backup too old or missing** alert covers it. Prices are at [www.backblaze.com/cloud-storage/pricing](https://www.backblaze.com/cloud-storage/pricing).',
        },
      ],
    },
    {
      id: 'storagebox',
      title: 'Hetzner Storage Box',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: paid, a few euros a month.' },
        {
          p: 'A Storage Box is storage at Hetzner that restic reaches over [[SSH]]. It is the one paid entry on the page, listed because it is the least setup when your server is already at Hetzner.',
        },
        {
          steps: [
            'Order a Storage Box at [www.hetzner.com/storage/storage-box](https://www.hetzner.com/storage/storage-box/). The smallest size is enough.',
            'Turn on SSH support in its settings.',
            'Follow `infra/backup/README.md`, which is written for the Storage Box: give the server an SSH key for the box, make the restic password and the repository, and put the box’s address in `infra/backup/backup.env`.',
          ],
        },
        {
          p: 'Once restic sends there, the **Backup too old or missing** alert covers it. Hetzner’s docs for the box are at [docs.hetzner.com/storage/storage-box](https://docs.hetzner.com/storage/storage-box/).',
        },
      ],
    },
  ],
}

export const GUIDE_CODE_PAGE: DocPage = {
  id: 'guide-code',
  label: 'Guides: your code, repo and domain',
  summary:
    'Pull requests for package fixes, keys kept out of the repo, and two settings for your domain.',
  keywords:
    'dependabot renovate push protection secret scanning gitleaks pre-commit hook dmarc postmark rua dnssec ds record github',
  blocks: [
    {
      id: 'code',
      title: 'Your code and repo',
      level: 2,
      paras: [
        'Two tools open a [[pull request]] when a package you use has a security fix, and two keep keys out of the repo. [Which one to pick](/docs/which-protection#other-pairs) compares each pair.',
      ],
    },
    {
      id: 'dependabot',
      title: 'Dependabot',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free. It is part of GitHub.' },
        {
          p: 'SecFlash tells you that a package you use has a known hole. Dependabot opens a pull request with the fix.',
        },
        {
          steps: [
            'In the repo on GitHub, open **Settings**, then **Advanced Security**.',
            'Enable **Dependabot alerts** and **Dependabot security updates**.',
          ],
        },
        {
          p: 'The Cloud check confirms both settings in every repo linked to your GitHub connection. Both on reads On, one of the two reads Needs attention, and the **Cloud** page lists a repo where it is off.',
        },
        {
          p: 'Note: the GitHub token needs the Administration permission set to Read-only for this.',
        },
        {
          p: 'GitHub’s guide: [docs.github.com/en/code-security/getting-started/dependabot-quickstart-guide](https://docs.github.com/en/code-security/getting-started/dependabot-quickstart-guide)',
        },
      ],
    },
    {
      id: 'renovate',
      title: 'Renovate',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free.' },
        {
          p: 'Renovate does what Dependabot does, with more control: it can group updates into one pull request. It also works on GitLab and Bitbucket, so pick it when your code lives outside GitHub.',
        },
        {
          steps: [
            'Install the Renovate app at [github.com/apps/renovate](https://github.com/apps/renovate) and pick the repos it may read.',
            'Renovate opens a pull request named “Configure Renovate” in each repo. Merge it. It adds a settings file, and Renovate starts opening update pull requests after that.',
          ],
        },
        {
          p: 'The settings are explained at [docs.renovatebot.com](https://docs.renovatebot.com/).',
        },
      ],
    },
    {
      id: 'pushprotect',
      title: 'Push protection',
      level: 2,
      fold: true,
      body: [
        {
          p: 'Cost: free plan. It is included for public repos. Private repos need GitHub Secret Protection, a paid add-on.',
        },
        {
          p: 'With push protection on, GitHub refuses a push that contains a key, before the key lands in the repo. A key that stays out of the repo does not have to be replaced.',
        },
        {
          steps: [
            'In the repo on GitHub, open **Settings**, then **Advanced Security**.',
            'Enable **Secret Protection**, then enable **Push protection**.',
          ],
        },
        {
          p: 'The Cloud check confirms secret scanning and push protection in every repo linked to your GitHub connection. Both on reads On, and the **Cloud** page lists a repo where it is off.',
        },
        {
          p: 'GitHub’s guide: [docs.github.com/en/code-security/secret-scanning/enabling-secret-scanning-features/enabling-push-protection-for-your-repository](https://docs.github.com/en/code-security/secret-scanning/enabling-secret-scanning-features/enabling-push-protection-for-your-repository)',
        },
      ],
    },
    {
      id: 'gitleaks',
      title: 'Gitleaks hook',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free, private repos included.' },
        {
          p: 'The hook runs on your own computer and refuses a commit that has a key in it. It stops the key one step earlier than push protection. Each developer sets it up once per repo.',
        },
        { p: '1. Install the pre-commit tool: [pre-commit.com](https://pre-commit.com/)' },
        { p: '2. Add this to `.pre-commit-config.yaml` in the repo:' },
        {
          code: 'repos:\n  - repo: https://github.com/gitleaks/gitleaks\n    rev: v8.24.2\n    hooks:\n      - id: gitleaks',
        },
        { p: '3. Move to the newest release and switch the hook on:' },
        { code: 'pre-commit autoupdate && pre-commit install' },
        { p: 'More at [github.com/gitleaks/gitleaks](https://github.com/gitleaks/gitleaks).' },
      ],
    },
    {
      id: 'email',
      title: 'Email and domain',
      level: 2,
      paras: ['Both are settings in your domain’s [[DNS]], and every report reads them.'],
    },
    {
      id: 'dmarc',
      title: 'DMARC reports',
      level: 2,
      fold: true,
      body: [
        { p: 'Cost: fully free. The report service is run by Postmark.' },
        {
          p: 'A [[DMARC]] record in your DNS tells mail servers what to do with email that falsely claims to be from your domain. Postmark turns the reports that mail servers send back into a weekly summary of who sends email in your domain’s name. Read it before you make the rule strict, to see that your own mail passes.',
        },
        {
          steps: [
            'Open [dmarc.postmarkapp.com](https://dmarc.postmarkapp.com/) and enter your email address and your domain.',
            'Add the DMARC record it gives you to your DNS.',
          ],
        },
        {
          p: 'Every report reads your DMARC record. The card reads On when the record names a report address (`rua=`), Needs attention when it has none, and Off when there is no record.',
        },
      ],
    },
    {
      id: 'dnssec',
      title: 'DNSSEC',
      level: 2,
      fold: true,
      body: [
        {
          p: 'Cost: fully free. It is a setting at your DNS provider and your [[registrar]].',
        },
        {
          p: 'DNSSEC signs your domain’s DNS records, so nobody can send your visitors to another server with a forged answer.',
        },
        {
          steps: [
            'Open the domain at your DNS provider and turn on DNSSEC.',
            'If your registrar is a different company, copy the DS record the DNS provider shows you into the registrar’s DNSSEC settings.',
          ],
        },
        {
          note: {
            tone: 'warning',
            text: 'Do step 2 with care. A DS record at the registrar that differs from the DNS provider’s makes the domain stop working for many visitors.',
          },
        },
        {
          p: 'Every report reads whether the domain is signed. Background: [www.cloudflare.com/learning/dns/dnssec/how-dnssec-works](https://www.cloudflare.com/learning/dns/dnssec/how-dnssec-works/)',
        },
      ],
    },
  ],
}
