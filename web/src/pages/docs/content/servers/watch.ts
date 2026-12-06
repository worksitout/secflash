// Docs pages "Updates and backup watch" (its five alerts, the backup age setting, the restore test
// and its timing) and "Container image notices" (turning Diun on and where its notices go).
// Uses: the DocPage type. Used by: ./index (Servers group).
import type { DocPage } from '../types'

export const UPDATES_BACKUP_PAGE: DocPage = {
  id: 'updates-backup-watch',
  label: 'Updates and backup watch',
  summary: 'Alerts when security updates stop installing or the nightly backup stops arriving.',
  keywords:
    'unattended-upgrades security updates waiting reboot backup too old missing restore test restic schedules alert',
  blocks: [
    {
      id: 'what',
      title: 'What the watch reads',
      level: 2,
      paras: [
        'Every 6 hours, this watch reads on This server whether security updates still install by themselves and whether the nightly backup still arrives. It alerts when one of them goes wrong.',
        'What it saw shows as a line under **Turn on automatic security patches** and **Nightly encrypted backups (restic)** on the server’s page, and in full when you open the row.',
      ],
    },
    {
      id: 'alerts',
      title: 'The five alerts',
      level: 2,
      body: [
        {
          table: {
            head: ['Alert', 'When it fires'],
            rows: [
              [
                'Automatic security updates turned off',
                'They were on at an earlier look and are off now.',
              ],
              [
                'Automatic updates stopped running',
                'They are on, and their last good run is more than 3 days ago.',
              ],
              [
                'Security updates waiting over 7 days',
                'A security update is ready and has not been installed. The 7 days count from the look that first saw it waiting.',
              ],
              [
                'Reboot waiting over 7 days',
                'A system update is installed and waits for a restart of the server. The 7 days count from when it was installed.',
              ],
              [
                'Backup too old or missing',
                'The last good backup is older than the hours you set, or its record is gone on a server that had one.',
              ],
            ],
          },
        },
        {
          p: 'Each alert is sent once, when the problem starts, and again after the problem went away and came back. They wait for quiet hours like other alerts. Each has its own switch on **Alerts**, **What to alert on**, group **Server**.',
        },
      ],
    },
    {
      id: 'backup-age',
      title: 'Set how old a backup may be',
      level: 2,
      paras: [
        'Open the **Nightly encrypted backups (restic)** row and pick a value under **Alert when the last good backup is older than**: 24 hours, 36 hours, 2 days, 3 days, 7 days or Off. The default is 36 hours.',
      ],
    },
    {
      id: 'restore-test',
      title: 'Restore test',
      level: 2,
      body: [
        {
          p: 'A backup is proven once it has been restored. The same row has three commands under **Restore test**. They restore the latest backup into the scratch folder `/var/tmp/secflash-restore-test`, check that the database copy in it is readable, and delete the folder. Your live data is not touched. The commands assume SecFlash is installed in `/opt/secflash`.',
        },
        { p: '1. Restore the latest backup into the scratch folder:' },
        {
          code: "sudo bash -c 'cd /opt/secflash && set -a && . infra/backup/backup.env && set +a && rm -rf /var/tmp/secflash-restore-test && mkdir -m 700 /var/tmp/secflash-restore-test && restic restore latest --host secflash --tag nightly --target /var/tmp/secflash-restore-test'",
        },
        {
          p: '2. Check the database copy. This prints the number of tables it holds. Anything above 0 is a pass.',
        },
        {
          code: `sudo bash -c 'cd /opt/secflash && D=$(find /var/tmp/secflash-restore-test -name secflash.dump | head -1) && test -s "$D" && docker compose exec -T postgres pg_restore --list < "$D" | grep -c "TABLE DATA"'`,
        },
        { p: '3. Delete the scratch folder:' },
        { code: 'sudo rm -rf /var/tmp/secflash-restore-test' },
        {
          p: 'Then press **I ran a restore test**. SecFlash keeps the date and your user ID and shows “Last restore test” on the row. For a full restore onto a fresh server, use `infra/backup/restore.sh`.',
        },
      ],
    },
    {
      id: 'timing',
      title: 'Timing',
      level: 2,
      paras: [
        'Change the timing, or turn the watch off, under **Monitoring**, **Schedules**, row **Updates and backup watch**: every 1, 3, 6 or 12 hours, or once a day.',
        'Note: waiting updates are read on Debian and Ubuntu.',
      ],
    },
  ],
}

export const IMAGE_NOTICES_PAGE: DocPage = {
  id: 'image-notices',
  label: 'Container image notices',
  summary: 'Turn on Diun to hear when an image SecFlash runs has a newer release.',
  keywords: 'diun container image newer release tag update notice compose profile webhook token',
  blocks: [
    {
      id: 'what',
      title: 'What Diun does',
      level: 2,
      paras: [
        'SecFlash is made of several programs, each started from a [[container image]]. A container stays on the image version it was started with. Diun is an open-source tool that checks once a day whether those images have a newer release, and tells you. It uses about 40 MB of memory and changes nothing: whether to move to the newer image is your decision.',
      ],
    },
    {
      id: 'turn-on',
      title: 'Turn it on',
      level: 2,
      body: [
        {
          p: 'Run both commands on the server SecFlash runs on. They assume SecFlash is installed in `/opt/secflash`.',
        },
        {
          p: '1. Give Diun its token for SecFlash. The command does nothing when `.env` already has one.',
        },
        {
          code: `cd /opt/secflash && (grep -q '^DIUN_WEBHOOK_TOKEN=' .env || echo "DIUN_WEBHOOK_TOKEN=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)" | sudo tee -a .env >/dev/null) && sudo docker compose up -d api`,
        },
        { p: '2. Switch Diun on in `.env` and start it:' },
        {
          code: `cd /opt/secflash && (grep -q '^COMPOSE_PROFILES=' .env || echo 'COMPOSE_PROFILES=' | sudo tee -a .env >/dev/null) && sudo sed -i -E '/^COMPOSE_PROFILES=/{/[=,]diun(,|$)/!{s/=$/=diun/;t;s/$/,diun/}}' .env && sudo docker compose up -d diun`,
        },
        {
          p: '3. On the server’s page, press **Verify** on the row **Image-update alerts (Diun)**. It reads On when Diun is running.',
        },
      ],
    },
    {
      id: 'notices',
      title: 'Where the notices go',
      level: 2,
      paras: [
        'Each newer image is listed under **Newer images** when you open the Diun row, with the image, the tag in use, the newer tag and when it was first seen. You also get one **Newer container image** alert per image per new version.',
        'A row goes away once the tag in `infra/diun/images.yml`, the list of images Diun checks, reaches the newer one. A new build of the same tag stays listed for 30 days.',
        'Note: to also get Diun’s own messages through ntfy or email, put a notifier in `infra/diun/diun.env`. Diun’s notifiers are listed at [crazymax.dev/diun/config/notif/](https://crazymax.dev/diun/config/notif/).',
      ],
    },
  ],
}
