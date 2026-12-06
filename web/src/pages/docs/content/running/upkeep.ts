// Docs pages "Update SecFlash" (update.sh), "Back up and restore SecFlash" (backup files from
// Settings and restore-file.sh; restic to outside storage, backup.sh and restore.sh) and "Move to
// another server" (a backup file restored on a fresh install). Commands follow infra/backup/README.md.
// Uses: ../types. Used by: ./index (Running SecFlash group).
import type { DocPage } from '../types'

const UPDATE = `cd /opt/secflash
sudo ./update.sh`

const LOGS = 'sudo docker compose logs -f api worker'

const RESTORE_FILE = `cd /opt/secflash
./infra/backup/restore-file.sh secflash-backup-2026-11-17-1430.sfbk`

const RESTIC_KEY = `apt-get install -y restic
ssh-keygen -t ed25519 -f /root/.ssh/storagebox -N ''
cat /root/.ssh/storagebox.pub | ssh -p 23 uXXXXX@uXXXXX.your-storagebox.de install-ssh-key
cat >> /root/.ssh/config <<'CFG'
Host storagebox
  HostName uXXXXX.your-storagebox.de
  User uXXXXX
  Port 23
  IdentityFile /root/.ssh/storagebox
CFG`

const RESTIC_INIT = `head -c 32 /dev/urandom | base64 > /root/.secflash-restic-password
chmod 600 /root/.secflash-restic-password
cd /opt/secflash && cp infra/backup/backup.env.example infra/backup/backup.env
RESTIC_PASSWORD_FILE=/root/.secflash-restic-password restic -r sftp:storagebox:secflash init`

const RESTIC_TIMER = `./infra/backup/backup.sh
cp infra/backup/secflash-backup.{service,timer} /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now secflash-backup.timer`

const RESTIC_RESTORE = `cd /opt/secflash
sudo ./infra/backup/restore.sh`

const MOVE_INSTALL = `sudo git clone <repository address> /opt/secflash
sudo cp /path/to/your/saved.env /opt/secflash/.env
cd /opt/secflash && sudo ./install.sh`

const MOVE_RESTORE = `cd /opt/secflash
./infra/backup/restore-file.sh /path/to/secflash-backup.sfbk`

const MOVE_STOP = `cd /opt/secflash
sudo docker compose down`

export const UPDATE_PAGE: DocPage = {
  id: 'update',
  label: 'Update SecFlash',
  summary: 'One command fetches the new version and restarts SecFlash.',
  keywords: 'update upgrade new version update.sh git pull restart logs',
  blocks: [
    {
      id: 'run',
      title: 'Run the update',
      level: 2,
      body: [
        { p: 'Connect to the server over [[SSH]], go to the SecFlash folder and run:' },
        { code: UPDATE },
        {
          p: 'The script fetches the new version and restarts SecFlash with it. The dashboard is away for a short time meanwhile. When the script prints “Updated.”, open the dashboard again. Your `.env` and your data stay as they are.',
        },
        {
          p: 'Update while no report is running. A check that was running when you updated starts again by itself within 30 minutes. If a report shows a failed check afterwards, open it and press **Retry**.',
        },
        {
          p: 'Note: the commands on these pages use `/opt/secflash` as the SecFlash folder. Use the folder you cloned it into. On your own computer, leave out `sudo`.',
        },
      ],
    },
    {
      id: 'errors',
      title: 'If the update stops with an error',
      level: 2,
      body: [
        {
          p: 'The script stops when files in the folder were changed by hand. Run `git status` to list them. Your own settings belong in the file `.env`, which an update leaves alone.',
        },
        { p: 'To read what SecFlash is doing after an update:' },
        { code: LOGS },
      ],
    },
    {
      id: 'before-large',
      title: 'Before a large update',
      level: 2,
      paras: [
        'Take a backup first: open **Settings**, **General**, **Backups**, press **Back up now** and download the file. [Back up and restore SecFlash](/docs/backup-restore) has the steps.',
      ],
    },
  ],
}

export const BACKUP_PAGE: DocPage = {
  id: 'backup-restore',
  label: 'Back up and restore SecFlash',
  summary:
    'Backup files from Settings, nightly copies to outside storage, and how to restore each.',
  keywords:
    'backup restore sfbk backup password back up now nightly download restic storage box backblaze b2 s3 snapshot restore test env secret key',
  blocks: [
    {
      id: 'what',
      title: 'What a backup holds',
      level: 2,
      paras: [
        'The database holds your apps, findings, reports, settings and saved keys. The file `.env` in the SecFlash folder holds the secret that unlocks the saved keys and two-factor logins. Keep a copy of `.env` in your password manager.',
        'There are two ways to back up, and they work side by side: backup files made in **Settings**, and a nightly copy sent to outside storage with [[restic]].',
      ],
    },
    {
      id: 'backup-files',
      title: 'Backup files from Settings',
      level: 2,
      body: [
        {
          steps: [
            'Open **Settings**, **General**, **Backups**. Type a **Backup password** of 8 characters or more, press **Save** and store the password in your password manager. A backup file cannot be opened without it.',
            'Press **Back up now**. The file shows in the list with its date and size, named like `secflash-backup-2026-11-17-1430.sfbk`.',
            'Press **Download** to keep a copy somewhere other than the server.',
          ],
        },
        {
          p: 'From then on SecFlash also makes one file every night, after 02:00 UTC. It keeps the newest 7 nightly files and the newest 5 manual files. A file holds the whole database and the secret from `.env`, both encrypted with your backup password.',
        },
        {
          p: 'Note: **Change password** applies to files made after the change. An older file opens with the password it was made with.',
        },
      ],
    },
    {
      id: 'restore-file',
      title: 'Restore a backup file',
      level: 2,
      body: [
        { p: 'Copy the file to the server, connect over [[SSH]] and run:' },
        { code: RESTORE_FILE },
        {
          p: 'The script asks for the backup password and opens the whole file first. With a wrong password or a damaged file it stops there and nothing is changed. Then it asks you to type `yes`, replaces the database and starts SecFlash again. Log in and check that your apps, issues and **Integrations** are there.',
        },
      ],
    },
    {
      id: 'outside-storage',
      title: 'Nightly copies to outside storage',
      level: 2,
      body: [
        {
          p: 'This sends an encrypted copy of the database to a Hetzner Storage Box (storage space you rent from Hetzner) every night and keeps 14 daily copies. Connect to the server over SSH as [[root]]. Replace `uXXXXX` with your Storage Box user.',
        },
        {
          steps: [
            'Order a Storage Box and turn on SSH support in its settings.',
            'Install restic and give the server a key for the box (the first block below).',
            'Make the backup password and the place the backups go (the second block). Save the content of `/root/.secflash-restic-password` in your password manager too.',
            'Run one backup by hand, then turn on the nightly run (the third block). A good run prints `backup ok` and the time. Check later runs with `journalctl -u secflash-backup`.',
          ],
        },
        { code: RESTIC_KEY },
        { code: RESTIC_INIT },
        { code: RESTIC_TIMER },
        {
          p: 'Note: for Backblaze B2 or S3 in place of a Storage Box, leave out step 1 and the key in step 2, and set `RESTIC_REPOSITORY` and the storage keys in `infra/backup/backup.env`. The file `backup.env.example` shows the lines.',
        },
      ],
    },
    {
      id: 'restore-test',
      title: 'Test the restore',
      level: 2,
      paras: [
        'The row “Nightly encrypted backups (restic)” on the server’s page shows the last good backup, and SecFlash alerts when it is older than the hours you set (36 by default). The row has three commands that restore the latest backup into a scratch folder, check that it is readable and delete the folder. Your live data stays as it is. Press **I ran a restore test** afterwards and SecFlash keeps the date.',
      ],
    },
    {
      id: 'restore-outside',
      title: 'Restore from outside storage',
      level: 2,
      body: [
        { code: RESTIC_RESTORE },
        {
          p: 'The script lists the backups, asks you to type `yes`, replaces the database with the latest one and starts SecFlash again. To restore an older one, add its ID from the list after `restore.sh`. This copy holds the database only, so the server needs the same `.env` as before to read your saved keys and two-factor logins.',
        },
      ],
    },
  ],
}

export const MOVE_PAGE: DocPage = {
  id: 'move-server',
  label: 'Move to another server',
  summary: 'A backup file on the old server, restored on a fresh install on the new one.',
  keywords: 'move migrate new server transfer restore backup domain dns a record',
  blocks: [
    {
      id: 'need',
      title: 'What you need',
      level: 2,
      paras: [
        'A move is a backup on the old server and a restore on the new one. You need a backup password set (see [Back up and restore SecFlash](/docs/backup-restore#backup-files)) and your saved copy of `.env`. The backup file holds the database: your apps, issues, reports, settings, users and saved keys.',
      ],
    },
    {
      id: 'steps',
      title: 'The move',
      level: 2,
      body: [
        {
          steps: [
            '**Old server: update, then take a last backup.** Run the update so both servers have the same version ([Update SecFlash](/docs/update)). Then open **Settings**, **General**, **Backups**, press **Back up now** and **Download** the file.',
            '**New server: install SecFlash with the old `.env`.** Copy your saved `.env` into the folder before you run the installer (the first block below). The installer keeps it. The repository’s address is in the README.',
            '**New server: restore.** Copy the backup file to the new server and run the second block. The script asks for the backup password and for a `yes`.',
            '**Point the domain at the new server.** Change the domain’s [[A record]] to the new server’s address (and the `AAAA` record if you use IPv6). SecFlash gets a new [[certificate]] once the record points at it.',
            '**Check.** Open the dashboard, log in with your usual account and authenticator, and look at your apps, issues and **Integrations**. Then open **Servers**, **This server** and press **Run audit**, so the server checks start from the new machine.',
            '**New server: back up.** Make a first backup file under **Settings**, **General**, **Backups**. If you send nightly copies to outside storage, set that up again on the new server.',
            '**Old server: stop SecFlash** (the third block), so two installs don’t send alerts for the same apps.',
          ],
        },
        { code: MOVE_INSTALL },
        { code: MOVE_RESTORE },
        { code: MOVE_STOP },
        {
          p: 'Note: if the restore says `SECFLASH_SECRET_KEY: DIFFERENT from this install`, the new server did not get the old `.env`. Run the restore script again with `--show-keys` in front of the file name and answer no at the question. Put the value it prints in `.env` in place of the line there, then run `sudo docker compose up -d`.',
        },
        {
          p: 'Note: open [[port|ports]] 22, 80 and 443 in the new server’s [[firewall]], as on the old one. If hosts you scan allow the old server’s [[IP address]] through their firewall, add the new address there.',
        },
        {
          p: 'Note: with Cloudflare, keep the proxy off (grey cloud) until the certificate is there.',
        },
      ],
    },
  ],
}
