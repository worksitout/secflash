# Backups

Two ways, and they work side by side:

- **Backup files from Settings.** One encrypted `.sfbk` file per backup, made by SecFlash itself
  and kept on the server. Needs no outside storage. Download the files to keep a copy elsewhere.
- **restic to outside storage.** A nightly `pg_dump` sent to a Hetzner Storage Box, Backblaze B2
  or S3, with 14 daily snapshots kept.

## Backup files from Settings

1. In **Settings → General → Backups**, set a backup password (8 characters or more) and save
   it in your password manager. A backup file cannot be opened without it.
2. **Back up now** makes a file such as `secflash-backup-2026-11-17-1430.sfbk`. It shows in the
   list with its date and size, with **Download** and **Delete**.
3. From then on SecFlash also makes one file every night, after 02:00 UTC.

The newest 7 nightly files and the newest 5 manual files are kept; older ones are deleted when a
new one is made. They live in the Docker volume `backups` (`/var/lib/secflash-backups` in the
api and worker containers). To copy one out without the dashboard:

```
docker compose cp api:/var/lib/secflash-backups/nightly/<file>.sfbk .
```

A file holds the whole database (`pg_dump -Fc`) and the `SECFLASH_SECRET_KEY` line of `.env`,
the key that stored API keys and two-factor secrets are encrypted with. Both are encrypted with
your backup password (scrypt, then AES-256-GCM); only a small header with the file format and
the scrypt salt is plain. Changing the password applies to files made after the change: an older
file still opens with the password it was made with.

The Server page's backups row and the backup alert count a good nightly file as the last good
backup.

### Restore a backup file

On the server, or on a fresh install of the same SecFlash version (`install.sh`, then copy the
file over):

```
cd /opt/secflash
./infra/backup/restore-file.sh secflash-backup-2026-11-17-1430.sfbk
```

It asks for the backup password and opens the whole file first: a wrong password or a damaged
file stops there with nothing changed. Then it asks once more, stops `api`, `worker` and
`worker-light`, restores the database in one transaction and starts them again.

On a fresh install the script says `SECFLASH_SECRET_KEY: DIFFERENT from this install`. Run it
with `--show-keys` to print the saved value, put it in `.env` in place of the line there, and run
`docker compose up -d`. Until then stored API keys and two-factor codes don't work.

```
./infra/backup/restore-file.sh --show-keys secflash-backup-2026-11-17-1430.sfbk
```

## restic to outside storage

Nightly: `pg_dump` of the SecFlash database (and n8n's if you set `N8N_DB_CONTAINER`),
encrypted by restic, sent to a Hetzner Storage Box, 14 daily snapshots kept.
The restic password and `.env` live in your password manager, never on the Storage Box.

### Set up (once, as root on the server)

1. Order a Storage Box (BX11 is plenty). In its settings turn on SSH support.
2. Install restic and give the server an SSH key for the box (the box uses port 23):
   ```
   apt-get install -y restic
   ssh-keygen -t ed25519 -f /root/.ssh/storagebox -N ''
   cat /root/.ssh/storagebox.pub | ssh -p 23 uXXXXX@uXXXXX.your-storagebox.de install-ssh-key
   cat >> /root/.ssh/config <<'CFG'
   Host storagebox
     HostName uXXXXX.your-storagebox.de
     User uXXXXX
     Port 23
     IdentityFile /root/.ssh/storagebox
   CFG
   ```
3. Make the restic password and the repository:
   ```
   head -c 32 /dev/urandom | base64 > /root/.secflash-restic-password
   chmod 600 /root/.secflash-restic-password      # also save it in your password manager
   cd /opt/secflash && cp infra/backup/backup.env.example infra/backup/backup.env
   RESTIC_PASSWORD_FILE=/root/.secflash-restic-password restic -r sftp:storagebox:secflash init
   ```
4. Run one backup by hand, then turn on the nightly timer:
   ```
   ./infra/backup/backup.sh
   cp infra/backup/secflash-backup.{service,timer} /etc/systemd/system/
   systemctl daemon-reload && systemctl enable --now secflash-backup.timer
   ```
   Check later with `journalctl -u secflash-backup`. Each successful run also writes its time to
   `/var/lib/secflash/backup-last-ok`; the Server page's Verify on "Nightly encrypted backups"
   reads it (read-only, through host-audit).

### Backblaze B2 or S3 instead of a Storage Box

Skip step 1 and the SSH key in step 2 (restic is still installed). In `infra/backup/backup.env` set `RESTIC_REPOSITORY` to the bucket and add
its keys (the commented lines in `backup.env.example`): `B2_ACCOUNT_ID` and `B2_ACCOUNT_KEY`
for Backblaze B2, `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` for S3. Keep the file readable
by root only (`chmod 600 infra/backup/backup.env`). Then `restic init` with the same values and
carry on at step 4.

### Quick restore test (any time)

The backups row on the Server page has three commands that restore the latest backup into a
scratch folder, check the database dump is readable and delete the folder. Your live data isn't
touched. Press "I ran a restore test" there afterwards: SecFlash keeps the date. It also alerts
when the last good backup gets older than the hours you set (36 by default).

### Full restore test (do it once)

On a scratch server or local Docker: clone the repo, copy in your saved `.env`, run
`docker compose up -d`, set up `backup.env`, the SSH key and the password file as above,
then `./infra/backup/restore.sh`. Log in with your usual account and check your apps,
issues and Integrations are there. A restore with a different `.env` loses the
stored keys and two-factor secrets, which is why `.env` lives in your password manager.
