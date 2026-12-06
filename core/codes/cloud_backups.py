"""SF codes for the hosting backup checks, with our preset text: backups off and an old newest
snapshot on Hetzner (SF-CLD-104, 106) and DigitalOcean (205, 206), a Hetzner volume no backup
covers (105) and a Supabase database with no recent backup (525).
Uses: core.codes.model. Used by: core.codes.
"""

from core.codes.model import Code, Preset

HETZNER_BACKUP_REF = (
    "Hetzner: backups and snapshots",
    "https://docs.hetzner.com/cloud/servers/backups-snapshots/overview/",
)
HETZNER_VOLUME_REF = ("Hetzner: volumes", "https://docs.hetzner.com/cloud/volumes/overview/")
DO_BACKUP_REF = ("DigitalOcean: backups", "https://docs.digitalocean.com/products/backups/")
DO_SNAPSHOT_REF = ("DigitalOcean: snapshots", "https://docs.digitalocean.com/products/snapshots/")
SUPABASE_BACKUP_REF = (
    "Supabase: database backups",
    "https://supabase.com/docs/guides/platform/backups",
)
RESTIC_REF = ("restic: backups", "https://restic.readthedocs.io/")

_RECHECK = "Run the check on the Cloud page to confirm."
_OWN_BACKUP = (
    "If you already copy the data somewhere else, such as with restic or a database dump, and "
    "have tried a restore, mark it as expected."
)


def _backups_off(number: int, what: str, where: str, ref: tuple[str, str]) -> Code:
    """Backups off reads the same on both providers."""
    return Code(
        f"SF-CLD-{number}",
        f"{what} has backups off",
        (f"cloud.{where}.backups_off.",),
        preset=Preset(
            why=f"This {what.split()[-1]} has the provider's backups switched off. If it's "
            "deleted by mistake, breaks during an update or gets locked by ransomware, there's "
            "no copy to bring back, and the provider can't help.",
            steps=(
                f"Open the {what.split()[-1]} in the provider's console and go to Backups.",
                "Turn backups on. They cost a share of the machine's price.",
                "Once the first one exists, try a restore to a test machine.",
                _RECHECK,
            ),
            false_alarm=_OWN_BACKUP + " A machine you can rebuild from code with no data on it "
            "doesn't need one either.",
            refs=(ref,),
        ),
    )


def _old_snapshot(number: int, what: str, where: str, ref: tuple[str, str]) -> Code:
    """An old newest snapshot reads the same on both providers."""
    return Code(
        f"SF-CLD-{number}",
        f"{what}'s newest snapshot is old",
        (f"cloud.{where}.old_snapshot.",),
        preset=Preset(
            why="Backups are off and the newest snapshot is more than 30 days old. A snapshot "
            "is taken by hand, so it only holds what was there that day: bringing it back "
            "loses everything since.",
            steps=(
                "Turn on backups, so copies are made every day without you.",
                "Or take a new snapshot now, and set a reminder to repeat it.",
                "Delete snapshots you no longer need: each one is billed.",
            ),
            false_alarm=_OWN_BACKUP,
            refs=(ref,),
        ),
    )


BACKUPS: tuple[Code, ...] = (
    _backups_off(104, "Hetzner server", "hetzner", HETZNER_BACKUP_REF),
    Code(
        "SF-CLD-105",
        "Hetzner volume isn't backed up",
        ("cloud.hetzner.volume_no_backup.",),
        preset=Preset(
            why="This volume is attached to a server, and no Hetzner backup covers it. "
            "Hetzner's backups and snapshots copy the server's own disk and skip attached "
            "volumes, so the data on it, often the database or uploads, has no copy unless "
            "you make one.",
            steps=(
                "Find out what's stored on the volume.",
                "Copy it somewhere else on a timer, such as with restic to a Storage Box or "
                "object storage.",
                "Try a restore once, so you know the copy works.",
            ),
            false_alarm="This shows for every attached volume, because Hetzner offers no "
            "backup for them. Once you copy its data yourself, mark it as expected.",
            refs=(HETZNER_VOLUME_REF, HETZNER_BACKUP_REF, RESTIC_REF),
        ),
    ),
    _old_snapshot(106, "Hetzner server", "hetzner", HETZNER_BACKUP_REF),
    _backups_off(205, "Droplet", "digitalocean", DO_BACKUP_REF),
    _old_snapshot(206, "Droplet", "digitalocean", DO_SNAPSHOT_REF),
    Code(
        "SF-CLD-525",
        "Supabase database has no recent backup",
        ("cloud.supabase.no_backup.",),
        preset=Preset(
            why="This project has point-in-time restore off and no finished backup from the "
            "last two days. A bad migration, a deleted table or a leaked key that wipes data "
            "can't be undone. Free projects get no backups at all, and paid plans back up once "
            "a day.",
            steps=(
                "In Supabase, open Database, Backups to see what exists.",
                "On a paid plan, check why the daily backup stopped, or turn on point-in-time "
                "restore.",
                "On Free, save a dump yourself on a timer with supabase db dump, away from "
                "Supabase.",
                _RECHECK,
            ),
            false_alarm="A project with only test data doesn't need one. " + _OWN_BACKUP,
            refs=(SUPABASE_BACKUP_REF,),
        ),
    ),
)
