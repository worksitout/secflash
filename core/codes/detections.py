"""SF codes for detections (SF-DET): something on the box changed since the last look of the host
watch, with our preset text (why it matters, what to check) and the ATT&CK technique it would
serve. A detection says what changed, never that it was an attack. Detections aren't report
findings, so this group sits outside core.codes.GROUPS. The 400s and 500s (logins, load and
traffic) are in core.codes.detections_events, the 600s (what the site content watch sees on an
app's pages) in core.codes.site_watch, the 700s (the malware watch) in
core.codes.detections_malware.
Uses: core.codes.model.
Used by: core.codes (and detections_events), worker.jobs.detect, app.services.detections.
"""

from core.codes.model import Code, Group, Preset, Subgroup

DETECTIONS_GROUP = Group(
    "detections",
    "DET",
    "Detections",
    (
        Subgroup(100, "Accounts and access"),
        Subgroup(200, "Things that run by themselves"),
        Subgroup(300, "Network"),
        Subgroup(400, "Logins and logs"),
        Subgroup(500, "Load and traffic"),
        Subgroup(600, "Site content"),  # core.codes.site_watch
        Subgroup(700, "Malware in watched folders"),  # core.codes.detections_malware
    ),
)

SSH_KEYS_REF = (
    "MITRE ATT&CK: SSH Authorized Keys",
    "https://attack.mitre.org/techniques/T1098/004/",
)
LOCAL_ACCOUNT_REF = (
    "MITRE ATT&CK: Create Account, Local Account",
    "https://attack.mitre.org/techniques/T1136/001/",
)
ACCOUNT_CHANGE_REF = (
    "MITRE ATT&CK: Account Manipulation",
    "https://attack.mitre.org/techniques/T1098/",
)
SUDO_REF = ("MITRE ATT&CK: Sudo and Sudo Caching", "https://attack.mitre.org/techniques/T1548/003/")
PAM_REF = (
    "MITRE ATT&CK: Pluggable Authentication Modules",
    "https://attack.mitre.org/techniques/T1556/003/",
)
CRON_REF = ("MITRE ATT&CK: Cron", "https://attack.mitre.org/techniques/T1053/003/")
SERVICE_REF = ("MITRE ATT&CK: Systemd Service", "https://attack.mitre.org/techniques/T1543/002/")
TIMER_REF = ("MITRE ATT&CK: Systemd Timers", "https://attack.mitre.org/techniques/T1053/006/")
PRELOAD_REF = (
    "MITRE ATT&CK: Dynamic Linker Hijacking",
    "https://attack.mitre.org/techniques/T1574/006/",
)
REMOTE_REF = (
    "MITRE ATT&CK: External Remote Services",
    "https://attack.mitre.org/techniques/T1133/",
)

WHO_AND_WHEN = "Ask who did it and when. Compare the time with deploys and logins you know of."
THEN_MARK = "If it was you or someone you trust, mark it as expected."
IF_NOT_YOURS = (
    "If nobody you trust did it, treat the box as broken into: undo the change, change passwords "
    "and keys, and look at what else changed around that time."
)
OWN_WORK = "Your own work looks the same: a deploy, an install or a package update."

DETECTIONS: tuple[Code, ...] = (
    Code(
        "SF-DET-101",
        "New SSH key can log in",
        ("detect.ssh_key",),
        attack=("T1098.004",),
        preset=Preset(
            why="A key was added to an account's authorized keys. Whoever holds the other half "
            "can log in as that account without a password, and keeps that way in after "
            "passwords change.",
            steps=(
                "Compare the fingerprint with your own keys: ssh-keygen -lf ~/.ssh/id_ed25519.pub",
                WHO_AND_WHEN,
                "If it isn't yours, remove the line from the account's authorized_keys file.",
                IF_NOT_YOURS,
            ),
            false_alarm="You or a teammate added a key, or a deploy tool did. " + THEN_MARK,
            refs=(SSH_KEYS_REF,),
        ),
    ),
    Code(
        "SF-DET-102",
        "Account with root's user ID",
        ("detect.account.uid0",),
        attack=("T1136.001",),
        preset=Preset(
            why="An account other than root now has user ID 0. It is root under another name: "
            "it can read and change everything, and tools that look for root logins miss it.",
            steps=(
                "Look at the account's line: grep ':0:' /etc/passwd",
                WHO_AND_WHEN,
                "If it isn't yours, lock it (sudo usermod -L name) and then remove it.",
                IF_NOT_YOURS,
            ),
            false_alarm="Almost never set up on purpose. " + THEN_MARK,
            refs=(LOCAL_ACCOUNT_REF,),
        ),
    ),
    Code(
        "SF-DET-103",
        "New account",
        ("detect.account.new",),
        attack=("T1136.001",),
        preset=Preset(
            why="An account was added to the box. An account of their own gives an attacker a "
            "way back in that looks like a normal user.",
            steps=(
                "Look at the account: getent passwd name",
                "Check whether it can log in: its shell, a password, SSH keys.",
                WHO_AND_WHEN,
                "If it isn't yours, lock it (sudo usermod -L name) and then remove it.",
            ),
            false_alarm="Installing a package often adds a service account with no login shell. "
            + THEN_MARK,
            refs=(LOCAL_ACCOUNT_REF,),
        ),
    ),
    Code(
        "SF-DET-104",
        "Account changed",
        ("detect.account.changed",),
        attack=("T1098",),
        preset=Preset(
            why="An account's user ID, login shell or password state changed. Giving a service "
            "account a shell or a password turns it into a way to log in.",
            steps=(
                "Look at the account now: getent passwd name",
                WHO_AND_WHEN,
                "If it isn't yours, put it back: sudo usermod -s /usr/sbin/nologin name, or "
                "sudo usermod -L name to lock the password.",
            ),
            false_alarm="Setting or changing a password shows here too. " + THEN_MARK,
            refs=(ACCOUNT_CHANGE_REF,),
        ),
    ),
    Code(
        "SF-DET-105",
        "Account joined an admin group",
        ("detect.account.admin_group",),
        attack=("T1098",),
        preset=Preset(
            why="An account was added to sudo, wheel, admin or docker. Members of these groups "
            "can become root, the docker group without even a password.",
            steps=(
                "List the group's members: getent group sudo docker",
                WHO_AND_WHEN,
                "If it isn't yours, remove it: sudo gpasswd -d name group",
            ),
            false_alarm="You gave a teammate admin rights. " + THEN_MARK,
            refs=(ACCOUNT_CHANGE_REF,),
        ),
    ),
    Code(
        "SF-DET-106",
        "Sudo rules changed",
        ("detect.sudoers",),
        attack=("T1548.003",),
        preset=Preset(
            why="A sudo rules file was added or changed. One line there can let an account run "
            "anything as root without a password.",
            steps=(
                "Read the file named in the detection and look for NOPASSWD and ALL.",
                "Check the whole set still parses: sudo visudo -c",
                WHO_AND_WHEN,
                IF_NOT_YOURS,
            ),
            false_alarm="Cloud images and some installers add a file under /etc/sudoers.d. "
            + THEN_MARK,
            refs=(SUDO_REF,),
        ),
    ),
    Code(
        "SF-DET-107",
        "Login rules (PAM) changed",
        ("detect.pam",),
        attack=("T1556.003",),
        preset=Preset(
            why="A file under /etc/pam.d was added or changed. PAM decides who gets in, so a "
            "changed line can accept any password or save the ones people type.",
            steps=(
                "See what the package manager says about the file: sudo dpkg -V | grep pam",
                "Look for lines that load a module you don't know.",
                WHO_AND_WHEN,
                IF_NOT_YOURS,
            ),
            false_alarm="Installing or updating a login-related package rewrites these files. "
            + THEN_MARK,
            refs=(PAM_REF,),
        ),
    ),
    Code(
        "SF-DET-201",
        "Cron job added or changed",
        ("detect.cron",),
        attack=("T1053.003",),
        preset=Preset(
            why="A cron file was added or changed. Cron runs commands on a timer, so it is a "
            "common way to bring a backdoor back after it was removed.",
            steps=(
                "Read the file named in the detection and see what it runs.",
                "Check each command's file: who owns it and when it changed.",
                WHO_AND_WHEN,
                "If it isn't yours, remove the entry and the program it starts.",
            ),
            false_alarm="Packages add cron files, and crontab -e changes a user's own. "
            + THEN_MARK,
            refs=(CRON_REF,),
        ),
    ),
    Code(
        "SF-DET-202",
        "Systemd service added or changed",
        ("detect.systemd.service",),
        attack=("T1543.002",),
        preset=Preset(
            why="A systemd unit was added, changed or switched on. A service starts with the "
            "box and restarts by itself, so it keeps a program running for good.",
            steps=(
                "Read the unit: systemctl cat name",
                "Look at ExecStart and the account it runs as.",
                WHO_AND_WHEN,
                "If it isn't yours: sudo systemctl disable --now name, then remove the file.",
            ),
            false_alarm=OWN_WORK + " " + THEN_MARK,
            refs=(SERVICE_REF,),
        ),
    ),
    Code(
        "SF-DET-203",
        "Systemd timer added or changed",
        ("detect.systemd.timer",),
        attack=("T1053.006",),
        preset=Preset(
            why="A systemd timer was added, changed or switched on. A timer starts a service "
            "on a schedule, the same job cron does, and is looked at less often.",
            steps=(
                "List the timers and what each starts: systemctl list-timers --all",
                "Read the timer and its service: systemctl cat name",
                WHO_AND_WHEN,
                "If it isn't yours: sudo systemctl disable --now name, then remove the files.",
            ),
            false_alarm=OWN_WORK + " " + THEN_MARK,
            refs=(TIMER_REF,),
        ),
    ),
    Code(
        "SF-DET-204",
        "Library preloaded into every program",
        ("detect.preload",),
        attack=("T1574.006",),
        preset=Preset(
            why="A library was added to /etc/ld.so.preload, so every program on the box loads "
            "it first. Rootkits use this to hide files and processes and to read passwords.",
            steps=(
                "Read the file: cat /etc/ld.so.preload",
                "See which package owns the library: dpkg -S path",
                WHO_AND_WHEN,
                IF_NOT_YOURS,
            ),
            false_alarm="A few tools use it on purpose, such as some memory or tracing "
            "libraries. " + THEN_MARK,
            refs=(PRELOAD_REF,),
        ),
    ),
    Code(
        "SF-DET-301",
        "New listening port",
        ("detect.port",),
        attack=("T1133",),
        preset=Preset(
            why="A program started listening on a port that other machines can reach. A "
            "backdoor waits for its owner this way, and a new service may be open to everyone.",
            steps=(
                "See which program holds the port: sudo ss -ltnp",
                "Check whether your firewall lets the port in from outside.",
                WHO_AND_WHEN,
                "If it isn't yours, stop the program and find how it starts.",
            ),
            false_alarm="A new container or service you started. " + THEN_MARK,
            refs=(REMOTE_REF,),
        ),
    ),
)
