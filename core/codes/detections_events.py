"""SF codes for what the host watch's events look reports (SF-DET-400s: logins and logs, from
auth.log, wtmp and btmp; SF-DET-500s: load and traffic, from /proc), with our preset text, the
ATT&CK technique each would serve, and how sure the signal is. None of them proves an attack: each
says what was counted and what else looks the same.
Uses: core.codes.model, core.codes.detections (shared sentences).
Used by: core.codes, worker.jobs.detect.signals (by check_id), app.services.detections.
"""

from core.codes.detections import IF_NOT_YOURS, THEN_MARK, WHO_AND_WHEN
from core.codes.model import Code, Preset

BRUTE_REF = ("MITRE ATT&CK: Brute Force", "https://attack.mitre.org/techniques/T1110/")
VALID_REF = ("MITRE ATT&CK: Valid Accounts", "https://attack.mitre.org/techniques/T1078/")
LOCAL_REF = (
    "MITRE ATT&CK: Valid Accounts, Local Accounts",
    "https://attack.mitre.org/techniques/T1078/003/",
)
REMOVAL_REF = ("MITRE ATT&CK: Indicator Removal", "https://attack.mitre.org/techniques/T1070/")
HIJACK_REF = (
    "MITRE ATT&CK: Resource Hijacking, Compute Hijacking",
    "https://attack.mitre.org/techniques/T1496/001/",
)
EXFIL_REF = (
    "MITRE ATT&CK: Exfiltration Over C2 Channel",
    "https://attack.mitre.org/techniques/T1041/",
)
PROTOCOL_REF = (
    "MITRE ATT&CK: Application Layer Protocol",
    "https://attack.mitre.org/techniques/T1071/",
)
SERVICES_REF = ("MITRE ATT&CK: Remote Services", "https://attack.mitre.org/techniques/T1021/")

HIGH, MEDIUM, LOW = "high", "medium", "low"
KEYS_ONLY = (
    "Turn password logins off (PasswordAuthentication no in sshd_config) so guessing can't work."
)
WHO_LOGGED_IN = "See who is logged in and from where: who, then last -a | head"
LOGIN_NOT_YOURS = (
    "If it wasn't you: change that account's password, remove keys you don't know from its "
    "authorized_keys, and end its sessions (sudo pkill -KILL -u name)."
)
OPEN_PORT = (
    "An SSH port open to the internet gets this every day. If logins are by key only, mark it "
    "as expected."
)

DETECTIONS_EVENTS: tuple[Code, ...] = (
    Code(
        "SF-DET-401",
        "Many failed SSH logins from one address",
        ("detect.login.burst",),
        attack=("T1110",),
        confidence=(HIGH, "The count is exact. It says someone is guessing, not that they got in."),
        preset=Preset(
            why="One address failed to log in over SSH many times in a few minutes. That is "
            "someone, or a bot, guessing passwords. Nothing here says a guess worked.",
            steps=(
                "Check that no login followed: last -a | head",
                KEYS_ONLY,
                "Let CrowdSec or your firewall block addresses that keep trying.",
            ),
            false_alarm=OPEN_PORT + " A script of your own with an old password looks the same.",
            refs=(BRUTE_REF,),
        ),
    ),
    Code(
        "SF-DET-402",
        "SSH logins tried for many user names",
        ("detect.login.spray",),
        attack=("T1110",),
        confidence=(HIGH, "The count is exact. It says someone is guessing, not that they got in."),
        preset=Preset(
            why="One address tried to log in over SSH as many different users in a few minutes. "
            "That is a list of common names being tried, to find an account with a weak password.",
            steps=(
                "Check that no login followed: last -a | head",
                KEYS_ONLY,
                "Give every account that can log in a long password or none at all.",
            ),
            false_alarm=OPEN_PORT,
            refs=(BRUTE_REF,),
        ),
    ),
    Code(
        "SF-DET-403",
        "SSH login from a new address",
        ("detect.login.new_address",),
        attack=("T1078",),
        confidence=(MEDIUM, "Your own login from a new network looks the same."),
        preset=Preset(
            why="Someone logged in over SSH from an address with no login on record. A stolen "
            "password or key is used from wherever the thief is.",
            steps=(
                "Ask whether it was you or a teammate: a new place, a phone, a VPN.",
                WHO_LOGGED_IN,
                LOGIN_NOT_YOURS,
                IF_NOT_YOURS,
            ),
            false_alarm="Home and mobile connections get a new address often, and a deploy from a "
            "CI service comes from a new one each time. " + THEN_MARK,
            refs=(VALID_REF,),
        ),
    ),
    Code(
        "SF-DET-404",
        "Root login from a new address",
        ("detect.login.root",),
        attack=("T1078.003",),
        confidence=(MEDIUM, "It can't tell you from someone who has your key or password."),
        preset=Preset(
            why="Root logged in over SSH from an address with no root login on record. Root can "
            "read and change everything on the box, so a login that isn't yours is the worst case.",
            steps=(
                "Ask whether it was you: a deploy, a new place, a VPN.",
                WHO_LOGGED_IN,
                "If it wasn't you: change root's password and remove keys you don't know from "
                "/root/.ssh/authorized_keys.",
                IF_NOT_YOURS,
            ),
            false_alarm="You logged in as root from a new address, or a deploy from a CI service "
            "did: those come from a new one each time. " + THEN_MARK,
            refs=(LOCAL_REF,),
        ),
    ),
    Code(
        "SF-DET-405",
        "SSH login after many failed tries",
        ("detect.login.after_burst",),
        attack=("T1110", "T1078"),
        confidence=(
            MEDIUM,
            "A script with an old password and then your own login from the same address looks "
            "the same.",
        ),
        preset=Preset(
            why="An address failed to log in many times and then got in. That is what a "
            "guessed password looks like.",
            steps=(
                "Ask whether it was you, after mistyping or with a script that kept failing.",
                WHO_LOGGED_IN,
                LOGIN_NOT_YOURS,
                IF_NOT_YOURS,
            ),
            false_alarm="Several people behind one office address, one of them with a failing "
            "script. " + THEN_MARK,
            refs=(BRUTE_REF, VALID_REF),
        ),
    ),
    Code(
        "SF-DET-406",
        "Log file got shorter",
        ("detect.log.shrunk",),
        attack=("T1070",),
        confidence=(MEDIUM, "A log rotation set up in an unusual way looks the same."),
        preset=Preset(
            why="A login log is shorter than at the last look, or was replaced, and no rotated "
            "copy sits next to it. Emptying or editing these files is how a break-in hides "
            "its logins.",
            steps=(
                "Look at the file and its rotated copies: ls -l /var/log/auth.log* /var/log/wtmp*",
                "See whether logrotate ran then: grep logrotate /var/log/syslog",
                WHO_AND_WHEN,
                IF_NOT_YOURS,
            ),
            false_alarm="You emptied the file yourself, or logrotate deletes old logs without "
            "keeping a copy. " + THEN_MARK,
            refs=(REMOVAL_REF,),
        ),
    ),
    Code(
        "SF-DET-407",
        "Root login from a new address with a known key",
        ("detect.login.root_known_key",),
        attack=("T1078.003",),
        confidence=(MEDIUM, "It can't tell you from someone who copied your key."),
        preset=Preset(
            why="Root logged in over SSH from an address with no root login on record, with a "
            "key that has logged in as root here before. Most often that is you on a new "
            "connection. A copied key would look the same.",
            steps=(
                "Ask whether it was you: a new place, a phone connection, a VPN.",
                WHO_LOGGED_IN,
                "If it wasn't you: remove that key from /root/.ssh/authorized_keys and make a "
                "new one.",
                IF_NOT_YOURS,
            ),
            false_alarm="Home and mobile connections get a new address often. " + THEN_MARK,
            refs=(LOCAL_REF,),
        ),
    ),
    Code(
        "SF-DET-501",
        "Process pinning the CPU",
        ("detect.cpu.pinned",),
        attack=("T1496.001",),
        confidence=(MEDIUM, "A long build, a backup or a busy hour looks the same."),
        preset=Preset(
            why="A process has used a whole processor core for a quarter of an hour, and "
            "wasn't seen doing that before. Coin miners do exactly this, with someone else "
            "paying for the power.",
            steps=(
                "Find it: top, or docker stats for a container.",
                "See what it is and who started it: ps -o user,lstart,cmd -p PID",
                "If it isn't yours, stop it, then find how it got there and how it starts.",
                IF_NOT_YOURS,
            ),
            false_alarm="A build, a backup, a scan or real traffic. Only the process's short "
            "name is read, so something else under the same name isn't told apart. " + THEN_MARK,
            refs=(HIJACK_REF,),
        ),
    ),
    Code(
        "SF-DET-502",
        "Far more data sent than usual",
        ("detect.sent.spike",),
        attack=("T1041", "T1567"),
        confidence=(
            LOW,
            "A first backup, a big download by a visitor or a busy day looks the same.",
        ),
        preset=Preset(
            why="The box sent several times more data than in its busiest minutes of the last "
            "two weeks. Copying a database or files off a box looks like this.",
            steps=(
                "See what is sending now: sudo ss -tnp, or docker stats for containers.",
                "Compare the time with backups, deploys and traffic you know of.",
                IF_NOT_YOURS,
            ),
            false_alarm="A new backup, a restore, a large file someone downloaded. Only byte "
            "counts are read, so where it went isn't known. " + THEN_MARK,
            refs=(EXFIL_REF,),
        ),
    ),
    Code(
        "SF-DET-503",
        "New long-lived outbound connection",
        ("detect.outbound.new",),
        attack=("T1071",),
        confidence=(LOW, "Any new service your apps keep a connection to looks the same."),
        preset=Preset(
            why="Something on the box keeps a connection open to a network it never kept one "
            "to before. A backdoor waits for commands over a connection like this.",
            steps=(
                "See which program holds it: sudo ss -tnp | grep ADDRESS",
                "Look up who owns the address: whois ADDRESS",
                "If you don't know the program or the owner, stop the program and find how it "
                "starts.",
            ),
            false_alarm="A new database, queue, tunnel or monitoring service. Only the address "
            "and port are read, never what is sent. " + THEN_MARK,
            refs=(PROTOCOL_REF,),
        ),
    ),
    Code(
        "SF-DET-504",
        "New outbound SSH connection",
        ("detect.outbound.ssh",),
        attack=("T1021",),
        confidence=(LOW, "Your own SSH session, tunnel or git push from the box looks the same."),
        preset=Preset(
            why="Something on the box keeps an SSH connection open to another machine it never "
            "kept one to before. After a break-in, SSH from the box is how the next machine "
            "is reached.",
            steps=(
                "See which account holds it: sudo ss -tnp | grep ':22'",
                "Check that account's keys and its known_hosts file.",
                WHO_AND_WHEN,
            ),
            false_alarm="A backup over SSH, a tunnel or a long git operation. " + THEN_MARK,
            refs=(SERVICES_REF,),
        ),
    ),
)
