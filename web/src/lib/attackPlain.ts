// Plain words for the Coverage page's technique panel: for each technique SecFlash watches or
// partly watches today, one sentence on what the technique is and what SecFlash can't see of it
// (written from that technique's entry in lib/attackCoverage: what it reads, where and how often).
// Planned and Can't see techniques have no entry here; two tactics that happen on the attacker's
// side say why nothing of theirs can be seen.
// Uses: nothing. Used by: pages/monitoring/TechniqueSheet, lib/attackCoverage.test.
export interface PlainWords {
  /** What the technique is. */
  what: string
  /** What SecFlash can't see of it. */
  cantSee: string
}

const LOCAL_ONLY = 'Other servers: the host watch reads only the box SecFlash runs on.'
const BETWEEN_LOOKS = 'A change made and undone between two looks.'
const NOT_THE_CAUSE = 'The cause: an attack and a fault look the same from outside.'
const BYTES =
  'Where the bytes went and what they were. A leak small enough to stay under the usual amount.'

export const PLAIN: Record<string, PlainWords> = {
  'Search Open Technical Databases': {
    what: 'An attacker looks you up in public records, such as certificate logs and Shodan, before touching anything of yours.',
    cantSee: 'Who looked you up, or when: those searches never reach your systems.',
  },
  'Acquire Infrastructure': {
    what: 'An attacker registers domains or rents servers to use against you, such as a domain that looks like yours.',
    cantSee: 'Servers an attacker rents, and domains that don’t look like yours.',
  },
  'External Remote Services': {
    what: 'An attacker gets in through a service meant for remote access, such as SSH, a VPN or an admin panel.',
    cantSee:
      'Whether someone is using an open service. New listening ports are read only on the box SecFlash runs on.',
  },
  'Valid Accounts': {
    what: 'An attacker logs in with a real account’s password or key instead of breaking in.',
    cantSee: `A login from an address that was seen before, and logins to anything but SSH. ${LOCAL_ONLY}`,
  },
  'Supply Chain Compromise': {
    what: 'An attacker tampers with something you install, such as a package your code depends on.',
    cantSee: 'A tampered package nobody has reported yet.',
  },
  'Container Administration Command': {
    what: 'An attacker runs commands in your containers through Docker’s own control service.',
    cantSee:
      'The commands themselves: SecFlash sees which containers could do this, not that one did.',
  },
  'Scheduled Task/Job': {
    what: 'An attacker sets a program to run on a schedule, so it keeps coming back.',
    cantSee: `${LOCAL_ONLY} ${BETWEEN_LOOKS}`,
  },
  'Account Manipulation': {
    what: 'An attacker changes an account they reached so they keep their way in, such as adding their own SSH key.',
    cantSee: `Accounts inside your apps and cloud services. ${LOCAL_ONLY}`,
  },
  'Create Account': {
    what: 'An attacker makes a new account for themselves on the server.',
    cantSee: `Accounts made inside your apps, databases and cloud services. ${LOCAL_ONLY}`,
  },
  'Create or Modify System Process': {
    what: 'An attacker adds or changes a background service so their program starts with the server.',
    cantSee: `${LOCAL_ONLY} ${BETWEEN_LOOKS}`,
  },
  'Modify Authentication Process': {
    what: 'An attacker changes how the server checks logins, so a password of theirs is accepted or real ones are recorded.',
    cantSee: `Changes to the login code inside your apps. ${LOCAL_ONLY}`,
  },
  'Hijack Execution Flow': {
    what: 'An attacker makes the system load their code whenever a normal program starts.',
    cantSee: `Any way of doing it other than the ld.so.preload file. ${LOCAL_ONLY}`,
  },
  'Compromise Host Software Binary': {
    what: 'An attacker swaps a program on the server for a changed copy that also works for them.',
    cantSee:
      'Servers without the inside checks, and a program changed and put back between two audits.',
  },
  'Abuse Elevation Control Mechanism': {
    what: 'An attacker uses the system’s own way of handing out admin rights, such as sudo, to become root.',
    cantSee: 'Someone using a sudo rule that was already there.',
  },
  'Escape to Host': {
    what: 'An attacker who got into a container breaks out of it onto the server itself.',
    cantSee:
      'An escape as it happens: SecFlash sees the settings that make one easy, not the escape.',
  },
  'Exploitation for Privilege Escalation': {
    what: 'An attacker uses a bug in the system to go from a normal user to root.',
    cantSee: 'An exploit being used, and holes nobody has published yet.',
  },
  'Indicator Removal': {
    what: 'An attacker deletes or edits logs and other traces to hide what they did.',
    cantSee: 'Lines taken out of the middle of a log, and traces other than the login logs.',
  },
  Rootkit: {
    what: 'An attacker installs software that hides itself and their other programs from the system’s own tools.',
    cantSee:
      'A rootkit that changes none of the files AIDE reads, such as one that lives only in memory.',
  },
  'Modify Cloud Compute Infrastructure': {
    what: 'An attacker changes the servers, snapshots or firewalls in your cloud account to get in or to hide.',
    cantSee: 'Who changed what, and when: SecFlash reads the firewall settings as they are today.',
  },
  'Weaken Encryption': {
    what: 'An attacker lowers the strength of your encryption so traffic is easier to read.',
    cantSee: 'Who changed a setting, and when: SecFlash reads the settings as they are today.',
  },
  'Downgrade Attack': {
    what: 'An attacker forces a connection onto an old, weaker protocol version that can be broken.',
    cantSee:
      'A downgrade as it happens: SecFlash sees that old versions are still allowed, not that one was forced.',
  },
  'Brute Force': {
    what: 'An attacker tries many passwords until one works.',
    cantSee: `Guessing against your apps’ own login pages. ${LOCAL_ONLY}`,
  },
  'Unsecured Credentials': {
    what: 'An attacker finds passwords or keys left where they can be read, such as in code, on a page or in a file.',
    cantSee: 'Keys in places SecFlash doesn’t read, such as chat, email and laptops.',
  },
  'Remote Services': {
    what: 'An attacker who is inside one machine uses SSH or a similar service to move on to the next.',
    cantSee: `A connection that ends between two looks. ${LOCAL_ONLY}`,
  },
  'Application Layer Protocol': {
    what: 'An attacker’s program talks to whoever controls it over normal-looking traffic, such as web requests.',
    cantSee: `What is sent, and a connection that ends between two looks. ${LOCAL_ONLY}`,
  },
  'Ingress Tool Transfer': {
    what: 'An attacker brings their own tools or malware onto a machine, or a visitor uploads a bad file to a site.',
    cantSee:
      'Malware families the rules don’t know, files outside the folders you watch, and files bigger than the size you set. Other servers: the malware watch reads only the box SecFlash runs on.',
  },
  'Exfiltration Over C2 Channel': {
    what: 'An attacker sends your data out over the same connection they use to control the machine.',
    cantSee: BYTES,
  },
  'Exfiltration Over Web Service': {
    what: 'An attacker sends your data out to an ordinary web service, such as a file-sharing site.',
    cantSee: BYTES,
  },
  'Resource Hijacking': {
    what: 'An attacker uses your server’s power for themselves, most often to mine cryptocurrency.',
    cantSee: `A program that stays light on the CPU. ${LOCAL_ONLY}`,
  },
  'Service Stop': {
    what: 'An attacker stops a service, so your app goes down or a defence stops working.',
    cantSee: 'Anything with no uptime check, and why something stopped.',
  },
  'Endpoint Denial of Service': {
    what: 'An attacker overloads or crashes your app so real visitors can’t use it.',
    cantSee: NOT_THE_CAUSE,
  },
  'Network Denial of Service': {
    what: 'An attacker floods your network with traffic so nothing else gets through.',
    cantSee: NOT_THE_CAUSE,
  },
}

/** Why nothing of a whole tactic can be seen, by tactic ID. */
export const TACTIC_UNSEEN: Record<string, string> = {
  TA0043: 'This happens on the attacker’s side, before anything touches your systems.',
  TA0042: 'This happens on the attacker’s own machines and accounts.',
}
