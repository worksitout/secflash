"""The JS/TS pattern rules leave out what one file shows to be harmless, and still report the
dangerous twin next to it: SQL with bound placeholders against SQL with a pasted value, a shell
command made of constants against one with input, a linear regex against one that explodes, TLS
off behind the app's own setting (info) against always off, an HMAC against a plain MD5, sanitized
v-html against raw. Each source marks the lines that must be reported with `HIT <rule>`; nothing
else may be. The shapes are minimal copies of what a hand review of five open-source repos found.

Uses: worker.jobs.code_patterns (needs node and `npm ci` in infra/code-patterns/eslint for the
real runs). Used by: pytest.
"""

import re
import shutil
from pathlib import Path

import pytest

from worker.jobs import code_patterns as cp
from worker.jobs.code_patterns import tools
from worker.jobs.code_patterns.tools import Hit

needs_eslint = pytest.mark.skipif(
    shutil.which("node") is None or tools.eslint_runner() is None,
    reason="node or the ESLint runner (npm ci in infra/code-patterns/eslint) not installed",
)
HIT = re.compile(r"HIT ([\w/-]+)")

SQL = """\
declare const db: any
declare function param(name: string, type: string): string
declare function parseFilters(f: unknown): { filterQuery: string; joinQuery: string; args: unknown }
const EVENT_TYPE = { custom: 2 }

export async function bound(ids: number[], filters: unknown, req: any) {
  const slots = ids.map(() => '?').join(',')
  await db.query(`DELETE FROM groups WHERE id NOT IN (${slots}) AND page_id = ?`, ids)
  await db.query(`SELECT * FROM tags WHERE id IN (${ids.map((_) => '?').join(',')})`, ids)
  await db.query(`SELECT * FROM t WHERE id IN (${ids.map((_, i) => `$${i + 1}`).join(', ')})`, ids)
  await db.query(`select visit_id from replay where site_id = ${param('siteId', 'UUID')} limit 1`)
  for (const table of ['stat_hourly', 'stat_daily']) {
    await db.query(`SELECT COUNT(*) AS count FROM ${table}`)
  }
  const offset = db.sqlHourOffset()
  await db.query('DELETE FROM heartbeat WHERE time < ' + offset, [1])
  const { filterQuery, joinQuery, args } = parseFilters(filters)
  const column = req.query.kind === 'path' ? 'url_path' : 'event_name'
  const inner = `
    select event_id from website_event
    ${joinQuery}
    where website_id = {{websiteId::uuid}} and event_type = ${EVENT_TYPE.custom}
      and ${column} = {{step}}
      ${filterQuery}`
  await db.query(`select count(*) as num from (${inner}) t limit ${+req.query.max}`, args)
  return load('stat_daily')
}

const load = (table: string) => db.all(`SELECT up, down FROM ${table} WHERE monitor_id = ?`, [1])

export async function pasted(req: any, table: string, where: string) {
  await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`) // HIT sf/sql-concat-call
  await db.query(`SELECT * FROM users WHERE name = '${where}'`) // HIT sf/sql-concat-call
  await db.query(`SELECT * FROM ${table} WHERE id = ?`, [1]) // HIT sf/sql-concat-call
  await db.query(`SELECT * FROM users ORDER BY ${req.query.sort}`) // HIT sf/sql-concat-call
  const filterQuery = req.query.filter
  await db.query(`SELECT * FROM users WHERE active = 1 ${filterQuery}`) // HIT sf/sql-concat-call
  const { whereClause } = req.body
  const limit = req.query.limit
  const tail = `and id in (select id from t limit ${limit})`
  await db.query(`SELECT * FROM users WHERE a = 1 ${tail}`) // HIT sf/sql-concat-call
  return `SELECT * FROM users ${whereClause}` // HIT sf/sql-concat
}
"""

SHELL = """\
const cp = require('child_process')
const { execSync, spawnSync } = cp
const TOOL = '/usr/bin/chromium'

function version(path) {
  return execSync(path + ' --version').toString()
}
function probe(bin) {
  cp.exec(bin + ' --help')
}
function start() {
  let path = process.argv[2]
  probe('/bin/ls')
  execSync(`${TOOL} --headless`)
  path = '/usr/bin/chromium'
  return version(path)
}
function unsafe(name, tag) {
  execSync('docker stop ' + name) // HIT sf/shell-command
  cp.exec('docker rm ' + name) // HIT security/detect-child-process
  const git = process.platform === 'win32' ? 'git.exe' : 'git'
  spawnSync(git, ['tag', tag], { shell: true }) // HIT sf/shell-command
  spawnSync(git, ['status'], { shell: true })
}
module.exports = { start, unsafe }
"""

TLS = """\
const https = require('https')

function agent(notification, config) {
  if (notification.ignoreTlsError) {
    config.httpsAgent = new https.Agent({ rejectUnauthorized: false }) // HIT sf/tls-off-option
  }
  return new https.Agent({ rejectUnauthorized: false }) // HIT sf/tls-off
}
module.exports = { agent }
"""

CRYPTO = """\
const crypto = require('crypto')

const sign = (key, text) => crypto.createHmac('sha1', key).update(text).digest('base64')
const etag = (body) => crypto.createHash('md5').update(body).digest('hex')
function gravatarUrl(email) {
  return 'https://gravatar.example/' + crypto.createHash('md5').update(email).digest('hex')
}
function storePassword(password) {
  return crypto.createHash('md5').update(password).digest('hex') // HIT sf/weak-hash
}
function seal(key, data) {
  return crypto.createCipheriv('des-ecb', key, '').update(data) // HIT sf/weak-cipher
}
module.exports = { sign, etag, gravatarUrl, storePassword, seal }
"""

# The same calls in code that speaks NTLM, which fixes MD4 and DES: nothing the app can change.
NTLM = """\
const crypto = require('crypto')

function createLMResponse(key, message) {
  return crypto.createCipheriv('DES-ECB', key, '').update(message)
}
function createNTLMHash(password) {
  return crypto.createHash('md4').update(Buffer.from(password, 'ucs2')).digest()
}
module.exports = { createLMResponse, createNTLMHash }
"""

REGEX = r"""
const slug = /^[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$/
const date = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(\.[0-9]{3})?(Z|\+[0-9]{2})?$/
const ipv4 = /^([0-9]{1,3}\.){3}[0-9]{1,3}$/
const host = /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}(?::\d+)?\b/g
const escaped = /([^:\\]*(?:\\.[^:\\]*)*):/g
const thousands = /\B(?=(\d{3})+(?!\d))/g
const words = /(\w+\s?)+/
const nested = /^(a+)+$/ // HIT sf/slow-regex
const domain = /^(([a-z0-9-]+(-[a-z0-9-]+)*\.)+[a-z]{2,63})$/ // HIT sf/slow-regex
const list = /^(\w+\s?)+$/ // HIT sf/slow-regex
const built = new RegExp('^(a|aa)+$') // HIT sf/slow-regex
const unread = /^(a+)+$/v // HIT security/detect-unsafe-regex
module.exports = [slug, date, ipv4, host, escaped, thousands, words, nested, domain, list, built]
module.exports.push(unread)
"""

HTML = """\
function render(el, user) {
  const label = '<b>Saved</b>'
  el.innerHTML = label
  const clean = DOMPurify.sanitize(user.bio)
  el.innerHTML = clean
  el.innerHTML = `<p>${label}</p>`
  const raw = user.bio
  el.innerHTML = raw // HIT sf/html-from-values
  el.innerHTML = `<p>${raw}</p>` // HIT sf/html-from-values
}
"""

VUE = """\
<template>
  <div v-html="incidentHTML(incident.content)"></div>
  <p v-html="descriptionHTML"></p>
  <p v-html="DOMPurify.sanitize(note)"></p>
  <p v-html="toSafeHtml(note)"></p>
  <p v-html="$sanitize(note)"></p>
  <p v-html="sanitize(note) + rendered(other)"></p> <!-- HIT sf/html-from-values -->
  <p v-html="unsafeHtml(note)"></p> <!-- HIT sf/html-from-values -->
  <p v-html="rendered(note)"></p> <!-- HIT sf/html-from-values -->
  <p v-html="note"></p> <!-- HIT sf/html-from-values -->
</template>
<script>
import DOMPurify from "dompurify";
import { marked } from "marked";
export default {
    computed: {
        descriptionHTML() {
            if (this.config.description != null) {
                return DOMPurify.sanitize(marked(this.config.description));
            } else {
                return "";
            }
        },
    },
    methods: {
        incidentHTML(content) {
            if (content != null) {
                return DOMPurify.sanitize(marked(content));
            }
            return "";
        },
        rendered(content) {
            return marked(content);
        },
    },
};
</script>
"""

FILES = {
    "src/sql.ts": SQL,
    "src/shell.js": SHELL,
    "src/tls.js": TLS,
    "src/crypto.js": CRYPTO,
    "src/ntlm/hash.js": NTLM,
    "src/regex.js": REGEX,
    "src/html.js": HTML,
    "src/Page.vue": VUE,
}


@needs_eslint
def test_harmless_shapes_are_left_out_and_their_dangerous_twins_reported(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    want: set[tuple[str, str, int]] = set()
    for rel, text in FILES.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text, encoding="utf-8")
        for n, line in enumerate(text.splitlines(), 1):
            want |= {(rule, rel, n) for rule in HIT.findall(line)}
    res = tools.run_eslint(repo, list(FILES), tmp_path)
    assert res is not None and not res.unread
    got = {(h.rule, h.file, h.line) for h in res.hits}
    assert got - want == set(), "reported, but harmless"
    assert want - got == set(), "dangerous, but not reported"
    assert len(want) == 25


def test_new_rules_file_with_honest_levels_and_wording() -> None:
    hits = [
        Hit("eslint", "sf/slow-regex", "src/a.js", 3),
        Hit("eslint", "security/detect-unsafe-regex", "src/b.js", 4),
        Hit("eslint", "sf/tls-off-option", "src/c.js", 5),
        Hit("eslint", "sf/tls-off", "src/d.js", 6),
        Hit("gosec", "G402-option", "net/client.go", 7, "HIGH", "HIGH"),
        Hit("bandit", "B602-option", "app/run.py", 8, "HIGH", "HIGH"),
    ]
    found = {f.evidence["file"]: f for f in cp.to_findings(hits, "me/shop", "abc123")[0]}
    # A regex with the shape that explodes is a real slowdown; one we couldn't check stays a hint.
    assert found["src/a.js"].severity == "medium" and found["src/b.js"].severity == "info"
    assert found["src/d.js"].severity == "medium"
    for file in ("src/c.js", "net/client.go"):
        assert found[file].severity == "info" and found[file].check_id == "code.pattern.tls"
        assert "only when the app's own setting asks for it" in found[file].summary
    shell = found["app/run.py"]
    assert shell.severity == "info" and "the app's own setting allows it" in shell.summary
    # The "-option" names are never handed to Bandit or gosec as rules to run.
    assert not any("-option" in rule for tool in ("bandit", "gosec") for rule in cp.TOOLS[tool])


def test_a_copied_library_build_is_not_scanned_and_keeps_nothing_open(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root = tmp_path / "repo"
    (root / "static").mkdir(parents=True)
    (root / "static" / "tables.js").write_text(
        "/*! Tables 3.1.4\n * (c) Somebody - example.net/license */\nel.innerHTML = x\n"
    )
    (root / "static" / "widget.js").write_text(
        "(function (factory) {\n  if (typeof define === 'function' && define.amd) {\n"
        "    define(['jquery'], factory)\n  } else factory(jQuery)\n})(function ($) { eval($) })\n"
    )
    # The app's own file, with an ordinary comment that names a version.
    (root / "static" / "app.js").write_text("/* app 1.2.3 */\nel.innerHTML = x\n")
    got = tools.collect(root, [], [])
    assert got.files["js"] == ["static/app.js"]
    assert got.vendored == {"static/tables.js", "static/widget.js"} and not got.skipped
    monkeypatch.setattr(tools.shutil, "which", lambda name: None)
    res = cp.scan(root, "me/shop", "abc123", [], [], tmp_path)
    assert res.scanners["third-party files"] == "2 libraries copied into the repo not checked"
    # Not "unread": an old issue in such a file closes instead of staying open for ever.
    assert res.stats["vendored"] == 2 and not res.unread
