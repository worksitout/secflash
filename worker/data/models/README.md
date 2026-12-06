# Library call lists (model data)

One file per language: which library calls hand the app **request input** (`source`) and which
are **dangerous to pass it to** (`sink`: SQL, a shell command, a file path, an outgoing address,
HTML, a redirect, a loader that builds objects, code, a template, a MongoDB query, an LDAP or
XPath query, an XML parser). Read by `worker/model_data.py`. A scan never downloads any of it.

Built by `scripts/build_model_data.py` from two upstream projects, **data files only**:

| From | What is read | Commit | Licence |
|---|---|---|---|
| [CodeQL](https://github.com/github/codeql) | the model data files (`*.model.json`, `*.model.yml`) under `<language>/ql/lib/`, most of them in `ext/`: their `sourceModel`, `sinkModel` and `packageGrouping` rows | `fe4820ab48ecd83a2ff590977f58beb27bc8ee10` (2026-11-18) | MIT, `LICENSE-codeql.txt` |
| [Pysa](https://github.com/meta/pyre-check) (in pyre-check) | the taint stubs (`*.pysa`) under `stubs/taint/` and `stubs/third_party_taint/`; `taint.config` is hashed and read for its kind names only | `d5614e0a75f539443225fce3c3c55a77cfbfb72c` (2026-06-26) | MIT, `LICENSE-pysa.txt` |

Neither program is installed, run or shipped. No CodeQL query (`.ql`), library (`.qll`) or query
help (`.qhelp`) is fetched: the script refuses any path that is not a model data file, and
`tests/test_model_data.py` checks that it does. Pysa's rule texts are not copied.

- Upstream files read: 1296 (1246 CodeQL, 48 Pysa, and the two
  licences), each with its SHA-256 in `SOURCES.sha256`.
- SHA-256 of `SOURCES.sha256`: `6a8e4981178e00a685e95166f91c286962564bef137dffee21d7adc04ae28d6f`

| File | Sources | Sinks | SHA-256 |
|---|---|---|---|
| `python.json` | 323 | 531 | `0d49b1d1dc5cc354018b8b24aa8314df720fc43fd82d973b55b1527b3d33507d` |
| `javascript.json` | 6 | 54 | `edef87f9da61580b0fb4ce10ab8e4dbf54f916d117870732edb40b58c32dd1de` |
| `go.json` | 202 | 493 | `ecdda62b660efadeb8cf3b88ab9a2ac0895336a9f6e4f83bd1c654cf026f1c75` |
| `java.json` | 328 | 1418 | `2a44114139f16859f1d14bab780f6dc8ebeb0df955a91c735d1c94380f08221f` |
| `ruby.json` | 0 | 0 | `d20dc6b6a92092eafe2c1a5632ad2d0714128a4c3d816c3507664045078ad029` |
| `csharp.json` | 15 | 306 | `0e880f1da09536d5914c9507c45ecd641f8743b63016e8b579c98c013b1d0a82` |
| `rust.json` | 33 | 201 | `757157c8192f3606929ea7d905324176548ec4cc440c9e08be360f74f3f01730` |

Rows that are neither a request source nor one of the weaknesses above are left out (logging,
weak crypto, summaries of how data moves through a call, and the like). Ruby's model files hold
no source or sink rows at this commit, and Swift has no model files, so `ruby.json` is empty and
there is no `swift.json`. A source is kept when upstream calls it remote: mostly what a visitor
sends, but in Java and Rust also what another server answers.

## Columns

`role`, `kind` (ours), `upstream` (the kind as the upstream file names it), `package`, `type`,
`member`, `signature` (Java and C#), `at` (which argument, or the return value), `path` (the
upstream access path, JavaScript, Python, Ruby and Rust), `subtypes`, `provenance` (`manual`, or
how upstream generated the row), `origin` (`codeql` or `pysa`), `file` (index into `files`).
A package written `group:<name>` (Go) stands for the packages under `groups`.

## Refreshing it

1. Pick a commit of each project. Check that `LICENSE` at the root of both is still MIT and that
   no folder on the way to the model files has a licence file of its own.
2. Put the two commits and their dates in `scripts/build_model_data.py`.
3. Run `python -I scripts/build_model_data.py --update`. It lists the files (GitHub allows 60
   listing calls an hour without a token; set `GITHUB_TOKEN` for more), downloads them, checks
   each against the commit's own file id, and prints the new `MANIFEST_SHA256`.
4. Put that value in the script and run it again without `--update`: it writes the data files,
   `SOURCES.sha256`, the two licences and this page.
5. Run `tests/test_model_data.py`. It fails while the script, this page and the data disagree.
6. Read the kinds the script says it left out: a new upstream kind is not kept until it is added
   to the tables at the top of the script.
