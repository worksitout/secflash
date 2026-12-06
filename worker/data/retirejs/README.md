# retire.js signatures

`jsrepository.json` is `repository/jsrepository-v4.json` from
[retire.js](https://github.com/RetireJS/retire.js) (Apache-2.0, see `LICENSE.md` and `NOTICE.md`),
byte for byte, at one commit:

- Commit: `0a997046b9a38c073dea8c864b015e515fc677ec` (2026-11-11)
- SHA-256: `3602c6e405f1a32b62b92fee54b53d741e8eae0831fdcb3e8febb2155dcd3bfe`

Only the signature data is used; the retire.js program isn't bundled. The file carries no licence
of its own (its `licenses` fields are the licences of the libraries it describes).
`worker/jobs/security/retire.py` reads it, for the live site's library check
(`worker/jobs/js_checks.py`) and for libraries copied into a repo (`worker/jobs/code_libs/`).
A scan never downloads it.

## Refreshing it

1. Pick a commit of `repository/jsrepository-v4.json` on the retire.js `master` branch and check
   that `LICENSE.md` there is still Apache-2.0.
2. Download the file at that commit and replace `jsrepository.json` with it, unchanged
   (`.gitattributes` keeps git from touching its line endings).
3. Put the commit and the file's SHA-256 (`sha256sum jsrepository.json`) here and in
   `DATA_COMMIT` and `DATA_SHA256` in `worker/jobs/security/retire.py`.
4. Run `tests/test_code_libs.py` and `tests/test_js_checks.py`. The first fails while the file,
   this page and `retire.py` disagree.

Before 2026-11-19 the copy was the one at commit `4385cfb8e5e9be66a84e00321a8c9954f1a16e7b`
(2026-10-06).
