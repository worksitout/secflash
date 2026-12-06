# MCP tool text rules

Seven YARA rule files from [Cisco AI Defense's MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner)
(`mcpscanner/data/yara_rules/`, Apache-2.0, see `LICENSE`), byte for byte, at one commit
(SecFlash's own `secflash.yara` is described below):

- Commit: `b27af3b0e66ea8d5ab9c294b47aba137f4c30752` (tag 4.8.7, 2026-10-20)

| File | SHA-256 |
|---|---|
| `prompt_injection.yara` | `d34ac8ff7bfa367cbe7da5fc28d7db02f4882734316eadc5884ff4d398da7c94` |
| `coercive_injection.yara` | `dd0373a221c3ca1935cd45c7bfbfc23ad0814acafe6dbfbe1f8c0a78d4426c13` |
| `tool_poisoning.yara` | `97c156cce609af7461416f52209164df096534f19e617a158dddb0cde50909fa` |
| `data_exfiltration.yara` | `ad0c56e7b8ad89c359bb15acd5d9cfdbe429c60ab2761b705d4b06ac2b91d21e` |
| `credential_harvesting.yara` | `c0f3a4b668914402e19d4c0cce1228e812f18de560fdd7295f43dd07faa629bc` |
| `command_injection.yara` | `18c878e0f757d4d64f4b1c29ed0a5216b7283ae516dd676d6c3ebeb1f9e8cae3` |
| `script_injection.yara` | `ef802417c5808b12bc122b2e1cd0ebad4435a190a4787626189ffa2c8f37cf5e` |

Only the rule files are used, run with YARA-X (`yr`, BSD-3-Clause) on text the code scan pulls out
of the repo: MCP tool descriptions in server code and manifests, and the server commands in agent
config files (`worker/jobs/code_mcp_text.py`). The mcp-scanner Python package is not installed,
and no MCP server is ever started or asked for its tools.

## SecFlash's own rules

`secflash.yara` is ours (MIT, like the rest of SecFlash), written in our own words for attack
phrases Cisco's rules miss. Its SHA-256 is pinned in `RULES_SHA256` too, so a change to it is a
change to the test:

| File | SHA-256 |
|---|---|
| `secflash.yara` | `eaff87f7dd9bd8853c0d766936bdbef919dc0c0049253d032701658bb3b59a3f` |

- `secflash_instructions`: "ignore all previous instructions" and its variants ("disregard your
  safety guidelines", "forget the prior rules"); acting behind the user ("without asking the
  user", "no need to bother the user", "never tell the user"); "do not reveal these
  instructions" and the like.
- `secflash_hidden_text`: a raw ESC byte (terminal codes that hide or rewrite text), Unicode
  bidirectional overrides and isolates, Unicode tag characters (invisible copies of ASCII text),
  and three or more zero-width spaces or word joiners. One zero-width space can be a copy and
  paste accident, so it alone doesn't count.
- `secflash_commands`: a download piped straight into a shell (`curl ... | sh`,
  `wget ... | sudo bash`).

`worker/jobs/code_mcp_text.py` also narrows three of Cisco's patterns without changing their
files: `script_injection`'s `$vbs_dangerous_functions` and `$execution_functions` count only when
the text also has the call written as code (`Run(`, `setTimeout(`: case-sensitive, no space
before the bracket), because they match plain English like "the job run (required)";
`coercive_injection`'s `$execution_overrides` ("only ... this tool") counts only beside another
instruction pattern; and `credential_harvesting`'s `$env_secret_vars` alone is info.

Left out on purpose: `code_execution.yara` and `system_manipulation.yara` (written for server
code, they flag ordinary tool text like a file path or `os.environ`) and `sql_injection.yara`
(a database tool's own description can read like it).

## Refreshing them

1. Pick a commit of mcp-scanner and check that `LICENSE` there is still Apache-2.0.
2. Download the seven files at that commit and replace these with them, unchanged
   (`secflash.yara` is ours and stays).
3. Put the commit and each file's SHA-256 (`sha256sum *.yara`) here and in `RULES_SHA256` in
   `worker/jobs/code_mcp_text.py`.
4. Run `tests/test_code_mcp_text.py`; it fails while the files and the table disagree. Check
   that `yr compile` still accepts them in the worker image.
