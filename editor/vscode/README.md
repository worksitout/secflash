<!-- The store page and setup guide for the SecFlash add-on for VS Code.
     Uses: nothing. Used by: vsce (shown on the extension's page) and people installing it. -->

# SecFlash for VS Code

Each time you save a source file, this add-on sends it to your own SecFlash server, which checks it
with the same rules as SecFlash's code scan. What it finds is underlined in the file and listed in
the Problems panel.

You need a SecFlash server you run yourself. You sign in to it from VS Code with your browser.

## What it does

- **Checks on save.** A saved source file is sent to your SecFlash server's `check_file` tool. A
  burst of saves sends one check, and a file whose text hasn't changed since its last check isn't
  sent again.
- **Underlines problems.** Each problem shows on its line, with SecFlash's code (such as
  `SF-SEC-704`). Critical problems show as errors, medium ones as warnings, the rest as information.
  Hover a line to see what is wrong, how to fix it and how sure SecFlash is.
- **Masks keys.** A key found in the file comes back masked from SecFlash, and is shown that way.
- **Fix with my agent.** A quick fix on each problem, and the command **SecFlash: Fix all in this
  file**, write a request for your coding agent: the file, each problem's line, code, what is wrong
  and how to fix it. It is copied, put into VS Code's chat box, or passed to your agent's command,
  as you choose (see Settings).
- **Status bar.** `SecFlash 2` is the number of problems in open files. `SecFlash: waiting` means
  files are waiting their turn (at most 28 files a minute are sent). `SecFlash: not reachable`
  means the server didn't answer; you keep working and the files are sent again when it answers.
  `SecFlash: set up` means you aren't signed in, or the token was refused; click it to sign in.

Which files are checked: files inside an open workspace folder that end in `.py`, `.js`, `.jsx`,
`.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts`, `.vue`, `.svelte`, `.rb`, `.rake`, `.php`, `.java`,
`.kt`, `.cs`, `.rs`, `.swift`, `.m`, `.mm`, `.sql`, `.erb`, `.haml`, `.slim`, `.twig`, `.cshtml`,
`.razor`, `.yaml` or `.yml`, and `.env` files. Files over 512,000 bytes and files matching
**SecFlash: Exclude** are not sent.

The file's text goes only to the SecFlash address you set. SecFlash checks it and doesn't keep it.

## Set it up

1. In VS Code, run **SecFlash: Sign in** from the Command Palette (Ctrl+Shift+P, or Cmd+Shift+P
   on a Mac). It asks for your SecFlash address first if it isn't set.
2. Your browser opens SecFlash and shows a code. Check it matches the code in VS Code, log in if
   asked, and click **Allow**. VS Code gets a token that may only check files and packages.
3. Save a source file. The status bar shows `SecFlash` and the number of problems.

The token is kept in VS Code's secret storage, never in settings. **SecFlash: Remove token**
deletes it.

**Set token instead.** Where the browser can't reach SecFlash, make a token of the Editor and
installs type in SecFlash under **MCP**, then **Tokens**, and run **SecFlash: Set token**.

## Settings

| Setting | What it does |
|---|---|
| `secflash.serverUrl` | Your SecFlash address. It must start with `https://`, or `http://` for `localhost`. User settings only, so a project's own settings can't send your token elsewhere. |
| `secflash.enabled` | Check on save. Set it to `false` in a project's workspace settings to leave that project out. |
| `secflash.exclude` | Patterns for files never sent. Default: `node_modules`, `dist`, `build`, `.git`, `vendor` and minified `.js` files. |
| `secflash.appId` | Optional: the SecFlash app this project belongs to. Files outside that app's code scope then come back unchecked. |
| `secflash.agent` | Where Fix with my agent sends its request: `copy` (default), `vscode-chat` or `terminal`. |
| `secflash.agentCommand` | For `terminal`: the command to run, with `{prompt}` where the request goes. Default `claude {prompt}`; `codex {prompt}` works the same way. |

`vscode-chat` puts the request into VS Code's chat box, ready for you to send. Where the chat can't
be opened, the request is copied instead.

`terminal` runs the command as a VS Code task in its own terminal. The request is passed as one
argument and no shell is used, so pipes and `&&` don't work in the command. On Windows the command
must be a program (`.exe`), not a `.cmd` or `.bat` file: those would read the request through
cmd.exe. In a workspace you haven't trusted, no command is run and the request is copied.

## Commands

- **SecFlash: Set token**
- **SecFlash: Remove token**
- **SecFlash: Check this file**: checks the open file now, even if it was checked before.
- **SecFlash: Fix all in this file**

## Install from a .vsix file

Until the add-on is in the store, install it from its `.vsix` file:

- From a terminal: `code --install-extension secflash-0.1.0.vsix`
- Or in VS Code: open **Extensions**, click the **...** menu at the top of the list, choose
  **Install from VSIX...** and pick the file.

To build the file yourself: in `editor/vscode`, run `npm install`, then `npm run package`.

## Licence

MIT. See `LICENSE`.
