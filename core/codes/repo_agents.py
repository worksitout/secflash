"""SF-SEC codes for AI agent config files in the repo (718 to 720, in the 700 "Code" subgroup: like
703 they are about config files the code scan reads in the repo, not about GitHub workflows), and
for agent tools in the code (781, from the AI bill of materials), with our preset text. The words
are ours; nothing is taken from the OWASP MCP Top 10 text (CC BY-SA).
Uses: core.codes.model. Used by: core.codes, worker.jobs.code_agents.
"""

from core.codes.model import Code, Preset, Snippet
from core.codes.stack_examples import owasp_cs

PREFIX = "code.agent."
S = ("code_scan",)
MCP_SECURITY = (
    "Model Context Protocol: Security best practices",
    "https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices",
)
CLAUDE_CODE_MCP = ("Claude Code: MCP servers", "https://code.claude.com/docs/en/mcp")
VSCODE_MCP = (
    "VS Code: MCP configuration reference",
    "https://code.visualstudio.com/docs/agents/reference/mcp-configuration",
)

# Their passes come from a scan that really read an agent config file (worker.jobs.code_agents),
# not from `passed` here: a repo without such files passed nothing.
REPO_AGENTS: list[Code] = [
    Code(
        "SF-SEC-718",
        "Key written in an agent config file",
        (PREFIX + "secret",),
        attack=("T1552.001",),
        sources=S,
        preset=Preset(
            why="An AI agent's config file in the repo (like .mcp.json) holds a key or token as "
            "plain text. Anyone who can read the repo can use it, and it stays in the git "
            "history after you delete it.",
            steps=(
                "Revoke the key at the service that issued it and create a new one.",
                "Put a reference in the file instead of the value: ${NAME} in .mcp.json, "
                "${env:NAME} in Cursor and Roo Code, ${input:name} in .vscode/mcp.json.",
                "Keep the real value in your shell environment or a secret manager.",
            ),
            snippet=Snippet(
                ".mcp.json",
                '"headers": { "Authorization": "Bearer ${API_TOKEN}" }',
            ),
            false_alarm="A long value under a name like TOKEN that isn't a secret, such as a "
            "public project id.",
            refs=(CLAUDE_CODE_MCP, VSCODE_MCP, owasp_cs("Secrets_Management")),
        ),
        owasp=("A07",),
        cwe=(798,),
    ),
    Code(
        "SF-SEC-719",
        "MCP server started without a fixed version",
        (PREFIX + "unpinned",),
        attack=("T1195.001",),
        sources=S,
        preset=Preset(
            why="The agent starts this server with npx, uvx or a similar runner and no exact "
            "version, so every start downloads and runs whatever the registry serves that day. "
            "If the package or its publisher's account is taken over, that code runs on each "
            "developer's machine with their files and keys.",
            steps=(
                "Add the exact version you checked to the package name.",
                "Update it on purpose, after reading what changed.",
            ),
            snippet=Snippet(
                ".mcp.json",
                '"command": "npx",\n"args": ["-y", "@scope/server-name@1.4.2"]',
            ),
            false_alarm="A package you publish yourself from this repo's own pipeline.",
            refs=(MCP_SECURITY,),
        ),
        owasp=("A03",),
        cwe=(829,),
    ),
    Code(
        "SF-SEC-720",
        "MCP server reached over plain http",
        (PREFIX + "http",),
        attack=("T1557",),
        sources=S,
        preset=Preset(
            why="The agent talks to this server without encryption. Anyone on the way can read "
            "what it sends and gets back, tokens included, and can change the answers the agent "
            "then acts on.",
            steps=(
                "Use the server's https address.",
                "If it has none, reach it through a tunnel or VPN, or run it locally.",
            ),
            false_alarm="A host that only resolves inside a private network under a public-looking "
            "name.",
            refs=(MCP_SECURITY,),
        ),
        owasp=("A04",),
        cwe=(319,),
    ),
    # From the AI bill of materials (worker.jobs.code_ai): a tool the model calls with an address.
    Code(
        "SF-SEC-781",
        "Agent tool fetches any address the model gives it",
        (PREFIX + "tool_fetch",),
        attack=("T1190",),
        sources=S,
        preset=Preset(
            why="An AI agent's tool takes an address as input and fetches it. The model fills in "
            "that input, and the model follows text it reads: a prompt, an email or a web page "
            "can tell it to fetch your cloud's metadata address, an admin page on your own "
            "network, or a site that collects what the tool sends with the request.",
            steps=(
                "Let the tool take a name or an id, and build the address from a fixed list of "
                "sites in your code.",
                "If it must fetch any site, check each address first: allow only http and "
                "https, look up the host and refuse private, loopback and "
                "link-local addresses, and follow no redirects you didn't check the same way.",
                "Send no keys or cookies with these requests.",
            ),
            snippet=Snippet(
                "TypeScript",
                "const ALLOWED = new Set(['docs.example.com'])\n"
                "const host = new URL(url).hostname\n"
                "if (!ALLOWED.has(host)) throw new Error('Not an allowed site')",
            ),
            false_alarm="A tool that only ever runs on your own machine for you, with no "
            "outside text reaching the model.",
            refs=(owasp_cs("Server_Side_Request_Forgery_Prevention"),),
        ),
        owasp=("A01",),
        cwe=(918,),
    ),
]
