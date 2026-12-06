"""Tests for the AI bill of materials (worker.jobs.code_ai) against the sample shop in
tests/fixtures/ai_app: SDKs and frameworks with their lockfile versions and import counts, models
written in code or set from the environment, agent tools with tags only where the code shows
them, MCP servers from the agent config files, and the one issue kind (a tool that fetches an
address from its own input, SF-SEC-781).
Uses: worker.jobs.code_ai, core.codes. Used by: pytest.
"""

from pathlib import Path
from typing import Any

from core.codes import resolve
from worker.jobs import code_ai
from worker.jobs.code_agents.config import Server
from worker.jobs.code_ai import catalogue, tools

APP = Path(__file__).parent / "fixtures" / "ai_app"


def comp(kind: str, name: str, version: str) -> dict[str, Any]:
    purl = f"pkg:{kind}/{name.replace('@', '%40')}@{version}"
    return {"bom-ref": purl, "type": "library", "name": name, "version": version, "purl": purl}


SBOM: dict[str, Any] = {
    "bomFormat": "CycloneDX",
    "components": [
        comp("npm", "ai", "4.3.16"),
        comp("npm", "@ai-sdk/openai", "1.3.22"),
        comp("npm", "@anthropic-ai/sdk", "0.52.0"),
        comp("npm", "@langchain/langgraph", "0.2.74"),
        comp("pypi", "langchain-core", "0.3.21"),
    ],
}


def scan(sbom: dict[str, Any] | None = SBOM) -> code_ai.AiScan:
    return code_ai.scan(APP, "acme/shop", "abc123def4567890", [], [], [], sbom)


def by(rows: list[dict[str, Any]], key: str = "label") -> dict[str, dict[str, Any]]:
    return {r[key]: r for r in rows}


def test_sdks_and_frameworks_come_with_lockfile_versions() -> None:
    data = scan().data
    assert data is not None
    sdks = by(data["sdks"])
    assert sdks["Vercel AI SDK"]["package"] == "ai"
    assert sdks["Vercel AI SDK"]["version"] == "4.3.16"
    assert sdks["OpenAI provider"]["version"] == "1.3.22"
    assert sdks["Anthropic SDK"]["file"] == "src/lib/summarise.ts"
    # Imported but in no lockfile: named, with no version.
    assert sdks["OpenAI SDK"] == {**sdks["OpenAI SDK"], "package": "openai", "version": ""}
    frameworks = by(data["frameworks"])
    assert frameworks["LangGraph"]["version"] == "0.2.74"
    assert frameworks["LangChain"]["package"] == "langchain-core"
    assert frameworks["LangChain"]["files"] == 2  # the Python agent and @langchain/openai


def test_a_package_in_the_lockfile_that_nothing_imports_is_not_listed() -> None:
    sbom = {**SBOM, "components": [*SBOM["components"], comp("npm", "@mastra/core", "0.1.0")]}
    data = scan(sbom).data
    assert data is not None
    assert "Mastra" not in by(data["frameworks"])


def test_models_with_maker_use_and_place() -> None:
    data = scan().data
    assert data is not None
    models = by(data["models"], "name")
    assert models["gpt-4.1-mini"]["maker"] == "OpenAI"
    assert models["gpt-4.1-mini"]["file"] == "src/app/api/chat/route.ts"
    assert models["gpt-4.1-mini"]["line"] == 14
    assert models["text-embedding-3-small"]["use"] == "embeddings"
    assert models["claude-haiku-4-5"]["maker"] == "Anthropic"
    env = models["process.env.SUPPORT_MODEL"]
    assert env["env"] is True
    assert env["file"] == "src/agents/support/graph.ts"


def test_agent_tools_are_tagged_only_where_the_code_shows_it() -> None:
    data = scan().data
    assert data is not None
    found = by(data["tools"], "name")
    assert found["searchProducts"]["tags"] == []
    assert found["searchProducts"]["what"] == "Reads the product table"
    assert found["lookupOrder"]["tags"] == ["Personal data"]
    assert found["issueRefund"]["tags"] == ["Changes data", "Money"]
    assert found["issueRefund"]["what"] == "Calls Stripe refunds"
    assert found["sendEmail"] == {**found["sendEmail"], "what": "Sends through SendGrid",
                                  "tags": ["Sends out"]}  # fmt: skip
    assert found["fetchUrl"]["what"] == "Fetches any address"
    assert found["lookup_customer"]["tags"] == ["Personal data"]
    assert found["shop_status"]["what"] == "Calls a fixed address"
    assert found["fetchUrl"]["line"] == 38


def test_mcp_servers_from_both_agent_config_files() -> None:
    data = scan().data
    assert data is not None
    servers = by(data["mcp"], "name")
    assert servers["postgres"]["package"] == "@modelcontextprotocol/server-postgres"
    assert servers["postgres"]["version"] == "0.6.2"
    assert servers["stripe"]["version"] == "latest"
    assert servers["github"]["file"] == ".cursor/mcp.json"


def test_a_tool_that_fetches_its_input_is_an_issue_per_tool() -> None:
    result = scan()
    issues = [f for f in result.findings if f.severity != "ok"]
    assert {f.evidence["tool"] for f in issues} == {"fetchUrl", "fetch_page"}
    one = next(f for f in issues if f.evidence["tool"] == "fetchUrl")
    assert one.check_id == "code.agent.tool_fetch"
    assert resolve(one.check_id, "code").code == "SF-SEC-781"
    assert one.location == "acme/shop/src/app/api/chat/route.ts#tool-fetch:fetchUrl"
    assert one.evidence["link"].endswith("route.ts#L38")


def test_development_files_and_scope_are_left_out() -> None:
    data = code_ai.scan(APP, "acme/shop", "abc", [], ["agents/**"], [], SBOM).data
    assert data is not None
    assert "fetch_page" not in by(data["tools"], "name")


def test_no_ai_means_empty_lists_and_no_issue(tmp_path: Path) -> None:
    (tmp_path / "index.js").write_text("console.log('hi')\n", encoding="utf-8")
    result = code_ai.scan(tmp_path, "acme/x", "abc", [], [], [], None)
    assert result.data is not None
    assert all(result.data[k] == [] for k in ("sdks", "models", "frameworks", "tools", "mcp"))
    assert result.findings == []


def test_a_bare_agents_module_is_not_the_openai_agents_sdk(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text("from agents.support import run\n", encoding="utf-8")
    plain = code_ai.scan(tmp_path, "acme/x", "abc", [], [], [], None).data
    assert plain is not None and plain["frameworks"] == []
    listed = {"components": [comp("pypi", "openai-agents", "0.6.1")]}
    with_sdk = code_ai.scan(tmp_path, "acme/x", "abc", [], [], [], listed).data
    assert with_sdk is not None
    assert [r["label"] for r in with_sdk["frameworks"]] == ["OpenAI Agents SDK"]


def test_mcp_package_spellings() -> None:
    assert code_ai.mcp_package(Server("a", ("npx", "-y", "@scope/srv@1.2.3"))) == (
        "@scope/srv",
        "1.2.3",
    )
    assert code_ai.mcp_package(Server("b", ("uvx", "mcp-server-git"))) == (
        "mcp-server-git",
        "latest",
    )
    assert code_ai.mcp_package(Server("c", ("pipx", "run", "tool==0.4"))) == ("tool", "0.4")
    assert code_ai.mcp_package(Server("d", urls=("https://mcp.example.com/sse",))) == (
        "mcp.example.com",
        "",
    )
    assert code_ai.mcp_package(Server("e", ("./bin/local-server",))) == ("", "")


def test_python_tool_with_a_fixed_address_is_no_issue() -> None:
    text = (
        "from langchain_core.tools import tool\nimport httpx\n\n@tool\n"
        "def weather(city: str) -> str:\n"
        "    return httpx.get('https://api.weather.example/v1', params={'q': city}).text\n"
    )
    [found] = tools.find(text, python=True)
    assert found.fetches_input is False
    assert found.tags == ["Reaches the internet"]


def test_catalogue_lookups() -> None:
    assert catalogue.npm_root("@ai-sdk/openai/internal") == "@ai-sdk/openai"
    assert catalogue.npm_root("ai/rsc") == "ai"
    found = catalogue.by_module("google.genai.types")
    assert found is not None and found.label == "Google Gen AI SDK"
    assert catalogue.by_package("PyPI", "Pydantic_AI") is not None
    assert catalogue.model_use("whisper-1") == "speech to text"


def test_provider_prefixed_model_ids() -> None:
    text = (
        'const a = "openai:gpt-4.1-mini"; const b = "xai/grok-4.1-fast-non-reasoning";\n'
        'const c = "anthropic:claude-sonnet-4-20250514"; const d = "openai/gpt-oss-120b";\n'
        'const e = "moonshotai/kimi-k2.5"; const f = "deepseek/deepseek-v3.2";\n'
        'const g = "openai/text-embedding-3-small"; const h = "not-a-model/x";\n'
    )
    got = {m.group(1): catalogue.model_maker(m) for m in catalogue.MODEL_RE.finditer(text)}
    assert got == {
        "openai:gpt-4.1-mini": "OpenAI",
        "xai/grok-4.1-fast-non-reasoning": "xAI",
        "anthropic:claude-sonnet-4-20250514": "Anthropic",
        "openai/gpt-oss-120b": "OpenAI",
        "moonshotai/kimi-k2.5": "Moonshot AI",
        "deepseek/deepseek-v3.2": "DeepSeek",
        "openai/text-embedding-3-small": "OpenAI",
    }
    assert catalogue.model_use("openai/text-embedding-3-small") == "embeddings"


def test_a_tool_made_by_a_factory_function() -> None:
    text = (
        'import { tool } from "ai";\n'
        "export const createDocument = ({ session, dataStream }: CreateDocumentProps) =>\n"
        "  tool({\n"
        '    description: "Create a document",\n'
        "    execute: async ({ title }) => { await saveDocument({ title }); },\n"
        "  });\n"
        "export const getWeather = tool({ execute: async () => fetch('https://api.example') });\n"
    )
    found = {t.name: t.line for t in tools.find(text, python=False)}
    assert found == {"createDocument": 2, "getWeather": 7}


def test_a_table_of_model_sizes_is_not_a_model_in_use(tmp_path: Path) -> None:
    (tmp_path / "limits.py").write_text(
        "from langchain.chat_models import init_chat_model\n"
        'LIMITS = {\n    "openai:gpt-4.1-mini": 1047576,\n    "o3": 200000,\n}\n'
        'model = init_chat_model("anthropic:claude-sonnet-4-20250514")\n',
        encoding="utf-8",
    )
    sbom = {"bomFormat": "CycloneDX", "components": [comp("pypi", "langchain", "0.3.0")]}
    data = code_ai.scan(tmp_path, "acme/x", "abc123def4567890", [], [], [], sbom).data
    assert data is not None
    assert [m["name"] for m in data["models"]] == ["anthropic:claude-sonnet-4-20250514"]
