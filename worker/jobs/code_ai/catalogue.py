"""What counts as AI in a repo, for the AI tab of Inventory: the AI SDKs and agent frameworks by
package name (npm and PyPI, with the module names Python code imports them by), and the model ids
written in code, by maker. Names and patterns are ours, read from each project's own docs and
registry page (2026-11-27). Pure data and small lookups, nothing is read here.
Uses: re. Used by: worker.jobs.code_ai, tests.
"""

import re
from dataclasses import dataclass

SDK, FRAMEWORK = "sdk", "framework"


@dataclass(frozen=True)
class Package:
    label: str  # "Vercel AI SDK"
    kind: str  # SDK or FRAMEWORK
    maker: str  # who makes it: picks the logo
    npm: tuple[str, ...] = ()
    pypi: tuple[str, ...] = ()
    modules: tuple[str, ...] = ()  # what Python code imports: "langchain_core", "google.genai"


PACKAGES: tuple[Package, ...] = (
    Package("Vercel AI SDK", SDK, "Vercel", npm=("ai",)),
    Package("OpenAI provider", SDK, "OpenAI", npm=("@ai-sdk/openai",)),
    Package("Anthropic provider", SDK, "Anthropic", npm=("@ai-sdk/anthropic",)),
    Package("Google provider", SDK, "Google", npm=("@ai-sdk/google", "@ai-sdk/google-vertex")),
    Package("Mistral provider", SDK, "Mistral AI", npm=("@ai-sdk/mistral",)),
    Package("Amazon Bedrock provider", SDK, "Amazon", npm=("@ai-sdk/amazon-bedrock",)),
    Package("OpenAI SDK", SDK, "OpenAI", npm=("openai",), pypi=("openai",), modules=("openai",)),
    Package(
        "Anthropic SDK",
        SDK,
        "Anthropic",
        npm=("@anthropic-ai/sdk",),
        pypi=("anthropic",),
        modules=("anthropic",),
    ),
    Package(
        "Google Gen AI SDK",
        SDK,
        "Google",
        npm=("@google/genai", "@google/generative-ai"),
        pypi=("google-genai", "google-generativeai"),
        modules=("google.genai", "google.generativeai"),
    ),
    Package(
        "Mistral SDK",
        SDK,
        "Mistral AI",
        npm=("@mistralai/mistralai",),
        pypi=("mistralai",),
        modules=("mistralai",),
    ),
    Package("Cohere SDK", SDK, "Cohere", npm=("cohere-ai",), pypi=("cohere",), modules=("cohere",)),
    Package("Groq SDK", SDK, "Groq", npm=("groq-sdk",), pypi=("groq",), modules=("groq",)),
    Package("Ollama", SDK, "Ollama", npm=("ollama",), pypi=("ollama",), modules=("ollama",)),
    Package(
        "Replicate",
        SDK,
        "Replicate",
        npm=("replicate",),
        pypi=("replicate",),
        modules=("replicate",),
    ),
    Package(
        "Hugging Face",
        SDK,
        "Hugging Face",
        npm=("@huggingface/inference",),
        pypi=("huggingface-hub", "transformers"),
        modules=("huggingface_hub", "transformers"),
    ),
    Package("Amazon Bedrock SDK", SDK, "Amazon", npm=("@aws-sdk/client-bedrock-runtime",)),
    Package("Azure OpenAI", SDK, "Microsoft Azure", npm=("@azure/openai",)),
    Package("LiteLLM", SDK, "LiteLLM", pypi=("litellm",), modules=("litellm",)),
    Package(
        "MCP SDK",
        SDK,
        "Model Context Protocol",
        npm=("@modelcontextprotocol/sdk",),
        pypi=("mcp", "fastmcp"),
        modules=("mcp", "fastmcp"),
    ),
    Package(
        "LangChain",
        FRAMEWORK,
        "LangChain",
        npm=("langchain", "@langchain/core", "@langchain/openai", "@langchain/anthropic"),
        pypi=("langchain", "langchain-core", "langchain-openai", "langchain-anthropic"),
        modules=("langchain", "langchain_core", "langchain_openai", "langchain_anthropic"),
    ),
    Package(
        "LangGraph",
        FRAMEWORK,
        "LangChain",
        npm=("@langchain/langgraph",),
        pypi=("langgraph",),
        modules=("langgraph",),
    ),
    Package(
        "LlamaIndex",
        FRAMEWORK,
        "LlamaIndex",
        npm=("llamaindex",),
        pypi=("llama-index", "llama-index-core"),
        modules=("llama_index",),
    ),
    Package("CrewAI", FRAMEWORK, "CrewAI", pypi=("crewai",), modules=("crewai",)),
    Package(
        "OpenAI Agents SDK",
        FRAMEWORK,
        "OpenAI",
        npm=("@openai/agents",),
        pypi=("openai-agents",),
        modules=("agents",),
    ),
    Package(
        "AutoGen",
        FRAMEWORK,
        "Microsoft",
        pypi=("autogen-agentchat", "pyautogen", "ag2"),
        modules=("autogen_agentchat", "autogen"),
    ),
    Package("Mastra", FRAMEWORK, "Mastra", npm=("@mastra/core",)),
    Package("Pydantic AI", FRAMEWORK, "Pydantic", pypi=("pydantic-ai",), modules=("pydantic_ai",)),
    Package(
        "Semantic Kernel",
        FRAMEWORK,
        "Microsoft",
        npm=(),
        pypi=("semantic-kernel",),
        modules=("semantic_kernel",),
    ),
    Package("Haystack", FRAMEWORK, "deepset", pypi=("haystack-ai",), modules=("haystack",)),
    Package("smolagents", FRAMEWORK, "Hugging Face", pypi=("smolagents",), modules=("smolagents",)),
    Package(
        "Claude Agent SDK",
        FRAMEWORK,
        "Anthropic",
        npm=("@anthropic-ai/claude-agent-sdk",),
        pypi=("claude-agent-sdk",),
        modules=("claude_agent_sdk",),
    ),
    Package("Google ADK", FRAMEWORK, "Google", pypi=("google-adk",), modules=("google.adk",)),
    Package("DSPy", FRAMEWORK, "DSPy", pypi=("dspy", "dspy-ai"), modules=("dspy",)),
)

NPM = {name: p for p in PACKAGES for name in p.npm}
PYPI = {name: p for p in PACKAGES for name in p.pypi}
MODULES = {name: p for p in PACKAGES for name in p.modules}


def norm_pypi(name: str) -> str:
    """PyPI treats -, _ and . alike and ignores case."""
    return re.sub(r"[-_.]+", "-", name).lower()


def by_package(ecosystem: str, name: str) -> Package | None:
    if ecosystem == "npm":
        return NPM.get(name)
    if ecosystem == "PyPI":
        return PYPI.get(norm_pypi(name))
    return None


def npm_root(spec: str) -> str:
    """The package an import names: "ai/rsc" is "ai", "@ai-sdk/openai/x" is "@ai-sdk/openai"."""
    parts = spec.split("/")
    return "/".join(parts[:2]) if spec.startswith("@") else parts[0]


def by_module(module: str) -> Package | None:
    """The package a Python import comes from: the longest listed module it starts with."""
    parts = module.split(".")
    for n in range(len(parts), 0, -1):
        found = MODULES.get(".".join(parts[:n]))
        if found:
            return found
    return None


# --- models ---------------------------------------------------------------------------------

# (maker, pattern) for model ids written as a string. Distinctive names are found in any source
# file; the short OpenAI o-series names ("o3") only in a file that imports an AI package. A
# provider prefix as gateways and frameworks write it ("openai:gpt-4.1-mini", "xai/grok-4") is
# part of the name.
MODELS: tuple[tuple[str, str], ...] = (
    ("OpenAI", r"(?:gpt|chatgpt)-[0-9][\w.:-]*|gpt-image-[\w.-]+|chatgpt-4o-latest"),
    ("OpenAI", r"gpt-oss-[\w.-]+"),
    ("OpenAI", r"text-embedding-(?:3-small|3-large|ada-002)|dall-e-[23]|whisper-1|tts-1(?:-hd)?"),
    ("OpenAI", r"omni-moderation-[\w-]+|text-moderation-[\w-]+"),
    ("Anthropic", r"claude-(?:[0-9]|instant|opus|sonnet|haiku)[\w.@:-]*"),
    ("Google", r"gemini-[0-9][\w.-]*|gemma-?[0-9][\w.-]*|text-embedding-00[4-9]|imagen-[\w.-]+"),
    ("Mistral AI", r"(?:mistral|codestral|pixtral|ministral|magistral|devstral)-[\w.-]+"),
    ("Meta", r"(?:meta-llama/)?[Ll]lama-?[2-9][\w.-]*"),
    ("Cohere", r"command-(?:r|a|light)[\w.-]*|embed-(?:english|multilingual)-[\w.-]+"),
    ("DeepSeek", r"deepseek-[\w.-]+"),
    ("xAI", r"grok-[0-9][\w.-]*"),
    ("Moonshot AI", r"kimi-[\w.-]+"),
)
SHORT_OPENAI = r"o[1-9](?:-mini|-pro|-preview)?(?:-\d{4}-\d{2}-\d{2})?"
_QUOTE = r"""['"`]"""
_PROVIDER = r"(?:[A-Za-z][\w.-]{0,30}[:/])?"  # "openai:", "xai/", "moonshotai/"
MODEL_RE = re.compile(
    rf"{_QUOTE}({_PROVIDER}(?:"
    + "|".join(f"(?P<m{i}>{p})" for i, (_, p) in enumerate(MODELS))
    + rf")){_QUOTE}"
)
SHORT_RE = re.compile(rf"{_QUOTE}({SHORT_OPENAI}){_QUOTE}")
# A model set from the environment: process.env.SUPPORT_MODEL, os.getenv("CHAT_MODEL").
ENV_MODEL_RE = re.compile(
    r"process\.env\.([A-Z][A-Z0-9_]*MODEL[A-Z0-9_]*)"
    r"""|os\.(?:getenv|environ\.get)\(\s*['"]([A-Z][A-Z0-9_]*MODEL[A-Z0-9_]*)['"]"""
    r"""|os\.environ\[\s*['"]([A-Z][A-Z0-9_]*MODEL[A-Z0-9_]*)['"]\s*\]"""
)


def model_maker(match: re.Match[str]) -> str:
    for i, (maker, _) in enumerate(MODELS):
        if match.group(f"m{i}"):
            return maker
    return ""


def model_use(model: str) -> str:
    """What a model is for, read from its name (a provider prefix left out)."""
    name = re.split(r"[:/]", model.lower())[-1]
    if "embed" in name:
        return "embeddings"
    if name.startswith(("dall-e", "gpt-image", "imagen")):
        return "images"
    if name.startswith("whisper"):
        return "speech to text"
    if name.startswith("tts"):
        return "text to speech"
    if "moderation" in name:
        return "moderation"
    return "chat"
