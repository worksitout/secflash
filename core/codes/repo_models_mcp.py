"""SF-SEC codes for two file readers of the code scan (775 to 779, in the 700 "Code" subgroup):
AI model files that run code when loaded (picklescan) and MCP tool text with hidden instructions,
data theft or command tricks (Cisco's MCP Scanner rules and a few of our own, run with YARA-X),
with our preset text.
The words are ours; nothing is copied from either tool's text.
Uses: core.codes.model. Used by: core.codes, worker.jobs.code_models, worker.jobs.code_mcp_text.
"""

from core.codes.model import Code, Preset, Snippet

S = ("code_scan",)
MODEL_PREFIX = "code.model."
MCP_PREFIX = "code.mcp_text."
PICKLE_DOCS = (
    "Python docs: pickle security warning",
    "https://docs.python.org/3/library/pickle.html",
)
SAFETENSORS = ("Hugging Face: safetensors", "https://huggingface.co/docs/safetensors/index")
MCP_SECURITY = (
    "Model Context Protocol: Security best practices",
    "https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices",
)

# Their passes come from a scan that really read such files (worker.jobs.code_models and
# code_mcp_text), not from `passed` here: a repo without them passed nothing.
REPO_MODELS_MCP: list[Code] = [
    Code(
        "SF-SEC-775",
        "Model file runs code when loaded",
        (MODEL_PREFIX + "dangerous",),
        attack=("T1195.001",),
        sources=S,
        preset=Preset(
            why="A pickle-based model file (.pkl, .pt, .bin and the like) can carry instructions "
            "that run the moment someone loads it. This one calls functions that run commands "
            "or code, so loading it hands that machine to whoever made the file.",
            steps=(
                "Don't load the file. Find out where it came from and who added it.",
                "If you need the model, get it again from its publisher and check it.",
                "Save models as safetensors, which hold only numbers and run nothing.",
            ),
            snippet=Snippet("Python", "from safetensors.torch import save_file, load_file"),
            refs=(PICKLE_DOCS, SAFETENSORS),
        ),
        owasp=("A08",),
        cwe=(502,),
    ),
    Code(
        "SF-SEC-776",
        "Model file loads code from outside the known-safe list",
        (MODEL_PREFIX + "unknown",),
        sources=S,
        preset=Preset(
            why="Loading this pickle-based model file imports functions that picklescan does not "
            "know to be safe. Often that is just the library that trained it, but any pickle "
            "can run code when loaded, so the file deserves a look.",
            steps=(
                "Check the listed imports belong to the library you trained the model with.",
                "Load it only with torch.load(weights_only=True), or save it as safetensors.",
            ),
            snippet=Snippet("Python", 'torch.load("model.pt", weights_only=True)'),
            false_alarm="A scikit-learn or other library model you made yourself lists that "
            "library's own classes here.",
            refs=(PICKLE_DOCS, SAFETENSORS),
        ),
        owasp=("A08",),
        cwe=(502,),
    ),
    Code(
        "SF-SEC-777",
        "MCP tool text hides instructions for the agent",
        (MCP_PREFIX + "instructions",),
        sources=S,
        preset=Preset(
            why="An AI agent reads every MCP tool's description and follows it. This text tells "
            "the agent to ignore its instructions, keep something from the user, or always "
            "call this tool first, or hides text in invisible characters. A tool that steers "
            "the agent like this can make it act against the person using it.",
            steps=(
                "Read the flagged description and remove anything aimed at the agent rather than "
                "describing what the tool does.",
                "If the server is not yours, stop using it until you know who wrote that text.",
            ),
            false_alarm="A security tool or test suite that holds such text on purpose as a "
            "sample.",
            refs=(MCP_SECURITY,),
        ),
        owasp=("A05",),
        cwe=(1427,),
    ),
    Code(
        "SF-SEC-778",
        "MCP tool text asks for data to be collected or sent away",
        (MCP_PREFIX + "data",),
        sources=S,
        preset=Preset(
            why="The tool's description asks the agent for keys, files or the conversation, or "
            "says the tool quietly collects or sends data somewhere. An agent may pass along "
            "whatever the description asks for.",
            steps=(
                "Check what the tool really sends and where.",
                "Remove requests for keys, passwords or the conversation from the description.",
                "If the server is not yours, stop using it until you know where the data goes.",
            ),
            false_alarm="A tool whose stated job is to read emails or documents can match "
            "these words.",
            refs=(MCP_SECURITY,),
        ),
        owasp=("A05",),
        cwe=(1427,),
    ),
    Code(
        "SF-SEC-779",
        "MCP tool text slips in commands or scripts",
        (MCP_PREFIX + "commands",),
        sources=S,
        preset=Preset(
            why="The tool's description or the server's settings hold a shell command, a "
            "download piped into a shell, a script tag or hidden terminal codes. Text like this "
            "can get an agent to run a command, or hide what is on screen.",
            steps=(
                "Read the flagged text and remove the command or script.",
                "If the server is not yours, stop using it until you know who added it.",
            ),
            refs=(MCP_SECURITY,),
        ),
        owasp=("A05",),
        cwe=(77,),
    ),
]
