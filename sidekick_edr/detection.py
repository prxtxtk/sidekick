"""Process classification, secret redaction and suspicious-command detection.

Everything here is pure (no psutil calls) so it can be unit-tested.
"""
import re

TIER_LABELS = {1: "AI Server", 2: "AI Port", 3: "AI CLI", 4: "AI Script"}
TIER_COLORS = {1: "#FF6020", 2: "#FFB830", 3: "#00C8FF", 4: "#7B8FCC"}

TIER1_SERVERS = {
    "ollama.exe": "Ollama", "ollama": "Ollama",
    "ollama_llama_server.exe": "Ollama", "ollama app.exe": "Ollama",
    "lmstudio.exe": "LM Studio", "lmstudio": "LM Studio", "lm studio.exe": "LM Studio", "lms.exe": "LM Studio",
    "jan.exe": "Jan", "jan": "Jan",
    "koboldcpp.exe": "KoboldCPP", "koboldcpp": "KoboldCPP", "koboldcpp_nocuda.exe": "KoboldCPP",
    "localai.exe": "LocalAI", "localai": "LocalAI",
    "llama-server.exe": "llama.cpp", "llama-server": "llama.cpp",
    "llamafile.exe": "Llamafile", "llamafile": "Llamafile",
    "tabby.exe": "TabbyML", "tabby": "TabbyML",
    "nitro.exe": "Nitro", "nitro": "Nitro",
    "text-generation-server": "TGI", "tgi-server": "TGI",
    "vllm": "vLLM", "vllm.exe": "vLLM",
}

# Standalone AI CLI binaries. Generic words ("ai", "continue") were removed:
# they matched unrelated programs.
TIER3_CLI_BINARIES = {
    "claude": "Claude CLI", "claude.exe": "Claude CLI",
    "gemini": "Gemini CLI", "gemini.exe": "Gemini CLI",
    "gemini-cli": "Gemini CLI", "gemini-cli.exe": "Gemini CLI",
    "codex": "Codex CLI", "codex.exe": "Codex CLI",
    "chatgpt": "ChatGPT CLI", "chatgpt.exe": "ChatGPT CLI",
    "openai": "OpenAI CLI", "openai.exe": "OpenAI CLI",
    "aider": "Aider", "aider.exe": "Aider",
    "cody": "Cody CLI", "cody.exe": "Cody CLI",
    "copilot": "GitHub Copilot CLI", "copilot.exe": "GitHub Copilot CLI",
    "opencode": "OpenCode", "opencode.exe": "OpenCode",
    "goose": "Goose", "goose.exe": "Goose",
    "qwen": "Qwen Code", "qwen.exe": "Qwen Code",
    "llm": "LLM CLI", "llm.exe": "LLM CLI",
    "sgpt": "Shell-GPT", "sgpt.exe": "Shell-GPT",
    "fabric": "Fabric CLI", "fabric.exe": "Fabric CLI",
    "mods": "Mods CLI", "mods.exe": "Mods CLI",
    "tgpt": "tgpt", "tgpt.exe": "tgpt",
    "oterm": "oterm", "oterm.exe": "oterm",
}

# Signs that claude.exe is the Claude desktop app (Electron) rather than the CLI.
CLAUDE_DESKTOP_MARKERS = ("anthropicclaude", "/windowsapps/", "--type=")

# Path fragments (forward slashes, lowercase) that identify an interpreter running an AI CLI.
TIER3_PATH_MARKERS = [
    "@anthropic-ai/claude-code", "claude-code/", "claude/dist",
    "@google/gemini-cli", "gemini-cli/", "gemini/dist",
    "@openai/codex", "openai-cli", "openai/dist",
    "aider-chat", "/aider/", "-m aider",
    "github-copilot", "@github/copilot",
    "@continuedev", "continue/dist",
    "/shell_gpt/", "-m shell_gpt", "llm-cli", "-m llm ",
    "@qwen-code", "opencode-ai", "@sourcegraph/amp",
]

INTERPRETER_NAMES = {
    "python.exe", "python", "python3.exe", "python3", "pythonw.exe",
    "node.exe", "node", "bun.exe", "bun", "deno.exe", "deno",
    "uvicorn.exe", "uvicorn", "gunicorn", "gunicorn.exe", "fastapi.exe", "fastapi",
}

SCRIPT_EXTS = {".py", ".pyw", ".js", ".mjs", ".cjs", ".ts"}

# Ports used (almost) only by AI servers. Generic dev ports (8000, 8080, 8888, 5001,
# 8501) were removed: they caught Jupyter, Django and ordinary web apps.
AI_SERVER_PORTS = {11434, 11435, 1234, 1337, 1238, 3928, 4891, 7860, 8188}

# Launch keywords that by themselves mean "AI server".
AI_LAUNCH_KEYWORDS = [
    "ollama serve", "ollama run",
    "-m gradio", "gradio.app", "chainlit run",
    "-m vllm", "vllm.entrypoints", "vllm serve", "-m text_generation_server",
    "comfyui/main.py", "webui.py", "koboldcpp",
    "text-generation-webui", "text_generation_webui", "autogpt", "autogen_studio",
    "-m llama_cpp.server", "open-webui", "open_webui",
]

# Generic web frameworks: only AI when the command line also hints at AI.
GENERIC_WEB_KEYWORDS = [
    "-m uvicorn", "uvicorn ", "-m fastapi", "fastapi run", "fastapi dev",
    "streamlit run", "-m streamlit", "gunicorn ", "flask run",
]
AI_HINTS = [
    "llm", "gpt", "ollama", "openai", "anthropic", "claude", "gemini", "langchain",
    "llama", "mistral", "chatbot", "transformers", "huggingface", "diffusion",
    "whisper", "rag_", "_rag", "/rag", "embedding", "vllm", "llamaindex", "llama_index",
]


def _label_from(cmd: str, table, fallback: str) -> str:
    for kw, lbl in table:
        if kw in cmd:
            return lbl
    return fallback


_CLI_LABELS = [
    ("claude", "Claude CLI"), ("gemini", "Gemini CLI"), ("codex", "Codex CLI"),
    ("openai", "OpenAI CLI"), ("aider", "Aider"), ("copilot", "GitHub Copilot CLI"),
    ("continue", "Continue"), ("sgpt", "Shell-GPT"), ("shell_gpt", "Shell-GPT"),
    ("qwen", "Qwen Code"), ("opencode", "OpenCode"), ("amp", "Amp"),
    ("llm", "LLM CLI"), ("chatgpt", "ChatGPT CLI"), ("cody", "Cody CLI"),
]

_SERVER_LABELS = [
    ("ollama", "Ollama"), ("gradio", "Gradio"), ("streamlit", "Streamlit"),
    ("chainlit", "Chainlit"), ("vllm", "vLLM"), ("open-webui", "Open WebUI"),
    ("open_webui", "Open WebUI"), ("fastapi", "FastAPI"), ("uvicorn", "Uvicorn"),
    ("llama_cpp", "llama.cpp"), ("llama-cpp", "llama.cpp"),
    ("text-generation", "TextGen WebUI"), ("text_generation", "TextGen WebUI"),
    ("oobabooga", "Oobabooga"), ("kobold", "KoboldCPP"), ("comfyui", "ComfyUI"),
    ("webui.py", "SD WebUI"), ("autogpt", "AutoGPT"), ("autogen", "AutoGen Studio"),
    ("localai", "LocalAI"), ("llamafile", "Llamafile"), ("flask", "Flask"),
    ("gunicorn", "Gunicorn"),
]


def cli_label(cmd: str) -> str:
    return _label_from(cmd, _CLI_LABELS, "AI CLI")


def server_label(cmd: str, fallback: str) -> str:
    base = fallback.lower().replace(".exe", "").replace(".py", "")
    return _label_from(cmd, _SERVER_LABELS, base.capitalize() or "AI Server")


def classify_process(pname: str, exe: str, cmdline: str, listening_ports=(), extra_ports=()) -> tuple:
    """Return (tier, label), or (0, "") for non-AI processes.

    cmdline: the joined command line (any case). Only needed for interpreters and claude.exe.
    """
    pname_l = (pname or "").lower().strip()
    exe_l = (exe or "").lower()
    cmd = (cmdline or "").lower()
    cmd_norm = cmd.replace("\\", "/")
    combined = (cmd + " " + exe_l).replace("\\", "/")

    if pname_l in TIER1_SERVERS:
        return 1, TIER1_SERVERS[pname_l]

    if pname_l in ("claude.exe", "claude"):
        if any(m in combined for m in CLAUDE_DESKTOP_MARKERS):
            return 3, "Claude Desktop"
        return 3, "Claude CLI"

    if pname_l in TIER3_CLI_BINARIES:
        return 3, TIER3_CLI_BINARIES[pname_l]

    if pname_l in INTERPRETER_NAMES:
        ai_ports = AI_SERVER_PORTS | set(int(p) for p in extra_ports or ())
        on_ai_port = any(p in ai_ports for p in listening_ports or ())

        # Explicit AI server launches win over CLI markers (e.g. vLLM).
        if any(kw in cmd_norm for kw in AI_LAUNCH_KEYWORDS):
            return (2 if on_ai_port else 4), server_label(cmd_norm, pname_l)

        if any(kw in cmd_norm for kw in GENERIC_WEB_KEYWORDS):
            if on_ai_port or any(h in cmd_norm for h in AI_HINTS):
                return (2 if on_ai_port else 4), server_label(cmd_norm, pname_l)

        if any(m in combined for m in TIER3_PATH_MARKERS):
            return 3, cli_label(combined)

        if on_ai_port:
            return 2, server_label(cmd_norm, pname_l)

    return 0, ""


# ── Secret redaction ─────────────────────────────────────────────────────────────
_TOKEN_RE = re.compile(
    r"(sk-(?:ant-|proj-|or-)?[A-Za-z0-9_\-]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|AIza[0-9A-Za-z_\-]{30,}|hf_[A-Za-z0-9]{20,}"
    r"|xox[abprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16}|glpat-[A-Za-z0-9_\-]{20,})",
    re.IGNORECASE)
_FLAG_RE = re.compile(
    r"(?i)(--?(?:api[-_]?key|token|secret|password|passwd|pwd|auth(?:[-_]token)?|"
    r"access[-_]?key|client[-_]?secret|bearer)(?:=|\s+))(\"[^\"]*\"|'[^']*'|\S+)")
_ASSIGN_RE = re.compile(
    r"(?i)(\b[a-z0-9_]*(?:api[_-]?key|token|secret|password)[a-z0-9_]*\s*[:=]\s*)(\S{4,})")
_BEARER_RE = re.compile(r"(?i)(bearer\s+)([a-z0-9._\-]{12,})")


def redact_secrets(text: str) -> str:
    if not text:
        return text
    text = _TOKEN_RE.sub(lambda m: m.group(0)[:4] + "…[REDACTED]", text)
    text = _FLAG_RE.sub(lambda m: m.group(1) + "[REDACTED]", text)
    text = _ASSIGN_RE.sub(lambda m: m.group(1) + "[REDACTED]", text)
    text = _BEARER_RE.sub(lambda m: m.group(1) + "[REDACTED]", text)
    return text


# ── Agent activity watch: suspicious child commands ──────────────────────────────
SUSPICIOUS_COMMANDS = [
    (r"\s-(?:e|ec|enc|encodedcommand)\s+[a-z0-9+/=]{24,}", "Encoded PowerShell command", 25),
    (r"\b(?:iex|invoke-expression)\b.*\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b",
     "Download-and-execute (PowerShell)", 30),
    (r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b.*\|\s*(?:iex|invoke-expression)\b",
     "Download-and-execute (PowerShell)", 30),
    (r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|powershell|pwsh)\b",
     "Remote script piped to a shell", 30),
    (r"certutil(?:\.exe)?\s+.*-urlcache", "certutil download (LOLBin)", 25),
    (r"bitsadmin(?:\.exe)?\s+/transfer", "bitsadmin download", 20),
    (r"\bmshta(?:\.exe)?\s+(?:http|javascript|vbscript)", "mshta remote script", 30),
    (r"rundll32(?:\.exe)?\s+.*(?:javascript:|https?://)", "rundll32 script execution", 30),
    (r"vssadmin(?:\.exe)?\s+delete\s+shadows", "Shadow copy deletion", 40),
    (r"wmic(?:\.exe)?\s+shadowcopy\s+delete", "Shadow copy deletion", 40),
    (r"bcdedit(?:\.exe)?.*recoveryenabled\s+no", "System recovery disabled", 40),
    (r"\bcipher(?:\.exe)?\s+/w", "Free-space wipe", 25),
    (r"\bformat(?:\.com)?\s+[a-z]:", "Disk format", 40),
    (r"\brm\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)[a-z]*\s+(?:/\s|/$|/\*|~|\$home|c:)", "Recursive delete of root/home", 35),
    (r"remove-item\b.*-recurse.*(?:c:\\\s|c:\\\*|\$env:userprofile|\$home\b|~[\\/]?\s)", "Recursive delete of root/home", 35),
    (r"\b(?:del|erase|rd|rmdir)\s+(?:/[sq]\s+){1,2}(?:[a-z]:\\\s*$|[a-z]:\\\*|%userprofile%)", "Mass delete", 30),
    (r"reg(?:\.exe)?\s+add\s+.*\\currentversion\\run", "Registry Run-key persistence", 25),
    (r"schtasks(?:\.exe)?\s+/create", "Scheduled task creation", 15),
    (r"register-scheduledtask", "Scheduled task creation", 15),
    (r"\bnet(?:\.exe)?\s+user\s+\S+\s+\S+\s+/add", "Local user creation", 30),
    (r"\bnet(?:\.exe)?\s+localgroup\s+administrators\s+.*/add", "Administrators group change", 35),
    (r"set-mppreference\s+.*-disable", "Microsoft Defender tampering", 40),
    (r"add-mppreference\s+.*-exclusion", "Microsoft Defender exclusion added", 35),
    (r"(?:pastebin\.com|transfer\.sh|ngrok\.(?:io|app)|webhook\.site|requestbin|file\.io|0x0\.st|termbin\.com)",
     "Paste/upload/tunnel service", 20),
    (r"(?:\.ssh[\\/](?:id_[a-z0-9]+|authorized_keys)|\.aws[\\/]credentials|\.azure[\\/]|\.kube[\\/]config"
     r"|\.docker[\\/]config\.json|\.git-credentials|\.pypirc)", "Credential file access", 25),
    (r"(?:login data|\\cookies\b|web data|key4\.db|logins\.json|local state)", "Browser credential store access", 30),
    (r"\bmimikatz\b|procdump.*lsass|comsvcs(?:\.dll)?.*minidump", "Credential dumping", 50),
    (r"\bnc(?:at)?(?:\.exe)?\s+.*\s-e\s", "Reverse shell", 40),
]
_SUSPICIOUS_RE = [(re.compile(p, re.IGNORECASE), d, pts) for p, d, pts in SUSPICIOUS_COMMANDS]


def scan_command(cmdline: str) -> list:
    """Return [(description, points)] for every suspicious pattern found (deduplicated)."""
    if not cmdline:
        return []
    hits, seen = [], set()
    for rx, desc, pts in _SUSPICIOUS_RE:
        if desc not in seen and rx.search(cmdline):
            seen.add(desc)
            hits.append((desc, pts))
    return hits
