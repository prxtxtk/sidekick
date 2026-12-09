━━━ SIDEKICK EDR v5.1 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  Watches local AI servers, AI coding CLIs and AI scripts on Windows:
  what they connect to, what child processes they start, whether their
  binaries change, and how much they write to disk.

━━━ FOR END USERS (receiving only Sidekick.exe) ━━━━━━━━━━━

  • Double-click Sidekick.exe and accept the Administrator prompt.
    (If you decline, Sidekick runs in LIMITED mode: some processes can't
    be inspected or terminated.)
  • Data is kept per user in  %LOCALAPPDATA%\SidekickEDR\
      sidekick.key            Master key (protected with Windows DPAPI)
      kyber_pk.bin / _sk.bin  Vault keys (secret key protected with DPAPI)
      sidekick_vault\         Encrypted secrets + drop folder
      sidekick_logs.enc       Encrypted, hash-chained audit log
      sidekick_sessions.db    Session history (SQLite)
      sidekick_state.json     Signed hash baselines
      sidekick_config.json    Signed settings (change them in Settings only;
                              edits made elsewhere are rejected)
      sidekick_ranges.json    Signed cloud provider IP ranges
      exports\                CSV / JSON exports
  • Portable mode: put an empty file named portable.txt next to Sidekick.exe
    to keep data in that folder instead. Data from v5.0 found next to the
    exe is used in place automatically.
  • Keys are protected with DPAPI for your Windows account: copying the
    data folder to another PC or user will NOT open the vault or logs.

━━━ FOR DEVELOPERS ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  Requirements: Python 3.10+, Windows 10/11 64-bit.

  Run from source:
    python -m pip install -r requirements.txt
    python sidekick.py                (add --no-elevate to skip the UAC prompt)

  Tests:
    python -m pip install -r requirements-dev.txt
    python -m pytest -q tests

  Build Sidekick.exe: run BUILD_WINDOWS.bat (runs the tests first) and find
  the result in dist\Sidekick.exe. Code-sign it before distributing.

  Code layout: sidekick.py is the entry point; everything else is in the
  sidekick_edr\ package (see the docstring at the top of sidekick.py).

━━━ WHAT IT MONITORS ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  Tier 1 AI Server : Ollama, LM Studio, LocalAI, Jan, KoboldCPP, llama.cpp,
                     Llamafile, TabbyML, Nitro, TGI, vLLM
  Tier 2 AI Port   : Python/Node listening on an AI-specific port
                     (11434, 1234, 1337, 7860, 8188, …; add more in Settings)
  Tier 3 AI CLI    : Claude CLI / Claude Desktop, Gemini CLI, Codex, OpenAI CLI,
                     Aider, Copilot CLI, Cody, OpenCode, Goose, Qwen Code, LLM,
                     Shell-GPT, Fabric, Mods, …
  Tier 4 AI Script : Gradio, vLLM, Chainlit, ComfyUI, TextGen WebUI, Open WebUI,
                     AutoGPT; FastAPI/Uvicorn/Streamlit/Flask only when the
                     command line points at AI (llm, ollama, openai, …)

  For each agent, including all of its child processes:
    ✓ Net Guard: every new outbound connection is classified as private,
      allowlisted (IP/CIDR or domain via the Windows DNS cache), Anthropic,
      known cloud/CDN (official feeds, refreshed weekly), or UNKNOWN.
    ✓ Agent Activity Watch: child command lines are checked for risky
      behaviour (encoded PowerShell, download-and-run, credential files,
      Defender tampering, shadow-copy deletion, persistence, …).
    ✓ Attestation: SHA-256 baseline of the exe, or of the script for
      python/node agents. Updates signed by the same publisher (Authenticode)
      are accepted; other changes raise an integrity alert.
    ✓ I/O spike detection, Safety Score (0-100), full session history.

  Policy (Settings):
    • Default: ENFORCE on T1 and T4, monitor on T2, T3 never auto-killed for
      network use. "Monitor only" disables all terminations.
    • Enforcement kills the whole process tree; optionally adds a Windows
      Firewall block rule for the executable.
    • Net Guard is a monitor, not an inline proxy: it sees connections on each
      scan (every 3 s by default), after they open. Very short connections can
      be missed. Use firewall rules for real prevention.

  Safety Score: 85-100 SAFE · 65-84 LOW RISK · 40-64 SUSPICIOUS ·
                20-39 DANGEROUS · 0-19 CRITICAL

━━━ SECRET VAULT ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  Kyber1024 (post-quantum KEM) + AES-256-GCM, secret name bound as
  associated data, secret key wrapped with DPAPI. Drop .txt/.env/.key/.secret
  files into the vault folder: once a file has stopped changing it is
  encrypted, verified, then overwritten and deleted (best effort: SSDs may
  keep old copies). Copy puts a secret on the clipboard and clears it after
  20 s.
  Honest limits: kyber-py is a pure-Python reference implementation, and
  malware already running as your Windows user can ask DPAPI to unlock keys.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
