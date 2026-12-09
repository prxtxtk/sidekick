# Launched with the argument "gradio.app" so Sidekick classifies it as a T4 AI Script.
# Harmless: starts a child Python process that only SLEEPS. The scary text below
# is passed as an unused argument, so it appears in the child's command line
# (which is what Sidekick inspects) but is never executed.
import subprocess
import sys
import time

FAKE_COMMANDS = [
    "vssadmin delete shadows /all /quiet",
    "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
    "type C:\\Users\\demo\\.ssh\\id_rsa",
]

print("Fake AI agent starting child processes with suspicious-looking command lines...")
for text in FAKE_COMMANDS:
    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", text])
    print("  child started with argument:", text)
    time.sleep(2)
print("Done. Waiting (close this window or run 99_cleanup.bat).")
time.sleep(120)
