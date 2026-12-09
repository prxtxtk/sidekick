# Launched with the argument "gradio.app" so Sidekick classifies it as a T4 AI Script.
# Harmless: tries to connect to 198.51.100.1, a reserved documentation address
# (TEST-NET-2) that nothing answers on. Sidekick sees an UNKNOWN destination.
import socket
import time

print("Fake AI script (T4) starting. Connecting to UNKNOWN host 198.51.100.1:443 in 5 s...")
time.sleep(5)
s = socket.socket()
s.settimeout(40)
try:
    s.connect(("198.51.100.1", 443))
except OSError:
    pass
print("Connection attempt finished. Waiting (close this window or run 99_cleanup.bat).")
time.sleep(120)
