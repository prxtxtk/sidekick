"""End-to-end engine test with real processes (Windows only, ~10-25 s)."""
import subprocess
import sys
import time
from pathlib import Path

import psutil
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.fernet import Fernet  # noqa: E402

from sidekick_edr.audit import SecureLogger  # noqa: E402
from sidekick_edr.config import Config  # noqa: E402
from sidekick_edr.engine import SecurityEngine  # noqa: E402
from sidekick_edr.netintel import NetIntel  # noqa: E402
from sidekick_edr.storage import SessionStore  # noqa: E402

KEY = b"i" * 32

# A fake "Gradio" app (T4) that starts a child running a suspicious-looking command,
# then connects to an unroutable TEST-NET address (an UNKNOWN destination).
AGENT = r"""
import socket, subprocess, sys, time
# gradio.app (marker so Sidekick classifies this as an AI script)
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", "vssadmin delete shadows /all"])
time.sleep(4)
s = socket.socket(); s.settimeout(40)
try:
    s.connect(("198.51.100.1", 443))
except OSError:
    pass
time.sleep(60)
"""


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
def test_enforcement_kills_tree_once(tmp_path):
    events = []
    cfg = Config(tmp_path / "cfg.json", KEY)
    cfg.update({"auto_update_ranges": False, "attest_interval": 300})
    logger = SecureLogger(tmp_path / "l.enc", tmp_path / "l.head", Fernet.generate_key(), KEY)
    store = SessionStore(tmp_path / "s.db")
    intel = NetIntel(cfg, tmp_path / "r.json", KEY)
    eng = SecurityEngine(cfg, logger, store, intel, lambda t, d: events.append((t, d)), tmp_path / "st.json", KEY)

    script = tmp_path / "fake_gradio_agent.py"
    script.write_text(AGENT)
    proc = subprocess.Popen([sys.executable, str(script), "gradio.app"])
    try:
        rec = None
        deadline = time.time() + 40
        while time.time() < deadline:
            eng.scan()
            rec = next((r for r in eng.all_records() if r.pid == proc.pid), None)
            if rec and rec.status != "Active":
                break
            time.sleep(1)
        assert rec is not None, "agent was not detected"
        assert rec.tier == 4 and rec.label == "Gradio"
        assert rec.hash_target.endswith("fake_gradio_agent.py"), "script should be attested, not python.exe"
        texts = [d.get("message", "") for t, d in events if t == "alert"]
        assert any("AGENT ACTIVITY ALERT" in m and "Shadow copy deletion" in m for m in texts), texts
        assert rec.status == "Killed", (rec.status, rec.end_reason)
        assert "198.51.100.1" in rec.end_reason
        child_pids = list(rec.children) or []
        time.sleep(1)
        assert proc.poll() is not None, "agent still running"
        for cp in child_pids:
            assert not psutil.pid_exists(cp), "child survived the tree kill"

        # Further scans must not create new sessions for the same process.
        n = len(eng.all_records())
        for _ in range(3):
            eng.scan()
        assert len(eng.all_records()) == n
        assert logger.verify()["broken"] == []
    finally:
        try:
            for c in psutil.Process(proc.pid).children(recursive=True):
                c.kill()
        except psutil.Error:
            pass
        proc.kill()
        store.close()
