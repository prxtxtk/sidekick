"""User settings, stored HMAC-signed so they can only be changed through Sidekick."""
import copy
import threading
from pathlib import Path

from .protect import atomic_write_text, quarantine, signed_dumps, signed_loads

DEFAULT_ALLOWED_DOMAINS = [
    "*.anthropic.com", "*.claude.ai", "*.openai.com", "*.chatgpt.com",
    "*.googleapis.com", "*.google.com", "*.huggingface.co", "*.hf.co",
    "*.ollama.ai", "*.ollama.com", "*.lmstudio.ai",
    "*.github.com", "*.githubusercontent.com", "*.githubcopilot.com",
    "*.pypi.org", "*.pythonhosted.org", "*.npmjs.org", "*.npmjs.com",
    "*.mistral.ai", "*.groq.com", "*.together.xyz", "*.cohere.com", "*.cohere.ai",
]

DEFAULTS = {
    # Master switch: alert and score only, never terminate anything.
    "monitor_only": False,
    # Which tiers are terminated on policy violations (T3 CLIs are never auto-killed
    # for network use). T2 is detected by port alone, so it defaults to monitor.
    "enforce_tiers": {"1": True, "2": False, "4": True},
    "kill_suspicious_children": False,
    "firewall_block_on_kill": False,
    "trust_cloud_ranges": True,
    "auto_update_ranges": True,
    "extra_ai_ports": [],
    "allowed_domains": DEFAULT_ALLOWED_DOMAINS,
    "allowed_cidrs": [],
    "io_spike_mb": 500,
    "io_warn_mb": 150,
    "scan_interval": 3.0,
    "attest_interval": 30.0,
    "history_retention_days": 90,
    "ended_row_ttl_min": 15,
    "firewall_rules": [],
}


class Config:
    def __init__(self, path: Path, key: bytes):
        self._path = Path(path)
        self._key = key
        self._lock = threading.RLock()
        self.load_status = "new"
        self._data = copy.deepcopy(DEFAULTS)
        if self._path.exists():
            try:
                obj, status = signed_loads(self._path.read_text(encoding="utf-8"), key)
            except OSError:
                obj, status = None, "tampered"
            if status == "ok" and isinstance(obj, dict):
                for k, v in obj.items():
                    if k in DEFAULTS:
                        self._data[k] = v
                self.load_status = "ok"
            else:
                # Not written by Sidekick: do not trust it (it could whitelist malware).
                quarantine(self._path)
                self.load_status = "tampered"
                self.save()
        else:
            self.save()

    def get(self, key):
        with self._lock:
            return copy.deepcopy(self._data.get(key, DEFAULTS.get(key)))

    def snapshot(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._data)

    def update(self, changes: dict):
        with self._lock:
            for k, v in changes.items():
                if k in DEFAULTS:
                    self._data[k] = v
            self.save()

    def save(self):
        with self._lock:
            atomic_write_text(self._path, signed_dumps(self._data, self._key))

    def enforce_tier(self, tier: int) -> bool:
        with self._lock:
            if self._data.get("monitor_only") or tier == 3:
                return False
            return bool(self._data.get("enforce_tiers", {}).get(str(tier), False))

    def add_to_list(self, key: str, value):
        with self._lock:
            lst = list(self._data.get(key, []))
            if value not in lst:
                lst.append(value)
                self._data[key] = lst
                self.save()
                return True
            return False
