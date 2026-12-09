"""Where Sidekick keeps its data.

Default: %LOCALAPPDATA%\\SidekickEDR (per-user, matches DPAPI's per-user key scope,
and works when the .exe lives in a read-only folder such as Program Files).

Portable mode: if a `portable.txt` file sits next to the exe/script, or data from
v5.0 (which wrote next to the exe) is already there, that folder is used instead.
Override with the SIDEKICK_DATA_DIR environment variable (used by the tests).
"""
import os
import sys
from pathlib import Path


def app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


_LEGACY_MARKERS = ("sidekick.key", "kyber_sk.bin", "sidekick_logs.enc")


def _resolve_data_dir() -> Path:
    override = os.environ.get("SIDEKICK_DATA_DIR")
    if override:
        return Path(override)
    here = app_dir()
    if (here / "portable.txt").exists() or any((here / m).exists() for m in _LEGACY_MARKERS):
        return here
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / ".local" / "share")
    return Path(base) / "SidekickEDR"


APP_DIR = app_dir()
DATA_DIR = _resolve_data_dir()
VAULT_DIR = DATA_DIR / "sidekick_vault"
EXPORT_DIR = DATA_DIR / "exports"
LOG_FILE = DATA_DIR / "sidekick_logs.enc"
LOG_HEAD = DATA_DIR / "sidekick_logs.head"
KEY_FILE = DATA_DIR / "sidekick.key"
STATE_FILE = DATA_DIR / "sidekick_state.json"
CONFIG_FILE = DATA_DIR / "sidekick_config.json"
RANGES_FILE = DATA_DIR / "sidekick_ranges.json"
SESSION_DB = DATA_DIR / "sidekick_sessions.db"
LEGACY_SESSION_FILE = DATA_DIR / "sidekick_sessions.json"
KYBER_PK = DATA_DIR / "kyber_pk.bin"
KYBER_SK = DATA_DIR / "kyber_sk.bin"


def ensure_dirs():
    for d in (DATA_DIR, VAULT_DIR, EXPORT_DIR):
        d.mkdir(parents=True, exist_ok=True)
