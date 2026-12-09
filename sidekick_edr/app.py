"""Start-up: elevation, single instance, key loading and service wiring."""
import base64
import ctypes
import hashlib
import sys
from types import SimpleNamespace

from . import APP_NAME, paths, winsys


def build_services() -> SimpleNamespace:
    from cryptography.fernet import Fernet

    from .audit import SecureLogger
    from .config import Config
    from .netintel import NetIntel
    from .protect import derive_key, load_or_create_secret
    from .storage import SessionStore
    from .vault import KyberVault

    paths.ensure_dirs()
    notes = []
    master, key_state = load_or_create_secret(paths.KEY_FILE, Fernet.generate_key)
    raw = base64.urlsafe_b64decode(master)
    if key_state == "upgraded":
        notes.append(("info", "Existing audit-log key is now protected with Windows DPAPI."))
    elif key_state == "plaintext":
        notes.append(("warn", "Windows DPAPI unavailable: keys are stored unprotected on disk."))

    config = Config(paths.CONFIG_FILE, derive_key(raw, "config"))
    if config.load_status == "tampered":
        notes.append(("alert", "Settings file failed its integrity check (edited outside Sidekick). "
                               "It was moved aside as .tampered and defaults were restored."))

    logger = SecureLogger(paths.LOG_FILE, paths.LOG_HEAD, master, derive_key(raw, "audit-chain"))
    store = SessionStore(paths.SESSION_DB, paths.LEGACY_SESSION_FILE)
    unclean = store.close_unclean()
    if unclean:
        notes.append(("dim", f"Closed {unclean} session(s) left open by a previous unclean shutdown."))
    pruned = store.prune(int(config.get("history_retention_days") or 0))
    if pruned:
        notes.append(("dim", f"Removed {pruned} session(s) older than the retention period."))

    intel = NetIntel(config, paths.RANGES_FILE, derive_key(raw, "ranges"), log=logger.log)
    vault = KyberVault(paths.VAULT_DIR, paths.KYBER_PK, paths.KYBER_SK)
    if vault.key_state == "upgraded":
        notes.append(("vault", "Existing Kyber secret key is now protected with Windows DPAPI."))

    return SimpleNamespace(config=config, logger=logger, store=store, intel=intel, vault=vault,
                           state_key=derive_key(raw, "baselines"), notes=notes,
                           is_admin=winsys.is_admin())


_mutex_handle = None


def _single_instance() -> bool:
    global _mutex_handle
    if not winsys.IS_WINDOWS:
        return True
    name = "Local\\SidekickEDR-" + hashlib.sha256(str(paths.DATA_DIR).lower().encode()).hexdigest()[:16]
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.restype = ctypes.c_void_p
    _mutex_handle = k32.CreateMutexW(None, False, name)
    return ctypes.get_last_error() != 183   # ERROR_ALREADY_EXISTS


def _error_box(title, text):
    try:
        import tkinter as tk
        from tkinter import messagebox
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror(title, text, parent=root)
        root.destroy()
    except Exception:
        print(f"{title}: {text}", file=sys.stderr)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    smoke = 0.0
    if "--smoke-test" in argv:
        i = argv.index("--smoke-test")
        try:
            smoke = float(argv[i + 1])
        except (IndexError, ValueError):
            smoke = 8.0
    if winsys.IS_WINDOWS and not winsys.is_admin() and "--no-elevate" not in argv and not smoke:
        if winsys.elevate():
            return 0
        # UAC declined: continue in limited mode (the UI shows a badge).

    if not _single_instance():
        _error_box(APP_NAME, f"{APP_NAME} is already running.")
        return 0
    try:
        svc = build_services()
    except Exception as e:
        _error_box(f"{APP_NAME} — start-up failed",
                   f"Could not open Sidekick's data in {paths.DATA_DIR}.\n\n{type(e).__name__}: {e}\n\n"
                   "If the keys were created by another Windows user or on another PC, DPAPI cannot unlock them.")
        return 1

    from .ui import SidekickApp
    app = SidekickApp(svc, smoke_test=smoke)
    app.mainloop()
    return app.exit_code
