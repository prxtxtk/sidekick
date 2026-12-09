"""Local key protection and integrity helpers.

* Key files are wrapped with Windows DPAPI (CryptProtectData, current-user scope),
  so copying the data folder to another machine or account does not expose
  the audit-log key or the vault's Kyber secret key.
* Sub-keys for HMACs are derived from the master key.
* JSON state that drives security decisions (config, hash baselines, IP ranges)
  is stored with an HMAC so edits made outside Sidekick are detected.

Note: DPAPI protects data at rest against other users and offline copying.
Malware already running as the same Windows user can still ask DPAPI to decrypt.
"""
import ctypes
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

DPAPI_MAGIC = b"SKDPAPI1"
_ENTROPY = b"SidekickEDR/local-key-protection/v1"
DPAPI_AVAILABLE = sys.platform == "win32"


def atomic_write_bytes(path, data: bytes, fsync: bool = True):
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        if fsync:
            os.fsync(f.fileno())
    os.replace(tmp, path)


def atomic_write_text(path, text: str, fsync: bool = True):
    atomic_write_bytes(path, text.encode("utf-8"), fsync=fsync)


# ── DPAPI via ctypes ─────────────────────────────────────────────────────────────
if DPAPI_AVAILABLE:
    from ctypes import wintypes

    class _BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_BLOB), wintypes.LPCWSTR, ctypes.POINTER(_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_BLOB)]
    _crypt32.CryptProtectData.restype = wintypes.BOOL
    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_BLOB), ctypes.c_void_p, ctypes.POINTER(_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_BLOB)]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    _UI_FORBIDDEN = 0x1

    def _blob(data: bytes):
        buf = (ctypes.c_ubyte * max(1, len(data))).from_buffer_copy(data or b"\0")
        return _BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))), buf

    def _dpapi(data: bytes, protect: bool) -> bytes:
        blob_in, _k1 = _blob(data)
        ent, _k2 = _blob(_ENTROPY)
        out = _BLOB()
        if protect:
            ok = _crypt32.CryptProtectData(ctypes.byref(blob_in), "Sidekick EDR key", ctypes.byref(ent),
                                           None, None, _UI_FORBIDDEN, ctypes.byref(out))
        else:
            ok = _crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, ctypes.byref(ent),
                                             None, None, _UI_FORBIDDEN, ctypes.byref(out))
        if not ok:
            raise OSError(ctypes.get_last_error(), "DPAPI " + ("protect" if protect else "unprotect") + " failed")
        try:
            return ctypes.string_at(out.pbData, out.cbData)
        finally:
            _kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def protect_bytes(data: bytes) -> bytes:
    if not DPAPI_AVAILABLE:
        return data
    return DPAPI_MAGIC + _dpapi(data, True)


def is_protected(blob: bytes) -> bool:
    return blob.startswith(DPAPI_MAGIC)


def unprotect_bytes(blob: bytes) -> bytes:
    if not is_protected(blob):
        return blob
    if not DPAPI_AVAILABLE:
        raise RuntimeError("This key file is DPAPI-protected and can only be opened on Windows.")
    return _dpapi(blob[len(DPAPI_MAGIC):], False)


def load_protected(path) -> tuple:
    """Read a secret file. Returns (secret, state) with state in
    'dpapi' | 'upgraded' (legacy plaintext, now wrapped) | 'plaintext'."""
    path = Path(path)
    raw = path.read_bytes()
    if is_protected(raw):
        return unprotect_bytes(raw), "dpapi"
    if DPAPI_AVAILABLE:
        try:
            wrapped = protect_bytes(raw)
            if unprotect_bytes(wrapped) == raw:
                atomic_write_bytes(path, wrapped)
                return raw, "upgraded"
        except OSError:
            pass
    return raw, "plaintext"


def save_protected(path, secret: bytes):
    atomic_write_bytes(path, protect_bytes(secret))


def load_or_create_secret(path, generate) -> tuple:
    path = Path(path)
    if path.exists():
        return load_protected(path)
    secret = generate()
    save_protected(path, secret)
    return secret, "dpapi" if DPAPI_AVAILABLE else "plaintext"


# ── Integrity helpers ────────────────────────────────────────────────────────────
def derive_key(master: bytes, label: str) -> bytes:
    return hmac.new(master, b"sidekick-derive:" + label.encode("utf-8"), hashlib.sha256).digest()


SIGNED_FORMAT = "sidekick-signed-v1"


def signed_dumps(obj, key: bytes) -> str:
    body = json.dumps(obj, sort_keys=True, separators=(",", ":"))
    mac = hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()
    return json.dumps({"format": SIGNED_FORMAT, "mac": mac, "body": body}, indent=1)


def signed_loads(text: str, key: bytes) -> tuple:
    """Returns (obj, status) where status is 'ok', 'unsigned' or 'tampered'."""
    try:
        data = json.loads(text)
    except Exception:
        return None, "tampered"
    if isinstance(data, dict) and data.get("format") == SIGNED_FORMAT:
        body = data.get("body", "")
        mac = hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()
        if hmac.compare_digest(mac, str(data.get("mac", ""))):
            try:
                return json.loads(body), "ok"
            except Exception:
                return None, "tampered"
        return None, "tampered"
    return data, "unsigned"


def quarantine(path):
    """Move a file that failed verification aside so it can be inspected."""
    path = Path(path)
    if path.exists():
        dst = path.with_name(path.name + ".tampered")
        try:
            os.replace(path, dst)
        except OSError:
            pass
