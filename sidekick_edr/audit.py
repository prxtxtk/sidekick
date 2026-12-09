"""Encrypted, tamper-evident audit log.

Each line:  <fernet token>|<prev mac hex>|<mac hex>
  mac = HMAC-SHA256(chain_key, prev_mac || token)
Editing or deleting a line breaks the chain; truncating the end is caught by the
HMAC-signed head file that records the latest MAC. Lines written by v5.0 (token
only) are still readable and reported as "legacy".
"""
import hashlib
import hmac
import json
import os
import threading
from datetime import datetime
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from .protect import atomic_write_text

GENESIS = b"\x00" * 32
MAX_LOG_BYTES = 20 * 1024 * 1024


class SecureLogger:
    def __init__(self, log_path: Path, head_path: Path, fernet_key: bytes, chain_key: bytes):
        self._path = Path(log_path)
        self._head = Path(head_path)
        self._fernet = Fernet(fernet_key)
        self._key = chain_key
        self._lock = threading.Lock()
        self._prev = self._last_mac_in_file() or GENESIS

    def _mac(self, prev: bytes, token: bytes) -> bytes:
        return hmac.new(self._key, prev + token, hashlib.sha256).digest()

    def _last_mac_in_file(self):
        if not self._path.exists():
            return None
        try:
            with open(self._path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 65536))
                tail = f.read().splitlines()
            for line in reversed(tail):
                parts = line.strip().split(b"|")
                if len(parts) == 3:
                    return bytes.fromhex(parts[2].decode())
                if line.strip():
                    return None
        except (OSError, ValueError):
            pass
        return None

    def _write_head(self):
        last = self._prev.hex()
        mac = hmac.new(self._key, f"head:{last}".encode(), hashlib.sha256).hexdigest()
        atomic_write_text(self._head, json.dumps({"last": last, "mac": mac}), fsync=False)

    def _rotate_if_needed(self):
        try:
            if self._path.exists() and self._path.stat().st_size > MAX_LOG_BYTES:
                os.replace(self._path, self._path.with_name(self._path.name + ".1"))
        except OSError:
            pass

    def log(self, msg: str) -> str:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        entry = f"[{ts}] {msg}"
        token = self._fernet.encrypt(entry.encode("utf-8"))
        with self._lock:
            self._rotate_if_needed()
            mac = self._mac(self._prev, token)
            line = token + b"|" + self._prev.hex().encode() + b"|" + mac.hex().encode() + b"\n"
            with open(self._path, "ab") as f:
                f.write(line)
            self._prev = mac
            try:
                self._write_head()
            except OSError:
                pass
        return entry

    def read_entries(self, limit: int = None) -> list:
        """Return [(text, status)] with status 'ok', 'legacy' or 'unreadable'."""
        if not self._path.exists():
            return []
        lines = [ln for ln in self._path.read_bytes().splitlines() if ln.strip()]
        if limit:
            lines = lines[-limit:]
        out = []
        for line in lines:
            token = line.split(b"|", 1)[0]
            try:
                text = self._fernet.decrypt(token).decode("utf-8").strip()
                out.append((text, "ok" if b"|" in line else "legacy"))
            except (InvalidToken, ValueError):
                out.append(("<unreadable entry>", "unreadable"))
        return out

    def read_all(self) -> list:
        return [t for t, _ in self.read_entries()]

    def verify(self) -> dict:
        """Check the whole chain. Returns a summary dict."""
        res = {"total": 0, "chained": 0, "legacy": 0, "broken": [], "head_ok": None, "unreadable": 0}
        if not self._path.exists():
            res["head_ok"] = True
            return res
        prev_mac = None
        with self._lock:
            data = self._path.read_bytes()
        for n, line in enumerate(data.splitlines(), 1):
            if not line.strip():
                continue
            res["total"] += 1
            parts = line.strip().split(b"|")
            if len(parts) == 1:
                res["legacy"] += 1
                try:
                    self._fernet.decrypt(parts[0])
                except (InvalidToken, ValueError):
                    res["unreadable"] += 1
                prev_mac = None
                continue
            if len(parts) != 3:
                res["broken"].append(n)
                prev_mac = None
                continue
            token, prev_hex, mac_hex = parts
            try:
                prev = bytes.fromhex(prev_hex.decode())
                mac = bytes.fromhex(mac_hex.decode())
            except ValueError:
                res["broken"].append(n)
                prev_mac = None
                continue
            ok = hmac.compare_digest(self._mac(prev, token), mac)
            if prev_mac is not None and prev != prev_mac:
                ok = False          # a line before this one was removed or altered
            if ok:
                res["chained"] += 1
            else:
                res["broken"].append(n)
            prev_mac = mac
        try:
            head = json.loads(self._head.read_text(encoding="utf-8"))
            expect = hmac.new(self._key, f"head:{head['last']}".encode(), hashlib.sha256).hexdigest()
            res["head_ok"] = (hmac.compare_digest(expect, head.get("mac", ""))
                              and prev_mac is not None and head["last"] == prev_mac.hex())
        except (OSError, ValueError, KeyError):
            res["head_ok"] = None if res["chained"] == 0 else False
        return res
