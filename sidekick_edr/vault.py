"""Secret vault: Kyber1024 KEM + AES-256-GCM, with the Kyber secret key wrapped by DPAPI.

v2 file format:  b"SKV2" | kem_ct_len (4, big-endian) | kem_ct | nonce (12) | AES-GCM ct
The secret's name is bound as AES-GCM associated data, so swapping .kyber files
between names fails to decrypt. v1 files (v5.0, no header, no AAD) still decrypt.

Honest limits: kyber-py is a pure-Python reference implementation (not
constant-time). The real at-rest protection is DPAPI on the secret key; Kyber adds
a post-quantum layer, it does not make the vault unbreakable.
"""
import hashlib
import json
import os
import re
import struct
import threading
import time
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .protect import atomic_write_bytes, atomic_write_text, load_protected, save_protected

V2_MAGIC = b"SKV2"
WATCH_SUFFIXES = (".txt", ".env", ".key", ".secret")


def _aad(name: str) -> bytes:
    return b"sidekick-vault:v2:" + name.encode("utf-8")


def preview(secret: str) -> str:
    """Never reveal more than 5 characters, and nothing at all for short secrets."""
    if len(secret) >= 16:
        return f"{secret[:3]}…{secret[-2:]}"
    return "•" * 8


def wipe_file(path: Path):
    """Best effort: overwrite then delete. SSD wear-levelling and NTFS journaling
    mean old copies may survive, so this is not a guarantee."""
    try:
        size = path.stat().st_size
        with open(path, "r+b") as f:
            f.write(os.urandom(max(size, 1)))
            f.flush()
            os.fsync(f.fileno())
    except OSError:
        pass
    path.unlink()


class KyberVault:
    def __init__(self, vault_dir: Path, pk_path: Path, sk_path: Path, watch: bool = True, kem=None):
        if kem is None:
            from kyber_py.kyber import Kyber1024 as kem
        self._kem = kem
        self._dir = Path(vault_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._cb = None
        self.key_state = "new"
        self._pk, self._sk = self._load_or_gen_keys(Path(pk_path), Path(sk_path))
        self._index_file = self._dir / "vault_index.json"
        self._index = self._load_index()
        if watch:
            threading.Thread(target=self._watch_dir, daemon=True, name="vault-watch").start()

    @property
    def directory(self) -> Path:
        return self._dir

    def set_callback(self, cb):
        self._cb = cb

    def _emit(self, event, name, msg):
        if self._cb:
            try:
                self._cb(event, name, msg)
            except Exception:
                pass

    def _load_or_gen_keys(self, pk_path: Path, sk_path: Path):
        if pk_path.exists() and sk_path.exists():
            sk, self.key_state = load_protected(sk_path)
            return pk_path.read_bytes(), sk
        pk, sk = self._kem.keygen()
        atomic_write_bytes(pk_path, pk)
        save_protected(sk_path, sk)
        self.key_state = "dpapi"
        return pk, sk

    def _load_index(self) -> dict:
        if self._index_file.exists():
            try:
                return json.loads(self._index_file.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {}

    def _save_index(self):
        atomic_write_text(self._index_file, json.dumps(self._index, indent=2))

    @staticmethod
    def _safe_name(name: str) -> str:
        clean = re.sub(r"[^a-zA-Z0-9_\-]", "_", name).strip("_")[:40] or "key"
        digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:8]
        return f"{clean}_{digest}"

    def exists(self, name: str) -> bool:
        with self._lock:
            return name in self._index

    def unique_name(self, name: str) -> str:
        with self._lock:
            if name not in self._index:
                return name
            i = 2
            while f"{name}_{i}" in self._index:
                i += 1
            return f"{name}_{i}"

    def store(self, name: str, plaintext: str) -> str:
        if not name:
            raise ValueError("name required")
        shared_secret, kem_ct = self._kem.encaps(self._pk)
        nonce = os.urandom(12)
        ct = AESGCM(shared_secret[:32]).encrypt(nonce, plaintext.encode("utf-8"), _aad(name))
        packed = V2_MAGIC + struct.pack(">I", len(kem_ct)) + kem_ct + nonce + ct
        with self._lock:
            fname = self._index.get(name, {}).get("file") or f"{self._safe_name(name)}.kyber"
            atomic_write_bytes(self._dir / fname, packed)
            self._index[name] = {
                "file": fname,
                "stored": datetime.now().isoformat(timespec="seconds"),
                "preview": preview(plaintext),
                "length": len(plaintext),
                "format": 2,
            }
            self._save_index()
        return f"Encrypted (Kyber1024 + AES-256-GCM) → {fname}"

    def retrieve(self, name: str) -> str:
        with self._lock:
            if name not in self._index:
                raise KeyError(f"'{name}' not found in vault")
            enc_file = self._dir / self._index[name]["file"]
        packed = enc_file.read_bytes()
        aad = None
        if packed.startswith(V2_MAGIC):
            packed = packed[len(V2_MAGIC):]
            aad = _aad(name)
        kem_len = struct.unpack(">I", packed[:4])[0]
        kem_ct = packed[4:4 + kem_len]
        nonce = packed[4 + kem_len:4 + kem_len + 12]
        ct = packed[4 + kem_len + 12:]
        shared_secret = self._kem.decaps(self._sk, kem_ct)
        return AESGCM(shared_secret[:32]).decrypt(nonce, ct, aad).decode("utf-8")

    def list_keys(self) -> list:
        with self._lock:
            items = list(self._index.items())
        return [{"name": n, **v} for n, v in items if (self._dir / v["file"]).exists()]

    def count(self) -> int:
        with self._lock:
            return len(self._index)

    def delete(self, name: str):
        with self._lock:
            if name in self._index:
                try:
                    (self._dir / self._index[name]["file"]).unlink()
                except OSError:
                    pass
                del self._index[name]
                self._save_index()

    # ── Drop-folder watcher ──
    def _watch_dir(self):
        """Encrypt plaintext files dropped in the vault folder, but only once the file
        has stopped changing (same size and mtime on two polls, untouched for 2s),
        so a copy or save in progress is never captured half-written."""
        last_seen: dict = {}
        failed: dict = {}
        while True:
            try:
                present = set()
                for f in list(self._dir.iterdir()):
                    if not f.is_file() or f.suffix.lower() not in WATCH_SUFFIXES:
                        continue
                    present.add(f)
                    try:
                        st = f.stat()
                    except OSError:
                        continue
                    sig = (st.st_size, st.st_mtime_ns)
                    if failed.get(f) == sig:
                        continue
                    stable = last_seen.get(f) == sig and time.time() - st.st_mtime >= 2.0
                    last_seen[f] = sig
                    if not stable or st.st_size == 0:
                        continue
                    if self._auto_encrypt_file(f):
                        last_seen.pop(f, None)
                        failed.pop(f, None)
                    else:
                        failed[f] = sig
                for f in list(last_seen):
                    if f not in present:
                        last_seen.pop(f, None)
                        failed.pop(f, None)
            except Exception:
                pass
            time.sleep(1.5)

    def _auto_encrypt_file(self, path: Path) -> bool:
        try:
            content = path.read_text(encoding="utf-8").strip()
        except UnicodeDecodeError:
            self._emit("vault_error", path.name, f"Not encrypted: '{path.name}' is not UTF-8 text.")
            return False
        except OSError as e:
            self._emit("vault_error", path.name, f"Could not read '{path.name}': {e}")
            return False
        if not content:
            return False
        name = self.unique_name(path.stem)
        try:
            result = self.store(name, content)
            if self.retrieve(name) != content:
                raise ValueError("verification after encryption failed")
        except Exception as e:
            self._emit("vault_error", path.name, f"Auto-encrypt failed for '{path.name}': {e}")
            return False
        try:
            wipe_file(path)
            deleted = "plaintext wiped and deleted (best effort)"
        except OSError as e:
            deleted = f"PLAINTEXT NOT DELETED ({e}) — delete it manually"
        renamed = f" (stored as '{name}' — name was taken)" if name != path.stem else ""
        self._emit("vault_auto", name, f"Auto-encrypted '{path.name}'{renamed}; {deleted}. {result}")
        return True
