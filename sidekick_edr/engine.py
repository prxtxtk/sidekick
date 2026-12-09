"""Detection and enforcement engine.

Fixes over v5.0:
  * A process whose kill failed is no longer re-detected (and re-killed) every scan.
  * Kills take the whole process tree and verify create_time (no killing a reused PID).
  * Child processes of a tracked agent are watched: their network connections count
    toward the agent, and their command lines are checked for suspicious behaviour.
    An AI server started by an AI CLI is tracked on its own with its own policy.
  * PID reuse ends the old session properly instead of leaving it "Running".
  * Signed updates (same Authenticode publisher) are re-baselined instead of being
    killed forever; anything else can be trusted by the user from the UI.
  * Interpreter-based agents are attested by their script, not by python.exe/node.exe.
  * One system-wide connection snapshot per scan, classification and hash caches.
  * Monitor-only mode / per-tier enforcement; nothing is killed unless enforced.
"""
import hashlib
import os
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path

import psutil

from . import winsys
from .detection import (INTERPRETER_NAMES, SCRIPT_EXTS, TIER_LABELS, classify_process,
                        redact_secrets, scan_command)
from .models import SessionRecord
from .protect import atomic_write_text, quarantine, signed_dumps, signed_loads

LISTEN_STATES = ("LISTEN", "NONE", "", None)
ACTIVE_STATES = ("ESTABLISHED", "SYN_SENT", "SYN_RECV")
EXE_SUFFIXES = (".exe", ".dll")


# =================================================================================
# NETWORK GUARD (connection monitor; formerly "MITM firewall")
# =================================================================================
class NetGuard:
    """Checks the outbound connections of a tracked agent and its child processes.

    This is a monitor, not an inline proxy: it sees connections on each scan, after
    they are established. Enforcement terminates the agent; optional Windows
    Firewall rules give real prevention for future connections.
    """

    def __init__(self, logger, intel, cb):
        self.logger = logger
        self.intel = intel
        self.cb = cb
        self._lock = threading.Lock()
        self._blocked = 0
        self._alerts = 0
        self._inspected = 0
        self._log = deque(maxlen=1000)

    def inspect(self, rec, conns: list, enforce: bool) -> tuple:
        """conns: [(owner_pid, owner_name, psutil conn)]. Returns (net_state, terminate_reason)."""
        listening, active, unknown, current = [], set(), [], []
        api_state = ""
        reason = ""
        for owner_pid, owner_name, c in conns:
            if c.laddr and c.status in LISTEN_STATES:
                listening.append(c.laddr.port)
                continue
            if not c.raddr or c.status not in ACTIVE_STATES:
                continue
            rip, rport = c.raddr.ip, c.raddr.port
            lip = c.laddr.ip if c.laddr else "?"
            lport = c.laddr.port if c.laddr else 0
            tup = (owner_pid, lip, lport, rip, rport)
            active.add(tup)
            is_new = tup not in rec.seen_conns

            safe, prov, host = self.intel.classify(rip)
            if not safe and is_new and enforce and rec.tier != 3:
                # Before killing anything, make sure the DNS view is fresh.
                if self.intel.refresh_dns(force=True):
                    safe, prov, host = self.intel.classify(rip)

            if safe:
                action = "ALLOW"
            elif rec.tier == 3 or not enforce:
                action = "ALERT"
            else:
                action = "BLOCK"
            via = "" if owner_pid == rec.pid else f" via {owner_name}[{owner_pid}]"
            current.append({"dst": f"{rip}:{rport}", "host": host, "provider": prov,
                            "action": action, "proc": f"{owner_name}[{owner_pid}]"})

            if is_new:
                rec.seen_conns.add(tup)
                with self._lock:
                    self._inspected += 1
                    self._log.append({
                        "ts": datetime.now().strftime("%H:%M:%S"), "uid": rec.uid, "pid": owner_pid,
                        "root_pid": rec.pid, "label": rec.label, "proc": owner_name, "tier": rec.tier,
                        "src": f"{lip}:{lport}", "dst": f"{rip}:{rport}", "ip": rip, "host": host,
                        "provider": prov, "safe": safe, "action": action})

            if safe:
                if prov == "private":
                    continue
                api_state = api_state or (f"{host}" if host else f"{prov} API")
                if rec.tier != 3 and prov not in ("allowlist", "domain"):
                    if rec.score.deduct(f"known_ext_server:{prov}", f"{prov} {rip}"):
                        rec.add_anomaly(f"known_ext:{prov}", f"Server contacted {prov} ({host or rip}:{rport}){via}")
                        msg = self.logger.log(
                            f"NETGUARD NOTICE [T{rec.tier} {rec.label} PID {rec.pid}]: AI server contacted "
                            f"{prov} at {host or rip}:{rport}{via}")
                        self.cb("warn", {"record": rec, "message": msg})
                continue

            unknown.append(rip)
            target = f"{rip}:{rport}" + (f" ({host})" if host else "")
            if action == "BLOCK":
                if is_new:
                    with self._lock:
                        self._blocked += 1
                reason = f"NETGUARD: unauthorized connection to {target}{via}"
                rec.score.deduct(f"unknown_ext_server:{rip}", rip)
                rec.add_anomaly(f"unk:{rip}", f"Blocked: unknown {target}{via}")
                break
            key = "unknown_ext_cli" if rec.tier == 3 else "unknown_ext_server"
            if f"unk:{rip}:{rport}" not in rec.ext_conns:
                rec.ext_conns.append(f"unk:{rip}:{rport}")
            if rec.score.deduct(f"{key}:{rip}", rip):
                rec.add_anomaly(f"unk:{rip}", f"Unknown external: {target}{via}")
                with self._lock:
                    self._alerts += 1
                mode = "" if rec.tier == 3 else " (monitor mode, not terminated)"
                msg = self.logger.log(
                    f"NETGUARD ALERT [T{rec.tier} {rec.label} PID {rec.pid}]: connection to UNKNOWN {target}{via}"
                    f"{mode}. Score {rec.score.intval}/100. Allow it in Net Guard or KILL if suspicious.")
                self.cb("alert", {"record": rec, "message": msg})

        rec.seen_conns.intersection_update(active)
        rec.current_conns = current
        rec.active_ports = sorted(set(p for p in listening if p > 0))
        if reason:
            return f"⚠ {unknown[-1]}", reason
        if unknown:
            return f"⚠ {unknown[0]}", ""
        if api_state:
            return api_state, ""
        if rec.active_ports:
            return "Listening :" + ",".join(str(p) for p in rec.active_ports[:3]), ""
        return "Clean", ""

    def count_alert(self):
        with self._lock:
            self._alerts += 1

    def counters(self) -> dict:
        with self._lock:
            return {"inspected": self._inspected, "blocked": self._blocked, "alerts": self._alerts,
                    "log_len": len(self._log)}

    @property
    def stats(self) -> dict:
        with self._lock:
            return {"inspected": self._inspected, "blocked": self._blocked, "alerts": self._alerts,
                    "log": list(self._log)}


# =================================================================================
# HASHING / ATTESTATION
# =================================================================================
class FileHasher:
    """SHA-256 with a (size, mtime) cache so unchanged files are never re-read."""

    def __init__(self):
        self._cache: dict = {}

    def hash(self, path: str):
        try:
            st = os.stat(path)
        except OSError:
            return None
        key = path.lower()
        hit = self._cache.get(key)
        if hit and hit[0] == st.st_size and hit[1] == st.st_mtime_ns:
            return hit[2]
        try:
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            digest = h.hexdigest()
        except OSError:
            return None
        self._cache[key] = (st.st_size, st.st_mtime_ns, digest)
        return digest


def find_hash_target(pid: int, pname: str, exe: str, cmd_list: list) -> str:
    """For interpreters, attest the script being run rather than python.exe/node.exe."""
    if (pname or "").lower() not in INTERPRETER_NAMES or not cmd_list:
        return exe
    cwd = None
    for arg in cmd_list[1:]:
        if not arg or arg.startswith("-"):
            continue
        p = Path(arg)
        if p.suffix.lower() not in SCRIPT_EXTS:
            continue
        if not p.is_absolute():
            if cwd is None:
                try:
                    cwd = psutil.Process(pid).cwd()
                except Exception:
                    cwd = ""
            if not cwd:
                continue
            p = Path(cwd) / p
        try:
            if p.is_file():
                return str(p.resolve())
        except OSError:
            continue
    return exe


# =================================================================================
# SECURITY ENGINE
# =================================================================================
class SecurityEngine:
    def __init__(self, config, logger, store, intel, cb, state_path: Path, state_key: bytes):
        self.config = config
        self.logger = logger
        self.store = store
        self.intel = intel
        self.cb = cb
        self.guard = NetGuard(logger, intel, cb)
        self.records: dict = {}         # uid -> SessionRecord
        self._by_pid: dict = {}         # pid -> uid of the newest record for that PID
        self._handled: dict = {}        # pid -> create_time of processes already killed / kill-failed
        self._lock = threading.RLock()
        self._run = False
        self._hasher = FileHasher()
        self._state_path = Path(state_path)
        self._state_key = state_key
        self._baselines = self._load_baselines()
        self._class_cache: dict = {}
        self._err_last: dict = {}
        self.last_scan = 0.0
        self.scan_ms = 0
        self.last_error = ""
        self.scan_count = 0

    # ── Baselines (signed) ──
    def _load_baselines(self) -> dict:
        self.baseline_status = "new"
        if not self._state_path.exists():
            return {}
        try:
            obj, status = signed_loads(self._state_path.read_text(encoding="utf-8"), self._state_key)
        except OSError:
            obj, status = None, "tampered"
        if status == "ok" and isinstance(obj, dict):
            self.baseline_status = "ok"
            return obj.get("baselines", {})
        if status == "unsigned" and isinstance(obj, dict) and all(isinstance(v, str) for v in obj.values()):
            # v5.0 format {path: sha256}: import, but mark as not verified.
            self.baseline_status = "migrated"
            return {k: {"sha256": v, "signer": "", "first_seen": "", "trusted_by": "legacy-import"}
                    for k, v in obj.items()}
        quarantine(self._state_path)
        self.baseline_status = "tampered"
        return {}

    def _save_baselines(self):
        try:
            atomic_write_text(self._state_path, signed_dumps({"baselines": self._baselines}, self._state_key))
        except OSError as e:
            self._error(f"Could not save hash baselines: {e}")

    # ── Logging helpers ──
    def _error(self, text: str):
        self.last_error = text
        now = time.time()
        if now - self._err_last.get(text, 0) > 60:
            self._err_last[text] = now
            msg = self.logger.log(f"ENGINE ERROR: {text}")
            self.cb("warn", {"record": None, "message": msg})

    # ── Record helpers ──
    def active_records(self) -> list:
        with self._lock:
            return [r for r in self.records.values() if r.status == "Active"]

    def all_records(self) -> list:
        with self._lock:
            return list(self.records.values())

    def get(self, uid):
        with self._lock:
            return self.records.get(uid)

    def _end_record(self, rec, reason: str, status: str = "Ended", event: str = "process_gone"):
        rec.status = status
        rec.ended = datetime.now()
        rec.end_reason = reason
        msg = self.logger.log(
            f"Session ended: {rec.label} PID {rec.pid} [T{rec.tier}] | {reason} | "
            f"Duration:{rec.duration_str()} | Score:{rec.score.intval}/100 ({rec.score.label}) | "
            f"Anomalies:{len(rec.anomalies)} | Child processes:{rec.children_total}")
        self.store.save(rec, force=True)
        if event:
            self.cb(event, {"record": rec, "message": msg})

    # ── Attestation ──
    def _attest(self, rec):
        rec.last_attest = time.time()
        target = rec.hash_target
        if not target:
            rec.hash_verified = False
            return
        digest = self._hasher.hash(target)
        if digest is None:
            rec.hash_verified = False
            if rec.tier != 3:
                rec.score.deduct("attestation_fail", f"could not read {target}")
            return
        key = target.lower()
        is_binary = key.endswith(EXE_SUFFIXES)
        base = self._baselines.get(key)
        if base is None:
            status, signer = winsys.authenticode(target) if is_binary else ("Script", "")
            self._baselines[key] = {"sha256": digest, "signer": signer if status == "Valid" else "",
                                    "first_seen": datetime.now().isoformat(timespec="seconds"),
                                    "trusted_by": "first-seen"}
            self._save_baselines()
            sig = f", signed by {signer}" if status == "Valid" and signer else f", signature: {status}"
            self.logger.log(f"Attestation: baseline recorded for {rec.label} PID {rec.pid} ({target}{sig})")
            rec.hash_verified = True
            return
        if base.get("sha256") == digest:
            if rec.hash_verified != "changed":
                rec.hash_verified = True
            rec.pending_hash = None
            return
        if rec.pending_hash == digest:
            return      # already reported, waiting for the user
        status, signer = winsys.authenticode(target) if is_binary else ("Script", "")
        signed_update = bool(base.get("signer")) and status == "Valid" and signer == base.get("signer")
        if rec.tier == 3 or signed_update:
            self._baselines[key] = {"sha256": digest, "signer": signer if status == "Valid" else base.get("signer", ""),
                                    "first_seen": datetime.now().isoformat(timespec="seconds"),
                                    "trusted_by": "signed-update" if signed_update else "cli-update"}
            self._save_baselines()
            rec.hash_verified = "changed"
            k = "hash_change_signed" if signed_update else "hash_change_cli"
            if rec.score.deduct(k, target):
                why = f"signed by the same publisher ({signer})" if signed_update else "AI CLI auto-update"
                rec.add_anomaly("hash_change", f"Binary updated — {why}")
                msg = self.logger.log(f"BINARY UPDATED [T{rec.tier} {rec.label} PID {rec.pid}]: {target} changed; "
                                      f"{why}. New baseline recorded. Score {rec.score.intval}/100")
                self.cb("warn", {"record": rec, "message": msg})
            return
        rec.hash_verified = False
        rec.pending_hash = digest
        rec.score.deduct("hash_tamper", target)
        rec.add_anomaly("hash_tamper", f"Binary changed; signature {status}{(' by ' + signer) if signer else ''}")
        enforce = self.config.enforce_tier(rec.tier)
        msg = self.logger.log(
            f"BINARY INTEGRITY ALERT [T{rec.tier} {rec.label} PID {rec.pid}]: {target} no longer matches its "
            f"baseline (signature: {status}). " + ("Terminating." if enforce else
                                                   "Monitor mode — not terminated.")
            + " If this is a legitimate update, use 'Trust current binary'.")
        self.cb("alert", {"record": rec, "message": msg})
        if enforce:
            self._terminate(rec, "Binary integrity violation (changed, not signed by the original publisher)")

    def trust_binary(self, uid) -> str:
        rec = self.get(uid)
        if not rec or not rec.hash_target:
            return "No binary to trust."
        digest = self._hasher.hash(rec.hash_target)
        if not digest:
            return "Could not read the file."
        key = rec.hash_target.lower()
        status, signer = winsys.authenticode(rec.hash_target) if key.endswith(EXE_SUFFIXES) else ("Script", "")
        self._baselines[key] = {"sha256": digest, "signer": signer if status == "Valid" else "",
                                "first_seen": datetime.now().isoformat(timespec="seconds"), "trusted_by": "user"}
        self._save_baselines()
        rec.pending_hash = None
        rec.hash_verified = True
        msg = self.logger.log(f"Operator trusted current binary for {rec.label} PID {rec.pid}: {rec.hash_target}")
        self.cb("info", {"record": rec, "message": msg})
        return "Current binary trusted; new baseline recorded."

    # ── I/O ──
    def _check_io(self, rec):
        if rec.tier == 3:
            return
        try:
            io = psutil.Process(rec.pid).io_counters()
        except (psutil.Error, AttributeError, NotImplementedError):
            return
        now = time.time()
        dt = now - rec.last_io_t
        if dt > 0 and (rec.last_io_r > 0 or rec.last_io_w > 0):
            rr = (io.read_bytes - rec.last_io_r) / dt / 1e6
            wr = (io.write_bytes - rec.last_io_w) / dt / 1e6
            spike = float(self.config.get("io_spike_mb"))
            warn = float(self.config.get("io_warn_mb"))
            if wr > spike:
                reason = f"I/O write spike W:{wr:.0f} MB/s (R:{rr:.0f} MB/s)"
                if rec.score.deduct("io_spike", reason):
                    rec.add_anomaly("io_spike", reason)
                    if self.config.enforce_tier(rec.tier):
                        self._terminate(rec, reason)
                    else:
                        msg = self.logger.log(f"I/O ALERT [T{rec.tier} {rec.label} PID {rec.pid}]: {reason} "
                                              f"(monitor mode, not terminated)")
                        self.cb("alert", {"record": rec, "message": msg})
            elif wr > warn or rr > spike:
                txt = f"High I/O R:{rr:.0f} W:{wr:.0f} MB/s"
                if rec.score.deduct("io_warn", txt):
                    rec.add_anomaly("io_warn", txt)
        rec.last_io_r, rec.last_io_w, rec.last_io_t = io.read_bytes, io.write_bytes, now

    # ── Termination ──
    @staticmethod
    def kill_tree(pid: int, create_time: float = 0.0) -> tuple:
        """Kill a process and all its descendants. Returns (all_gone, error_text)."""
        try:
            root = psutil.Process(pid)
            if create_time and abs(root.create_time() - create_time) > 1.0:
                return True, "PID now belongs to another process; nothing killed"
        except psutil.NoSuchProcess:
            return True, ""
        except psutil.Error as e:
            return False, str(e)
        try:
            procs = root.children(recursive=True)
        except psutil.Error:
            procs = []
        procs.append(root)
        errors = []
        for p in procs:
            try:
                p.kill()
            except psutil.NoSuchProcess:
                pass
            except psutil.Error as e:
                errors.append(f"{p.pid}: {e}")
        _, alive = psutil.wait_procs(procs, timeout=3)
        if alive:
            errors.append("still running: " + ", ".join(str(p.pid) for p in alive))
        return (not alive), "; ".join(errors)

    def _terminate(self, rec, reason: str, manual: bool = False):
        if rec.flagged:
            return
        rec.flagged = True
        with self._lock:
            self._handled[rec.pid] = rec.create_time
        ok, err = self.kill_tree(rec.pid, rec.create_time)
        status = "Killed" if ok else "Kill Failed"
        text = f"TERMINATED [T{rec.tier} {rec.tier_label} {rec.label} PID {rec.pid} + children] — {reason}"
        if not ok:
            text = f"KILL FAILED [T{rec.tier} {rec.label} PID {rec.pid}] — {reason} — {err}"
        msg = self.logger.log(text)
        if not manual and self.config.get("firewall_block_on_kill"):
            res = self.block_in_firewall(rec.uid)
            self.logger.log(f"Firewall block after enforcement: {res}")
        rec.status = status
        rec.ended = datetime.now()
        rec.end_reason = reason if ok else f"{reason} (kill failed: {err})"
        self.store.save(rec, force=True)
        self.cb("alert", {"record": rec, "message": msg})

    def kill_manual(self, uid):
        rec = self.get(uid)
        if not rec or rec.status != "Active":
            return
        threading.Thread(target=self._terminate, args=(rec, "Manual termination by operator", True),
                         daemon=True).start()

    def block_in_firewall(self, uid) -> str:
        rec = self.get(uid)
        if not rec or not rec.exe_path:
            return "No executable path known."
        if Path(rec.exe_path).name.lower() in INTERPRETER_NAMES:
            return (f"Refused: {Path(rec.exe_path).name} is a shared interpreter; blocking it would cut off "
                    f"every Python/Node program.")
        safe_label = "".join(ch if ch.isalnum() else "_" for ch in rec.label)[:30]
        rule = f"Sidekick Block {safe_label} {hashlib.sha256(rec.exe_path.lower().encode()).hexdigest()[:8]}"
        existing = [r for r in self.config.get("firewall_rules") if r.get("name") == rule]
        if existing:
            return f"Already blocked by rule '{rule}'."
        ok, out = winsys.firewall_block(rule, rec.exe_path)
        if not ok:
            return f"Firewall rule failed: {out or 'unknown error'}"
        rules = self.config.get("firewall_rules")
        rules.append({"name": rule, "program": rec.exe_path, "label": rec.label,
                      "created": datetime.now().isoformat(timespec="seconds")})
        self.config.update({"firewall_rules": rules})
        msg = self.logger.log(f"Windows Firewall: blocked outbound traffic for {rec.exe_path} (rule '{rule}')")
        self.cb("info", {"record": rec, "message": msg})
        return f"Outbound traffic blocked (rule '{rule}')."

    # ── Agent activity watch ──
    def _check_children(self, rec, desc: list, names: dict):
        current = set(desc)
        for pid in desc:
            if pid in rec.children:
                continue
            try:
                cmd_list = psutil.Process(pid).cmdline()
            except psutil.Error:
                cmd_list = []
            cmd = " ".join(cmd_list)
            name = names.get(pid, "?")
            red = redact_secrets(cmd)[:400]
            ts = datetime.now().strftime("%H:%M:%S")
            rec.children[pid] = {"name": name, "cmd": red, "seen": ts}
            rec.children_total += 1
            rec.child_history.append(f"[{ts}] {name}[{pid}] {red}")
            hits = scan_command(cmd)
            if not hits:
                continue
            for desc_text, pts in hits:
                rec.score.deduct(f"agent_cmd:{desc_text}", red[:80], pts=pts)
                rec.add_anomaly(f"cmd:{desc_text}", f"Suspicious child command: {desc_text}")
            sig = (tuple(d for d, _ in hits), red[:200])
            if sig in rec.alerted_cmds or len(rec.alerted_cmds) > 30:
                continue
            rec.alerted_cmds.add(sig)
            what = ", ".join(d for d, _ in hits)
            action = ""
            if self.config.get("kill_suspicious_children") and not self.config.get("monitor_only"):
                ok, err = self.kill_tree(pid)
                action = " — child process killed" if ok else f" — kill failed: {err}"
            msg = self.logger.log(
                f"AGENT ACTIVITY ALERT [T{rec.tier} {rec.label} PID {rec.pid}]: child {name}[{pid}] ran: "
                f"{red[:240]} → {what}{action}. Score {rec.score.intval}/100")
            self.guard.count_alert()
            self.cb("alert", {"record": rec, "message": msg})
        for pid in list(rec.children):
            if pid not in current:
                del rec.children[pid]

    # ── Classification ──
    def _classify(self, pid, ctime, pname, exe, ports, extra_ports) -> tuple:
        key = (pid, round(ctime or 0, 2))
        now = time.time()
        hit = self._class_cache.get(key)
        pname_l = (pname or "").lower()
        needs_cmd = pname_l in INTERPRETER_NAMES or pname_l in ("claude.exe", "claude")
        if hit is not None:
            tier, label, checked = hit
            # Name-based results never change; interpreter negatives are re-checked
            # periodically (an AI port may open after startup).
            if tier or not needs_cmd or now - checked < 10:
                return tier, label
        cmd = ""
        if needs_cmd:
            try:
                cmd = " ".join(psutil.Process(pid).cmdline())
            except psutil.Error:
                cmd = ""
        tier, label = classify_process(pname, exe, cmd, ports, extra_ports)
        self._class_cache[key] = (tier, label, now)
        return tier, label

    @staticmethod
    def _all_connections():
        by_pid: dict = {}
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.pid:
                    by_pid.setdefault(c.pid, []).append(c)
            return by_pid, True
        except (psutil.AccessDenied, OSError):
            return by_pid, False

    @staticmethod
    def _proc_connections(pid):
        try:
            p = psutil.Process(pid)
            try:
                return p.net_connections(kind="inet")
            except AttributeError:
                return p.connections(kind="inet")
        except psutil.Error:
            return []

    # ── Main scan ──
    def scan(self):
        t0 = time.time()
        cfg = self.config.snapshot()
        extra_ports = cfg.get("extra_ai_ports", [])
        info_map, parent_map, ctime_map, names = {}, {}, {}, {}
        for p in psutil.process_iter(["pid", "name", "exe", "ppid", "create_time"]):
            try:
                info = p.info
            except psutil.Error:
                continue
            pid = info["pid"]
            info_map[pid] = info
            parent_map[pid] = info.get("ppid") or 0
            ctime_map[pid] = info.get("create_time") or 0.0
            names[pid] = info.get("name") or "?"

        conns_by_pid, global_ok = self._all_connections()

        def conns_for(pid):
            if global_ok:
                return conns_by_pid.get(pid, [])
            return self._proc_connections(pid)

        def listening(pid):
            return [c.laddr.port for c in conns_for(pid) if c.laddr and c.status in LISTEN_STATES]

        children_map: dict = {}
        for pid, ppid in parent_map.items():
            # Guard against PID reuse in the parent chain: a child cannot predate its parent.
            if ppid and ppid in ctime_map and ppid != pid and ctime_map[pid] + 1 >= ctime_map[ppid]:
                children_map.setdefault(ppid, []).append(pid)

        alive = set()
        candidates = {}
        for pid, info in info_map.items():
            ctime = ctime_map[pid]
            pname = info.get("name") or ""
            exe = info.get("exe") or ""
            with self._lock:
                uid = self._by_pid.get(pid)
                existing = self.records.get(uid) if uid else None
                handled_ct = self._handled.get(pid)
            if handled_ct is not None and (not handled_ct or not ctime or abs(handled_ct - ctime) < 1.0):
                # Already terminated (or kill failed) — never re-detect the same process.
                # (v5.0 created a new session and retried the kill every scan.)
                continue
            if existing is not None and existing.matches(ctime):
                if existing.status == "Active":
                    alive.add(existing.uid)
                # Killed / Kill Failed / Ended for this same process: already handled.
                # (v5.0 re-detected it here and created a new session every scan.)
                continue
            if existing is not None and existing.status == "Active":
                self._end_record(existing, "Process exited (PID reused by another process)")
            try:
                tier, label = self._classify(pid, ctime, pname, exe, listening(pid) if
                                             pname.lower() in INTERPRETER_NAMES else [], extra_ports)
            except Exception as e:
                self._error(f"classify {pid}: {e}")
                continue
            if tier:
                candidates[pid] = (pname, exe, ctime, tier, label)

        # Tracked tiers by PID (active records + new candidates), for ancestor checks.
        with self._lock:
            tracked = {r.pid: r.tier for r in self.records.values()
                       if r.status == "Active" and r.uid in alive}
        tracked.update({pid: c[3] for pid, c in candidates.items()})

        def tracked_ancestor_tier(pid):
            seen, cur = {pid}, parent_map.get(pid, 0)
            child_ct = ctime_map.get(pid, 0)
            while cur and cur not in seen and cur in ctime_map:
                if ctime_map[cur] > child_ct + 1:
                    return None    # parent PID was reused after the child started
                if cur in tracked:
                    return tracked[cur]
                seen.add(cur)
                child_ct = ctime_map[cur]
                cur = parent_map.get(cur, 0)
            return None

        for pid, (pname, exe, ctime, tier, label) in candidates.items():
            anc = tracked_ancestor_tier(pid)
            # Children are folded into their ancestor's session, except an AI server or
            # script launched by an AI CLI, which gets its own record and its own policy.
            if anc is not None and not (anc == 3 and tier != 3):
                continue
            try:
                cmd_list = psutil.Process(pid).cmdline()
            except psutil.Error:
                cmd_list = []
            target = find_hash_target(pid, pname, exe, cmd_list)
            rec = SessionRecord(pid, pname, label, exe, redact_secrets(" ".join(cmd_list)), tier,
                                create_time=ctime, hash_target=target)
            with self._lock:
                self.records[rec.uid] = rec
                self._by_pid[pid] = rec.uid
            alive.add(rec.uid)
            parent = f" (started by tracked agent, T{anc})" if anc is not None else ""
            msg = self.logger.log(f"Detected: {label} PID {pid} [T{tier}:{TIER_LABELS[tier]}]{parent}"
                                  + (f" — {exe}" if exe else ""))
            self.store.save(rec, force=True)
            self.cb("new_process", {"record": rec, "message": msg})

        # Update every live session.
        with self._lock:
            live = [r for r in self.records.values() if r.status == "Active" and r.uid in alive]
            own_pids = {r.pid for r in live}
        now = time.time()
        attest_every = float(cfg.get("attest_interval", 30.0))
        for rec in live:
            try:
                if rec.hash_verified is None or now - rec.last_attest >= attest_every:
                    self._attest(rec)
                if rec.status != "Active":
                    continue
                desc, stack = [], list(children_map.get(rec.pid, []))
                while stack:
                    c = stack.pop()
                    if c in own_pids:
                        continue          # tracked separately
                    desc.append(c)
                    stack.extend(children_map.get(c, []))
                self._check_children(rec, desc, names)
                conns = [(pid, names.get(pid, "?"), c) for pid in [rec.pid] + desc for c in conns_for(pid)]
                net_state, reason = self.guard.inspect(rec, conns, self.config.enforce_tier(rec.tier))
                rec.network_state = net_state
                if reason:
                    self._terminate(rec, reason)
                    continue
                self._check_io(rec)
                if now - rec.last_recover > 15:
                    if not rec.network_state.startswith("⚠"):
                        rec.score.recover(0.3)
                    rec.last_recover = now
                self.store.save(rec)
            except Exception as e:
                self._error(f"update {rec.label} PID {rec.pid}: {e}")

        # Sessions whose process is gone.
        with self._lock:
            gone = [r for r in self.records.values() if r.status == "Active" and r.uid not in alive]
        for rec in gone:
            self._end_record(rec, "Process exited normally")

        self._housekeeping(info_map, ctime_map, cfg)
        self.scan_ms = int((time.time() - t0) * 1000)
        self.last_scan = time.time()
        self.scan_count += 1

    def _housekeeping(self, info_map, ctime_map, cfg):
        # Drop classification cache entries for processes that no longer exist.
        if len(self._class_cache) > 2000 or self.scan_count % 20 == 0:
            live_keys = {(pid, round(ct or 0, 2)) for pid, ct in ctime_map.items()}
            for k in [k for k in self._class_cache if k not in live_keys]:
                del self._class_cache[k]
        # Forget handled (killed) processes once they are really gone.
        with self._lock:
            for pid in [p for p, ct in self._handled.items()
                        if p not in ctime_map or abs(ctime_map[p] - ct) >= 1.0]:
                del self._handled[pid]
        # Remove ended sessions from the live view after the configured time.
        ttl = float(cfg.get("ended_row_ttl_min", 15)) * 60
        if ttl > 0:
            cutoff = datetime.now().timestamp() - ttl
            with self._lock:
                old = [r.uid for r in self.records.values()
                       if r.status != "Active" and r.ended and r.ended.timestamp() < cutoff]
            for uid in old:
                self.remove(uid)

    def remove(self, uid):
        with self._lock:
            rec = self.records.pop(uid, None)
            if rec and self._by_pid.get(rec.pid) == uid:
                self._by_pid.pop(rec.pid, None)
        if rec:
            self.cb("removed", {"uid": uid})

    def clear_ended(self) -> int:
        with self._lock:
            dead = [r.uid for r in self.records.values() if r.status != "Active"]
        for uid in dead:
            self.remove(uid)
        return len(dead)

    # ── Lifecycle ──
    def start(self):
        self._run = True
        threading.Thread(target=self._loop, daemon=True, name="scan").start()

    def _loop(self):
        while self._run:
            try:
                self.scan()
            except Exception as e:
                self._error(f"scan failed: {e}")
            time.sleep(max(1.0, float(self.config.get("scan_interval") or 3.0)))

    def stop(self):
        self._run = False
        for rec in self.active_records():
            self._end_record(rec, "Monitoring stopped (Sidekick closed)", event=None)
