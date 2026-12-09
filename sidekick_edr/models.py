"""Safety score and per-session record."""
import itertools
import threading
import time
from collections import deque
from datetime import datetime

from .detection import TIER_COLORS, TIER_LABELS

_uid_counter = itertools.count(1)


class SafetyScore:
    DEDUCTIONS = {
        "hash_tamper":         50,
        "hash_change_cli":     20,
        "hash_change_signed":   5,
        "unknown_ext_server":  40,
        "unknown_ext_cli":     25,
        "known_ext_server":     5,
        "io_spike":            35,
        "io_warn":              8,
        "attestation_fail":    10,
        "agent_cmd":           20,
    }
    BANDS = [(85, "SAFE", "#00E87A"), (65, "LOW RISK", "#7DE800"), (40, "SUSPICIOUS", "#FFB830"),
             (20, "DANGEROUS", "#FF6020"), (0, "CRITICAL", "#FF3355")]

    def __init__(self):
        self.value: float = 100.0
        self._fired: set = set()
        self._lock = threading.Lock()
        self.log: list = []

    def deduct(self, key: str, note: str = "", pts: float = None) -> bool:
        base = key.split(":")[0]
        with self._lock:
            if key in self._fired:
                return False
            self._fired.add(key)
            pts = self.DEDUCTIONS.get(base, 5) if pts is None else pts
            self.value = max(0.0, self.value - pts)
            ts = datetime.now().strftime("%H:%M:%S")
            self.log.append(f"[{ts}] -{pts:g}pts  {key}  {note}".strip())
            return True

    def recover(self, pts: float = 0.3) -> bool:
        with self._lock:
            if self.value >= 100.0:
                return False
            self.value = min(100.0, self.value + pts)
            return True

    @property
    def intval(self) -> int:
        return int(round(self.value))

    @classmethod
    def band(cls, v: float) -> tuple:
        for floor, label, color in cls.BANDS:
            if v >= floor:
                return label, color
        return cls.BANDS[-1][1], cls.BANDS[-1][2]

    @property
    def label(self) -> str:
        return self.band(self.value)[0]

    @staticmethod
    def color_for(v: float) -> str:
        return SafetyScore.band(v)[1]

    @property
    def color(self) -> str:
        return self.color_for(self.value)


class SessionRecord:
    def __init__(self, pid, name, label, exe, cmdline, tier, create_time=0.0, hash_target=""):
        self.uid = f"{pid}-{next(_uid_counter)}"
        self.pid = pid
        self.name = name
        self.label = label
        self.exe_path = exe
        self.cmdline = cmdline            # already redacted
        self.tier = tier
        self.create_time = create_time
        self.hash_target = hash_target or exe
        self.started = datetime.now()
        self.started_key = self.started.isoformat()
        self.ended = None
        self.end_reason = "Running"
        self.score = SafetyScore()
        self.hash_verified = None         # None | True | False | "changed"
        self.pending_hash = None          # digest awaiting user trust after a tamper alert
        self.last_attest = 0.0
        self.network_state = "Scanning"
        self.current_conns: list = []
        self.active_ports: list = []
        self.ext_conns: list = []
        self.seen_conns: set = set()
        self.status = "Active"
        self.last_io_r = 0
        self.last_io_w = 0
        self.last_io_t = time.time()
        self.last_recover = time.time()
        self.flagged = False
        self.anomalies: list = []
        self._anomaly_keys: set = set()
        self.children: dict = {}          # pid -> {"name", "cmd", "seen"}
        self.child_history = deque(maxlen=50)
        self.children_total = 0
        self.alerted_cmds: set = set()
        self._last_saved_snapshot = None
        self._last_db_write = 0.0

    def matches(self, create_time: float) -> bool:
        return not self.create_time or not create_time or abs(self.create_time - create_time) < 1.0

    def add_anomaly(self, key: str, text: str) -> bool:
        if key not in self._anomaly_keys:
            self._anomaly_keys.add(key)
            self.anomalies.append(text)
            return True
        return False

    @property
    def tier_label(self):
        return TIER_LABELS.get(self.tier, "?")

    @property
    def tier_color(self):
        return TIER_COLORS.get(self.tier, "#666")

    def duration_secs(self) -> int:
        end = self.ended or datetime.now()
        return max(0, int((end - self.started).total_seconds()))

    def duration_str(self):
        return fmt_duration(self.duration_secs())

    def to_dict(self):
        return {
            "pid": self.pid, "name": self.name, "label": self.label,
            "exe": self.exe_path, "tier": self.tier, "cmdline": self.cmdline[:400],
            "started": self.started_key,
            "ended": self.ended.isoformat() if self.ended else None,
            "end_reason": self.end_reason, "status": self.status,
            "score": self.score.intval, "score_label": self.score.label,
            "score_log": self.score.log[-20:],
            "anomalies": list(self.anomalies), "hash_ok": str(self.hash_verified),
            "hash_target": self.hash_target,
            "active_ports": list(self.active_ports), "ext_conns": self.ext_conns[:12],
            "children_total": self.children_total,
            "child_history": list(self.child_history)[-20:],
        }


def fmt_duration(secs: int) -> str:
    h, r = divmod(max(0, int(secs)), 3600)
    m, s = divmod(r, 60)
    if h:
        return f"{h}h {m}m {s}s"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"
