"""Sidekick EDR desktop UI (customtkinter + ttk.Treeview tables)."""
import csv
import ipaddress
import json
import re
import sys
import threading
import time
import tkinter as tk
import traceback
from collections import deque
from datetime import datetime
from tkinter import filedialog, messagebox, simpledialog, ttk

import customtkinter as ctk

from . import APP_NAME, VERSION, paths, winsys
from .detection import TIER_COLORS, TIER_LABELS
from .engine import SecurityEngine
from .models import SafetyScore, fmt_duration

BG_DARK = "#0A0C11"; BG_PANEL = "#10131A"; BG_CARD = "#141820"
BG_ROW = "#181C26"; BG_HEAD = "#0D1016"
ACCENT = "#00C8FF"; ACCENT2 = "#005F88"
KILL_C = "#FF3355"; WARN_C = "#FFB830"; OK_C = "#00E87A"
TEXT_PRI = "#DDE3F0"; TEXT_SEC = "#8090A8"; TEXT_DIM = "#4A5470"
BORDER = "#1C2235"; KYBER_C = "#B060FF"

FM = ("Consolas", 11); FMS = ("Consolas", 10); FMT = ("Consolas", 9, "bold")
FT = ("Segoe UI", 10); FTB = ("Segoe UI", 10, "bold")

LOG_MAX_LINES = 1500
_LOG_TS = re.compile(r"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] ")
CLIPBOARD_CLEAR_MS = 20000

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


def _band_tag(score) -> str:
    return "b_" + SafetyScore.band(score)[0].replace(" ", "_")


class SidekickApp(ctk.CTk):
    def __init__(self, svc, smoke_test: float = 0.0):
        super().__init__()
        self.svc = svc
        self.cfg = svc.config
        self.logger = svc.logger
        self.store = svc.store
        self.intel = svc.intel
        self.vault = svc.vault
        self.engine = SecurityEngine(self.cfg, self.logger, self.store, self.intel, self._on_event,
                                     paths.STATE_FILE, svc.state_key)
        self.exit_code = 0
        self._smoke = smoke_test
        self._ui_errors = 0
        self._eq = deque()
        self._eq_lock = threading.Lock()
        self._popups: dict = {}
        self._live_cache: dict = {}
        self._attached: set = set()
        self._sort = None
        self._hist_sort = None
        self._banner_after = None
        self._banner_uid = None
        self._vault_refresh = None
        self._hist_dirty = True
        self._closing = False

        self.title(f"{APP_NAME}  v{VERSION}")
        # customtkinter scales geometry by the DPI factor, so size in logical units.
        wscale = ctk.ScalingTracker.get_window_scaling(self) or 1.0
        sw, sh = int(self.winfo_screenwidth() / wscale), int(self.winfo_screenheight() / wscale)
        w, h = min(1400, sw - 60), min(900, sh - 90)
        self.geometry(f"{w}x{h}+{max(0, (sw - w) // 2)}+{max(0, (sh - h) // 3)}")
        self.minsize(min(1000, sw - 40), min(620, sh - 80))
        self.configure(fg_color=BG_DARK)
        ico = paths.APP_DIR / "sidekick.ico"
        if ico.exists():
            try:
                self.iconbitmap(str(ico))
            except Exception:
                pass
        self.vault.set_callback(self._on_vault_event)
        self._scale = ctk.ScalingTracker.get_widget_scaling(self)
        self._style_tables()
        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self._start()
        self.after(250, self._poll)
        self.after(1000, self._tick)
        if smoke_test:
            self.after(1500, self._smoke_open_everything)
            self.after(int(smoke_test * 1000), self._smoke_finish)

    # ═════════════════════════════════════════════════════════════════════════
    # Layout
    # ═════════════════════════════════════════════════════════════════════════
    def _style_tables(self):
        st = ttk.Style(self)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        rh = int(28 * self._scale)
        st.configure("SK.Treeview", background=BG_CARD, fieldbackground=BG_CARD, foreground=TEXT_PRI,
                     rowheight=rh, font=FMS, borderwidth=0, relief="flat")
        st.configure("SK.Treeview.Heading", background=BG_HEAD, foreground=TEXT_SEC, font=FMT,
                     relief="flat", borderwidth=0, padding=(6, 4))
        st.map("SK.Treeview", background=[("selected", ACCENT2)], foreground=[("selected", TEXT_PRI)])
        st.map("SK.Treeview.Heading", background=[("active", BG_ROW)], foreground=[("active", TEXT_PRI)])
        st.layout("SK.Treeview", [("SK.Treeview.treearea", {"sticky": "nswe"})])

    def _make_tree(self, parent, columns, on_sort=None):
        frame = ctk.CTkFrame(parent, fg_color=BG_CARD, corner_radius=6)
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)
        tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings",
                            style="SK.Treeview", selectmode="browse")
        for key, title, width, anchor in columns:
            tree.heading(key, text=title, anchor="w",
                         command=(lambda k=key: on_sort(k)) if on_sort else "")
            tree.column(key, width=int(width * self._scale), minwidth=40, anchor=anchor, stretch=True)
        sb = ctk.CTkScrollbar(frame, command=tree.yview, button_color=BORDER, button_hover_color=ACCENT2)
        tree.configure(yscrollcommand=sb.set)
        tree.grid(row=0, column=0, sticky="nsew", padx=(6, 0), pady=6)
        sb.grid(row=0, column=1, sticky="ns", pady=6)
        for _floor, label, color in SafetyScore.BANDS:
            tree.tag_configure("b_" + label.replace(" ", "_"), foreground=color)
        tree.tag_configure("ended", foreground=TEXT_DIM)
        tree.tag_configure("killed", foreground=KILL_C)
        tree.tag_configure("ALLOW", foreground=TEXT_SEC)
        tree.tag_configure("ALERT", foreground=WARN_C)
        tree.tag_configure("BLOCK", foreground=KILL_C)
        return frame, tree

    def _build_ui(self):
        self.grid_columnconfigure(0, weight=1)
        for r, wt in [(0, 0), (1, 0), (2, 0), (3, 0), (4, 3), (5, 1)]:
            self.grid_rowconfigure(r, weight=wt)
        self._build_header()
        self._build_statbar()
        self._build_toolbar()
        self._build_banner()
        self._build_live()
        self._build_history()
        self._build_terminal()
        self._build_menu()

    def _btn(self, parent, text, cmd, color=TEXT_SEC, width=96):
        return ctk.CTkButton(parent, text=text, width=width, height=30, font=FTB, fg_color=BG_CARD,
                             border_color=BORDER, border_width=1, hover_color="#1E2433",
                             text_color=color, command=cmd)

    def _build_header(self):
        f = ctk.CTkFrame(self, fg_color=BG_PANEL, corner_radius=0)
        f.grid(row=0, column=0, sticky="ew")
        f.grid_columnconfigure(1, weight=1)
        logo = ctk.CTkFrame(f, fg_color="transparent")
        logo.grid(row=0, column=0, padx=(18, 10), pady=8, sticky="w")
        ctk.CTkLabel(logo, text="⬡", font=("Segoe UI Symbol", 28), text_color=ACCENT).grid(row=0, column=0, rowspan=2, padx=(0, 12))
        title = ctk.CTkFrame(logo, fg_color="transparent")
        title.grid(row=0, column=1, sticky="w")
        ctk.CTkLabel(title, text="SIDEKICK EDR", font=("Consolas", 17, "bold"), text_color=TEXT_PRI).pack(side="left")
        ctk.CTkLabel(title, text=f"  v{VERSION}", font=FT, text_color=TEXT_SEC).pack(side="left", padx=(0, 12))
        self._mode_btn = ctk.CTkButton(title, text="", width=120, height=24, font=FTB, corner_radius=12,
                                       command=self._toggle_mode)
        self._mode_btn.pack(side="left", padx=4)
        if not self.svc.is_admin:
            ctk.CTkLabel(title, text=" LIMITED: not elevated ", font=FTB, text_color=BG_DARK, fg_color=WARN_C,
                         corner_radius=10, height=24).pack(side="left", padx=6)
        self._status_lbl = ctk.CTkLabel(logo, text="● STARTING", font=("Consolas", 11, "bold"), text_color=WARN_C)
        self._status_lbl.grid(row=1, column=1, sticky="w")
        self._update_mode_badge()

        ctrl = ctk.CTkFrame(f, fg_color="transparent")
        ctrl.grid(row=0, column=2, padx=14)
        for i, (t, cmd, color) in enumerate([
            ("Audit Log", self._show_logs, TEXT_SEC), ("Net Guard", self._show_netguard, ACCENT),
            ("Vault", self._open_vault, KYBER_C), ("Settings", self._open_settings, TEXT_SEC),
            ("Export", self._export_history, TEXT_SEC), ("Clear Ended", self._clear_ended, TEXT_SEC)]):
            self._btn(ctrl, t, cmd, color, width=92).grid(row=0, column=i, padx=2)

    def _build_statbar(self):
        f = ctk.CTkFrame(self, fg_color=BG_PANEL, corner_radius=0)
        f.grid(row=1, column=0, sticky="ew", pady=(1, 0))
        items = [("MONITORED", "st_mon", ACCENT), ("ACTIVE", "st_act", ACCENT), ("ALERTS", "st_alr", WARN_C),
                 ("TERMINATED", "st_blk", KILL_C), ("CONNECTIONS CHECKED", "st_mit", ACCENT),
                 ("AVG SCORE", "st_avg", OK_C), ("VAULT KEYS", "st_vlt", KYBER_C)]
        for i, (lbl, attr, color) in enumerate(items):
            f.grid_columnconfigure(i, weight=1)
            sf = ctk.CTkFrame(f, fg_color="transparent")
            sf.grid(row=0, column=i, padx=14, pady=6, sticky="w")
            ctk.CTkLabel(sf, text=lbl, font=FMT, text_color=TEXT_DIM).grid(row=0, sticky="w")
            v = ctk.CTkLabel(sf, text="0", font=("Consolas", 17, "bold"), text_color=color)
            v.grid(row=1, sticky="w")
            setattr(self, attr, v)

    def _build_toolbar(self):
        f = ctk.CTkFrame(self, fg_color=BG_PANEL, corner_radius=0)
        f.grid(row=2, column=0, sticky="ew", pady=(1, 0))
        self._tab_live = ctk.CTkButton(f, text="LIVE MONITOR", width=130, height=28, font=FTB, corner_radius=4,
                                       command=lambda: self._switch_tab("live"))
        self._tab_live.pack(side="left", padx=(14, 3), pady=6)
        self._tab_hist = ctk.CTkButton(f, text="SESSION HISTORY", width=140, height=28, font=FTB, corner_radius=4,
                                       command=lambda: self._switch_tab("history"))
        self._tab_hist.pack(side="left", padx=3, pady=6)

        # (CTkEntry placeholders don't work together with a textvariable, so read the entry directly.)
        self._search_entry = ctk.CTkEntry(f, width=220, height=28, font=FMS, fg_color=BG_CARD,
                                          border_color=BORDER, placeholder_text="Search agent, PID, network…")
        self._search_entry.pack(side="left", padx=(18, 6))
        self._search_entry.bind("<KeyRelease>", lambda e: self._filters_changed())
        self._tier_var = tk.StringVar(value="All tiers")
        ctk.CTkOptionMenu(f, variable=self._tier_var, width=150, height=28, font=FMS, fg_color=BG_CARD,
                          button_color=BORDER, button_hover_color=ACCENT2, dropdown_font=FMS,
                          values=["All tiers"] + [f"T{t} {lbl}" for t, lbl in TIER_LABELS.items()],
                          command=lambda _v: self._filters_changed()).pack(side="left", padx=6)
        self._show_ended = tk.BooleanVar(value=True)
        self._ended_chk = ctk.CTkCheckBox(f, text="Show ended", variable=self._show_ended, font=FT,
                                          text_color=TEXT_SEC, command=self._filters_changed,
                                          checkbox_width=18, checkbox_height=18)
        self._ended_chk.pack(side="left", padx=10)

        legend = ctk.CTkFrame(f, fg_color="transparent")
        legend.pack(side="right", padx=14)
        for t, lbl in TIER_LABELS.items():
            ctk.CTkLabel(legend, text=f"■ T{t} {lbl}", font=FMT, text_color=TIER_COLORS[t]).pack(side="left", padx=6)
        self._switch_tab("live")

    def _build_banner(self):
        self._banner = ctk.CTkFrame(self, fg_color="#3A0E18", corner_radius=0, border_color=KILL_C, border_width=1)
        self._banner.grid(row=3, column=0, sticky="ew")
        self._banner.grid_columnconfigure(0, weight=1)
        self._banner_lbl = ctk.CTkLabel(self._banner, text="", font=FTB, text_color="#FFD0D8", anchor="w",
                                        justify="left", wraplength=1000)
        self._banner_lbl.grid(row=0, column=0, sticky="ew", padx=14, pady=6)
        self._btn(self._banner, "Details", self._banner_details, KILL_C, 80).grid(row=0, column=1, padx=4)
        self._btn(self._banner, "Dismiss", self._hide_banner, TEXT_SEC, 80).grid(row=0, column=2, padx=(4, 10))
        self._banner.grid_remove()

    LIVE_COLS = [("score", "SCORE", 105, "w"), ("tier", "TIER", 100, "w"), ("agent", "AGENT", 210, "w"),
                 ("pid", "PID", 65, "w"), ("kids", "CHILD PROCS", 105, "w"), ("dur", "DURATION", 80, "w"),
                 ("attest", "ATTESTATION", 105, "w"), ("net", "NETWORK", 200, "w"), ("status", "STATUS", 95, "w")]

    def _build_live(self):
        self._live_outer, self._live = self._make_tree(self, self.LIVE_COLS, self._sort_live)
        self._live_outer.grid(row=4, column=0, sticky="nsew", padx=12, pady=(8, 4))
        self._live_empty = ctk.CTkLabel(
            self._live_outer, font=FMS, text_color=TEXT_SEC, fg_color=BG_CARD, justify="center",
            text=("No AI processes detected yet — Sidekick is watching.\n\n"
                  "Detection: binary name · AI launch keywords · CLI path markers · AI ports\n"
                  "Net Guard checks every connection of each agent and its child processes.\n"
                  "Double-click a row for details · right-click for actions"))
        self._live_empty.place(relx=0.5, rely=0.5, anchor="center")
        self._live.bind("<Double-1>", lambda e: self._open_details(self._live.focus()))
        self._live.bind("<Return>", lambda e: self._open_details(self._live.focus()))
        self._live.bind("<Button-3>", self._live_context)

    HIST_COLS = [("agent", "AGENT", 170, "w"), ("tier", "TIER", 55, "w"), ("pid", "PID", 65, "w"),
                 ("started", "STARTED", 140, "w"), ("ended", "ENDED", 140, "w"), ("dur", "DURATION", 80, "w"),
                 ("reason", "END REASON", 230, "w"), ("score", "FINAL SCORE", 130, "w"), ("anom", "ANOMALIES", 80, "w")]

    def _build_history(self):
        self._hist_outer, self._hist = self._make_tree(self, self.HIST_COLS, self._sort_history)
        self._hist_outer.grid(row=4, column=0, sticky="nsew", padx=12, pady=(8, 4))
        self._hist_outer.grid_remove()
        self._hist_empty = ctk.CTkLabel(self._hist_outer, text="No session history yet.", font=FM,
                                        text_color=TEXT_SEC, fg_color=BG_CARD)
        self._hist.bind("<Double-1>", lambda e: self._open_history_detail(self._hist.focus()))
        self._hist_rows: dict = {}

    def _build_terminal(self):
        outer = ctk.CTkFrame(self, fg_color=BG_PANEL, corner_radius=0)
        outer.grid(row=5, column=0, sticky="nsew", pady=(1, 0))
        outer.grid_rowconfigure(1, weight=1)
        outer.grid_columnconfigure(0, weight=1)
        hf = ctk.CTkFrame(outer, fg_color="transparent")
        hf.grid(row=0, column=0, sticky="ew", padx=16, pady=(6, 0))
        ctk.CTkLabel(hf, text="ACTIVITY LOG", font=FMT, text_color=TEXT_SEC).pack(side="left")
        ctk.CTkLabel(hf, text="  ·  also written to the encrypted, tamper-evident audit log",
                     font=FT, text_color=TEXT_DIM).pack(side="left")
        self._term = ctk.CTkTextbox(outer, fg_color=BG_DARK, text_color=OK_C, font=FMS, state="disabled",
                                    border_color=BORDER, border_width=1, wrap="word",
                                    scrollbar_button_color=BORDER, scrollbar_button_hover_color=ACCENT2)
        self._term.grid(row=1, column=0, sticky="nsew", padx=12, pady=(2, 10))
        for tag, color in [("alert", KILL_C), ("info", OK_C), ("warn", WARN_C), ("dim", TEXT_SEC),
                           ("vault", KYBER_C)]:
            self._term.tag_config(tag, foreground=color)

    def _build_menu(self):
        m = tk.Menu(self, tearoff=0, bg=BG_CARD, fg=TEXT_PRI, activebackground=ACCENT2,
                    activeforeground=TEXT_PRI, font=FT, bd=0)
        m.add_command(label="Details…", command=lambda: self._open_details(self._live.focus()))
        m.add_separator()
        m.add_command(label="Kill process tree…", command=lambda: self._confirm_kill(self._live.focus()))
        m.add_command(label="Trust current binary…", command=lambda: self._confirm_trust(self._live.focus()))
        m.add_command(label="Block in Windows Firewall…", command=lambda: self._confirm_block(self._live.focus()))
        m.add_separator()
        m.add_command(label="Copy PID", command=lambda: self._copy_field(self._live.focus(), "pid"))
        m.add_command(label="Copy command line", command=lambda: self._copy_field(self._live.focus(), "cmd"))
        self._live_menu = m

    # ═════════════════════════════════════════════════════════════════════════
    # Tabs, filters, sorting
    # ═════════════════════════════════════════════════════════════════════════
    def _switch_tab(self, name: str):
        self._tab = name
        on = dict(fg_color=ACCENT2, hover_color=ACCENT2, text_color=TEXT_PRI)
        off = dict(fg_color=BG_CARD, hover_color="#1E2433", text_color=TEXT_SEC)
        self._tab_live.configure(**(on if name == "live" else off))
        self._tab_hist.configure(**(on if name == "history" else off))
        if not hasattr(self, "_live_outer"):
            return
        if name == "live":
            self._hist_outer.grid_remove()
            self._live_outer.grid()
        else:
            self._live_outer.grid_remove()
            self._hist_outer.grid()
            self._refresh_history()

    def _search_text(self) -> str:
        return self._search_entry.get() if hasattr(self, "_search_entry") else ""

    def _tier_filter(self):
        v = self._tier_var.get()
        return int(v[1]) if v.startswith("T") else None

    def _filters_changed(self):
        if not hasattr(self, "_live"):
            return
        self._refresh_live()
        if self._tab == "history":
            if getattr(self, "_hist_after", None):
                self.after_cancel(self._hist_after)
            self._hist_after = self.after(300, self._refresh_history)

    def _rec_visible(self, rec) -> bool:
        tier = self._tier_filter()
        if tier and rec.tier != tier:
            return False
        if not self._show_ended.get() and rec.status != "Active":
            return False
        q = self._search_text().strip().lower()
        if q:
            hay = f"{rec.label} {rec.name} {rec.pid} {rec.network_state} {rec.status}".lower()
            return q in hay
        return True

    def _sort_live(self, col):
        asc = not (self._sort and self._sort[0] == col and self._sort[1])
        self._sort = (col, asc)
        for key, title, _w, _a in self.LIVE_COLS:
            arrow = (" ▲" if asc else " ▼") if key == col else ""
            self._live.heading(key, text=title + arrow)
        self._refresh_live()

    def _live_sort_key(self, rec, col):
        return {
            "score": rec.score.value, "tier": rec.tier, "agent": rec.label.lower(), "pid": rec.pid,
            "kids": len(rec.children), "dur": rec.duration_secs(), "attest": str(rec.hash_verified),
            "net": rec.network_state, "status": rec.status,
        }.get(col, 0)

    def _sort_history(self, col):
        asc = not (self._hist_sort and self._hist_sort[0] == col and self._hist_sort[1])
        self._hist_sort = (col, asc)
        for key, title, _w, _a in self.HIST_COLS:
            arrow = (" ▲" if asc else " ▼") if key == col else ""
            self._hist.heading(key, text=title + arrow)
        self._refresh_history()

    # ═════════════════════════════════════════════════════════════════════════
    # Live table
    # ═════════════════════════════════════════════════════════════════════════
    @staticmethod
    def _attest_text(rec) -> str:
        hv = rec.hash_verified
        if hv is True:
            return "✓ Verified"
        if hv == "changed":
            return "⚡ Updated"
        if hv is False:
            return "✗ CHANGED" if rec.pending_hash else "✗ Unreadable"
        return "Hashing…"

    def _row(self, rec):
        status = {"Active": "● Active", "Killed": "◼ Killed", "Kill Failed": "◼ Kill failed",
                  "Ended": "○ Ended"}.get(rec.status, rec.status)
        vals = (f"{rec.score.intval:>3}  {rec.score.label}", f"T{rec.tier} {rec.tier_label}",
                f"{rec.label}  ·  {rec.name}", rec.pid, f"{len(rec.children)}  ({rec.children_total} total)",
                rec.duration_str(), self._attest_text(rec), rec.network_state[:70], status)
        if rec.status in ("Killed", "Kill Failed"):
            tags = ("killed",)
        elif rec.status != "Active":
            tags = ("ended",)
        else:
            tags = (_band_tag(rec.score.value),)
        return vals, tags

    def _refresh_live(self):
        tree = self._live
        recs = self.engine.all_records()
        for rec in recs:
            vals, tags = self._row(rec)
            visible = self._rec_visible(rec)
            if not tree.exists(rec.uid):
                tree.insert("", "end", iid=rec.uid, values=vals, tags=tags)
                self._attached.add(rec.uid)
                self._live_cache[rec.uid] = (vals, tags)
            elif self._live_cache.get(rec.uid) != (vals, tags):
                tree.item(rec.uid, values=vals, tags=tags)
                self._live_cache[rec.uid] = (vals, tags)
            if visible and rec.uid not in self._attached:
                tree.reattach(rec.uid, "", "end")
                self._attached.add(rec.uid)
            elif not visible and rec.uid in self._attached:
                tree.detach(rec.uid)
                self._attached.discard(rec.uid)
        if self._sort:
            col, asc = self._sort
            by_uid = {r.uid: r for r in recs if r.uid in self._attached}
            order = sorted(by_uid, key=lambda u: self._live_sort_key(by_uid[u], col), reverse=not asc)
            for i, uid in enumerate(order):
                if tree.index(uid) != i:
                    tree.move(uid, "", i)
        if self._attached:
            self._live_empty.place_forget()
        else:
            self._live_empty.place(relx=0.5, rely=0.5, anchor="center")

    def _remove_row(self, uid):
        if self._live.exists(uid):
            self._live.delete(uid)
        self._attached.discard(uid)
        self._live_cache.pop(uid, None)

    def _live_context(self, event):
        row = self._live.identify_row(event.y)
        if not row:
            return
        self._live.selection_set(row)
        self._live.focus(row)
        try:
            self._live_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self._live_menu.grab_release()

    # ═════════════════════════════════════════════════════════════════════════
    # History
    # ═════════════════════════════════════════════════════════════════════════
    def _refresh_history(self):
        self._hist_after = None
        self._hist_dirty = False
        tree = self._hist
        tree.delete(*tree.get_children())
        self._hist_rows = {}
        rows = self.store.query(self._search_text().strip(), self._tier_filter(), limit=2000)
        if self._hist_sort:
            col, asc = self._hist_sort
            keyf = {"agent": lambda s: (s.get("label") or "").lower(), "tier": lambda s: s.get("tier") or 0,
                    "pid": lambda s: s.get("pid") or 0, "started": lambda s: s.get("started") or "",
                    "ended": lambda s: s.get("ended") or "", "dur": self._hist_duration,
                    "reason": lambda s: s.get("end_reason") or "", "score": lambda s: s.get("score") or 0,
                    "anom": lambda s: len(s.get("anomalies") or [])}[col]
            rows.sort(key=keyf, reverse=not asc)
        for i, s in enumerate(rows):
            sc = s.get("score") if s.get("score") is not None else 100
            iid = f"h{i}"
            self._hist_rows[iid] = s
            tree.insert("", "end", iid=iid, tags=(_band_tag(sc),), values=(
                s.get("label") or s.get("name") or "?", f"T{s.get('tier')}", s.get("pid"),
                (s.get("started") or "")[:19].replace("T", " "),
                (s.get("ended") or "")[:19].replace("T", " ") or "— running",
                fmt_duration(self._hist_duration(s)), (s.get("end_reason") or "—")[:80],
                f"{sc}/100  ({s.get('score_label') or '—'})", len(s.get("anomalies") or [])))
        if rows:
            self._hist_empty.place_forget()
        else:
            self._hist_empty.place(relx=0.5, rely=0.5, anchor="center")

    @staticmethod
    def _hist_duration(s) -> int:
        try:
            st = datetime.fromisoformat(s["started"])
            en = datetime.fromisoformat(s["ended"]) if s.get("ended") else datetime.now()
            return max(0, int((en - st).total_seconds()))
        except Exception:
            return 0

    def _open_history_detail(self, iid):
        s = self._hist_rows.get(iid)
        if not s:
            return
        win, created = self._popup(f"hist:{s.get('pid')}:{s.get('started')}",
                                   f"Session — {s.get('label')} PID {s.get('pid')}", "820x600")
        if not created:
            return
        box = self._textbox(win)
        lines = [f"{s.get('label')}  ({s.get('name')})   PID {s.get('pid')}   T{s.get('tier')} "
                 f"{TIER_LABELS.get(s.get('tier'), '?')}",
                 f"Started : {s.get('started')}", f"Ended   : {s.get('ended') or 'running'}",
                 f"Reason  : {s.get('end_reason')}",
                 f"Score   : {s.get('score')}/100 ({s.get('score_label')})",
                 f"Exe     : {s.get('exe')}", f"Attested: {s.get('hash_target')}  [{s.get('hash_ok')}]",
                 f"Cmdline : {s.get('cmdline')}", f"Child processes: {s.get('children_total') or 0}", ""]
        for title, key in [("Deductions", "score_log"), ("Anomalies", "anomalies"),
                           ("External connections", "ext_conns"), ("Recent child commands", "child_history")]:
            items = s.get(key) or []
            if items:
                lines.append(f"{title}:")
                lines += [f"  • {x}" for x in items]
                lines.append("")
        box.insert("end", "\n".join(lines))
        box.configure(state="disabled")

    # ═════════════════════════════════════════════════════════════════════════
    # Engine events
    # ═════════════════════════════════════════════════════════════════════════
    def _start(self):
        self._tlog(f"{APP_NAME} v{VERSION} started. Data folder: {paths.DATA_DIR}", "dim")
        for tag, text in self.svc.notes:
            self._tlog(text, tag)
            self.logger.log(text)
        if self.engine.baseline_status == "tampered":
            text = ("Hash baseline database failed its integrity check (edited outside Sidekick). "
                    "It was moved aside as .tampered; baselines will be re-learned.")
            self._tlog(text, "alert")
            self.logger.log("INTEGRITY ALERT: " + text)
        elif self.engine.baseline_status == "migrated":
            self._tlog("Imported v5.0 hash baselines (unsigned; now re-saved with an integrity check).", "dim")
        cfg = self.cfg.snapshot()
        mode = "MONITOR ONLY (nothing is terminated)" if cfg["monitor_only"] else \
            "ENFORCE for " + (", ".join(f"T{t}" for t, on in sorted(cfg["enforce_tiers"].items()) if on) or "no tiers")
        self._tlog(f"Policy: {mode}. T3 AI CLIs are monitored and scored, never auto-killed for network use.", "dim")
        self._tlog(f"Vault drop folder: {self.vault.directory}  (.txt/.env/.key/.secret are encrypted once "
                   f"they stop changing)", "vault")
        if not self.svc.is_admin:
            self._tlog("Running without administrator rights: some processes can't be inspected or terminated.",
                       "warn")
        self.logger.log(f"{APP_NAME} v{VERSION} started ({mode}).")
        self.engine.start()
        self.intel.start_background()

    def _on_event(self, etype, data):
        with self._eq_lock:
            self._eq.append((etype, data))

    def _on_vault_event(self, etype, name, msg):
        self._on_event("vault_log", {"msg": msg, "tag": "vault" if etype == "vault_auto" else "warn"})

    def _call_ui(self, fn):
        """Run fn on the Tk thread (for use from worker threads)."""
        self._on_event("ui_call", fn)

    def _poll(self):
        if self._closing:
            return
        with self._eq_lock:
            evts = list(self._eq)
            self._eq.clear()
        for etype, data in evts:
            try:
                self._handle(etype, data)
            except Exception:
                self.report_callback_exception(*sys.exc_info())
        self.after(250, self._poll)

    def _handle(self, etype, data):
        if etype == "ui_call":
            data()
            return
        if etype == "vault_log":
            self._tlog(data["msg"], data["tag"])
            if self._vault_refresh:
                self._vault_refresh()
            return
        if etype == "removed":
            self._remove_row(data["uid"])
            return
        rec = data.get("record")
        msg = data.get("message", "")
        if etype == "new_process":
            self._tlog(msg, "info")
            self._refresh_live()
        elif etype == "alert":
            self._tlog(msg, "alert")
            self._show_banner(msg, rec.uid if rec else None)
            winsys.flash_window(self)
            self._hist_dirty = True
        elif etype == "warn":
            self._tlog(msg, "warn")
        elif etype == "info":
            self._tlog(msg, "info")
        elif etype == "process_gone":
            self._tlog(msg, "dim")
            self._hist_dirty = True

    def _tick(self):
        if self._closing:
            return
        try:
            self._refresh_live()
            recs = self.engine.all_records()
            active = [r for r in recs if r.status == "Active"]
            c = self.engine.guard.counters()
            self.st_mon.configure(text=str(len(recs)))
            self.st_act.configure(text=str(len(active)))
            self.st_alr.configure(text=str(c["alerts"]))
            self.st_blk.configure(text=str(sum(1 for r in recs if r.status == "Killed")))
            self.st_mit.configure(text=str(c["inspected"]))
            pool = active or recs
            if pool:
                avg = sum(r.score.value for r in pool) / len(pool)
                self.st_avg.configure(text=f"{avg:.0f}", text_color=SafetyScore.color_for(avg))
            else:
                self.st_avg.configure(text="—", text_color=OK_C)
            self.st_vlt.configure(text=str(self.vault.count()))
            interval = float(self.cfg.get("scan_interval") or 3.0)
            age = time.time() - self.engine.last_scan if self.engine.last_scan else None
            if age is None:
                self._status_lbl.configure(text="● STARTING", text_color=WARN_C)
            elif age > interval * 4 + 5:
                self._status_lbl.configure(text=f"● STALLED ({age:.0f}s)", text_color=KILL_C)
            else:
                self._status_lbl.configure(text=f"● SCANNING · {age:.0f}s ago · {self.engine.scan_ms} ms",
                                           text_color=OK_C)
            if self._tab == "history" and self._hist_dirty:
                self._refresh_history()
        except Exception:
            self.report_callback_exception(*sys.exc_info())
        self.after(1000, self._tick)

    def _tlog(self, msg, tag="info"):
        t = self._term
        t.configure(state="normal")
        ts = datetime.now().strftime("%H:%M:%S")
        labels = {"alert": "⚠ ALERT", "info": "✓ INFO ", "warn": "⚡ WARN ", "dim": "  SYS  ", "vault": "⬡ VAULT"}
        at_end = t.yview()[1] > 0.98
        msg = _LOG_TS.sub("", msg, count=1)   # audit-log entries already carry a full timestamp
        t.insert("end", f"[{ts}] {labels.get(tag, '       ')}  {msg}\n", tag)
        lines = int(t.index("end-1c").split(".")[0])
        if lines > LOG_MAX_LINES:
            t.delete("1.0", f"{lines - LOG_MAX_LINES + 200}.0")
        if at_end:
            t.see("end")
        t.configure(state="disabled")

    # ── Alert banner ──
    def _show_banner(self, msg, uid):
        self._banner_uid = uid
        self._banner_lbl.configure(text="⚠  " + msg[:400], wraplength=max(400, self.winfo_width() - 260))
        self._banner.grid()
        if self._banner_after:
            self.after_cancel(self._banner_after)
        self._banner_after = self.after(12000, self._hide_banner)

    def _hide_banner(self):
        self._banner_after = None
        self._banner.grid_remove()

    def _banner_details(self):
        if self._banner_uid:
            self._open_details(self._banner_uid)
        self._hide_banner()

    # ═════════════════════════════════════════════════════════════════════════
    # Actions
    # ═════════════════════════════════════════════════════════════════════════
    def _toggle_mode(self):
        mon = self.cfg.get("monitor_only")
        if mon:
            q = "Switch to ENFORCE mode?\n\nAI servers and scripts in enforced tiers will be terminated on " \
                "policy violations (unknown destinations, binary tampering, I/O spikes)."
        else:
            q = "Switch to MONITOR-ONLY mode?\n\nSidekick will keep alerting and scoring, but will not " \
                "terminate anything."
        if not messagebox.askyesno(APP_NAME, q, parent=self):
            return
        self.cfg.update({"monitor_only": not mon})
        self._update_mode_badge()
        text = f"Policy changed by operator: {'ENFORCE' if mon else 'MONITOR ONLY'}"
        self.logger.log(text)
        self._tlog(text, "warn")

    def _update_mode_badge(self):
        if self.cfg.get("monitor_only"):
            self._mode_btn.configure(text="MONITOR ONLY", fg_color="#3A2A08", hover_color="#4A3608",
                                     text_color=WARN_C, border_color=WARN_C, border_width=1)
        else:
            self._mode_btn.configure(text="ENFORCE", fg_color="#3A0E18", hover_color="#4A1220",
                                     text_color=KILL_C, border_color=KILL_C, border_width=1)

    def _confirm_kill(self, uid, parent=None):
        rec = self.engine.get(uid)
        if not rec:
            return
        if rec.status != "Active":
            messagebox.showinfo(APP_NAME, f"{rec.label} (PID {rec.pid}) is no longer running.", parent=parent or self)
            return
        n = len(rec.children)
        if messagebox.askyesno(APP_NAME, f"Kill {rec.label} (PID {rec.pid})"
                               + (f" and its {n} child process(es)" if n else "") + "?\n\nUnsaved work in it will be lost.",
                               icon="warning", parent=parent or self):
            self.engine.kill_manual(uid)

    def _confirm_trust(self, uid, parent=None):
        rec = self.engine.get(uid)
        if not rec:
            return
        if not messagebox.askyesno(APP_NAME, f"Trust the current version of\n{rec.hash_target}\n\n"
                                   "Only do this if you know the file changed because of a legitimate update.",
                                   parent=parent or self):
            return
        self._run_bg(lambda: self.engine.trust_binary(uid), lambda res: self._tlog(res, "info"))

    def _confirm_block(self, uid, parent=None):
        rec = self.engine.get(uid)
        if not rec:
            return
        if not messagebox.askyesno(APP_NAME, f"Add a Windows Firewall rule blocking ALL outbound traffic from\n"
                                   f"{rec.exe_path}?\n\nYou can remove it later in Settings.", parent=parent or self):
            return
        self._run_bg(lambda: self.engine.block_in_firewall(uid),
                     lambda res: (self._tlog(res, "warn" if res.startswith(("Refused", "Firewall rule failed"))
                                             else "info"),
                                  messagebox.showinfo(APP_NAME, res, parent=parent or self)))

    def _copy_field(self, uid, field):
        rec = self.engine.get(uid)
        if not rec:
            return
        self.clipboard_clear()
        self.clipboard_append(str(rec.pid) if field == "pid" else rec.cmdline)

    def _run_bg(self, work, done=None):
        def runner():
            try:
                res = work()
            except Exception as e:
                res = f"Error: {e}"
            if done:
                self._call_ui(lambda: done(res))
        threading.Thread(target=runner, daemon=True).start()

    def _clear_ended(self):
        n = self.engine.clear_ended()
        self._tlog(f"Cleared {n} ended session(s) from the live view (history keeps them).", "dim")

    def _export_history(self):
        path = filedialog.asksaveasfilename(
            parent=self, title="Export session history", initialdir=str(paths.EXPORT_DIR),
            initialfile=f"sidekick_sessions_{datetime.now():%Y%m%d_%H%M%S}.csv", defaultextension=".csv",
            filetypes=[("CSV", "*.csv"), ("JSON", "*.json")])
        if not path:
            return
        rows = self.store.all_desc()
        try:
            if path.lower().endswith(".json"):
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(rows, f, indent=2, default=str)
            else:
                with open(path, "w", newline="", encoding="utf-8") as f:
                    w = csv.writer(f)
                    w.writerow(["Agent", "Process", "Tier", "PID", "Started", "Ended", "Duration (s)", "End reason",
                                "Final score", "Score label", "Anomalies", "Child processes", "Executable",
                                "Attested file", "Attestation", "Command line (redacted)"])
                    for s in rows:
                        w.writerow([s.get("label"), s.get("name"), s.get("tier"), s.get("pid"), s.get("started"),
                                    s.get("ended") or "", self._hist_duration(s), s.get("end_reason"),
                                    s.get("score"), s.get("score_label"), " | ".join(s.get("anomalies") or []),
                                    s.get("children_total") or 0, s.get("exe"), s.get("hash_target"),
                                    s.get("hash_ok"), s.get("cmdline")])
            self._tlog(f"Exported {len(rows)} session(s) → {path}", "info")
        except OSError as e:
            self._tlog(f"Export failed: {e}", "alert")
            messagebox.showerror(APP_NAME, f"Export failed:\n{e}", parent=self)

    # ═════════════════════════════════════════════════════════════════════════
    # Popups
    # ═════════════════════════════════════════════════════════════════════════
    def _popup(self, key, title, geometry):
        w = self._popups.get(key)
        if w is not None and w.winfo_exists():
            w.deiconify()
            w.lift()
            w.focus_force()
            return w, False
        w = ctk.CTkToplevel(self)
        w.title(title)
        w.geometry(geometry)
        w.configure(fg_color=BG_DARK)
        w.transient(self)
        # CTkToplevel often opens behind the main window on Windows.
        w.after(250, lambda: (w.lift(), w.focus_force()) if w.winfo_exists() else None)
        self._popups[key] = w
        return w, True

    def _textbox(self, parent, **kw):
        box = ctk.CTkTextbox(parent, fg_color=BG_PANEL, text_color=TEXT_PRI, font=FMS, wrap="none",
                             border_color=BORDER, border_width=1, **kw)
        box.pack(fill="both", expand=True, padx=16, pady=(4, 16))
        return box

    @staticmethod
    def _set_text_keep_view(box, text):
        top = box.yview()[0]
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("end", text)
        box.configure(state="disabled")
        box.yview_moveto(top)

    # ── Process details ──
    def _open_details(self, uid):
        rec = self.engine.get(uid) if uid else None
        if not rec:
            return
        win, created = self._popup(f"details:{uid}", f"{rec.label} — PID {rec.pid}", "900x660")
        if not created:
            return
        top = ctk.CTkFrame(win, fg_color="transparent")
        top.pack(fill="x", padx=16, pady=(14, 4))
        ctk.CTkLabel(top, text=f"{rec.label}", font=("Consolas", 15, "bold"),
                     text_color=rec.tier_color).pack(side="left")
        ctk.CTkLabel(top, text=f"   PID {rec.pid} · T{rec.tier} {rec.tier_label}", font=FM,
                     text_color=TEXT_SEC).pack(side="left")
        bar = ctk.CTkFrame(win, fg_color="transparent")
        bar.pack(fill="x", padx=16, pady=4)
        self._btn(bar, "Kill tree", lambda: self._confirm_kill(uid, win), KILL_C).pack(side="left", padx=(0, 4))
        self._btn(bar, "Trust binary", lambda: self._confirm_trust(uid, win), OK_C, 110).pack(side="left", padx=4)
        self._btn(bar, "Block in firewall", lambda: self._confirm_block(uid, win), WARN_C, 130).pack(side="left", padx=4)
        self._btn(bar, "Copy command", lambda: self._copy_field(uid, "cmd"), TEXT_SEC, 120).pack(side="left", padx=4)
        box = self._textbox(win)

        def refresh():
            if not win.winfo_exists():
                return
            r = self.engine.get(uid)
            if r is None:
                self._set_text_keep_view(box, "This session was removed from the live view. See Session History.")
                return
            self._set_text_keep_view(box, self._details_text(r))
            win.after(1500, refresh)
        refresh()

    def _details_text(self, rec) -> str:
        L = [f"Status    : {rec.status}   ({rec.end_reason})",
             f"Score     : {rec.score.intval}/100  {rec.score.label}",
             f"Started   : {rec.started:%Y-%m-%d %H:%M:%S}   Duration: {rec.duration_str()}",
             f"Process   : {rec.name}",
             f"Executable: {rec.exe_path or '—'}",
             f"Attested  : {rec.hash_target or '—'}  →  {self._attest_text(rec)}",
             f"Command   : {rec.cmdline or '—'}",
             f"Network   : {rec.network_state}"
             + (f"   listening on {', '.join(map(str, rec.active_ports))}" if rec.active_ports else ""),
             ""]
        if rec.current_conns:
            grouped: dict = {}
            for c in rec.current_conns:
                k = (c["action"], c["dst"], c["host"], c["provider"], c["proc"])
                grouped[k] = grouped.get(k, 0) + 1
            L.append(f"Current connections ({len(rec.current_conns)}):")
            for (action, dst, host, prov, proc), n in sorted(grouped.items(), key=lambda kv: kv[0][0] == "ALLOW")[:40]:
                cnt = f"×{n}" if n > 1 else ""
                L.append(f"  {action:5} {cnt:>4}  {dst:<30} {(host or '-')[:36]:<36} {prov[:14]:<14} {proc}")
            L.append("")
        if rec.children:
            L.append(f"Child processes now ({len(rec.children)}, {rec.children_total} seen in this session):")
            for pid, ch in list(rec.children.items())[:40]:
                L.append(f"  {ch['name']}[{pid}]  {ch['cmd'][:150]}")
            L.append("")
        if rec.child_history:
            L.append("Recent child commands:")
            L += [f"  {x[:170]}" for x in list(rec.child_history)[-20:]]
            L.append("")
        if rec.score.log:
            L.append("Score deductions:")
            L += [f"  {e}" for e in rec.score.log]
            L.append("")
        if rec.anomalies:
            L.append("Anomalies:")
            L += [f"  • {a}" for a in rec.anomalies]
        return "\n".join(L)

    # ── Audit log ──
    def _show_logs(self):
        win, created = self._popup("logs", "Audit Log (decrypted)", "960x640")
        if not created:
            return
        top = ctk.CTkFrame(win, fg_color="transparent")
        top.pack(fill="x", padx=16, pady=(14, 4))
        ctk.CTkLabel(top, text="AUDIT LOG", font=("Consolas", 13, "bold"), text_color=ACCENT).pack(side="left")
        status = ctk.CTkLabel(top, text="Loading…", font=FT, text_color=TEXT_SEC)
        status.pack(side="left", padx=14)
        bar = ctk.CTkFrame(win, fg_color="transparent")
        bar.pack(fill="x", padx=16, pady=4)
        box = self._textbox(win)
        box.tag_config("legacy", foreground=TEXT_SEC)
        box.tag_config("unreadable", foreground=KILL_C)

        def load():
            status.configure(text="Loading…")

            def done(entries):
                if not win.winfo_exists():
                    return
                box.configure(state="normal")
                box.delete("1.0", "end")
                if not entries:
                    box.insert("end", "No entries yet.")
                for text, st in entries:
                    box.insert("end", text + "\n", st if st != "ok" else ())
                box.configure(state="disabled")
                box.see("end")
                status.configure(text=f"Showing the latest {len(entries)} entries")
            self._run_bg(lambda: self.logger.read_entries(limit=3000), done)

        def verify():
            status.configure(text="Verifying chain…")

            def done(res):
                if not win.winfo_exists():
                    return
                if isinstance(res, str):
                    status.configure(text=res, text_color=KILL_C)
                    return
                ok = not res["broken"] and res["head_ok"] is not False
                txt = (f"{'✓ Intact' if ok else '✗ TAMPERING DETECTED'} — {res['chained']} chained, "
                       f"{res['legacy']} legacy (v5.0, unchained)")
                if res["broken"]:
                    txt += f"; broken at line(s) {', '.join(map(str, res['broken'][:8]))}"
                if res["head_ok"] is False:
                    txt += "; end of log was truncated or altered"
                status.configure(text=txt, text_color=OK_C if ok else KILL_C)
                self.logger.log(f"Audit log verification: {txt}")
            self._run_bg(self.logger.verify, done)

        self._btn(bar, "Refresh", load).pack(side="left", padx=(0, 4))
        self._btn(bar, "Verify integrity", verify, OK_C, 130).pack(side="left", padx=4)
        self._btn(bar, "Open data folder", lambda: winsys.open_folder(paths.DATA_DIR), TEXT_SEC, 140).pack(side="left", padx=4)
        load()

    # ── Net Guard ──
    NET_COLS = [("ts", "TIME", 70, "w"), ("tier", "TIER", 45, "w"), ("agent", "AGENT", 130, "w"),
                ("proc", "PROCESS", 140, "w"), ("dst", "DESTINATION", 170, "w"), ("host", "HOST (DNS)", 180, "w"),
                ("prov", "CLASS", 100, "w"), ("action", "ACTION", 65, "w")]

    def _show_netguard(self):
        win, created = self._popup("netguard", "Net Guard — connection log", "1180x640")
        if not created:
            return
        top = ctk.CTkFrame(win, fg_color="transparent")
        top.pack(fill="x", padx=16, pady=(14, 4))
        ctk.CTkLabel(top, text="NET GUARD", font=("Consolas", 13, "bold"), text_color=ACCENT).pack(side="left")
        stats_lbl = ctk.CTkLabel(top, text="", font=FT, text_color=TEXT_SEC)
        stats_lbl.pack(side="left", padx=14)
        ctk.CTkLabel(win, font=FT, text_color=TEXT_DIM, justify="left", anchor="w", text=(
            "New connections of monitored agents and their child processes, checked on every scan (not an inline "
            "proxy). Right-click a row to allow an IP or domain.")).pack(fill="x", padx=16)
        bar = ctk.CTkFrame(win, fg_color="transparent")
        bar.pack(fill="x", padx=16, pady=6)
        only_bad = tk.BooleanVar(value=False)
        ctk.CTkCheckBox(bar, text="Alerts & blocks only", variable=only_bad, font=FT, text_color=TEXT_SEC,
                        checkbox_width=18, checkbox_height=18, command=lambda: refresh(True, False)).pack(side="left")
        q = ctk.CTkEntry(bar, width=240, height=28, font=FMS, fg_color=BG_CARD, border_color=BORDER,
                         placeholder_text="Filter by agent, IP, host…")
        q.pack(side="left", padx=12)
        q.bind("<KeyRelease>", lambda e: refresh(True, False))
        ctk.CTkLabel(bar, text=f"Ranges: {self.intel.ranges_status}", font=FT, text_color=TEXT_DIM).pack(side="right")
        frame, tree = self._make_tree(win, self.NET_COLS)
        frame.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        rows: dict = {}
        state = {"ver": None}

        def refresh(force=False, reschedule=True):
            if not win.winfo_exists():
                return
            st = self.engine.guard.stats
            stats_lbl.configure(text=f"Checked {st['inspected']}  ·  Alerts {st['alerts']}  ·  "
                                     f"Terminations {st['blocked']}  ·  showing last {len(st['log'])}")
            ver = (st["inspected"], only_bad.get(), q.get())
            if force or ver != state["ver"]:
                state["ver"] = ver
                needle = q.get().strip().lower()
                tree.delete(*tree.get_children())
                rows.clear()
                for i, e in enumerate(reversed(st["log"])):
                    if only_bad.get() and e["action"] == "ALLOW":
                        continue
                    if needle and needle not in f"{e['label']} {e['proc']} {e['dst']} {e['host']} {e['provider']}".lower():
                        continue
                    iid = f"n{i}"
                    rows[iid] = e
                    tree.insert("", "end", iid=iid, tags=(e["action"],), values=(
                        e["ts"], f"T{e['tier']}", e["label"], f"{e['proc']}[{e['pid']}]", e["dst"],
                        e["host"] or "—", e["provider"], e["action"]))
            if reschedule:
                win.after(2000, refresh)

        menu = tk.Menu(win, tearoff=0, bg=BG_CARD, fg=TEXT_PRI, activebackground=ACCENT2,
                       activeforeground=TEXT_PRI, font=FT)

        def allow_ip():
            e = rows.get(tree.focus())
            if e and messagebox.askyesno(APP_NAME, f"Always allow connections to {e['ip']}?", parent=win):
                self.cfg.add_to_list("allowed_cidrs", e["ip"])
                self.intel.rebuild()
                self._log_both(f"Allowlist: IP {e['ip']} added by operator.", "info")

        def allow_domain():
            e = rows.get(tree.focus())
            if not e:
                return
            if not e["host"]:
                messagebox.showinfo(APP_NAME, "No hostname is known for this IP (not in the DNS cache).", parent=win)
                return
            parts = e["host"].split(".")
            suggestion = "*." + ".".join(parts[-2:]) if len(parts) > 2 else e["host"]
            pat = simpledialog.askstring(APP_NAME, "Allow this domain pattern (use *.example.com for subdomains):",
                                         initialvalue=suggestion, parent=win)
            if pat and pat.strip():
                self.cfg.add_to_list("allowed_domains", pat.strip().lower())
                self.intel.rebuild()
                self._log_both(f"Allowlist: domain {pat.strip().lower()} added by operator.", "info")

        def copy_dst():
            e = rows.get(tree.focus())
            if e:
                self.clipboard_clear()
                self.clipboard_append(e["ip"])

        menu.add_command(label="Allow this IP…", command=allow_ip)
        menu.add_command(label="Allow this domain…", command=allow_domain)
        menu.add_separator()
        menu.add_command(label="Copy IP", command=copy_dst)

        def popup(event):
            row = tree.identify_row(event.y)
            if row:
                tree.selection_set(row)
                tree.focus(row)
                try:
                    menu.tk_popup(event.x_root, event.y_root)
                finally:
                    menu.grab_release()
        tree.bind("<Button-3>", popup)
        refresh(True)

    def _log_both(self, text, tag="info"):
        self.logger.log(text)
        self._tlog(text, tag)

    # ── Vault ──
    def _open_vault(self):
        win, created = self._popup("vault", "Secret Vault", "820x660")
        if not created:
            if self._vault_refresh:
                self._vault_refresh()
            return
        ctk.CTkLabel(win, text="⬡  SECRET VAULT", font=("Consolas", 14, "bold"),
                     text_color=KYBER_C).pack(padx=20, pady=(16, 2), anchor="w")
        ctk.CTkLabel(win, justify="left", anchor="w", font=FT, text_color=TEXT_SEC, text=(
            "Secrets are encrypted with Kyber1024 (post-quantum KEM) + AES-256-GCM. The vault's secret key is "
            "protected by Windows DPAPI,\nso the files are useless on another PC or Windows account. Malware running "
            "as you could still ask Windows to unlock them.\n"
            f"Drop .txt / .env / .key / .secret files into the vault folder to encrypt them automatically.")
                     ).pack(padx=20, anchor="w")

        add = ctk.CTkFrame(win, fg_color=BG_PANEL, corner_radius=6)
        add.pack(fill="x", padx=20, pady=12)
        add.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(add, text="Name", font=FMS, text_color=TEXT_PRI).grid(row=0, column=0, padx=12, pady=(12, 4), sticky="w")
        name_e = ctk.CTkEntry(add, font=FMS, fg_color=BG_CARD, border_color=BORDER, placeholder_text="e.g. OPENAI_API_KEY")
        name_e.grid(row=0, column=1, padx=4, pady=(12, 4), sticky="ew")
        ctk.CTkLabel(add, text="Secret", font=FMS, text_color=TEXT_PRI).grid(row=1, column=0, padx=12, pady=4, sticky="w")
        sec_e = ctk.CTkEntry(add, show="•", font=FMS, fg_color=BG_CARD, border_color=BORDER)
        sec_e.grid(row=1, column=1, padx=4, pady=4, sticky="ew")
        show_var = tk.BooleanVar(value=False)
        ctk.CTkCheckBox(add, text="Show", variable=show_var, font=FT, checkbox_width=18, checkbox_height=18,
                        command=lambda: sec_e.configure(show="" if show_var.get() else "•")).grid(row=1, column=2, padx=6)
        status = ctk.CTkLabel(add, text="", font=FMS, text_color=OK_C, anchor="w")
        status.grid(row=2, column=0, columnspan=3, padx=12, pady=(2, 10), sticky="w")

        def do_store():
            n, s = name_e.get().strip(), sec_e.get().strip()
            if not n or not s:
                status.configure(text="Name and secret are both required.", text_color=KILL_C)
                return
            if self.vault.exists(n) and not messagebox.askyesno(
                    APP_NAME, f"A secret named '{n}' already exists. Replace it?", parent=win):
                return
            try:
                res = self.vault.store(n, s)
                status.configure(text=f"✓ Stored '{n}'. {res}", text_color=OK_C)
                self.logger.log(f"Vault: secret '{n}' stored by operator.")
                name_e.delete(0, "end")
                sec_e.delete(0, "end")
                refresh_list()
            except Exception as e:
                status.configure(text=f"Error: {e}", text_color=KILL_C)

        ctk.CTkButton(add, text="Encrypt & Store", font=FTB, width=140, height=30, fg_color=KYBER_C,
                      hover_color="#8833CC", text_color="white", command=do_store).grid(row=0, column=2, padx=10, pady=(12, 4))

        hdr = ctk.CTkFrame(win, fg_color="transparent")
        hdr.pack(fill="x", padx=20)
        ctk.CTkLabel(hdr, text="STORED SECRETS", font=FMT, text_color=TEXT_SEC).pack(side="left")
        self._btn(hdr, "Open drop folder", lambda: winsys.open_folder(self.vault.directory), KYBER_C, 140).pack(side="right")
        lst = ctk.CTkScrollableFrame(win, fg_color=BG_CARD, scrollbar_button_color=BORDER,
                                     scrollbar_button_hover_color=KYBER_C)
        lst.pack(fill="both", expand=True, padx=20, pady=(6, 6))
        reveal = ctk.CTkLabel(win, text="", font=FMS, text_color=KYBER_C, wraplength=760, anchor="w", justify="left")
        reveal.pack(fill="x", padx=20, pady=(0, 14))
        timers = {"reveal": None}

        def clear_reveal():
            timers["reveal"] = None
            if reveal.winfo_exists():
                reveal.configure(text="")

        def show_msg(text, ms=8000):
            if timers["reveal"]:
                win.after_cancel(timers["reveal"])
            reveal.configure(text=text)
            timers["reveal"] = win.after(ms, clear_reveal)

        def refresh_list():
            if not lst.winfo_exists():
                return
            for w in lst.winfo_children():
                w.destroy()
            keys = sorted(self.vault.list_keys(), key=lambda k: k["name"].lower())
            if not keys:
                ctk.CTkLabel(lst, text="No secrets stored yet.", font=FMS, text_color=TEXT_DIM).pack(pady=20)
                return
            for k in keys:
                row = ctk.CTkFrame(lst, fg_color=BG_ROW, corner_radius=4)
                row.pack(fill="x", pady=2)
                row.grid_columnconfigure(0, weight=1)
                ctk.CTkLabel(row, text=k["name"], font=FM, text_color=KYBER_C, anchor="w").grid(row=0, column=0, padx=10, pady=6, sticky="w")
                ctk.CTkLabel(row, text=k.get("preview", ""), font=FMS, text_color=TEXT_SEC, width=90, anchor="w").grid(row=0, column=1, padx=4)
                ctk.CTkLabel(row, text=str(k.get("stored", ""))[:16].replace("T", " "), font=FMS, text_color=TEXT_DIM).grid(row=0, column=2, padx=6)

                def copy(name=k["name"]):
                    try:
                        val = self.vault.retrieve(name)
                    except Exception as e:
                        show_msg(f"Error: {e}")
                        return
                    self.clipboard_clear()
                    self.clipboard_append(val)
                    self.logger.log(f"Vault: secret '{name}' copied to clipboard by operator.")
                    show_msg(f"Copied '{name}'. The clipboard is cleared in {CLIPBOARD_CLEAR_MS // 1000}s "
                             "(Windows clipboard history, if enabled, may keep a copy).")
                    self.after(CLIPBOARD_CLEAR_MS, lambda v=val: self._clear_clipboard_if(v))

                def reveal_it(name=k["name"]):
                    try:
                        val = self.vault.retrieve(name)
                    except Exception as e:
                        show_msg(f"Error: {e}")
                        return
                    self.logger.log(f"Vault: secret '{name}' revealed on screen by operator.")
                    show_msg(f"⬡ {name}: {val}")

                def delete(name=k["name"]):
                    if messagebox.askyesno(APP_NAME, f"Permanently delete the secret '{name}'?\n\n"
                                           "This cannot be undone.", icon="warning", parent=win):
                        self.vault.delete(name)
                        self.logger.log(f"Vault: secret '{name}' deleted by operator.")
                        clear_reveal()
                        refresh_list()

                for col, (t, fn, color) in enumerate([("Copy", copy, OK_C), ("Reveal", reveal_it, KYBER_C),
                                                      ("Delete", delete, KILL_C)], start=3):
                    ctk.CTkButton(row, text=t, width=64, height=24, font=FTB, fg_color=BG_CARD, border_color=color,
                                  border_width=1, hover_color="#1E2433", text_color=color,
                                  command=fn).grid(row=0, column=col, padx=3, pady=4)

        self._vault_refresh = refresh_list
        refresh_list()

    def _clear_clipboard_if(self, value):
        try:
            if self.clipboard_get() == value:
                self.clipboard_clear()
                self.clipboard_append("")
        except tk.TclError:
            pass

    # ── Settings ──
    def _open_settings(self):
        win, created = self._popup("settings", "Settings", "780x760")
        if not created:
            return
        cfg = self.cfg.snapshot()
        body = ctk.CTkScrollableFrame(win, fg_color=BG_DARK)
        body.pack(fill="both", expand=True, padx=10, pady=(10, 0))
        body.grid_columnconfigure(1, weight=1)
        r = [0]

        def section(title):
            ctk.CTkLabel(body, text=title, font=("Consolas", 12, "bold"), text_color=ACCENT).grid(
                row=r[0], column=0, columnspan=2, sticky="w", padx=10, pady=(16, 4))
            r[0] += 1

        def switch(text, value, hint=""):
            var = tk.BooleanVar(value=bool(value))
            ctk.CTkSwitch(body, text=text, variable=var, font=FT, text_color=TEXT_PRI, progress_color=ACCENT2).grid(
                row=r[0], column=0, columnspan=2, sticky="w", padx=20, pady=3)
            r[0] += 1
            if hint:
                ctk.CTkLabel(body, text=hint, font=("Segoe UI", 9), text_color=TEXT_DIM, justify="left").grid(
                    row=r[0], column=0, columnspan=2, sticky="w", padx=66)
                r[0] += 1
            return var

        def entry(text, value, width=120):
            ctk.CTkLabel(body, text=text, font=FT, text_color=TEXT_PRI).grid(row=r[0], column=0, sticky="w", padx=20, pady=3)
            e = ctk.CTkEntry(body, width=width, font=FMS, fg_color=BG_CARD, border_color=BORDER)
            e.insert(0, str(value))
            e.grid(row=r[0], column=1, sticky="w", padx=6, pady=3)
            r[0] += 1
            return e

        def textarea(text, lines):
            ctk.CTkLabel(body, text=text, font=FT, text_color=TEXT_PRI).grid(row=r[0], column=0, columnspan=2, sticky="w", padx=20, pady=(6, 2))
            r[0] += 1
            t = ctk.CTkTextbox(body, height=110, font=FMS, fg_color=BG_CARD, border_color=BORDER, border_width=1)
            t.insert("1.0", "\n".join(lines))
            t.grid(row=r[0], column=0, columnspan=2, sticky="ew", padx=20, pady=2)
            r[0] += 1
            return t

        section("ENFORCEMENT")
        v_mon = switch("Monitor-only mode (never terminate anything)", cfg["monitor_only"])
        v_t1 = switch("Enforce on T1 AI servers (Ollama, LM Studio, …)", cfg["enforce_tiers"].get("1"))
        v_t2 = switch("Enforce on T2 interpreters listening on AI ports", cfg["enforce_tiers"].get("2"),
                      "Off by default: T2 is detected by port alone.")
        v_t4 = switch("Enforce on T4 AI scripts (Gradio, vLLM, …)", cfg["enforce_tiers"].get("4"))
        v_kids = switch("Kill child processes that run suspicious commands", cfg["kill_suspicious_children"],
                        "Applies to all tiers, including AI CLIs. Off = alert and score only.")
        v_fw = switch("Also add a Windows Firewall block rule when an agent is terminated",
                      cfg["firewall_block_on_kill"], "Never applied to python.exe / node.exe (shared interpreters).")

        section("NETWORK")
        v_cloud = switch("Trust major cloud / CDN ranges (AWS, Azure, Google, Cloudflare, …)", cfg["trust_cloud_ranges"],
                         "Off = strict: only private networks, Anthropic, and the allowlists below are trusted.")
        v_upd = switch("Update provider ranges from official feeds weekly", cfg["auto_update_ranges"])
        rng = ctk.CTkFrame(body, fg_color="transparent")
        rng.grid(row=r[0], column=0, columnspan=2, sticky="w", padx=20, pady=2)
        r[0] += 1
        rng_lbl = ctk.CTkLabel(rng, text=f"Current: {self.intel.ranges_status}", font=FT, text_color=TEXT_SEC)

        def update_now():
            rng_lbl.configure(text="Downloading official range feeds…")

            def done(res):
                if rng_lbl.winfo_exists():
                    rng_lbl.configure(text=res[1][:110])
                self._tlog(res[1], "info" if res[0] else "warn")
            self._run_bg(self.intel.update_ranges, done)
        self._btn(rng, "Update now", update_now, ACCENT, 100).pack(side="left")
        rng_lbl.pack(side="left", padx=10)
        t_domains = textarea("Allowed domains (one per line; *.example.com covers subdomains) — matched via the "
                             "Windows DNS cache", cfg["allowed_domains"])
        t_cidrs = textarea("Allowed IPs / CIDRs (one per line)", cfg["allowed_cidrs"])
        e_ports = entry("Extra AI server ports (comma-separated)", ", ".join(map(str, cfg["extra_ai_ports"])), 220)

        section("THRESHOLDS & HOUSEKEEPING")
        e_spike = entry("I/O write spike (MB/s, terminates if enforced)", cfg["io_spike_mb"])
        e_warn = entry("I/O warning (MB/s)", cfg["io_warn_mb"])
        e_scan = entry("Scan interval (seconds)", cfg["scan_interval"])
        e_att = entry("Re-attestation interval (seconds)", cfg["attest_interval"])
        e_ret = entry("Keep session history (days, 0 = forever)", cfg["history_retention_days"])
        e_ttl = entry("Remove ended sessions from live view after (minutes)", cfg["ended_row_ttl_min"])

        section("SYSTEM")
        v_auto = tk.BooleanVar(value=False)
        auto_sw = ctk.CTkSwitch(body, text="Start with Windows (elevated, no UAC prompt)", variable=v_auto, font=FT,
                                text_color=TEXT_PRI, progress_color=ACCENT2, state="disabled")
        auto_sw.grid(row=r[0], column=0, columnspan=2, sticky="w", padx=20, pady=3)
        r[0] += 1
        self._run_bg(winsys.autostart_enabled,
                     lambda on: (v_auto.set(on is True), auto_sw.configure(state="normal"))
                     if auto_sw.winfo_exists() else None)

        ctk.CTkLabel(body, text="Windows Firewall rules created by Sidekick", font=FT, text_color=TEXT_PRI).grid(
            row=r[0], column=0, columnspan=2, sticky="w", padx=20, pady=(10, 2))
        r[0] += 1
        fw_frame = ctk.CTkFrame(body, fg_color=BG_CARD)
        fw_frame.grid(row=r[0], column=0, columnspan=2, sticky="ew", padx=20, pady=2)
        r[0] += 1

        def fill_rules():
            for w in fw_frame.winfo_children():
                w.destroy()
            rules = self.cfg.get("firewall_rules")
            if not rules:
                ctk.CTkLabel(fw_frame, text="None", font=FMS, text_color=TEXT_DIM).pack(padx=10, pady=6, anchor="w")
            for rule in rules:
                row = ctk.CTkFrame(fw_frame, fg_color="transparent")
                row.pack(fill="x", padx=6, pady=2)
                ctk.CTkLabel(row, text=f"{rule.get('label')}  —  {rule.get('program')}", font=FMS,
                             text_color=TEXT_SEC, anchor="w").pack(side="left", padx=4)

                def remove(rule=rule):
                    if not messagebox.askyesno(APP_NAME, f"Remove firewall rule '{rule['name']}'?", parent=win):
                        return

                    def work():
                        return winsys.firewall_unblock(rule["name"])

                    def done(res):
                        ok, out = res if isinstance(res, tuple) else (False, res)
                        if ok or "No MSFT_NetFirewallRule objects found" in str(out):
                            self.cfg.update({"firewall_rules": [x for x in self.cfg.get("firewall_rules")
                                                                if x.get("name") != rule["name"]]})
                            self._log_both(f"Windows Firewall rule removed: {rule['name']}", "info")
                        else:
                            messagebox.showerror(APP_NAME, f"Could not remove the rule:\n{out}", parent=win)
                        if fw_frame.winfo_exists():
                            fill_rules()
                    self._run_bg(work, done)
                self._btn(row, "Remove", remove, KILL_C, 70).pack(side="right", padx=4)
        fill_rules()

        foot = ctk.CTkFrame(win, fg_color=BG_PANEL, corner_radius=0)
        foot.pack(fill="x", side="bottom")
        err = ctk.CTkLabel(foot, text="", font=FT, text_color=KILL_C)
        err.pack(side="left", padx=16)

        def save():
            try:
                ports = [int(p) for p in e_ports.get().replace(" ", "").split(",") if p]
                if any(not 0 < p < 65536 for p in ports):
                    raise ValueError("ports must be 1–65535")
                cidrs = [c.strip() for c in t_cidrs.get("1.0", "end").splitlines() if c.strip()]
                for c in cidrs:
                    ipaddress.ip_network(c, strict=False)
                domains = [d.strip().lower() for d in t_domains.get("1.0", "end").splitlines() if d.strip()]
                nums = {"io_spike_mb": float(e_spike.get()), "io_warn_mb": float(e_warn.get()),
                        "scan_interval": max(1.0, float(e_scan.get())),
                        "attest_interval": max(5.0, float(e_att.get())),
                        "history_retention_days": max(0, int(e_ret.get())),
                        "ended_row_ttl_min": max(0, int(e_ttl.get()))}
            except ValueError as ex:
                err.configure(text=f"Invalid value: {ex}")
                return
            changes = {"monitor_only": v_mon.get(),
                       "enforce_tiers": {"1": v_t1.get(), "2": v_t2.get(), "4": v_t4.get()},
                       "kill_suspicious_children": v_kids.get(), "firewall_block_on_kill": v_fw.get(),
                       "trust_cloud_ranges": v_cloud.get(), "auto_update_ranges": v_upd.get(),
                       "extra_ai_ports": ports, "allowed_cidrs": cidrs, "allowed_domains": domains, **nums}
            before = self.cfg.snapshot()
            self.cfg.update(changes)
            self.intel.rebuild()
            self._update_mode_badge()
            diff = [k for k in changes if before.get(k) != changes[k]]
            self._log_both("Settings saved" + (f" (changed: {', '.join(diff)})" if diff else " (no changes)"), "info")
            if str(auto_sw.cget("state")) == "normal":
                want = v_auto.get()
                self._run_bg(winsys.autostart_enabled,
                             lambda on: None if bool(on) == want else self._run_bg(
                                 lambda: winsys.set_autostart(want),
                                 lambda res: self._log_both(
                                     f"Start with Windows {'enabled' if want else 'disabled'}"
                                     if isinstance(res, tuple) and res[0] else f"Start with Windows change failed: {res}",
                                     "info" if isinstance(res, tuple) and res[0] else "warn")))
            win.destroy()

        self._btn(foot, "Cancel", win.destroy, TEXT_SEC, 90).pack(side="right", padx=(4, 16), pady=10)
        ctk.CTkButton(foot, text="Save", width=110, height=30, font=FTB, fg_color=ACCENT2, hover_color="#007AAE",
                      command=save).pack(side="right", padx=4, pady=10)

    # ═════════════════════════════════════════════════════════════════════════
    # Shutdown, errors, smoke test
    # ═════════════════════════════════════════════════════════════════════════
    def report_callback_exception(self, exc, val, tb):
        self._ui_errors += 1
        text = "".join(traceback.format_exception(exc, val, tb))
        print(text, file=sys.stderr)
        try:
            self.logger.log(f"UI ERROR: {exc.__name__}: {val}")
            self._tlog(f"Internal UI error: {exc.__name__}: {val}", "alert")
        except Exception:
            pass

    def on_close(self, ask=True):
        if ask and self.engine.active_records():
            if not messagebox.askyesno(APP_NAME, "Closing Sidekick stops monitoring. Close anyway?", parent=self):
                return
        self._closing = True
        try:
            self.engine.stop()
            self.logger.log(f"{APP_NAME} stopped.")
            self.store.close()
        finally:
            self.destroy()

    def _smoke_open_everything(self):
        self._show_logs()
        self._show_netguard()
        self._open_vault()
        self._open_settings()
        self._switch_tab("history")
        self._switch_tab("live")
        recs = self.engine.all_records()
        if recs:
            self._open_details(recs[0].uid)

    def _smoke_finish(self):
        recs = self.engine.all_records()
        print(f"SMOKE scans={self.engine.scan_count} last_scan_ms={self.engine.scan_ms} records={len(recs)} "
              f"labels={sorted({r.label for r in recs})} ui_errors={self._ui_errors} "
              f"engine_error={self.engine.last_error!r}")
        for r in recs:
            print(f"  T{r.tier} {r.label} pid={r.pid} kids={len(r.children)} attest={self._attest_text(r)} "
                  f"net={r.network_state} score={r.score.intval}")
        self.exit_code = 1 if self._ui_errors else 0
        self.on_close(ask=False)
