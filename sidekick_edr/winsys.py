"""Windows integration: elevation, PowerShell helpers, Authenticode, firewall, autostart.

PowerShell is always started by absolute path (Sidekick runs elevated, so PATH
lookups would be a hijack risk), and values are passed through environment
variables, never spliced into the script text.
"""
import ctypes
import os
import subprocess
import sys
import threading
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"
CREATE_NO_WINDOW = 0x08000000
TASK_NAME = "SidekickEDR"
FIREWALL_GROUP = "Sidekick EDR"


def is_admin() -> bool:
    if not IS_WINDOWS:
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def elevate() -> bool:
    """Relaunch elevated. Returns True if the elevated copy was started."""
    if not IS_WINDOWS:
        return False
    try:
        if getattr(sys, "frozen", False):
            params = subprocess.list2cmdline(sys.argv[1:])
        else:
            params = subprocess.list2cmdline(sys.argv)
        ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
        return int(ret) > 32
    except Exception:
        return False


def _powershell_exe() -> str:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return str(Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def run_powershell(script: str, env_vars: dict = None, timeout: float = 20.0) -> tuple:
    """Run a PowerShell script. Returns (returncode, stdout, stderr)."""
    if not IS_WINDOWS:
        return 1, "", "not Windows"
    env = os.environ.copy()
    for k, v in (env_vars or {}).items():
        env[k] = str(v)
    try:
        p = subprocess.run(
            [_powershell_exe(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True, text=True, timeout=timeout, env=env,
            creationflags=CREATE_NO_WINDOW, encoding="utf-8", errors="replace")
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except subprocess.TimeoutExpired:
        return 1, "", "timed out"
    except OSError as e:
        return 1, "", str(e)


# ── DNS client cache ─────────────────────────────────────────────────────────────
def dns_cache_entries():
    """Return [(hostname, ip)] from the Windows DNS client cache, or None on failure."""
    script = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
              "Get-DnsClientCache -ErrorAction SilentlyContinue | "
              "Where-Object { $_.Type -eq 1 -or $_.Type -eq 28 } | "
              "ForEach-Object { $_.Entry + '|' + $_.Data }")
    rc, out, _ = run_powershell(script, timeout=15)
    if rc != 0 and not out:
        return None
    pairs = []
    for line in out.splitlines():
        host, _, ip = line.strip().partition("|")
        if host and ip:
            pairs.append((host.lower(), ip.strip()))
    return pairs


# ── Authenticode ─────────────────────────────────────────────────────────────────
_sig_cache: dict = {}
_sig_lock = threading.Lock()


def authenticode(path: str) -> tuple:
    """Return (status, signer_subject). status is e.g. 'Valid', 'NotSigned', 'HashMismatch'."""
    if not IS_WINDOWS or not path:
        return "Unknown", ""
    try:
        st = os.stat(path)
        key = (path.lower(), st.st_size, st.st_mtime_ns)
    except OSError:
        return "Unreadable", ""
    with _sig_lock:
        if key in _sig_cache:
            return _sig_cache[key]
    script = ("$s = Get-AuthenticodeSignature -LiteralPath $env:SK_PATH; "
              "$subj = ''; if ($s.SignerCertificate) { $subj = $s.SignerCertificate.Subject }; "
              "Write-Output ([string]$s.Status + '|' + $subj)")
    rc, out, _ = run_powershell(script, {"SK_PATH": path}, timeout=25)
    status, _, subject = (out.splitlines()[-1] if out else "Unknown|").partition("|")
    res = (status.strip() or "Unknown", subject.strip())
    with _sig_lock:
        _sig_cache[key] = res
    return res


# ── Windows Firewall ─────────────────────────────────────────────────────────────
def firewall_block(rule_name: str, program: str) -> tuple:
    script = ("New-NetFirewallRule -DisplayName $env:SK_NAME -Group $env:SK_GROUP -Direction Outbound "
              "-Action Block -Program $env:SK_PROG -Profile Any -Enabled True | Out-Null; 'ok'")
    rc, out, err = run_powershell(script, {"SK_NAME": rule_name, "SK_PROG": program, "SK_GROUP": FIREWALL_GROUP})
    return (rc == 0 and "ok" in out), (err or out)


def firewall_unblock(rule_name: str) -> tuple:
    script = "Remove-NetFirewallRule -DisplayName $env:SK_NAME -ErrorAction Stop; 'ok'"
    rc, out, err = run_powershell(script, {"SK_NAME": rule_name})
    return (rc == 0 and "ok" in out), (err or out)


# ── Start with Windows (scheduled task, runs elevated without a UAC prompt) ──────
def launch_command() -> tuple:
    if getattr(sys, "frozen", False):
        return sys.executable, ""
    exe = Path(sys.executable)
    pyw = exe.with_name("pythonw.exe")
    script = Path(__file__).resolve().parent.parent / "sidekick.py"
    return str(pyw if pyw.exists() else exe), subprocess.list2cmdline([str(script)])


def autostart_enabled() -> bool:
    rc, out, _ = run_powershell(
        "if (Get-ScheduledTask -TaskName $env:SK_TASK -ErrorAction SilentlyContinue) { 'yes' } else { 'no' }",
        {"SK_TASK": TASK_NAME}, timeout=15)
    return out.strip().endswith("yes")


def set_autostart(enable: bool) -> tuple:
    if enable:
        exe, args = launch_command()
        script = ("$a = if ($env:SK_ARGS) { New-ScheduledTaskAction -Execute $env:SK_EXE -Argument $env:SK_ARGS } "
                  "else { New-ScheduledTaskAction -Execute $env:SK_EXE }; "
                  "$t = New-ScheduledTaskTrigger -AtLogOn -User ([Security.Principal.WindowsIdentity]::GetCurrent().Name); "
                  "$p = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) "
                  "-RunLevel Highest -LogonType Interactive; "
                  "$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
                  "-ExecutionTimeLimit ([TimeSpan]::Zero); "
                  "Register-ScheduledTask -TaskName $env:SK_TASK -Action $a -Trigger $t -Principal $p "
                  "-Settings $s -Force | Out-Null; 'ok'")
        rc, out, err = run_powershell(script, {"SK_EXE": exe, "SK_ARGS": args, "SK_TASK": TASK_NAME})
    else:
        rc, out, err = run_powershell(
            "Unregister-ScheduledTask -TaskName $env:SK_TASK -Confirm:$false -ErrorAction Stop; 'ok'",
            {"SK_TASK": TASK_NAME})
    return (rc == 0 and "ok" in out), (err or out)


# ── UI helpers ───────────────────────────────────────────────────────────────────
def flash_window(tk_root):
    if not IS_WINDOWS:
        return
    try:
        class FLASHWINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("hwnd", ctypes.c_void_p), ("dwFlags", ctypes.c_uint),
                        ("uCount", ctypes.c_uint), ("dwTimeout", ctypes.c_uint)]
        hwnd = ctypes.windll.user32.GetParent(tk_root.winfo_id())
        info = FLASHWINFO(ctypes.sizeof(FLASHWINFO), hwnd, 0x3 | 0xC, 5, 0)  # FLASHW_ALL | FLASHW_TIMERNOFG
        ctypes.windll.user32.FlashWindowEx(ctypes.byref(info))
    except Exception:
        pass


def open_folder(path):
    try:
        if IS_WINDOWS:
            os.startfile(str(path))  # noqa: S606 - opening our own data folder
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except Exception:
        pass
