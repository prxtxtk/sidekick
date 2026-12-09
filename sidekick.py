"""
Sidekick EDR — entry point.

The application lives in the `sidekick_edr` package:
  app.py        start-up, elevation, single instance, key loading
  engine.py     detection / enforcement engine and Net Guard
  detection.py  process classification, secret redaction, suspicious-command rules
  netintel.py   IP classification (private, allowlists, DNS, provider ranges)
  vault.py      Kyber1024 + AES-256-GCM secret vault (DPAPI-wrapped key)
  audit.py      encrypted, hash-chained audit log
  storage.py    SQLite session history
  config.py     signed settings
  protect.py    DPAPI and integrity helpers
  winsys.py     Windows integration (Authenticode, firewall, autostart)
  ui.py         customtkinter interface

Options: --no-elevate (run without asking for admin), --smoke-test SECONDS (open
every window, run for SECONDS, print a summary, exit; used for testing).
"""
import sys

from sidekick_edr.app import main

if __name__ == "__main__":
    sys.exit(main())
