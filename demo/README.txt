SIDEKICK EDR - DEMO KIT
=======================

Every demo is harmless: fake "AI" scripts only sleep, the "attack" text is
never executed, and the network demo targets a reserved address that nothing
answers on.

Order (about 10 minutes):
  00_run_tests.bat                    47 automated tests
  01_start_sidekick.bat               start Sidekick (click YES on UAC)
  02_detect_ai_port_vs_dev_port.bat   port 11434 detected, port 8000 ignored
  03_netguard_unknown_connection.bat  unknown destination -> killed / alerted
  04_agent_activity_watch.bat         suspicious child commands -> alerts
  05_attestation_tamper.bat           script modified while running -> alert
  06_vault_drop_file.bat              plaintext key auto-encrypted
  07_audit_log_tamper_test.bat        deleted/truncated log lines detected
  08_settings_tamper.bat              edited settings rejected (resets settings!)
  99_cleanup.bat                      stop all demo processes

Tips:
  * Run 03 once in ENFORCE mode (killed) and once in MONITOR ONLY (alerted).
  * For 05, set Settings -> Re-attestation interval to 5 seconds first.
  * Show History, search, sorting and Export at the end.
  * Run 99_cleanup.bat between demos if the live table gets crowded.
