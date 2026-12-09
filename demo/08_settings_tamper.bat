@echo off
setlocal
title Sidekick demo 08 - Signed settings
cd /d "%~dp0.."
for /f "usebackq delims=" %%P in (`python -c "from sidekick_edr import paths; print(paths.CONFIG_FILE)"`) do set "CFG=%%P"
echo ==========================================================
echo  DEMO 08 - Settings that cannot be edited behind Sidekick's back
echo ==========================================================
echo  Settings file: %CFG%
echo.
echo  This simulates malware editing the settings file (e.g. to
echo  allowlist itself). NOTE: your settings will be RESET to the
echo  defaults (the edited file is kept as .tampered).
echo.
echo  1. CLOSE Sidekick now.
echo.
choice /c YN /m "Sidekick is closed - tamper with the settings file now"
if errorlevel 2 exit /b
if not exist "%CFG%" (
  echo Settings file not found - start Sidekick once first.
  pause
  exit /b
)
powershell -NoProfile -Command "$p=$env:CFG; $t=[IO.File]::ReadAllText($p); [IO.File]::WriteAllText($p, $t.Replace('monitor_only', 'monitor_onlx'))"
echo.
echo  File edited. Starting Sidekick - expect a red alert:
echo  "Settings file failed its integrity check ... defaults restored."
start "" python sidekick.py
pause
