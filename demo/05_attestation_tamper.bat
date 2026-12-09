@echo off
setlocal
title Sidekick demo 05 - Attestation
set "WORK=%TEMP%\sidekick_demo"
set "SCRIPT=%WORK%\sidekick_demo_attest.py"
echo ==========================================================
echo  DEMO 05 - Attestation: a running script is modified
echo ==========================================================
echo  BEFORE STARTING: in Sidekick open Settings and set
echo  "Re-attestation interval" to 5 seconds, then Save.
echo.
pause
if not exist "%WORK%" mkdir "%WORK%"
copy /y "%~dp0scripts\sidekick_demo_attest_template.py" "%SCRIPT%" >nul
start "DEMO script under attestation" python "%SCRIPT%" --launcher gradio.app
echo.
echo  Script started. ATTESTATION column should show "Verified".
echo  Waiting 15 seconds before tampering with the file...
ping -n 16 127.0.0.1 >nul
echo # tampered by demo 05 at %TIME%>> "%SCRIPT%"
echo.
echo  File modified! Within ~5 seconds expect "CHANGED" and a
echo  BINARY INTEGRITY ALERT (killed in ENFORCE mode).
echo.
echo  Part 2: run this file again and, once it shows CHANGED,
echo  right-click the row -^> "Trust current binary".
echo.
pause
