@echo off
title Sidekick demo 03 - Net Guard
echo ==========================================================
echo  DEMO 03 - Net Guard: connection to an UNKNOWN destination
echo ==========================================================
echo  A fake AI script (T4) connects to 198.51.100.1 - a reserved
echo  test address nothing answers on. Completely harmless.
echo.
echo   ENFORCE mode : the row turns "Killed", red alert banner,
echo                  TERMINATED counter goes up.
echo   MONITOR ONLY : (click the ENFORCE badge first) the script is
echo                  alerted and scored but NOT killed.
echo.
echo  Afterwards open "Net Guard" to show the ALERT/BLOCK entries
echo  and right-click -^> "Allow this IP".
echo.
start "DEMO T4 fake Gradio script" python "%~dp0scripts\sidekick_demo_netguard.py" --launcher gradio.app
pause
