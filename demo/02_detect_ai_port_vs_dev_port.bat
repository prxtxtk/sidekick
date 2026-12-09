@echo off
title Sidekick demo 02 - AI port detection
echo ==========================================================
echo  DEMO 02 - Detection by port (and avoiding false positives)
echo ==========================================================
echo  Starting two plain Python web servers:
echo    port 11434 (Ollama's port)  -^> Sidekick shows a T2 "AI Port" row
echo    port 8000  (normal dev port) -^> Sidekick ignores it (no row)
echo.
start "DEMO T2 - port 11434" python -m http.server 11434
start "DEMO dev server - port 8000" python -m http.server 8000
echo  Look at the LIVE MONITOR: only the 11434 server appears.
echo  Run 99_cleanup.bat (or close the two windows) when done.
echo.
pause
