@echo off
title Sidekick demo - cleanup
echo ==========================================================
echo  Cleanup: stop every demo process
echo ==========================================================
echo  Stops only processes started by these demos (fake scripts
echo  and the http.server on ports 11434 / 8000). Sidekick itself
echo  and other Python programs are left alone.
echo.
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -match 'sidekick_demo_|http\.server (11434|8000)|import time; time\.sleep\(120\)' } | ForEach-Object { Write-Host ('  stopping PID ' + $_.ProcessId + '  ' + $_.Name); Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
if exist "%TEMP%\sidekick_demo" rmdir /s /q "%TEMP%\sidekick_demo"
echo.
echo  Done. In Sidekick: switch back to ENFORCE if you changed it,
echo  reset "Re-attestation interval" to 30, and click "Clear Ended".
echo.
pause
