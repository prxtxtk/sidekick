@echo off
title Sidekick demo 07 - Tamper-evident audit log
cd /d "%~dp0.."
echo ==========================================================
echo  DEMO 07 - Tamper-evident audit log
echo ==========================================================
echo  Part 1 (in Sidekick): Audit Log -^> "Verify integrity"
echo  shows "Intact".
echo.
echo  Part 2: these tests write a log, then DELETE a line and
echo  TRUNCATE the end, and show both are detected. (Your real
echo  log is not touched.)
echo.
python -m pytest -v tests -p no:anyio -k "audit"
echo.
pause
