@echo off
title Sidekick demo 00 - automated tests
cd /d "%~dp0.."
echo ==========================================================
echo  DEMO 00 - Automated test suite (47 tests, ~10 seconds)
echo ==========================================================
echo  Covers: classification, redaction, suspicious commands,
echo  IP classification, signed settings, DPAPI, audit chain,
echo  vault crypto, storage, and a real kill-the-process-tree run.
echo.
python -m pytest -v tests -p no:anyio
echo.
pause
