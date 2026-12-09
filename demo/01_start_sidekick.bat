@echo off
title Sidekick demo 01 - start Sidekick
cd /d "%~dp0.."
echo ==========================================================
echo  DEMO 01 - Start Sidekick EDR
echo ==========================================================
echo  Click YES on the Windows administrator prompt.
echo  Show: status line, ENFORCE badge, stat bar, live table,
echo  and any AI apps already detected (e.g. Claude Desktop).
echo.
start "" python sidekick.py
