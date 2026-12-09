@echo off
title Sidekick demo 04 - Agent Activity Watch
echo ==========================================================
echo  DEMO 04 - Agent Activity Watch (suspicious child commands)
echo ==========================================================
echo  A fake AI agent starts child processes whose command lines
echo  LOOK like attacks (shadow-copy deletion, encoded PowerShell,
echo  reading an SSH key). The children only sleep - nothing runs.
echo.
echo  Expect three AGENT ACTIVITY ALERTs and a dropping score.
echo  Double-click the row: child commands + deductions.
echo  Tip: this demo makes no network connection, so it is not
echo  killed in either mode - good for showing the details window.
echo.
start "DEMO fake AI agent" python "%~dp0scripts\sidekick_demo_agent.py" --launcher gradio.app
pause
