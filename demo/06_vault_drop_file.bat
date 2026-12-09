@echo off
setlocal
title Sidekick demo 06 - Vault drop folder
cd /d "%~dp0.."
for /f "usebackq delims=" %%P in (`python -c "from sidekick_edr import paths; print(paths.VAULT_DIR)"`) do set "VAULT=%%P"
echo ==========================================================
echo  DEMO 06 - Vault auto-encryption
echo ==========================================================
echo  Vault folder: %VAULT%
echo.
echo  Part 1 (in Sidekick): open Vault, add a secret, then show
echo  Copy / Reveal / Delete.
echo.
echo  Part 2: this script now drops a plaintext file with a FAKE
echo  key into the vault folder. Sidekick waits until it stops
echo  changing, encrypts it, verifies it, then wipes the plaintext.
echo.
pause
if not exist "%VAULT%" mkdir "%VAULT%"
> "%VAULT%\DEMO_API_KEY.txt" echo sk-demo-0000-FAKE-KEY-FOR-PRESENTATION
start "" explorer "%VAULT%"
echo  Dropped DEMO_API_KEY.txt - watch it disappear in ~3 seconds
echo  and a purple VAULT line appear in the activity log.
echo  Reopen the Vault window to see "DEMO_API_KEY" listed.
echo.
pause
