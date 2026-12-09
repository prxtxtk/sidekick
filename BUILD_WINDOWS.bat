@echo off
setlocal
echo ============================================
echo   Sidekick EDR v5.1 - Windows Build Script
echo ============================================
echo.

set "SCRIPT_DIR=%~dp0"
cd /d "%SCRIPT_DIR%"

if not exist "sidekick.py" (
    echo ERROR: sidekick.py not found in %SCRIPT_DIR%
    pause & exit /b 1
)
if not exist "sidekick_edr\__init__.py" (
    echo ERROR: the sidekick_edr folder must sit next to sidekick.py.
    pause & exit /b 1
)

echo [1/4] Installing dependencies...
python -m pip install -r requirements-dev.txt
if errorlevel 1 ( echo ERROR: pip install failed. & pause & exit /b 1 )

echo.
echo [2/4] Running tests...
python -m pytest -q tests
if errorlevel 1 ( echo ERROR: tests failed - not building. & pause & exit /b 1 )

echo.
echo [3/4] Building standalone .exe ...
rem --uac-admin embeds a manifest that requests elevation, so the exe no longer
rem relaunches itself through ShellExecute.
python -m PyInstaller --noconfirm --clean --noconsole --onefile --uac-admin --name "Sidekick" ^
  --collect-all customtkinter ^
  --collect-all kyber_py ^
  --collect-data certifi ^
  --hidden-import cryptography.hazmat.primitives.ciphers.aead ^
  "%SCRIPT_DIR%sidekick.py"
if errorlevel 1 ( echo ERROR: Build failed. & pause & exit /b 1 )

echo.
echo [4/4] Done!
echo Your executable: dist\Sidekick.exe
echo.
echo Tip: sign dist\Sidekick.exe with your code-signing certificate (signtool sign /fd SHA256 ...)
echo      before distributing - unsigned admin tools are often flagged by SmartScreen/Defender.
echo.
pause
