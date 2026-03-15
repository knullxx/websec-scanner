@echo off
REM WebSec Scanner — Windows Setup
REM Works on Python 3.9, 3.10, 3.11, 3.12, 3.13, 3.14+
REM No Rust, no C compiler, no httpx needed.

echo Installing WebSec Scanner...
pip install -r requirements.txt
if errorlevel 1 ( echo ERROR: install failed && pause && exit /b 1 )

echo.
echo Installing lxml (optional, faster HTML parsing)...
pip install lxml --only-binary=:all:
if errorlevel 1 ( echo lxml unavailable - using built-in parser instead. That is fine. )

echo.
echo Done! Run a scan:
echo   python main.py scan --target https://testphp.vulnweb.com
echo.
pause
