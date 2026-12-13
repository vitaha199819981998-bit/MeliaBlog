@echo off
cd /d "%~dp0"
rem HOST=0.0.0.0 lets the phone open the site over the same Wi-Fi. PC only: set HOST=127.0.0.1
set HOST=0.0.0.0
where py >nul 2>nul
if %errorlevel%==0 (py server.py) else (python server.py)
pause
