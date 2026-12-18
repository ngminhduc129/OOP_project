@echo off
setlocal
cd /d "%~dp0"
set "PYTHONPATH=%~dp0src"
python -m secure_messaging %*
exit /b %ERRORLEVEL%
