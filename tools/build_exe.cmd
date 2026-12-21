@echo off
rem Build dist\CryptoLab.exe (console) and dist\CryptoLab-Desktop.exe (Tkinter) - T46.
setlocal
cd /d "%~dp0.."
set "PY=.venv\Scripts\python.exe"
if not exist "%PY%" set "PY=python"
"%PY%" -m pip install -e ".[package]" || exit /b 1
"%PY%" -m PyInstaller --noconfirm --onefile --console --name CryptoLab --paths src --add-data "src/secure_messaging/ui/assets;secure_messaging/ui/assets" tools/cryptolab_entry.py || exit /b 1
"%PY%" -m PyInstaller --noconfirm --onefile --windowed --name CryptoLab-Desktop --paths src --icon src/secure_messaging/ui/assets/cryptolab.ico --add-data "src/secure_messaging/ui/assets;secure_messaging/ui/assets" CryptoLab.pyw || exit /b 1
dist\CryptoLab.exe --help
echo Built dist\CryptoLab.exe and dist\CryptoLab-Desktop.exe
exit /b 0
