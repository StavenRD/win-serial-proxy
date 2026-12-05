@echo off
rem Build a single win_serial_proxy.exe (no Python needed on the target PC).
cd /d "%~dp0"
python -m pip install --upgrade pyserial pyinstaller || exit /b 1
rem hooks are loaded at run time (keep them next to the exe); include modules they commonly import
python -m PyInstaller --onefile --console --hidden-import sqlite3 --hidden-import glob --hidden-import dataclasses --hidden-import pathlib --name win_serial_proxy win_serial_proxy.py || exit /b 1
echo.
echo Done: %~dp0dist\win_serial_proxy.exe
