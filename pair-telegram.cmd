@echo off
setlocal
cd /d "%~dp0"
".venv\Scripts\python.exe" -X utf8 pair_telegram.py
if errorlevel 1 pause
