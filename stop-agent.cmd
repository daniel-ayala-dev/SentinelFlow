@echo off
setlocal
cd /d "%~dp0"
".venv\Scripts\python.exe" -X utf8 windows_agent.py --stop
if errorlevel 1 pause
