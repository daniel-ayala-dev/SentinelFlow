@echo off
setlocal
cd /d "%~dp0"
".venv\Scripts\python.exe" -X utf8 windows_notifications.py --background
if errorlevel 1 echo Unable to start desktop notifications.
