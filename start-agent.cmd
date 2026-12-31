@echo off
setlocal
cd /d "%~dp0"
echo Local Docker lab only. Use --behavior for process events with UAC or --sampled for process sampling without UAC.
echo Use --investigate for the full agent including executable checks and the configured decoy.
echo Use --security for the Security reader alone, --no-events for memory only, or --metrics-only for basic metrics.
".venv\Scripts\python.exe" -X utf8 windows_agent.py %*
if errorlevel 1 pause
