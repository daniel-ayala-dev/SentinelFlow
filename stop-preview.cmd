@echo off
cd /d "%~dp0"
if exist ".preview-running" (
    ".venv\Scripts\python.exe" -c "from pathlib import Path; Path('.preview-running').unlink(missing_ok=True)"
    echo Local preview stopping. Your saved data will be preserved.
)
