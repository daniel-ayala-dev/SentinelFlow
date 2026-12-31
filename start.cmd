@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Create the Python environment first. See README.md.
  pause
  exit /b 1
)
if not exist "frontend\dist\index.html" (
  pushd frontend
  call npm.cmd ci
  if errorlevel 1 exit /b 1
  call npm.cmd run build
  if errorlevel 1 exit /b 1
  popd
)
echo SentinelFlow at http://127.0.0.1:8000
if /i "%~1"=="--monitor-local" (
  ".venv\Scripts\python.exe" -X utf8 lab_local.py
  if errorlevel 1 pause
  exit /b
)
".venv\Scripts\python.exe" -X utf8 -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --no-access-log
if errorlevel 1 pause
