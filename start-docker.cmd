@echo off
setlocal
cd /d "%~dp0"
set "PATH=%LOCALAPPDATA%\Programs\DockerDesktop\resources\bin;%ProgramFiles%\Docker\Docker\resources\bin;%PATH%"
if not exist ".env" (
  echo Set up .env first. See README.md.
  if /i not "%~1"=="--no-browser" pause
  exit /b 1
)
docker.exe --context desktop-linux info --format "{{.ServerVersion}}" >nul 2>&1
if errorlevel 1 (
  echo Starting Docker Desktop...
  docker.exe desktop start --timeout 180
  if errorlevel 1 goto failed
)
docker.exe --context desktop-linux compose --profile monitoring up -d --build --wait --wait-timeout 180
if errorlevel 1 goto failed
docker.exe --context desktop-linux compose --profile monitoring ps
if exist ".venv\Scripts\python.exe" call "%~dp0start-notifications.cmd"
echo Grafana       http://127.0.0.1:3000/d/sentinelflow-ops
echo Prometheus    http://127.0.0.1:9090
for /f "tokens=2 delims=:" %%P in ('docker.exe --context desktop-linux compose port api 8000') do (
  echo SentinelFlow  http://127.0.0.1:%%P
  if /i not "%~1"=="--no-browser" start "" "http://127.0.0.1:%%P/"
)
exit /b 0
:failed
echo Could not start SentinelFlow. Check Docker Desktop and ensure the local preview is stopped.
if /i not "%~1"=="--no-browser" pause
exit /b 1
