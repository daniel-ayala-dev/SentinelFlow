@echo off
setlocal
cd /d "%~dp0"
set "PATH=%LOCALAPPDATA%\Programs\DockerDesktop\resources\bin;%ProgramFiles%\Docker\Docker\resources\bin;%PATH%"
if exist ".venv\Scripts\python.exe" call "%~dp0stop-notifications.cmd"
docker.exe --context desktop-linux compose --profile monitoring stop
if errorlevel 1 (
  pause
  exit /b 1
)
