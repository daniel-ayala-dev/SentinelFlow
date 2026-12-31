@echo off
setlocal
cd /d "%~dp0"
echo Sampling visible processes once per second without an administrator prompt.
call "%~dp0start-agent.cmd" --sampled
