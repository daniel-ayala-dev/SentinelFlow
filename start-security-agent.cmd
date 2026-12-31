@echo off
setlocal
cd /d "%~dp0"
echo Security log access may require approval of a Windows PowerShell UAC prompt.
echo Only the Security reader requests elevated access. Close the agent to stop it.
call "%~dp0start-agent.cmd" --security
