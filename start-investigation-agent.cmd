@echo off
setlocal
cd /d "%~dp0"
echo Local program inspection, decoy access and all previous monitoring.
echo Approve the temporary Windows PowerShell reader to monitor Windows Security events.
call "%~dp0start-notifications.cmd"
call "%~dp0start-agent.cmd" --investigate
