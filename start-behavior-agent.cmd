@echo off
setlocal
cd /d "%~dp0"
echo Local behavior monitoring includes Security events, process starts and changes to startup commands.
echo Only the temporary event reader requests Windows administrator approval.
call "%~dp0start-agent.cmd" --behavior
