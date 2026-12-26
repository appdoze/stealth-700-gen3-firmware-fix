@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Backup-Device-Flash.ps1" %*
echo.
pause
