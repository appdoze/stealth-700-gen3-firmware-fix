@echo off
where pwsh.exe >nul 2>&1
if %errorlevel%==0 (
    pwsh.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Inspect-Bootloader.ps1" -RxOnly
) else (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Inspect-Bootloader.ps1" -RxOnly
)
echo.
echo Done. Check the printed evidence\..._bootloader_dump\summary.json path above.
pause
