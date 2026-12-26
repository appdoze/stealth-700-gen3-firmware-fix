@echo off
where pwsh.exe >nul 2>&1
if %errorlevel%==0 (
    pwsh.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Inspect-Headset-Master.ps1" -Samples 2
) else (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Inspect-Headset-Master.ps1" -Samples 2
)
echo Read the summaries above. The two devices were sampled in sequence.
echo See NEXT-DROPOUT.md for interpretation. A label alone cannot identify the cause.
pause
