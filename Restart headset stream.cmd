@echo off
rem Manual USB stream restart: Windows format 24-bit -> 16-bit -> back, the same effect as switching
rem the output device away and back. Use when an EQ change does not bring the sound back.
pwsh -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-Audio-Watchdog.ps1" -RestartNow
timeout /t 5
