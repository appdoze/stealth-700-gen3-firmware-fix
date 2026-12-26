@echo off
rem Manual EQ nudge (preset away and back, confirmed in Swarm's log). Swarm II must be running.
pwsh -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-Audio-Watchdog.ps1" -NudgeNow
timeout /t 5
