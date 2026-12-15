@echo off
rem Double-click to stop SOCAssist AI. Your data is kept.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0SOCAssist.ps1" stop
pause
