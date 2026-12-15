@echo off
rem Double-click to start SOCAssist AI (starts Docker Desktop and Ollama if needed, then opens the browser).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0SOCAssist.ps1" start
if errorlevel 1 pause
