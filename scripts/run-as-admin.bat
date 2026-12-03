@echo off
:: Velox Booster - Windows Administrator Launcher
:: WinTUN virtual adapter and routing rules require Administrator privileges.
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo Requesting Administrator privileges for WinTUN game acceleration...
    powershell -Command "Start-Process -FilePath '%~dp0VeloxBooster.exe' -Verb RunAs"
    exit /b
)
start "" "%~dp0VeloxBooster.exe"
