@echo off
title NetMoniX - Service Installer
rem ============================================================
rem  NetMoniX - one-click auto-start service installer
rem  Double-click this file. It requests Administrator itself.
rem  After install, NetMoniX starts automatically on every boot.
rem ============================================================

rem ---- request Administrator elevation ----
net session >nul 2>&1
if %errorlevel% neq 0 (
  echo Requesting Administrator access...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

setlocal
rem ---- project dir = two levels up from tools\service ----
set "PROJDIR=%~dp0..\.."
cd /d "%PROJDIR%"
if not exist run.py (
  echo [ERROR] run.py not found - this file must stay in tools\service
  pause
  exit /b 1
)
if not exist logs mkdir logs

echo ============================================
echo  NetMoniX - auto-start service installer
echo  Project dir: %PROJDIR%
echo ============================================
echo.

rem ---- 1) auto-start task on boot (30s delay) ----
schtasks /create /f /tn "NetMoniX" ^
  /ru SYSTEM /rl HIGHEST ^
  /sc onstart /delay 0000:30 ^
  /tr "\"%~dp0service_start.bat\""
if %errorlevel% equ 0 (
  echo [1/3] Task Scheduler entry created - runs 30s after boot
) else (
  echo [ERROR] schtasks failed - code %errorlevel%
  pause
  exit /b 1
)

rem ---- 2) stop any previous instance ----
wmic process where "name='pythonw.exe' and CommandLine like '%%run.py%%'" call terminate >nul 2>&1
wmic process where "name='python.exe' and CommandLine like '%%run.py%%'" call terminate >nul 2>&1
timeout /t 2 /nobreak >nul

rem ---- 3) start now ----
call "%~dp0service_start.bat"
echo [3/3] NetMoniX started now (background, no window)

echo.
echo ============================================
echo  Install complete
echo  - Auto-starts on every Windows boot
echo  - Runs as SYSTEM, no user login needed
echo  - Dashboard: http://localhost:8000
echo  - Log: %PROJDIR%\logs\service.log
echo  - Remove: uninstall.bat
echo  - Stop/Restart: service_ctl.bat stop ^| restart
echo ============================================
echo.
echo Test: open browser - http://localhost:8000
pause
