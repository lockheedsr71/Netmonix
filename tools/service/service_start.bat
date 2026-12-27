@echo off
rem NetMoniX - service/background launcher (no window, no browser)
rem Called by Task Scheduler at Windows boot.
chcp 65001 >nul
setlocal

rem Project folder (two levels up from this script)
set "PROJDIR=%~dp0..\.."
cd /d "%PROJDIR%"

rem Service mode: do not open the browser
set "NETMONIX_SERVICE=1"

rem Force UTF-8 stdio for Python - Persian print() must not crash
rem when running headless as SYSTEM with cp1252 default encoding
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

rem Create log folder
if not exist logs mkdir logs

rem یافتن pythonw (بدون پنجره کنسول)
set "PYW="
where pythonw.exe >nul 2>nul && set "PYW=pythonw.exe"

if "%PYW%"=="" (
  for /f "delims=" %%P in ('py -3 -c "import sys,os; print(os.path.join(os.path.dirname(sys.executable),'pythonw.exe'))" 2^>nul') do set "PYW=%%P"
)

if "%PYW%"=="" (
  echo [NetMoniX] Python پیدا نشد
  exit /b 1
)

echo [%date% %time%] NetMoniX service starting: %PYW% run.py >> logs\service.log
"%PYW%" run.py >> logs\service.log 2>&1
