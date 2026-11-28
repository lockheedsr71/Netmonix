@echo off
rem NetMoniX — اجرا به‌عنوان سرویس/پس‌زمینه (بدون پنجره، بدون مرورگر)
rem این فایل توسط Task Scheduler در راه‌اندازی ویندوز فراخوانی می‌شود.
chcp 65001 >nul
setlocal

rem پوشه پروژه (دو سطح بالاتر از این اسکریپت)
set "PROJDIR=%~dp0..\.."
cd /d "%PROJDIR%"

rem حالت سرویس: مرورگر باز نشود
set "NETMONIX_SERVICE=1"

rem ساخت پوشه لاگ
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
