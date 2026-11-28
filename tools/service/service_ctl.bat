@echo off
chcp 65001 >nul
rem NetMoniX — توقف/راه‌اندازی مجدد سرویس در حال اجرا
setlocal

if "%1"=="stop" goto :stop
if "%1"=="restart" goto :restart
echo استفاده: service_ctl.bat [stop ^| restart]
exit /b 1

:stop
wmic process where "name='pythonw.exe' and CommandLine like '%%run.py%%'" call terminate >nul 2>&1
echo NetMoniX متوقف شد.
exit /b 0

:restart
call "%~dp0service_ctl.bat" stop
timeout /t 2 /nobreak >nul
call "%~dp0service_start.bat"
echo NetMoniX راه‌اندازی مجدد شد.
