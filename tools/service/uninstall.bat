@echo off
chcp 65001 >nul
rem NetMoniX — حذف سرویس
rem ⚠️ باید Run as Administrator اجرا شود

net session >nul 2>&1
if %errorlevel% neq 0 (
  echo [خطا] این اسکریپت باید با دسترسی Administrator اجرا شود.
  pause
  exit /b 1
)

schtasks /delete /f /tn "NetMoniX" 2>nul
taskkill /f /im pythonw.exe /fi "WINDOWTITLE eq NetMoniX*" >nul 2>&1
rem توقف پروسه pythonw مربوط به run.py (فیلتر خط فرمان)
wmic process where "name='pythonw.exe' and CommandLine like '%%run.py%%'" call terminate >nul 2>&1

echo.
echo سرویس NetMoniX حذف شد و پروسه متوقف شد.
pause
