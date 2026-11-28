@echo off
chcp 65001 >nul
rem NetMoniX — نصب سرویس: اجرای خودکار در روشن شدن ویندوز
rem ⚠️ باید Run as Administrator اجرا شود

net session >nul 2>&1
if %errorlevel% neq 0 (
  echo [خطا] این اسکریپت باید با دسترسی Administrator اجرا شود.
  echo روی فایل راست‌کلیک کنید و Run as Administrator را انتخاب کنید.
  pause
  exit /b 1
)

schtasks /create /f /tn "NetMoniX" ^
  /ru SYSTEM /rl HIGHEST ^
  /sc onstart /delay 0000:30 ^
  /tr "\"%~dp0service_start.bat\""

if %errorlevel% equ 0 (
  echo.
  echo ============================================
  echo  سرویس NetMoniX نصب شد
  echo  - ۳۰ ثانیه بعد از روشن شدن ویندوز اجرا می‌شود
  echo  - به‌عنوان SYSTEM بدون نیاز به ورود کاربر
  echo  - داشبورد: http://localhost:8000
  echo  - لاگ: logs\service.log
  echo.
  echo  اجرای فوری همین حالا: service_start.bat را اجرا کنید
  echo  حذف سرویس: uninstall.bat (Run as Administrator)
  echo ============================================
) else (
  echo [خطا] ساخت تسک ناموفق بود — کد %errorlevel%
)
pause
