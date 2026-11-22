"""تنظیمات کلی NetMoniX — قابل override با متغیرهای محیطی."""
from __future__ import annotations

import os
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
ROOT_DIR = APP_DIR.parent
DB_PATH = ROOT_DIR / "netmonix.db"


class Settings:
    # سرور
    host: str = os.getenv("NETMONIX_HOST", "0.0.0.0")
    port: int = int(os.getenv("NETMONIX_PORT", "8000"))

    # اسکن کشف
    scan_concurrency: int = 96          # تعداد ping هم‌زمان در sweep
    ping_timeout_ms: int = 1200         # timeout هر ICMP (میلی‌ثانیه)
    tcp_ping_ports: tuple[int, ...] = (80, 443, 445, 3389, 22)  # fallback TCP ping

    # اسکن پورت
    port_scan_concurrency: int = 512
    port_scan_timeout: float = 0.9      # ثانیه

    # مانیتورینگ
    default_interval: int = 15          # فاصله پیش‌فرض چک هر تارگت (ثانیه)
    min_interval: int = 5
    fail_threshold: int = 3             # تعداد خطای متوالی برای اعلام DOWN
    ok_threshold: int = 2               # تعداد موفقیت متوالی برای اعلام UP
    metric_retention_days: int = 60     # نگهداری متریک‌ها (تاریخچه تا ۲ ماه)
    monitor_tcp_ports: tuple[int, ...] = (80, 443, 445, 3389)  # tcp-ping مانیتور

    # اینترنتی
    dns_recheck: bool = True            # رصد تغییر IP دامنه‌ها


settings = Settings()
