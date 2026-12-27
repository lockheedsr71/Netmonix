"""اجرای NetMoniX — python run.py

حالت سرویس ویندوزی: با NETMONIX_SERVICE=1 اجرا شود (اسکریپت‌های tools/service)
— مرورگر باز نمی‌شود و خروجی به logs/service.log هدایت می‌گردد.
"""
from __future__ import annotations

import os
import sys

# سرویس ویندوزی با انکودینگ پیش‌فرض cp1252 بالا می‌آید؛ print فارسی کرش می‌کند.
# قبل از هر import برنامه‌ای، stdout/stderr را به UTF-8 با fallback امن می‌بندیم.
for _stream in (sys.stdout, sys.stderr):
    if _stream is not None and hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

import uvicorn

from app.config import settings

if __name__ == "__main__":
    # در حالت سرویس/سرور مرورگر باز نشود
    if not os.getenv("NETMONIX_SERVICE"):
        import threading
        import webbrowser

        threading.Timer(1.5, lambda: webbrowser.open(f"http://localhost:{settings.port}")).start()
    uvicorn.run("app.main:app", host=settings.host, port=settings.port, log_level="warning")
