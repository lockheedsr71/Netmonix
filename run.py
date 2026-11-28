"""اجرای NetMoniX — python run.py

حالت سرویس ویندوزی: با NETMONIX_SERVICE=1 اجرا شود (اسکریپت‌های tools/service)
— مرورگر باز نمی‌شود و خروجی به logs/service.log هدایت می‌گردد.
"""
from __future__ import annotations

import os

import uvicorn

from app.config import settings

if __name__ == "__main__":
    # در حالت سرویس/سرور مرورگر باز نشود
    if not os.getenv("NETMONIX_SERVICE"):
        import threading
        import webbrowser

        threading.Timer(1.5, lambda: webbrowser.open(f"http://localhost:{settings.port}")).start()
    uvicorn.run("app.main:app", host=settings.host, port=settings.port, log_level="warning")
