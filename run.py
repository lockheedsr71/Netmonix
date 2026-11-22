"""اجرای NetmoniX — python run.py"""
from __future__ import annotations

import threading
import webbrowser

import uvicorn

from app.config import settings

if __name__ == "__main__":
    threading.Timer(1.5, lambda: webbrowser.open(f"http://localhost:{settings.port}")).start()
    uvicorn.run("app.main:app", host=settings.host, port=settings.port, log_level="warning")
