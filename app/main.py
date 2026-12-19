"""نقطه ورود FastAPI — NetMoniX."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import auth
from .api import (
    routes_lists, routes_lte, routes_misc, routes_pages, routes_ports, routes_scan, routes_ssl, routes_targets,
)
from .api.ws import hub
from .config import APP_DIR, settings
from .database import init_db
from .monitor.scheduler import scheduler

# مسیرهای عمومی (بدون نیاز به ورود)
PUBLIC_PREFIXES = (
    "/login", "/api/login", "/static", "/status-page", "/api/public",
    "/api/health", "/favicon",
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    await auth.ensure_defaults()
    # نگه‌داشتن reference تا GC تسک را جمع نکند
    app.state.startup_task = asyncio.create_task(scheduler.start_all())
    # تلگرام: صف اعلان + ربات دوطرفه (در صورت فعال بودن تنظیمات)
    from .notify import bot as tg_bot

    app.state.tg_startup = asyncio.create_task(tg_bot.startup())
    # مانیتورینگ گواهی SSL (در صورت فعال بودن تنظیمات)
    from .monitor import sslmon

    sslmon.start()
    # نمونه‌برداری سیگنال مودم LTE
    from .monitor import ltemon

    ltemon.start()
    # ردیاب تغییر IP عمومی سرور (ipify)
    from .scanner import iptools

    iptools.start_tracker()
    print(f"[NetMoniX] داشبورد: http://localhost:{settings.port}")
    yield
    # توقف همه workerها
    for tid in list(scheduler._tasks):
        scheduler.remove(tid)
    if scheduler._maintenance_task:
        scheduler._maintenance_task.cancel()
    from .notify import bot as tg_bot
    from .notify.telegram import queue
    from .notify.webhook import queue as wh_queue

    tg_bot.bot.stop()
    queue.stop()
    from .monitor import sslmon as _sslmon

    _sslmon.stop()
    from .monitor import ltemon as _ltemon

    _ltemon.stop()
    from .scanner import iptools as _iptools

    _iptools.stop_tracker()
    wh_queue.stop()
    await hub.broadcast({"type": "server_stopping"})


app = FastAPI(title="NetMoniX", version="1.2.0", lifespan=lifespan)


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    """همه مسیرها محافظت‌شده به‌جز مسیرهای عمومی؛ صفحه ورود و status page عمومی‌اند.

    تا وقتی رمز پیش‌فرض (admin/admin) عوض نشده، همه صفحات/APIها قفل‌اند —
    فقط ورود، تغییر رمز و خروج پاسخ می‌دهند.
    """
    path = request.url.path
    if not path.startswith(PUBLIC_PREFIXES):
        username = await auth.verify_session(request.cookies.get(auth.COOKIE_NAME))
        if not username:
            if path.startswith("/api"):
                return JSONResponse({"detail": "نیاز به ورود"}, status_code=401)
            return RedirectResponse(f"/login?next={path}", status_code=302)
        # رمز پیش‌فرض هنوز عوض نشده — همه‌چیز جز تغییر رمز قفل است
        if path not in ("/api/auth/change-password", "/api/logout") and await auth.needs_password_change():
            if path.startswith("/api"):
                return JSONResponse({"detail": "ابتدا رمز پیش‌فرض را تغییر دهید", "must_change": True},
                                    status_code=403)
            return RedirectResponse("/login?must=1", status_code=302)
    response = await call_next(request)
    if response.headers.get("content-type", "").startswith("text/html"):
        # صفحات HTML کش نشوند تا تغییرات UI بلافاصله در مرورگر دیده شود
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return response


app.include_router(routes_pages.router)
app.include_router(routes_scan.router)
app.include_router(routes_targets.router)
app.include_router(routes_ports.router)
app.include_router(routes_misc.router)
app.include_router(routes_ssl.router)
app.include_router(routes_lists.router)
app.include_router(routes_lte.router)
app.include_router(routes_ssl.dns_router)
app.include_router(routes_ssl.tools_router)

app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")
