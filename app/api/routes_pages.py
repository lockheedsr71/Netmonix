"""مسیرهای صفحات وب (Jinja2)."""
from __future__ import annotations

import psutil

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from ..config import APP_DIR

router = APIRouter(tags=["pages"])
templates = Jinja2Templates(directory=str(APP_DIR / "templates"))


def _ctx(request: Request, page: str, title: str, **extra) -> dict:
    addrs = []
    try:
        for name, ni in psutil.net_if_addrs().items():
            for a in ni:
                import ipaddress

                if a.family.name == "AF_INET":
                    ip = a.address
                    if ip.startswith(("10.", "192.168.", "172.")) and not ip.endswith(".1"):
                        addrs.append({"name": name, "ip": ip})
    except Exception:
        pass
    return {
        "request": request,
        "page": page,
        "title": title,
        "local_ips": addrs[:3],
        **extra,
    }


@router.get("/", response_class=HTMLResponse)
async def page_dashboard(request: Request):
    return templates.TemplateResponse(request, "dashboard.html", context=_ctx(request, "dashboard", "نمای کلی"))


@router.get("/login", response_class=HTMLResponse)
async def page_login(request: Request):
    return templates.TemplateResponse(request, "login.html", context={"request": request})


@router.get("/status-page", response_class=HTMLResponse)
async def page_status_public(request: Request):
    return templates.TemplateResponse(request, "status_page.html", context={"request": request})


@router.get("/discovery", response_class=HTMLResponse)
async def page_discovery(request: Request):
    return templates.TemplateResponse(request, "discovery.html", context=_ctx(request, "discovery", "اسکن شبکه"))


@router.get("/targets", response_class=HTMLResponse)
async def page_targets(request: Request):
    return templates.TemplateResponse(request, "targets.html", context=_ctx(request, "targets", "تارگت‌ها"))


@router.get("/targets/{target_id}", response_class=HTMLResponse)
async def page_target_detail(request: Request, target_id: int):
    return templates.TemplateResponse(
        request, "target_detail.html", context=_ctx(request, "target_detail", "جزئیات تارگت", target_id=target_id)
    )


@router.get("/ports", response_class=HTMLResponse)
async def page_ports(request: Request):
    from ..scanner.ports import parse_ports

    top = sorted(set(parse_ports(",".join(str(p) for p in [
        80, 443, 22, 23, 21, 25, 53, 110, 135, 139, 143, 161, 389, 443, 445, 465,
        587, 993, 995, 1080, 1194, 1433, 1521, 1723, 2049, 2375, 3128, 3306, 3389,
        5060, 5432, 5555, 5900, 5985, 6379, 8080, 8443, 8888, 9090, 9200, 11211, 27017,
    ]))))
    return templates.TemplateResponse(
        request, "ports.html", context=_ctx(request, "ports", "پورت‌ها و پروتکل‌ها", preset_top100=",".join(map(str, top)))
    )


@router.get("/events", response_class=HTMLResponse)
async def page_events(request: Request):
    return templates.TemplateResponse(request, "events.html", context=_ctx(request, "events", "رویدادها"))


@router.get("/settings", response_class=HTMLResponse)
async def page_settings(request: Request):
    return templates.TemplateResponse(request, "settings.html", context=_ctx(request, "settings", "تنظیمات"))


@router.get("/lists", response_class=HTMLResponse)
async def page_lists(request: Request):
    return templates.TemplateResponse(request, "lists.html", context=_ctx(request, "lists", "لیست‌های مانیتورینگ"))


@router.get("/tools", response_class=HTMLResponse)
async def page_tools(request: Request):
    return templates.TemplateResponse(request, "tools.html", context=_ctx(request, "tools", "ابزارها"))


@router.get("/ssl", response_class=HTMLResponse)
async def page_ssl(request: Request):
    return templates.TemplateResponse(request, "ssl.html", context=_ctx(request, "ssl", "مانیتورینگ SSL"))


@router.get("/about", response_class=HTMLResponse)
async def page_about(request: Request):
    return templates.TemplateResponse(request, "about.html", context=_ctx(request, "about", "درباره"))


@router.get("/lte", response_class=HTMLResponse)
async def page_lte(request: Request):
    return templates.TemplateResponse(request, "lte.html", context=_ctx(request, "lte", "سیگنال مودم LTE"))
