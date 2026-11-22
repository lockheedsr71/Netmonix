"""ابزارهای IP: استعلام با پرچم‌های امنیتی (ip-api) + IP عمومی سرور (ipify) + رصد تغییر آن."""
from __future__ import annotations

import asyncio
import time


async def lookup(target: str) -> dict:
    """استعلام یک IP یا دامنه: geo + ISP + AS + پرچم‌های امنیتی (پروکسی/دیتاسنتر/موبایل)."""
    import ipaddress

    from ..scanner.internet import resolve_ip

    target = target.strip()
    try:
        ipaddress.ip_address(target)
        ip = target
    except ValueError:
        ip = await resolve_ip(target)
        if not ip:
            return {"ok": False, "error": f"دامنه {target} حل نشد"}

    import httpx

    async with httpx.AsyncClient(timeout=12) as client:
        res = await client.get(
            f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,"
            "region,regionName,city,lat,lon,timezone,isp,org,as,asname,proxy,hosting,mobile,query"
        )
        data = res.json()
    if data.get("status") != "success":
        return {"ok": False, "error": data.get("message") or "ip-api پاسخ نداد"}

    holder = None
    as_field = data.get("as") or ""
    import re

    m = re.match(r"AS(\d+)", as_field)
    if m:
        from ..scanner.ripestat import as_holder

        holder = await as_holder(int(m.group(1)))
    return {
        "ok": True,
        "query": target, "ip": data.get("query"),
        "country": data.get("country"), "country_code": data.get("countryCode"),
        "region": data.get("region"), "city": data.get("city"),
        "lat": data.get("lat"), "lon": data.get("lon"), "timezone": data.get("timezone"),
        "isp": data.get("isp"), "org": data.get("org"), "asname": data.get("asname"),
        "as": data.get("as"), "as_holder": holder,
        "proxy": bool(data.get("proxy")), "hosting": bool(data.get("hosting")),
        "mobile": bool(data.get("mobile")),
    }


# ---------- IP عمومی سرور (ipify) + رصد تغییر ----------

async def public_ip() -> dict:
    """IP عمومی سرور از ipify — IPv4 + تست پشتیبانی IPv6."""
    import httpx

    v4 = v6 = None
    async with httpx.AsyncClient(timeout=10) as client:
        try:
            r = await client.get("https://api.ipify.org?format=json")
            v4 = r.json().get("ip")
        except Exception:
            pass
        try:
            r = await client.get("https://api64.ipify.org?format=json")
            v6_or_v4 = r.json().get("ip")
            if v6_or_v4 and ":" in v6_or_v4:
                v6 = v6_or_v4  # شبکه IPv6 دارد
        except Exception:
            pass
    if not v4 and not v6:
        return {"ok": False, "error": "ipify در دسترس نیست"}
    return {"ok": True, "ipv4": v4, "ipv6": v6}


async def my_ip() -> dict:
    """IP عمومی + اطلاعات کامل آن."""
    base = await public_ip()
    if not base.get("ok"):
        return base
    main_ip = base.get("ipv4") or base.get("ipv6")
    info = await lookup(main_ip) if main_ip else {"ok": False}
    out = {**base, "ip": main_ip}
    if info.get("ok"):
        out.update({k: info[k] for k in
                    ("country", "country_code", "region", "city", "isp", "org",
                     "as", "as_holder", "proxy", "hosting", "mobile") if info.get(k) is not None})
    return out


async def _track_public_ip_loop() -> None:
    """هر ۱۰ دقیقه IP عمومی سرور را چک می‌کند؛ تغییر → رویداد «تغییر IP عمومی»."""
    from ..api.ws import hub
    from ..database import SessionLocal
    from ..models import Event, Setting

    while True:
        try:
            base = await public_ip()
            if base.get("ok"):
                current = base.get("ipv4") or base.get("ipv6")
                async with SessionLocal() as s:
                    row = await s.get(Setting, "last_public_ip")
                    stored = row.value if row else None
                    if stored and current and stored != current:
                        now_ts = int(time.time())
                        detail = f"IP عمومی سرور تغییر کرد: {stored} → {current}"
                        s.add(Event(target_id=None, kind="public_ip_changed", ts=now_ts, detail=detail))
                        if row:
                            row.value = current
                        else:
                            s.add(Setting(key="last_public_ip", value=current))
                        await s.commit()
                        await hub.broadcast({"type": "event", "event": {
                            "kind": "public_ip_changed", "ts": now_ts, "duration_sec": None,
                            "target_id": None, "target_address": current, "detail": detail}})
                        print(f"[public-ip] {detail}")
                    elif not stored and current:
                        s.add(Setting(key="last_public_ip", value=current))
                        await s.commit()
        except Exception as exc:
            print(f"[public-ip] خطا: {exc!r}")
        await asyncio.sleep(600)  # هر ۱۰ دقیقه


_task: asyncio.Task | None = None


def start_tracker() -> None:
    global _task
    if _task is None or _task.done():
        _task = asyncio.create_task(_track_public_ip_loop())
        print("[public-ip] ردیاب IP عمومی فعال شد")


def stop_tracker() -> None:
    global _task
    if _task:
        _task.cancel()
        _task = None
