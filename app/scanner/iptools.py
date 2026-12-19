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


# ---------- IP عمومی سرور (چند سرویسی) + رصد تغییر ----------

# سرویس‌های تعیین IP — به‌ترتیب امتحان می‌شوند؛ بعضی شبکه‌ها بعضی را مسدود می‌کنند
# (مثلا api.ipify.org روی شبکه‌های ایران timeout می‌دهد ولی api64/ip.sb جواب می‌دهد)
_IP_ECHO_V4 = (
    ("https://api64.ipify.org?format=json", "ipify64", "json"),
    ("https://api.ip.sb/ip", "ip.sb", "text"),
    ("https://www.cloudflare.com/cdn-cgi/trace", "cloudflare", "trace"),
    ("http://ip-api.com/json/?fields=status,query", "ip-api", "json"),
    ("https://api.ipify.org?format=json", "ipify", "json"),
)


async def _fetch_ip(client, url: str, kind: str) -> str | None:
    """یک سرویس echo-IP را صدا می‌زند و فقط IP خالص را برمی‌گرداند (خطا → None)."""
    try:
        r = await client.get(url)
        if kind == "json":
            data = r.json()
            if url.startswith("http://ip-api") and data.get("status") != "success":
                return None
            return data.get("ip") or data.get("query")
        if kind == "text":
            return r.text.strip()
        # trace فرمت key=value دارد
        for line in r.text.splitlines():
            if line.startswith("ip="):
                return line[3:].strip() or None
    except Exception:
        return None
    return None


async def public_ip() -> dict:
    """IP عمومی سرور — چند سرویسی، با تشخیص مسیر (مستقیم/پروکسی محیطی).

    httpx به‌طور پیش‌فرض http_proxy محیط را می‌خواند؛ برای «IP مستقیم» آن را
    بی‌اثر می‌کنیم و مسیر پروکسی را جداگانه برای مقایسه می‌پرسیم.
    """
    import httpx

    async def _probe(trust_env: bool) -> dict:
        v4 = None
        source = None
        async with httpx.AsyncClient(timeout=8, trust_env=trust_env) as client:
            for url, name, kind in _IP_ECHO_V4:
                v4 = await _fetch_ip(client, url, kind)
                if v4:
                    source = name
                    break
        return {"ipv4": v4, "source": source}

    direct = await _probe(trust_env=False)
    if not direct["ipv4"]:
        return {"ok": False, "error": "هیچ سرویس تعیین IP از مسیر مستقیم پاسخ نداد (اینترنت سرور قطع است؟)"}

    out = {"ok": True, "ipv4": direct["ipv4"], "source": direct["source"], "via_proxy": False}

    # IPv6 (فقط مستقیم — api64 هر دو پروتکل را می‌دهد)
    async with httpx.AsyncClient(timeout=8, trust_env=False) as client:
        v6_or_v4 = await _fetch_ip(client, "https://api64.ipify.org?format=json", "json")
    if v6_or_v4 and ":" in v6_or_v4:
        out["ipv6"] = v6_or_v4

    # مسیر پروکسی محیطی (در صورت تنظیم بودن) — برای دیدن تفاوت خروجی
    import os

    if os.getenv("http_proxy") or os.getenv("https_proxy") or os.getenv("all_proxy"):
        try:
            proxied = await _probe(trust_env=True)
            if proxied["ipv4"] and proxied["ipv4"] != direct["ipv4"]:
                out["proxy_ip"] = proxied["ipv4"]
                out["proxy_source"] = proxied["source"]
                out["via_proxy"] = True
        except Exception:
            pass
    return out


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
