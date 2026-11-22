"""مکان‌یابی جغرافیایی IPها برای نقشه traceroute — ip-api.com (رایگان، بدون کلید) + کش حافظه.

ip-api محدودیت ۴۵ درخواست/دقیقه دارد؛ endpoint batch تا ۱۰۰ IP در یک POST می‌پذیرد
و کش حافظه ۷ روزه از پرس‌وجوی تکراری جلوگیری می‌کند.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import time

API_URL = "http://ip-api.com/batch"
FIELDS = "status,message,country,countryCode,city,regionName,lat,lon,as,isp,org,proxy,hosting,mobile,query"
CACHE_TTL = 7 * 86400

_geo_cache: dict[str, dict | None] = {}
_cache_ts: dict[str, float] = {}


def is_public(ip: str | None) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except (ValueError, TypeError):
        return False


async def reverse_dns(ip: str, timeout_s: float = 2.0) -> str | None:
    """حل معکوس IP — با timeout؛ خطا یعنی PTR ندارد."""
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(socket.gethostbyaddr, ip), timeout=timeout_s
        )[0]
    except Exception:
        return None


async def lookup_batch(ips: list[str]) -> dict[str, dict | None]:
    """مکان IPهای عمومی — خروجی: ip → {country, country_code, city, lat, lon, as, isp} یا None."""
    import httpx

    now = time.time()
    out: dict[str, dict | None] = {}
    need: list[str] = []
    for ip in dict.fromkeys(ips):  # یکتا با حفظ ترتیب
        if not is_public(ip):
            out[ip] = None  # شبکه داخلی — مکان ندارد
        elif ip in _geo_cache and now - _cache_ts.get(ip, 0) < CACHE_TTL:
            out[ip] = _geo_cache[ip]
        else:
            need.append(ip)

    for chunk_start in range(0, len(need), 100):
        chunk = need[chunk_start:chunk_start + 100]
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                res = await client.post(f"{API_URL}?fields={FIELDS}", json=chunk)
                rows = res.json()
        except Exception as exc:
            print(f"[geoip] خطای lookup: {exc!r}")
            continue
        for row in rows:
            ip = row.get("query", "")
            info: dict | None = None
            if row.get("status") == "success":
                info = {
                    "country": row.get("country"),
                    "country_code": row.get("countryCode"),
                    "city": row.get("city") or row.get("regionName"),
                    "lat": row.get("lat"),
                    "lon": row.get("lon"),
                    "as": row.get("as"),
                    "isp": row.get("isp") or row.get("org"),
                    "proxy": bool(row.get("proxy")),
                    "hosting": bool(row.get("hosting")),
                    "mobile": bool(row.get("mobile")),
                }
            _geo_cache[ip] = info
            _cache_ts[ip] = now
            out[ip] = info
    return out
