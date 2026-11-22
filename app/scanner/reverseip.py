"""Reverse IP: کشف دامنه‌های میزبانی‌شده روی یک IP — HackerTarget (رایگان، بدون کلید).

سهمیه رایگان محدود است؛ نتیجه هر IP در حافظه کش می‌شود.
"""
from __future__ import annotations

import asyncio
import re
import socket
import time

API = "https://api.hackertarget.com/reverseiplookup/?q={ip}"
_domain_re = re.compile(r"^(?!-)[a-z0-9-]+(\.[a-z0-9-]+)+$", re.IGNORECASE)
_junk = ("nel.cloudfare", "cloudfare.com", "cloudflare.co")  # نویزهای شناخته‌شده

_cache: dict[str, tuple[float, list[str] | None]] = {}
_TTL = 7 * 86400


async def reverse_ip(ip: str) -> dict:
    """لیست دامنه‌های روی این IP — خطا/سهمیه: {ok: False, error}."""
    import httpx

    now = time.time()
    cached = _cache.get(ip)
    if cached and now - cached[0] < _TTL:
        return {"ok": True, "domains": cached[1], "cached": True}
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            res = await client.get(API.format(ip=ip))
        text = res.text.strip()
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200]}
    if "error" in text.lower() or "limited" in text.lower():
        return {"ok": False, "error": text[:120]}
    domains: list[str] = []
    for line in text.splitlines():
        d = line.strip().lower()
        if d and _domain_re.match(d) and not any(j in d for j in _junk) and d not in domains:
            domains.append(d)
    _cache[ip] = (now, domains)
    return {"ok": True, "domains": domains, "count": len(domains)}


# ---------- غنی‌سازی: وضعیت فعلی هر دامنه ----------


def _resolve_sync(domain: str) -> str | None:
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET)
        return infos[0][4][0]
    except Exception:
        return None


async def enrich_domains(domains: list[str], host_ip: str, limit: int = 60) -> list[dict]:
    """بررسی سریع هر دامنه: DNS فعلی، هنوز روی همین هاست؟، وضعیت HTTP، عنوان، سرور.

    حداکثر limit دامنه با هم‌زمانی ۱۲ بررسی می‌شود — دامنه‌های بیشتر بدون enrich می‌مانند.
    """
    import httpx

    sem = asyncio.Semaphore(12)

    async def one(domain: str) -> dict:
        row = {"domain": domain, "ip": None, "same_host": None,
               "http_status": None, "title": None, "server": None}
        async with sem:
            try:
                ip = await asyncio.wait_for(asyncio.to_thread(_resolve_sync, domain), timeout=5)
                row["ip"] = ip
                row["same_host"] = (ip == host_ip) if ip else None
            except Exception:
                pass
            try:
                async with httpx.AsyncClient(timeout=5, follow_redirects=True, verify=False) as client:
                    r = await client.get(
                        f"http://{domain}", headers={"User-Agent": "NetMoniX/1.0"}
                    )
                    row["http_status"] = r.status_code
                    row["server"] = r.headers.get("server")
                    m = re.search(r"<title[^>]*>(.*?)</title>", r.text[:40000], re.S | re.I)
                    if m:
                        row["title"] = re.sub(r"\s+", " ", m.group(1)).strip()[:120]
            except Exception:
                pass
        return row

    tasks = [one(d) for d in domains[:limit]]
    return list(await asyncio.gather(*tasks))
