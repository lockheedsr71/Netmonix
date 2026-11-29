"""مانیتورینگ DNS: کوئری هم‌زمان از system + Cloudflare DoH + dns.google.

تشخیص تحریف: اگر /24های پاسخ سیستم با هر دو resolver عمومی هیچ هم‌پوشانی نداشته باشد
(با احتساب round-robin CDN) → رویداد dns_mismatch. کندی هر resolver هم ثبت می‌شود.
"""
from __future__ import annotations

import asyncio
import socket
import time

_last: dict[str, dict] = {}          # host → آخرین نتیجه برای UI
_mismatched: set[str] = set()        # وضعیت فعلی (برای dedup رویداد)

RESOLVERS = [
    ("Cloudflare", "https://cloudflare-dns.com/dns-query?name={h}&type=A"),
    ("dns.google", "https://dns.google/resolve?name={h}&type=A"),
]


async def _doh(resolver_url: str, host: str) -> tuple[list[str], float | None]:
    import httpx

    t0 = time.time()
    try:
        async with httpx.AsyncClient(timeout=8) as client:
            res = await client.get(resolver_url.format(h=host), headers={"accept": "application/dns-json"})
        answers = [a["data"] for a in res.json().get("Answer", []) if a.get("type") == 1]
        return answers, round((time.time() - t0) * 1000)
    except Exception:
        return [], None


def _system_ips(host: str) -> tuple[list[str], float | None]:
    t0 = time.time()
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET)
        return sorted({i[4][0] for i in infos}), round((time.time() - t0) * 1000)
    except Exception:
        return [], None


def _prefixes(ips: list[str]) -> set[str]:
    """دو اکتت اول — مقاوم در برابر round-robin داخل یک شبکه CDN."""
    return {".".join(ip.split(".")[:2]) for ip in ips}


async def check_dns(host: str) -> dict:
    """چک یک دامنه از هر ۳ resolver + قضاوت mismatch."""
    sys_task = asyncio.to_thread(_system_ips, host)
    tasks = [sys_task] + [_doh(url, host) for _, url in RESOLVERS]
    sys_res, cf, gg = await asyncio.gather(*tasks)

    def pack(name, ips, ms):
        return {"resolver": name, "ips": ips, "ms": ms}

    results = [pack("system", *sys_res), pack("Cloudflare", *cf), pack("dns.google", *gg)]
    sys_pref = _prefixes(sys_res[0])
    public_pref = [_prefixes(r["ips"]) for r in results[1:]]
    # mismatch: سیستم با هر دو resolver عمومی هیچ هم‌پوشانی /24 ندارد
    mismatch = bool(sys_pref) and all(not (sys_pref & pref) for pref in public_pref)

    slow = max((r["ms"] for r in results if r["ms"] is not None), default=None)
    return {
        "host": host, "results": results, "mismatch": mismatch,
        "slow_ms": slow, "ts": int(time.time()),
    }


async def check_and_notify(target_id: int, host: str, name: str) -> dict:
    """چک + رویداد روی گذر وضعیت mismatch (dedup) — خروجی: نتیجه."""
    from ..api.ws import hub
    from ..database import SessionLocal
    from ..models import Event

    res = await check_dns(host)
    _last[host] = {**res, "target_id": target_id, "name": name}

    now_ts = int(time.time())
    if res["mismatch"] and host not in _mismatched:
        _mismatched.add(host)
        detail = (f"نتایج DNS برای {host} بین resolverها ناهماهنگ است (سطح /16) "
                  f"— احتمال تحریف/فیلترینگ یا edge متفاوت CDN — "
                  f"system: {', '.join(res['results'][0]['ips'][:3]) or 'بدون پاسخ'}")
        async with SessionLocal() as s:
            s.add(Event(target_id=target_id, kind="dns_mismatch", ts=now_ts, detail=detail))
            await s.commit()
        await hub.broadcast({"type": "event", "event": {
            "kind": "dns_mismatch", "ts": now_ts, "duration_sec": None,
            "target_id": target_id, "target_name": name, "target_address": host, "detail": detail}})
    elif not res["mismatch"] and host in _mismatched:
        _mismatched.discard(host)
        detail = f"نتایج DNS برای {host} نرمال شد"
        async with SessionLocal() as s:
            s.add(Event(target_id=target_id, kind="dns_ok", ts=now_ts, detail=detail))
            await s.commit()
        await hub.broadcast({"type": "event", "event": {
            "kind": "dns_ok", "ts": now_ts, "duration_sec": None,
            "target_id": target_id, "target_name": name, "target_address": host, "detail": detail}})
    return res


def cached_status() -> list[dict]:
    return list(_last.values())


def clear(host: str) -> None:
    _last.pop(host, None)
    _mismatched.discard(host)
