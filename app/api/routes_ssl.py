"""APIهای مانیتورینگ گواهی SSL."""
from __future__ import annotations

import json
import time

from fastapi import APIRouter, HTTPException
from sqlalchemy import select

from ..database import SessionLocal
from ..models import SslCert, Target
from ..monitor.sslmon import check_target_ssl

router = APIRouter(prefix="/api/ssl", tags=["ssl"])


@router.get("")
async def list_certs():
    """وضعیت گواهی همه تارگت‌های دامنه — مرتب بر اساس روزهای باقی‌مانده."""
    async with SessionLocal() as s:
        res = await s.execute(select(Target).where(Target.kind == "domain"))
        targets = {t.id: t for t in res.scalars()}
        res = await s.execute(select(SslCert))
        rows = res.scalars().all()
        certs = []
        for c in rows:
            if c.target_id not in targets:
                continue
            t = targets[c.target_id]
            days = c.days_left
            level = ("expired" if days is not None and days <= 0
                     else "critical" if days is not None and days <= 3
                     else "warn" if days is not None and days <= 7
                     else "ok" if c.ok else "error")
            certs.append({
                "target_id": c.target_id,
                "name": t.name or t.address,
                "host": c.host,
                "enabled": t.enabled,
                "ok": c.ok, "error": c.error,
                "subject_cn": c.subject_cn, "issuer": c.issuer,
                "not_before": c.not_before, "not_after": c.not_after,
                "days_left": days, "sans": json.loads(c.sans) if c.sans else [],
                "last_check": c.last_check, "level": level,
                "tls_version": c.tls_version, "cipher": c.cipher_name,
                "key_type": c.key_type, "key_bits": c.key_bits, "key_curve": c.key_curve,
                "sig_alg": c.sig_alg, "serial": c.serial, "issuer_org": c.issuer_org,
            })
    certs.sort(key=lambda c: (c["days_left"] is None, c["days_left"] if c["days_left"] is not None else 0))
    return {"certs": certs, "ts": int(time.time())}


@router.get("/{target_id}")
async def cert_detail(target_id: int):
    """همه اطلاعات ذخیره‌شده گواهی یک تارگت — برای مودال جزئیات."""
    import json as _json

    async with SessionLocal() as s:
        c = await s.get(SslCert, target_id)
        if not c:
            raise HTTPException(404, "گواهی این تارگت هنوز چک نشده")
        t = await s.get(Target, target_id)
        return {
            "target_id": c.target_id,
            "host": c.host,
            "name": (t.name or t.address) if t else c.host,
            "ok": c.ok, "error": c.error,
            "subject_cn": c.subject_cn, "issuer": c.issuer, "issuer_org": c.issuer_org,
            "not_before": c.not_before, "not_after": c.not_after,
            "days_left": c.days_left,
            "sans": _json.loads(c.sans) if c.sans else [],
            "serial": c.serial,
            "tls_version": c.tls_version, "cipher": c.cipher_name,
            "key_type": c.key_type, "key_bits": c.key_bits, "key_curve": c.key_curve,
            "sig_alg": c.sig_alg,
            "last_check": c.last_check,
        }


@router.post("/{target_id}/check")
async def check_now(target_id: int):
    """چک فوری گواهی یک تارگت."""
    async with SessionLocal() as s:
        t = await s.get(Target, target_id)
        if not t or t.kind != "domain":
            raise HTTPException(404, "تارگت دامنه یافت نشد")
    result = await check_target_ssl(t)
    return {"ok": True, "result": result}


# ---------- DNS مانیتور ----------

from ..monitor import dnsmon  # noqa: E402

dns_router = APIRouter(prefix="/api/dns", tags=["dns"])


@dns_router.get("")
async def dns_status():
    """آخرین وضعیت DNS همه دامنه‌های چک‌شده (کش مانیتور)."""
    return {"domains": sorted(dnsmon.cached_status(), key=lambda d: not d.get("mismatch", False))}


@dns_router.post("/{target_id}/check")
async def dns_check(target_id: int):
    async with SessionLocal() as s:
        t = await s.get(Target, target_id)
        if not t or t.kind != "domain":
            raise HTTPException(404, "تارگت دامنه یافت نشد")
    res = await dnsmon.check_and_notify(t.id, t.address, t.name or t.address)
    return {"ok": True, "result": res}


# ---------- ابزار Reverse IP ----------

tools_router = APIRouter(prefix="/api/tools", tags=["tools"])


@tools_router.get("/reverse-ip")
async def reverse_ip(ip: str, enrich: bool = True):
    """دامنه‌های میزبانی‌شده روی یک IP (HackerTarget، رایگان با کش).

    enrich=True: هر دامنه بررسی می‌شود — DNS فعلی، هنوز روی همین هاست؟،
    وضعیت HTTP، عنوان صفحه و هدر Server (حداکثر ۶۰ دامنه اول).
    """
    import ipaddress

    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(400, "IP نامعتبر است")
    from ..scanner.reverseip import enrich_domains, reverse_ip as _rev

    result = await _rev(ip)
    if not result.get("ok") or not enrich:
        return result
    domains = result["domains"] or []
    rows = await enrich_domains(domains, ip)
    still = sum(1 for r in rows if r["same_host"])
    return {
        "ok": True,
        "domains": domains,
        "count": len(domains),
        "rows": rows,
        "enriched": len(rows),
        "still_hosted": still,
    }


# ---------- ابزارها: check-host چندمکانی + IP ----------

from pydantic import BaseModel as _BM, Field as _F  # noqa: E402


@tools_router.get("/check-host/nodes")
async def checkhost_nodes():
    """لیست نودهای check-host با مکان — نودهای ایران اول."""
    from ..scanner.checkhost import nodes as ch_nodes

    data = await ch_nodes()
    out = [{"id": k, "country_code": (v.get("location") or [None])[0],
            "country": (v.get("location") or [None, None])[1],
            "city": (v.get("location") or [None, None, None])[2], "ip": v.get("ip")}
           for k, v in data.items()]
    out.sort(key=lambda n: (not n["id"].startswith("ir"), n["country"] or ""))
    return {"nodes": out}


class CheckHostStart(_BM):
    type: str = _F("ping", pattern="^(ping|tcp|http|dns)$")
    host: str = _F(..., min_length=3, max_length=255)
    nodes: list[str] | None = None
    max_nodes: int | None = _F(None, ge=1, le=60)


@tools_router.post("/check-host")
async def checkhost_start(body: CheckHostStart):
    """شروع بررسی چندمکانی — request_id برگردانده می‌شود و با poll نتیجه گرفته می‌شود."""
    from ..scanner.checkhost import start_check

    res = await start_check(body.type, body.host.strip(), body.nodes, body.max_nodes)
    if not res.get("ok"):
        raise HTTPException(400, res.get("error") or "خطا")
    return res


@tools_router.get("/check-host/{rid}")
async def checkhost_result(rid: str, type: str = "ping"):
    from ..scanner.checkhost import get_result

    res = await get_result(rid, type)
    if not res.get("ok"):
        raise HTTPException(400, res.get("error") or "خطا")
    return res


@tools_router.get("/my-ip")
async def my_ip():
    """IP عمومی سرور NetMoniX + ISP + مکان."""
    from ..scanner.iptools import my_ip as _my_ip

    res = await _my_ip()
    if not res.get("ok"):
        raise HTTPException(400, res.get("error") or "خطا")
    return res


@tools_router.get("/ip-lookup")
async def ip_lookup(q: str):
    """استعلام کامل یک IP یا دامنه — geo، ISP، AS، دارنده واقعی."""
    from ..scanner.iptools import lookup

    res = await lookup(q.strip())
    if not res.get("ok"):
        raise HTTPException(400, res.get("error") or "خطا")
    return res


@tools_router.get("/public-ip")
async def public_ip():
    """IP عمومی سرور (چند سرویسی) — بدون اطلاعات مکانی؛ سریع و سبک."""
    from ..scanner.iptools import public_ip as _public_ip

    res = await _public_ip()
    if not res.get("ok"):
        raise HTTPException(400, res.get("error") or "خطا")
    return res


@tools_router.get("/dns-matrix")
async def dns_matrix(domains: str = ""):
    """ماتریس رزولور×دامنه: تاخیر و IP از هر رزولور عمومی."""
    from ..scanner.nettools import dns_matrix as _matrix

    wanted = [d.strip() for d in domains.split(",") if d.strip()] or None
    return await _matrix(wanted)


@tools_router.get("/dns-resolve")
async def dns_resolve(q: str, server: str = ""):
    """استعلام کامل DNS یک دامنه با رزولور دلخواه (خالی = سیستم)."""
    from ..scanner.nettools import dns_resolve as _resolve

    res = await _resolve(q.strip(), server.strip())
    if not res.get("ok"):
        raise HTTPException(400, res.get("error") or "خطا")
    return res


@tools_router.post("/speed-test")
async def speed_test(mb: int = 10):
    """تست سرعت دانلود/آپلود/تاخیر از speed.cloudflare.com (۱ تا ۱۰۰ مگابایت)."""
    from ..scanner.nettools import speed_test as _speed

    res = await _speed(max(1, min(mb, 100)))
    if not res.get("ok"):
        raise HTTPException(400, res.get("error") or "خطا")
    return res


@tools_router.get("/reachability")
async def reachability():
    """وضعیت دسترسی مستقیم سرور به سرویس‌های معروف + تاخیر."""
    from ..scanner.nettools import reachability as _reach

    return await _reach()
