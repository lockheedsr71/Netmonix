"""RDAP: اطلاعات ثبت دامنه — تاریخ انقضا، ثبت‌کننده، NS — استاندارد رایگان بدون کلید."""
from __future__ import annotations

import asyncio
import time

API = "https://rdap.org/domain/{domain}"


def _parse_vcard(entity: dict) -> str | None:
    """نام ثبت‌کننده از vCard."""
    try:
        for item in entity.get("vcardArray", [None, []])[1]:
            if item[0] == "fn":
                return item[3]
    except Exception:
        pass
    return None


def _parse_rdap(data: dict) -> dict:
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
    registrar = None
    for ent in data.get("entities", []):
        if "registrar" in (ent.get("roles") or []):
            registrar = _parse_vcard(ent)
            if registrar:
                break
    from datetime import datetime, timezone

    def ts(v: str | None) -> float | None:
        if not v:
            return None
        try:
            return datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None

    return {
        "registrar": registrar,
        "registration": ts(events.get("registration")),
        "expiration": ts(events.get("expiration")),
        "nameservers": [n.get("ldhName", "").lower() for n in data.get("nameservers", [])][:10],
    }


async def check_rdap(domain: str) -> dict:
    """پرس‌وجوی RDAP دامنه — خروجی: {ok, error?, registrar, registration, expiration, days_left}."""
    import httpx

    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
            res = await client.get(API.format(domain=domain))
        if res.status_code == 404:
            return {"ok": False, "error": "دامنه در RDAP ثبت نشده (TLD بدون RDAP؟)"}
        if res.status_code == 429:
            return {"ok": False, "error": "محدودیت نرخ RDAP — بعداً دوباره"}
        res.raise_for_status()
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200]}
    try:
        info = _parse_rdap(res.json())
    except Exception as exc:
        return {"ok": False, "error": f"پارس RDAP: {exc}"[:200]}
    if not info.get("expiration"):
        return {"ok": False, "error": "تاریخ انقضای ثبت در پاسخ RDAP نیست"}
    info["days_left"] = round((info["expiration"] - time.time()) / 86400, 1)
    info["ok"] = True
    return info
