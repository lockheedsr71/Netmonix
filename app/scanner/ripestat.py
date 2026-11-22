"""RIPEstat: نام واقعی اپراتور/دارنده هر AS — رایگان بدون کلید، با کش هفتگی."""
from __future__ import annotations

import asyncio
import re
import time

API = "https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}"
_cache: dict[int, tuple[float, str]] = {}
_TTL = 7 * 86400
_ASN_RE = re.compile(r"AS(\d{2,10})")


def extract_asn(as_field: str | None) -> int | None:
    """از فیلد as ای‌پی‌ای‌آی (مثل «AS15169 Google LLC») شماره AS را بیرون می‌کشد."""
    if not as_field:
        return None
    m = _ASN_RE.match(as_field.strip())
    return int(m.group(1)) if m else None


async def as_holder(asn: int) -> str | None:
    """نام دارنده AS با کش — None در خطا."""
    now = time.time()
    cached = _cache.get(asn)
    if cached and now - cached[0] < _TTL:
        return cached[1]
    import httpx

    try:
        async with httpx.AsyncClient(timeout=10) as client:
            res = await client.get(API.format(asn=asn))
        data = res.json().get("data", {})
        holder = data.get("holder") or data.get("as_name")
    except Exception:
        return cached[1] if cached else None  # خطا → از کش کهنه استفاده کن
    _cache[asn] = (now, holder)
    return holder


async def enrich_asns(asn_map: dict[int, str]) -> dict[int, str]:
    """چند AS هم‌زمان — خروجی: asn → holder."""
    holders = await asyncio.gather(*(as_holder(a) for a in asn_map))
    return dict(zip(asn_map, holders))
