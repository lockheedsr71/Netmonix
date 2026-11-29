"""check-host.net: بررسی چندمکانی ping/tcp/http/dns از ~۶۰ نود جهانی (شامل ۸ نود ایران).

رایگان بدون کلید؛ الگو: شروع چک → request_id → poll نتیجه.
"""
from __future__ import annotations

import asyncio
import time

BASE = "https://check-host.net"

# نودهای پیش‌فرض: ایران + چند نقطه کلیدی جهانی
DEFAULT_NODES = [
    "ir1.node.check-host.net", "ir3.node.check-host.net",
    "de1.node.check-host.net", "us1.node.check-host.net",
]
IRAN_PREFIX = "ir"

_nodes_cache: tuple[float, dict] = (0.0, {})
CHECK_TYPES = ("ping", "tcp", "http", "dns")


def _headers() -> dict:
    return {"Accept": "application/json", "User-Agent": "NetMoniX/1.0"}


async def nodes(force: bool = False) -> dict:
    """لیست نودها با مکان — کش ۲۴ ساعته."""
    global _nodes_cache
    if not force and _nodes_cache[1] and time.time() - _nodes_cache[0] < 86400:
        return _nodes_cache[1]
    import httpx

    async with httpx.AsyncClient(timeout=15, headers=_headers()) as client:
        res = await client.get(f"{BASE}/nodes/hosts")
        data = res.json().get("nodes", {})
    _nodes_cache = (time.time(), data)
    return data


async def start_check(ctype: str, host: str, nodes_list: list[str] | None = None,
                      max_nodes: int | None = None) -> dict:
    """شروع چک — خروجی: {ok, request_id, nodes}."""
    import httpx

    if ctype not in CHECK_TYPES:
        return {"ok": False, "error": f"نوع نامعتبر — از {CHECK_TYPES}"}
    params = {"host": host}
    if nodes_list:
        params["node"] = nodes_list
    elif max_nodes:
        params["max_nodes"] = max_nodes
    try:
        async with httpx.AsyncClient(timeout=20, headers=_headers()) as client:
            res = await client.get(f"{BASE}/check-{ctype}", params=params)
            data = res.json()
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200]}
    if not data.get("ok"):
        return {"ok": False, "error": data.get("error") or "خطای check-host"}
    return {"ok": True, "request_id": data["request_id"], "nodes": data.get("nodes", {})}


def _flat_rows(x):
    """همه ردیف‌های [str, ...] را از هر عمق استخراج می‌کند (ساختارهای nested متفاوت)."""
    rows = []
    def walk(item):
        if isinstance(item, list):
            if item and isinstance(item[0], str):
                rows.append(item)
            else:
                for i in item:
                    walk(i)
    walk(x)
    return rows


def _parse_node_result(ctype: str, node_res) -> dict:
    """خروجی خام هر نود → {status, latency_ms, detail}."""
    if node_res is None:
        return {"status": "pending", "latency_ms": None, "detail": ""}
    try:
        rows = _flat_rows(node_res)
        if rows:
            if ctype == "ping":
                oks = [p[1] for p in rows if p[0] == "OK" and isinstance(p[1], (int, float))]
                if oks:
                    return {"status": "OK", "latency_ms": round(min(oks) * 1000), "detail": rows[0][2] if len(rows[0]) > 2 else ""}
                return {"status": rows[0][0], "latency_ms": None, "detail": ""}
            if ctype == "tcp":
                row = rows[0]
                if row[0] is None and len(row) > 1 and isinstance(row[1], (int, float)):
                    return {"status": "OK", "latency_ms": round(row[1] * 1000), "detail": row[2] if len(row) > 2 else ""}
                return {"status": "FAIL", "latency_ms": None, "detail": str(row[0])[:80]}
    except Exception:
        pass
    try:
        if isinstance(node_res, dict):  # http: {status, status_code, time(ثانیه), msg}
            code = node_res.get("status_code")
            t = node_res.get("time")
            lat = round(t * 1000) if isinstance(t, (int, float)) else None
            return {"status": str(code or node_res.get("status", "?")),
                    "latency_ms": lat,
                    "detail": str(node_res.get("msg") or "")[:80]}
        if ctype == "dns":
            if isinstance(node_res, dict):  # {"A": [...], "AAAA": [...]}
                recs = (node_res.get("A") or node_res.get("AAAA") or [])
                return {"status": "OK" if recs else "EMPTY", "latency_ms": None,
                        "detail": ",".join(str(a) for a in recs[:3])}
            if isinstance(node_res, list):
                flat = node_res
                while isinstance(flat, list) and flat and isinstance(flat[0], (list, dict)):
                    flat = flat[0]
                return {"status": "OK", "latency_ms": None,
                        "detail": ",".join(str(a) for a in flat[:3]) if flat else "بدون رکورد"}
    except Exception:
        pass
    return {"status": "؟", "latency_ms": None, "detail": str(node_res)[:80]}


async def get_result(rid: str, ctype: str) -> dict:
    """نتیجه چک — پاسخ check-host: {node: [data]|null, ...} در سطح بالا.

    خروجی: {ok, finished?, results: [{node, status, latency_ms, detail}]} —
    مکان نود را فرانت از پاسخ شروع merge می‌کند.
    """
    import httpx

    try:
        async with httpx.AsyncClient(timeout=20, headers=_headers()) as client:
            res = await client.get(f"{BASE}/check-result/{rid}")
        data = res.json()
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200]}
    if not isinstance(data, dict):
        return {"ok": False, "error": "پاسخ نامعتبر check-host"}
    results = []
    pending = 0
    for node, node_res in data.items():
        parsed = _parse_node_result(ctype, node_res)
        if parsed["status"] == "pending":
            pending += 1
        results.append({"node": node, "iran": node.startswith(IRAN_PREFIX), **parsed})
    results.sort(key=lambda r: (not r["iran"], r["status"] != "OK", r["latency_ms"] or 9e9))
    return {"ok": True, "finished": pending == 0, "pending": pending, "results": results}


_probe_last: dict[str, float] = {}  # جلوگیری از کوهن در flapping (محدودیت نرخ check-host)


async def auto_outage_probe(host: str, on_done) -> None:
    """پس از قطع یک تارگت: چک ping از ایران + جهانی → خلاصه به on_done(detail).

    برای هر host حداقل ۱۲۰ ثانیه فاصله — در طوفان flapping نرخ سرویس حفظ می‌شود.
    """
    now = time.time()
    last = _probe_last.get(host)
    if last and now - last < 120:
        await on_done("بررسی چندمکانی: اخیراً اجرا شده (فاصله ۲ دقیقه‌ای)")
        return
    _probe_last[host] = now
    started = await start_check("ping", host, nodes_list=DEFAULT_NODES)
    if not started.get("ok"):
        await on_done(f"بررسی چندمکانی ناموفق: {started.get('error')}")
        return
    rid = started["request_id"]
    for _ in range(14):  # تا ~۴۰ ثانیه
        await asyncio.sleep(3)
        res = await get_result(rid, "ping")
        if not res.get("ok"):
            continue
        if res.get("finished"):
            lines = []
            for r in res["results"]:
                loc = r["city"] or r["country"] or r["node"]
                mark = f"{r['status']}" + (f" {r['latency_ms']}ms" if r["latency_ms"] is not None else "")
                lines.append(f"{loc}: {mark}")
            ir_ok = [r for r in res["results"] if r["iran"] and r["status"] == "OK"]
            intl_ok = [r for r in res["results"] if not r["iran"] and r["status"] == "OK"]
            verdict = ""
            if ir_ok and not intl_ok:
                verdict = "فقط از داخل ایران در دسترس است (احتمال تحریم/مسدودسازی بین‌المللی مقصد)"
            elif intl_ok and not ir_ok:
                verdict = "از جهان در دسترس است ولی از ایران نه (احتمال اختلال/فیلترینگ داخلی)"
            elif not ir_ok and not intl_ok:
                verdict = "از هیچ نودی در دسترس نیست — قطعی سراسری مقصد"
            else:
                verdict = "از همه نودها در دسترس است — مشکل احتمالاً در مسیر/شبکه شماست"
            await on_done("بررسی چندمکانی: " + " | ".join(lines) + " — " + verdict)
            return
    await on_done("بررسی چندمکانی: نتایج کامل نشد (نودها کند بودند)")
