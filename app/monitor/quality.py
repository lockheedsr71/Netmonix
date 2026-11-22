"""پایش کیفیت: بافر rolling هر تارگت + تشخیص افت کیفیت (packet loss / تاخیر بالا).

برخلاف قطع/وصل (hard down)، «افت کیفیت» یعنی هنوز پاسخ می‌دهد ولی بدتر از آستانه است:
درصد loss بالا یا صدک ۹۵ تاخیر بیش از حد مجاز، در پنجره‌ای از آخرین چک‌ها.
"""
from __future__ import annotations

import time
from collections import deque

from sqlalchemy import select

from ..database import SessionLocal
from ..models import Event, Target
from ..notify.telegram import load_settings_dict
from ..services.stats import percentile

# بافر rolling: آخرین چک‌ها هر تارگت (ts, ok, latency)
BUFFERS: dict[int, deque] = {}
BUFFER_MAX = 240

# تارگت‌هایی که الان در وضعیت «افت کیفیت» هستند
DEGRADED: set[int] = set()


def push(target_id: int, ok: bool, latency_ms: float | None) -> None:
    buf = BUFFERS.setdefault(target_id, deque(maxlen=BUFFER_MAX))
    buf.append((int(time.time()), ok, latency_ms))


def drop(target_id: int) -> None:
    BUFFERS.pop(target_id, None)
    DEGRADED.discard(target_id)


def compute(target_id: int, window: int) -> dict:
    """آمار کیفیت روی آخرین window چک — از بافر در-حافظه."""
    buf = list(BUFFERS.get(target_id, ()))[-window:]
    total = len(buf)
    fails = sum(1 for _, ok, _ in buf if not ok)
    lats = sorted(lat for _, ok, lat in buf if ok and lat is not None)
    jitter = None
    if len(lats) >= 2:
        diffs = [abs(b - a) for a, b in zip(lats, lats[1:])]
        jitter = sum(diffs) / len(diffs)
    return {
        "samples": total,
        "loss_pct": round(fails / total * 100, 1) if total else None,
        "p50_ms": percentile(lats, 50),
        "p95_ms": percentile(lats, 95),
        "p99_ms": percentile(lats, 99),
        "jitter_ms": round(jitter, 1) if jitter is not None else None,
    }


def _is_degraded(q: dict, loss_thr: int, lat_thr: int, min_samples: int) -> bool:
    if q["samples"] < min_samples:
        return False  # داده کافی نیست — قضاوت نمی‌کنیم
    if q["loss_pct"] is not None and q["loss_pct"] >= loss_thr:
        return True
    if q["p95_ms"] is not None and q["p95_ms"] >= lat_thr:
        return True
    return False


async def evaluate(target_id: int) -> dict | None:
    """بعد از هر چک صدا زده می‌شود — تشخیص گذر به/از افت کیفیت + رویداد + اعلان.

    خروجی: آمار کیفیت (برای استفاده API) یا None اگر قابلیت خاموش باشد.
    """
    from ..api.ws import hub  # import دیرهنگام برای جلوگیری از دور import
    from .maintenance import active_window

    cfg = await load_settings_dict()
    if cfg.get("q_enabled") != "1":
        return None
    window = max(5, int(cfg.get("q_window", 20) or 20))
    loss_thr = max(1, int(cfg.get("q_loss_pct", 10) or 10))
    lat_thr = max(20, int(cfg.get("q_latency_ms", 500) or 500))

    q = compute(target_id, window)
    degraded_now = _is_degraded(q, loss_thr, lat_thr, min_samples=max(5, window // 2))

    was = target_id in DEGRADED
    if degraded_now == was:
        return q  # بدون تغییر وضعیت

    # تغییر وضعیت — رویداد بساز
    now_ts = int(time.time())
    async with SessionLocal() as s:
        t = await s.get(Target, target_id)
        if not t:
            return q
        name = t.name or t.address
        if degraded_now:
            stats = (
                f"loss: {q['loss_pct']}٪ | p95: {q['p95_ms']}ms | jitter: {q['jitter_ms']}ms "
                f"در {q['samples']} چک آخر"
            )
            detail = f"افت کیفیت — {stats}"
            kind = "degraded"
            DEGRADED.add(target_id)
        else:
            detail = f"بازگشت کیفیت — loss: {q['loss_pct']}٪ | p95: {q['p95_ms']}ms"
            kind = "quality_ok"
            DEGRADED.discard(target_id)

        # پنجره تعمیرات: رویداد ثبت می‌شود ولی اعلان ساکت است
        try:
            in_maint = await active_window(target_id) is not None
        except Exception:
            in_maint = False
        if in_maint:
            detail += " — در پنجره تعمیرات (معلوم‌العلت)"

        ev = Event(target_id=target_id, kind=kind, ts=now_ts, detail=detail)
        s.add(ev)
        await s.commit()
        ev_id = ev.id

    await hub.broadcast({
        "type": "event",
        "event": {
            "id": ev_id, "kind": kind, "ts": now_ts, "duration_sec": None,
            "target_id": target_id, "target_name": name,
            "target_address": t.address, "detail": detail,
        },
    })

    if not in_maint:
        from ..notify.bot import notify_quality, wh_queue

        await notify_quality(kind, name, t.address, q)
        wh_queue.put_event(
            "📉 افت کیفیت" if kind == "degraded" else "📈 بازگشت کیفیت",
            f"تارگت: <b>{name}</b> (<code>{t.address}</code>)<br>{detail}",
            kind=kind, target=t.address,
        )
    return q
