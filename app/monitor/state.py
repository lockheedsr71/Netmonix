"""ماشین حالت مانیتورینگ: ثبت متریک، تشخیص گذر وضعیت UP/DOWN و تولید رویداد."""
from __future__ import annotations

import asyncio
import time

from sqlalchemy import select

from ..database import SessionLocal
from ..models import Event, Metric, Target
from ..notify.bot import notify_dns as tg_notify_dns
from ..notify.bot import notify_down as tg_notify_down
from ..notify.bot import notify_up as tg_notify_up


class TargetState:
    """حافظه در-حافظه شمارنده‌های متوالی هر تارگت (ضد flapping)."""

    def __init__(self, fail_threshold: int = 3, ok_threshold: int = 2):
        self.fail_threshold = fail_threshold
        self.ok_threshold = ok_threshold
        self.consecutive_fails = 0
        self.consecutive_oks = 0


STATES: dict[int, TargetState] = {}


def state_for(target_id: int, fail_threshold: int = 3, ok_threshold: int = 2) -> TargetState:
    st = STATES.get(target_id)
    if st is None:
        st = TargetState(fail_threshold, ok_threshold)
        STATES[target_id] = st
    return st


def drop_state(target_id: int) -> None:
    STATES.pop(target_id, None)


async def record_check(
    session,
    target: Target,
    *,
    ok: bool,
    latency_ms: float | None,
    method: str,
    resolved_ip: str | None = None,
    fail_threshold: int = 3,
    ok_threshold: int = 2,
    now_ts: int | None = None,
) -> dict:
    """ثبت نتیجه چک، به‌روزرسانی وضعیت و تولید رویداد — همه در یک session.

    خروجی: {state, transitioned, ...} برای broadcast.
    """
    from ..api.ws import hub  # import دیرهنگام برای جلوگیری از دور import

    now_ts = now_ts or int(time.time())
    st = state_for(target.id, fail_threshold, ok_threshold)

    # متریک
    session.add(
        Metric(
            target_id=target.id,
            ts=now_ts,
            ok=ok,
            latency_ms=latency_ms,
            method=method,
            resolved_ip=resolved_ip,
        )
    )

    transitioned = None
    target_id = target.id
    in_maint = False

    # پنجره تعمیرات: در این بازه رویداد «معلوم‌العلت» ثبت و اعلان‌ها ساکت می‌شوند
    try:
        from .maintenance import active_window

        in_maint = await active_window(target_id) is not None
    except Exception as exc:
        print(f"[maintenance] خطا: {exc!r}")

    if ok:
        st.consecutive_oks += 1
        st.consecutive_fails = 0
    else:
        st.consecutive_fails += 1
        st.consecutive_oks = 0

    old_state = target.state
    new_state = old_state

    # گذر به DOWN
    if old_state != "down" and st.consecutive_fails >= st.fail_threshold:
        new_state = "down"
        detail = f"قطع اتصال — {st.fail_threshold} خطای متوالی ({method})"
        if in_maint:
            detail += " — در پنجره تعمیرات (معلوم‌العلت)"
        session.add(Event(target_id=target_id, kind="down", ts=now_ts, detail=detail))
        transitioned = "down"

    # گذر به UP (از down یا unknown)
    elif old_state != "up" and st.consecutive_oks >= st.ok_threshold:
        new_state = "up"
        down_duration = None
        if old_state == "down":
            # بستن رویداد down بازِ قبلی + ثبت مدت قطعی
            res = await session.execute(
                select(Event)
                .where(Event.target_id == target_id, Event.kind == "down", Event.recovered_ts.is_(None))
                .order_by(Event.ts.desc())
                .limit(1)
            )
            open_down = res.scalar_one_or_none()
            if open_down:
                open_down.recovered_ts = now_ts
                open_down.duration_sec = now_ts - open_down.ts
                down_duration = open_down.duration_sec
            session.add(Event(target_id=target_id, kind="up", ts=now_ts,
                              detail="بازگشت اتصال" + (f" — مدت قطعی: {down_duration} ثانیه" if down_duration else "")))
        transitioned = "up" if old_state == "down" else None

    # رصد تغییر DNS برای دامنه‌ها
    if (
        target.kind == "domain"
        and resolved_ip
        and target.last_ip
        and target.last_ip != resolved_ip
    ):
        session.add(Event(target_id=target_id, kind="dns_changed", ts=now_ts,
                          detail=f"IP دامنه تغییر کرد: {target.last_ip} → {resolved_ip}"))
        transitioned = transitioned or "dns"

    target.state = new_state
    target.last_latency = latency_ms
    target.last_check = now_ts
    if resolved_ip:
        target.last_ip = resolved_ip

    await session.commit()

    result = {
        "target_id": target_id,
        "state": new_state,
        "old_state": old_state,
        "transitioned": transitioned,
        "ok": ok,
        "latency_ms": latency_ms,
        "ts": now_ts,
        "name": target.name or target.address,
        "address": target.address,
        "kind": target.kind,
    }
    if transitioned:
        await hub.broadcast({"type": "target_state", **result})
    if transitioned == "dns":
        await hub.broadcast({
            "type": "event",
            "event": {
                "kind": "dns_changed", "ts": now_ts, "duration_sec": None,
                "target_id": target_id, "target_name": target.name or target.address,
                "target_address": target.address,
                "detail": f"IP دامنه تغییر کرد: {target.last_ip}",
            },
        })
        await tg_notify_dns(target.name or target.address, target.address,
                            target.last_ip or "؟", resolved_ip or "؟")
    if transitioned == "down":
        # تشخیص هوشمند علت قطعی (گیت‌وی / ISP / مقصد) و پیوست به رویداد
        reason = ""
        try:
            from ..scanner.diagnose import diagnose_outage

            d = await diagnose_outage(target.address)
            reason = d["reason"]
            async with SessionLocal() as s2:
                res = await s2.execute(
                    select(Event)
                    .where(Event.target_id == target_id, Event.kind == "down", Event.recovered_ts.is_(None))
                    .order_by(Event.ts.desc())
                    .limit(1)
                )
                open_ev = res.scalar_one_or_none()
                if open_ev:
                    open_ev.detail = (open_ev.detail or "") + f" — {reason}"
                await s2.commit()
        except Exception as exc:
            print(f"[diagnose] خطا: {exc!r}")
        if not in_maint:  # در پنجره تعمیرات اعلان ساکت می‌شود
            await tg_notify_down(target.name or target.address, target.address, reason)

        # بررسی چندمکانی خودکار (check-host): قطعی سراسری یا فقط از ایران؟
        # نتیجه در پس‌زمینه به رویداد down باز چسبانده می‌شود
        async def _multi_probe(host, tid):
            try:
                from ..database import SessionLocal as _SL
                from ..scanner.checkhost import auto_outage_probe

                async def _attach(detail):
                    async with _SL() as s3:
                        res3 = await s3.execute(
                            select(Event)
                            .where(Event.target_id == tid, Event.kind == "down", Event.recovered_ts.is_(None))
                            .order_by(Event.ts.desc()).limit(1)
                        )
                        ev = res3.scalar_one_or_none()
                        if ev:
                            ev.detail = (ev.detail or "") + f" — {detail}"
                            await s3.commit()
                        else:
                            return
                    await hub.broadcast({"type": "event", "event": {
                        "kind": "down", "ts": ev.ts, "duration_sec": None,
                        "target_id": tid, "target_name": target.name or target.address,
                        "target_address": target.address, "detail": ev.detail}})
                await auto_outage_probe(host, _attach)
            except Exception as exc:
                print(f"[multi-probe] {host}: {exc!r}")

        asyncio.get_running_loop().create_task(_multi_probe(target.address, target_id))
    if transitioned == "up":
        if not in_maint:
            await tg_notify_up(target.name or target.address, target.address, down_duration)

    # پایش کیفیت: بافر rolling + تشخیص افت کیفیت (رویداد و اعلان داخلی خودش را دارد)
    try:
        from .quality import evaluate, push as quality_push

        quality_push(target_id, ok, latency_ms)
        await evaluate(target_id)
    except Exception as exc:
        print(f"[quality] خطا: {exc!r}")

    await hub.broadcast({"type": "metric", **result})
    return result
