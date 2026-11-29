"""همگام‌سازی لیست‌های مانیتورینگ: هر آیتم ← تارگت + پورت‌های تحت رصد.

آیتمی که تارگت ندارد ساخته می‌شود؛ آیتمی که حذف شده تارگتش هم حذف می‌شود.
آیتمی که تارگتش را کاربر جداگانه حذف کرده دوباره ساخته می‌شود.
"""
from __future__ import annotations

from sqlalchemy import select

from ..database import SessionLocal
from ..models import MonitoredPort, Target, Watchlist, WatchlistItem
from ..monitor.scheduler import scheduler


def _parse_ports(spec: str | None) -> list[int]:
    if not spec:
        return []
    out: list[int] = []
    for part in spec.replace("،", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            p = int(part)
        except ValueError:
            continue
        if 1 <= p <= 65535 and p not in out:
            out.append(p)
    return out


async def sync_watchlist(watchlist_id: int) -> dict:
    """تبدیل آیتم‌های لیست به تارگت/پورت — خروجی: {created, kept, removed}."""
    created = kept = removed = 0
    async with SessionLocal() as s:
        res = await s.execute(select(WatchlistItem).where(WatchlistItem.watchlist_id == watchlist_id))
        items = list(res.scalars())
        for item in items:
            # تارگت قبلی هنوز هست؟
            if item.target_id:
                t = await s.get(Target, item.target_id)
                if t:
                    # بروزرسانی پورت‌ها: همگام با فیلد ports آیتم
                    res2 = await s.execute(
                        select(MonitoredPort).where(MonitoredPort.target_id == t.id)
                    )
                    existing = {mp.port: mp for mp in res2.scalars()}
                    want = _parse_ports(item.ports)
                    for p in want:
                        if p not in existing:
                            s.add(MonitoredPort(target_id=t.id, port=p))
                    for p, mp in existing.items():
                        if p not in want:
                            await s.delete(mp)
                    kept += 1
                    continue
            # تارگت موجود با همین آدرس+نوع؟ → اتصال به آن (بدون ساختن تکراری)
            existing_t = (
                await s.execute(
                    select(Target).where(Target.address == item.address, Target.kind == item.kind)
                )
            ).scalar_one_or_none()
            if existing_t:
                item.target_id = existing_t.id
                kept += 1
                continue
            # ساخت تارگت جدید برای این آیتم
            label = item.label or item.address
            t = Target(kind=item.kind, address=item.address, name=label,
                       interval_sec=item.interval_sec)
            s.add(t)
            await s.flush()  # برای گرفتن id
            item.target_id = t.id
            for p in _parse_ports(item.ports):
                s.add(MonitoredPort(target_id=t.id, port=p))
            created += 1
            scheduler.add(t.id, item.interval_sec)
        await s.commit()
    return {"created": created, "kept": kept, "removed": removed}


async def remove_item_cascade(item: WatchlistItem) -> None:
    """حذف آیتم + تارگت مرتبط (فقط اگر تارگت متعلق به همین آیتم باشد)."""
    if item.target_id:
        scheduler.remove(item.target_id)
        async with SessionLocal() as s:
            from sqlalchemy import delete as sa_delete

            t = await s.get(Target, item.target_id)
            if t:
                await s.execute(sa_delete(MonitoredPort).where(MonitoredPort.target_id == t.id))
                await s.delete(t)
            await s.commit()


async def watchlist_status(watchlist_id: int) -> list[dict]:
    """وضعیت زنده هر آیتم: state تارگت + وضعیت هر پورت."""
    async with SessionLocal() as s:
        res = await s.execute(
            select(WatchlistItem).where(WatchlistItem.watchlist_id == watchlist_id)
            .order_by(WatchlistItem.id)
        )
        items = list(res.scalars())
        out = []
        for it in items:
            state, latency, ports_state = "unknown", None, []
            if it.target_id:
                t = await s.get(Target, it.target_id)
                if t:
                    state = t.state if t.enabled else "paused"
                    latency = t.last_latency
                    res2 = await s.execute(
                        select(MonitoredPort).where(MonitoredPort.target_id == t.id)
                        .order_by(MonitoredPort.port)
                    )
                    ports_state = [{"port": mp.port, "state": mp.state} for mp in res2.scalars()]
            out.append({
                "item_id": it.id, "label": it.label or it.address, "address": it.address,
                "kind": it.kind, "ports": it.ports or "", "interval_sec": it.interval_sec,
                "target_id": it.target_id, "state": state, "latency_ms": latency,
                "ports_state": ports_state,
            })
        return out
