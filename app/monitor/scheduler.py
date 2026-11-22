"""زمان‌بند مانیتورینگ: یک worker مجزا به‌ازای هر تارگت فعال + رصد پورت‌ها."""
from __future__ import annotations

import asyncio
import datetime as _dt
import time

from sqlalchemy import delete, select

from ..config import settings
from ..database import SessionLocal
from ..models import Event, Metric, MonitoredPort, Target
from ..scanner.discovery import ping_ip, tcp_ping
from ..scanner.internet import check_internet_target
from ..scanner.ports import scan_port
from .state import drop_state, record_check


class Scheduler:
    def __init__(self) -> None:
        self._tasks: dict[int, asyncio.Task] = {}
        self._maintenance_task: asyncio.Task | None = None

    # ---- مدیریت workerها ----
    async def start_all(self) -> None:
        async with SessionLocal() as session:
            res = await session.execute(select(Target).where(Target.enabled.is_(True)))
            targets = res.scalars().all()
        for t in targets:
            self.add(t.id, t.interval_sec)
        self._maintenance_task = asyncio.create_task(self._maintenance_loop())
        print(f"[scheduler] {len(targets)} تارگت فعال مانیتور شد")

    def add(self, target_id: int, interval_sec: int) -> None:
        self.remove(target_id)
        self._tasks[target_id] = asyncio.create_task(self._worker(target_id, interval_sec))

    def remove(self, target_id: int) -> None:
        task = self._tasks.pop(target_id, None)
        if task and not task.done():
            task.cancel()
        drop_state(target_id)
        from .quality import drop as quality_drop

        quality_drop(target_id)

    def restart_target(self, target_id: int, interval_sec: int) -> None:
        self.add(target_id, interval_sec)

    # ---- worker اصلی ----
    async def _worker(self, target_id: int, interval_sec: int) -> None:
        try:
            while True:
                await self._check_once(target_id)
                await asyncio.sleep(max(settings.min_interval, interval_sec))
        except asyncio.CancelledError:
            pass
        except Exception as exc:  # زنده‌ماندن worker در برابر خطای غیرمنتظره
            print(f"[scheduler] worker {target_id} خطا: {exc!r}")
            await asyncio.sleep(10)
            self._tasks.pop(target_id, None)
            self._tasks[target_id] = asyncio.create_task(self._worker(target_id, interval_sec))

    async def _check_once(self, target_id: int) -> None:
        async with SessionLocal() as session:
            target = await session.get(Target, target_id)
            if not target or not target.enabled:
                return

            ok, latency, method, resolved_ip = False, None, "icmp", None
            if target.kind == "host":
                ok, latency = await ping_ip(target.address)
                if not ok:
                    for port in settings.monitor_tcp_ports:
                        latency = await tcp_ping(target.address, port, timeout=1.5)
                        if latency is not None:
                            ok, method = True, f"tcp/{port}"
                            break
            else:  # internet_ip / domain
                res = await check_internet_target(target.address)
                ok, latency, method, resolved_ip = (
                    res["ok"], res["latency_ms"], res["method"], res["resolved_ip"],
                )

            await record_check(
                session, target, ok=ok, latency_ms=latency, method=method,
                resolved_ip=resolved_ip,
                fail_threshold=settings.fail_threshold, ok_threshold=settings.ok_threshold,
            )

            # رصد پورت‌های تحت مانیتور
            ports_res = await session.execute(
                select(MonitoredPort).where(MonitoredPort.target_id == target_id)
            )
            for mp in ports_res.scalars():
                pr = await scan_port(target.address, mp.port)
                new_state = pr["state"] if pr["state"] == "open" else "closed"
                if mp.state != "unknown" and new_state != mp.state:
                    kind = "port_opened" if new_state == "open" else "port_closed"
                    ts = int(time.time())
                    session.add(
                        Event(
                            target_id=target_id, kind=kind, ts=ts,
                            detail=f"پورت {mp.port} ({pr['service'] or '؟'}) "
                                   f"{'باز' if new_state == 'open' else 'بسته'} شد",
                        )
                    )
                    mp.last_change = ts
                    mp.state = new_state
                    from ..api.ws import hub as _hub
                    from ..notify.bot import notify_port as tg_notify_port

                    await _hub.broadcast({
                        "type": "event",
                        "event": {
                            "kind": kind, "ts": ts, "duration_sec": None,
                            "target_id": target_id,
                            "target_name": target.name or target.address,
                            "target_address": target.address,
                            "detail": f"پورت {mp.port} {'باز' if new_state == 'open' else 'بسته'} شد",
                        },
                    })
                    await tg_notify_port(target.name or target.address, target.address,
                                         mp.port, new_state == "open", pr['service'])
                elif mp.state == "unknown":
                    mp.state = new_state
                    mp.last_change = int(time.time())
            await session.commit()

    # ---- نگهداری: پاکسازی متریک‌های قدیمی ----
    async def _maintenance_loop(self) -> None:
        try:
            while True:
                await self._trim_metrics()
                await asyncio.sleep(6 * 3600)
        except asyncio.CancelledError:
            pass

    async def _trim_metrics(self) -> None:
        cutoff = int(time.time()) - settings.metric_retention_days * 86400
        try:
            async with SessionLocal() as session:
                await session.execute(delete(Metric).where(Metric.ts < cutoff))
                await session.commit()
        except Exception as exc:
            print(f"[scheduler] trim خطا: {exc!r}")


scheduler = Scheduler()
