"""APIهای اسکن پورت و رصد پورت."""
from __future__ import annotations

import asyncio
import time

from fastapi import APIRouter, HTTPException
from sqlalchemy import select

from ..database import SessionLocal
from ..models import Event, MonitoredPort, PortResult, PortScan, Target
from ..schemas import MonitoredPortAdd, PortScanRequest
from ..scanner.ports import parse_ports, scan_ports
from .ws import hub

router = APIRouter(prefix="/api/ports", tags=["ports"])

# نگه‌داشتن reference تسک اسکن پورت (جلوگیری از GC)
_PORTSCAN_TASK: asyncio.Task | None = None
# اسکن‌های پورت در جریان — برای نشانگر سراسری و /api/status
RUNNING_PORT_SCANS: dict[int, dict] = {}


@router.post("/scan")
async def start_port_scan(body: PortScanRequest):
    """اسکن پورت در پس‌زمینه — نتایج به‌صورت زنده از WS پخش می‌شوند."""
    try:
        ports = parse_ports(body.ports)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if not ports:
        raise HTTPException(400, "هیچ پورتی مشخص نشده")
    if len(ports) > 65535:
        raise HTTPException(400, "حداکثر 65535 پورت")

    address = body.address.strip()
    async with SessionLocal() as s:
        scan = PortScan(address=address, total_ports=len(ports), done=False)
        s.add(scan)
        await s.commit()
        await s.refresh(scan)
        scan_id = scan.id

    global _PORTSCAN_TASK
    _PORTSCAN_TASK = asyncio.create_task(_run_port_scan(scan_id, address, ports, body.timeout))
    return {"scan_id": scan_id, "total": len(ports)}


async def _run_port_scan(scan_id: int, address: str, ports: list[int], timeout: float) -> None:
    open_count = 0
    done_count = 0
    open_results: list[dict] = []
    RUNNING_PORT_SCANS[scan_id] = {"address": address, "done": 0, "total": len(ports)}
    try:
        async def on_result(r: dict) -> None:
            nonlocal done_count, open_count
            done_count += 1
            if r["state"] == "open":
                open_count += 1
                open_results.append(r)
            RUNNING_PORT_SCANS[scan_id] = {"address": address, "done": done_count, "total": len(ports)}
            await hub.broadcast({"type": "port_result", "scan_id": scan_id, "address": address,
                                 "done": done_count, "total": len(ports), **r})

        await scan_ports(address, ports, timeout=timeout, result_cb=on_result)

        async with SessionLocal() as s:
            s.add_all(
                PortResult(
                    scan_id=scan_id, port=r["port"], state="open",
                    service=r.get("service"), banner=r.get("banner"),
                )
                for r in open_results
            )
            scan_row = await s.get(PortScan, scan_id)
            scan_row.open_count = open_count
            scan_row.done = True
            await s.commit()
        await hub.broadcast({"type": "port_scan_done", "scan_id": scan_id, "address": address,
                             "open": open_count, "total": len(ports), "ts": int(time.time())})
    except Exception as exc:
        await hub.broadcast({"type": "port_scan_error", "scan_id": scan_id, "error": str(exc)})
        async with SessionLocal() as s:
            scan_row = await s.get(PortScan, scan_id)
            if scan_row:
                scan_row.done = True
                await s.commit()
    finally:
        RUNNING_PORT_SCANS.pop(scan_id, None)


@router.get("/scans/{address}")
async def last_scan(address: str):
    """آخرین اسکن ثبت‌شده برای یک آدرس (فقط پورت‌های باز ذخیره می‌شوند)."""
    async with SessionLocal() as s:
        res = await s.execute(
            select(PortScan).where(PortScan.address == address).order_by(PortScan.ts.desc()).limit(1)
        )
        scan = res.scalar_one_or_none()
        if not scan:
            return {"scan": None}
        res = await s.execute(
            select(PortResult).where(PortResult.scan_id == scan.id).order_by(PortResult.port)
        )
        return {
            "scan": {
                "id": scan.id, "address": scan.address, "ts": scan.ts,
                "total_ports": scan.total_ports, "open_count": scan.open_count, "done": scan.done,
                "results": [
                    {"port": r.port, "state": r.state, "service": r.service, "banner": r.banner}
                    for r in res.scalars()
                ],
            }
        }


@router.get("/scans")
async def scan_history(limit: int = 50):
    async with SessionLocal() as s:
        res = await s.execute(select(PortScan).order_by(PortScan.ts.desc()).limit(limit))
        return {
            "scans": [
                {"id": sc.id, "address": sc.address, "ts": sc.ts, "total_ports": sc.total_ports,
                 "open_count": sc.open_count, "done": sc.done}
                for sc in res.scalars()
            ]
        }


# ---------- رصد مستمر پورت‌ها ----------

@router.get("/monitored")
async def list_monitored():
    async with SessionLocal() as s:
        res = await s.execute(
            select(MonitoredPort, Target.address, Target.name)
            .join(Target, MonitoredPort.target_id == Target.id)
            .order_by(Target.address, MonitoredPort.port)
        )
        rows = res.all()
        return {
            "ports": [
                {"id": mp.id, "target_id": mp.target_id, "target_name": name or addr,
                 "address": addr, "port": mp.port, "state": mp.state, "last_change": mp.last_change}
                for mp, addr, name in rows
            ]
        }


@router.post("/monitored/{target_id}")
async def add_monitored(target_id: int, body: MonitoredPortAdd):
    async with SessionLocal() as s:
        t = await s.get(Target, target_id)
        if not t:
            raise HTTPException(404, "تارگت یافت نشد")
        ports = parse_ports(body.ports)
        added = []
        for p in ports:
            dup = (
                await s.execute(
                    select(MonitoredPort).where(
                        MonitoredPort.target_id == target_id, MonitoredPort.port == p
                    )
                )
            ).scalar_one_or_none()
            if not dup:
                s.add(MonitoredPort(target_id=target_id, port=p))
                added.append(p)
        await s.commit()
    return {"added": added}


@router.delete("/monitored/{port_id}")
async def remove_monitored(port_id: int):
    async with SessionLocal() as s:
        mp = await s.get(MonitoredPort, port_id)
        if mp:
            await s.delete(mp)
            await s.commit()
    return {"deleted": True}

# ---------- اسکن با Nmap ----------

from pydantic import BaseModel as _BM, Field as _F  # noqa: E402

from ..scanner import nmapscan  # noqa: E402

RUNNING_NMAP_SCANS: dict[int, dict] = {}
_NMAP_TASK: asyncio.Task | None = None


@router.get("/nmap/status")
async def nmap_status():
    """nmap نصب است؟ نسخه؟ — برای UI موتور اسکن."""
    ver = await nmapscan.version()
    return {"installed": bool(ver), "version": ver}


class NmapScanRequest(_BM):
    address: str = _F(..., min_length=3, max_length=255)
    preset: str = _F("quick", pattern="^(quick|standard|full|service|custom)$")
    ports: str = _F("", max_length=255)  # فقط برای preset=custom


@router.post("/nmap/scan")
async def start_nmap_scan(body: NmapScanRequest):
    """اسکن با nmap — نتایج (با تشخیص سرویس/نسخه) زنده و در تاریخچه."""
    if not nmapscan.find_nmap():
        raise HTTPException(400, "nmap نصب نشده است — از nmap.org نصب کنید")
    if body.preset == "custom" and not body.ports.strip():
        raise HTTPException(400, "برای preset سفارشی، پورت‌ها الزامی است")

    address = body.address.strip()
    async with SessionLocal() as s:
        scan = PortScan(address=address, total_ports=0, done=False, engine="nmap")
        s.add(scan)
        await s.commit()
        await s.refresh(scan)
        scan_id = scan.id

    global _NMAP_TASK
    _NMAP_TASK = asyncio.create_task(_run_nmap_scan(scan_id, address, body.preset, body.ports))
    return {"scan_id": scan_id}


async def _run_nmap_scan(scan_id: int, address: str, preset: str, ports: str) -> None:
    RUNNING_NMAP_SCANS[scan_id] = {"address": address, "engine": "nmap"}
    try:
        async def on_progress(text: str) -> None:
            await hub.broadcast({"type": "port_result", "scan_id": scan_id, "address": address,
                                 "done": 0, "total": 0, "progress": text})

        results = await nmapscan.run_scan(address, preset, ports, progress_cb=on_progress)
        async with SessionLocal() as s:
            for r in results:
                s.add(PortResult(
                    scan_id=scan_id, port=r["port"], state="open",
                    service=r.get("service"), banner=r.get("banner"),
                ))
            scan_row = await s.get(PortScan, scan_id)
            scan_row.total_ports = len(results)
            scan_row.open_count = len(results)
            scan_row.done = True
            await s.commit()
        await hub.broadcast({"type": "port_scan_done", "scan_id": scan_id, "address": address,
                             "open": len(results), "total": len(results), "engine": "nmap",
                             "ts": int(time.time())})
    except Exception as exc:
        await hub.broadcast({"type": "port_scan_error", "scan_id": scan_id, "error": str(exc)})
        async with SessionLocal() as s:
            scan_row = await s.get(PortScan, scan_id)
            if scan_row:
                scan_row.done = True
                await s.commit()
    finally:
        RUNNING_NMAP_SCANS.pop(scan_id, None)


@router.get("/nmap/scans/{scan_id}")
async def nmap_scan_result(scan_id: int):
    """نتایج یک اسکن nmap با جزئیات سرویس/نسخه."""
    async with SessionLocal() as s:
        scan = await s.get(PortScan, scan_id)
        if not scan or scan.engine != "nmap":
            raise HTTPException(404, "اسکن nmap یافت نشد")
        res = await s.execute(
            select(PortResult).where(PortResult.scan_id == scan_id).order_by(PortResult.port)
        )
        return {
            "scan": {
                "id": scan.id, "address": scan.address, "ts": scan.ts,
                "done": scan.done, "open_count": scan.open_count,
                "results": [
                    {"port": r.port, "service": r.service, "banner": r.banner}
                    for r in res.scalars()
                ],
            }
        }
