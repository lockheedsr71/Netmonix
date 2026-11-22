"""تشخیص هوشمند قطعی: تمایز LAN/گیت‌وی/ISP + traceroute."""
from __future__ import annotations

import asyncio
import re
import sys
import time

from .discovery import ping_ip

IS_WINDOWS = sys.platform == "win32"

# نقاط مرجع اینترنت برای تمایز قطعی ISP از مقصد خاص
REFERENCE_HOSTS = ("4.2.2.4", "8.8.8.8", "1.1.1.1")

_gateway_cache: dict = {"ip": None, "ts": 0.0}
_GATEWAY_TTL = 3600


def _gateway_sync() -> str | None:
    try:
        import subprocess

        if IS_WINDOWS:
            out = subprocess.run(["route", "print", "0.0.0.0"], capture_output=True,
                                 text=True, timeout=10).stdout
            # خط پیش‌فرض: 0.0.0.0  0.0.0.0  gateway  iface  metric
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gw = parts[2]
                    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", gw) and gw not in ("0.0.0.0",):
                        return gw
        else:
            out = subprocess.run(["ip", "route", "show", "default"], capture_output=True,
                                 text=True, timeout=10).stdout
            m = re.search(r"default via (\d{1,3}(?:\.\d{1,3}){3})", out)
            if m:
                return m.group(1)
    except Exception:
        pass
    return None


async def default_gateway() -> str | None:
    """IP گیت‌وی پیش‌فرض با کش یک‌ساعته."""
    now = time.time()
    if _gateway_cache["ip"] and now - _gateway_cache["ts"] < _GATEWAY_TTL:
        return _gateway_cache["ip"]
    ip = await asyncio.to_thread(_gateway_sync)
    if ip:
        _gateway_cache.update(ip=ip, ts=now)
    return ip


async def diagnose_outage(address: str) -> dict:
    """تشخیص علت قطعی — خروجی: kind (lan|isp|target) و reason فارسی."""
    gw = await default_gateway()

    gateway_ok = None
    if gw:
        ok1, _ = await ping_ip(gw, timeout_ms=1500)
        gateway_ok = ok1
        if not ok1:  # تلاش دوم
            gateway_ok, _ = await ping_ip(gw, timeout_ms=2000)

    if gateway_ok is False:
        return {
            "kind": "lan", "gateway": gw, "gateway_ok": False,
            "reason": f"پاسخی از گیت‌وی ({gw}) نیست — قطعی سمت شبکه داخلی یا مودم",
        }

    # گیت‌وی سالم یا نامشخص → نقاط مرجع اینترنت
    results = await asyncio.gather(*(ping_ip(ref, timeout_ms=2000) for ref in REFERENCE_HOSTS))
    ok_refs = sum(1 for ok, _ in results if ok)

    if gateway_ok is True and ok_refs == 0:
        return {
            "kind": "isp", "gateway": gw, "gateway_ok": True,
            "reason": "گیت‌وی پاسخ می‌دهد ولی هیچ نقطه مرجعی در اینترنت در دسترس نیست — قطعی سمت ISP",
        }
    if ok_refs > 0:
        return {
            "kind": "target", "gateway": gw, "gateway_ok": gateway_ok,
            "reason": f"اینترنت برقرار است ({ok_refs} از {len(REFERENCE_HOSTS)} نقطه مرجع پاسخ داد) — "
                      f"مشکل مختص این مقصد ({address}) است",
        }
    return {
        "kind": "unknown", "gateway": gw, "gateway_ok": gateway_ok,
        "reason": "گیت‌وی در دسترس نیست یا نامشخص — علت قطعی نامشخص است",
    }


# ---------- traceroute ----------

async def run_traceroute(address: str, max_hops: int = 15) -> list[dict]:
    """اجرای tracert/traceroute — خروجی: [{hop, ip, latency_ms}] با timeout کلی."""
    try:
        if IS_WINDOWS:
            argv = ["tracert", "-d", "-h", str(max_hops), "-w", "600", address]
        else:
            argv = ["traceroute", "-n", "-w", "2", "-q", "1", "-m", str(max_hops), address]
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            creationflags=(0x08000000 if IS_WINDOWS else 0),
        )
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=45)
        except asyncio.TimeoutError:
            proc.kill()
            return []
        text = out.decode(errors="ignore")
        return _parse_traceroute(text, IS_WINDOWS)
    except Exception:
        return []


def _parse_traceroute(text: str, windows: bool) -> list[dict]:
    hops: list[dict] = []
    if windows:
        #  1    <1 ms    <1 ms    <1 ms  192.168.10.10
        for line in text.splitlines():
            m = re.match(
                r"\s*(\d+)\s+(?:(<\d+|\d+)\s*ms\s+(<\d+|\d+)\s*ms\s+(<\d+|\d+)\s*ms|\*+)\s*(\d{1,3}(?:\.\d{1,3}){3})",
                line,
            )
            if m:
                lats = []
                for i in (2, 3, 4):
                    v = m.group(i)
                    if v:
                        lats.append(0.5 if v.startswith("<") else float(v))
                hops.append({
                    "hop": int(m.group(1)),
                    "ip": m.group(5),
                    "latency_ms": min(lats) if lats else None,
                })
    else:
        #  1  192.168.1.1  1.2 ms
        for line in text.splitlines():
            m = re.match(r"\s*(\d+)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(?:(\d+\.?\d*)\s*ms|\*)", line)
            if m:
                hops.append({
                    "hop": int(m.group(1)),
                    "ip": m.group(2),
                    "latency_ms": float(m.group(3)) if m.group(3) else None,
                })
    return hops
