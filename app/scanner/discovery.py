"""کشف دستگاه‌ها: Ping Sweep (ICMP سیستم‌عامل بدون نیاز به Admin) + TCP-Ping + ARP + hostname."""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import sys
import time

from ..config import settings
from .oui import lookup_vendor

IS_WINDOWS = sys.platform == "win32"

_LAT_RE = re.compile(r"time[=<]\s*([0-9.]+)\s*ms", re.IGNORECASE)
_TTL_RE = re.compile(r"TTL=\d+", re.IGNORECASE)
_UNREACH_RE = re.compile(r"unreachable|could not|timed out|100% loss|无法访问", re.IGNORECASE)


def expand_targets(spec: str) -> list[str]:
    """تبدیل ورودی به لیست IP: CIDR مثل 192.168.1.0/24، تک‌IP یا رنج مثل 192.168.1.10-50."""
    spec = spec.strip()
    try:
        if "/" in spec:
            net = ipaddress.ip_network(spec, strict=False)
            return [str(h) for h in net.hosts()] or [str(net.network_address)]
        if "-" in spec:
            base, end = spec.rsplit("-", 1)
            base = base.strip()
            if "." in end:
                first, last = ipaddress.ip_address(base), ipaddress.ip_address(end)
                return [str(ipaddress.ip_address(i)) for i in range(int(first), int(last) + 1)]
            prefix, last_octet = base.rsplit(".", 1)
            a, b = int(last_octet), int(end.strip())
            return [f"{prefix}.{i}" for i in range(min(a, b), max(a, b) + 1)]
        ipaddress.ip_address(spec)
        return [spec]
    except ValueError as exc:
        raise ValueError(f"فرمت رنج نامعتبر است: {spec}") from exc


async def ping_ip(ip: str, timeout_ms: int | None = None) -> tuple[bool, float | None]:
    """ICMP با دستور ping سیستم‌عامل. خروجی: (روشن؟، تاخیر ms)."""
    timeout_ms = timeout_ms or settings.ping_timeout_ms
    try:
        if IS_WINDOWS:
            argv = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
        else:
            argv = ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip]
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            creationflags=(0x08000000 if IS_WINDOWS else 0),  # CREATE_NO_WINDOW
        )
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_ms / 1000 + 3)
        except asyncio.TimeoutError:
            proc.kill()
            return False, None
        text = out.decode(errors="ignore")
        ok = proc.returncode == 0 and not _UNREACH_RE.search(text)
        if ok and not (_TTL_RE.search(text) or _LAT_RE.search(text)):
            # خروجی بومی‌سازی‌شده بدون مارکر معتبر → با TCP بررسی می‌شود (بالا)
            ok = True
        m = _LAT_RE.search(text)
        latency = float(m.group(1)) if m and ok else None
        return ok, latency
    except Exception:
        return False, None


async def tcp_ping(ip: str, port: int, timeout: float = 1.0) -> float | None:
    """TCP Connect Ping — تاخیر باز شدن سوکت در ms یا None."""
    t0 = time.perf_counter()
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
        w.close()
        try:
            await w.wait_closed()
        except Exception:
            pass
        return round((time.perf_counter() - t0) * 1000, 1)
    except Exception:
        return None


async def check_alive(ip: str) -> dict | None:
    """کشف یک هاست: ICMP، سپس fallback به TCP-Ping روی پورت‌های رایج."""
    ok, latency = await ping_ip(ip)
    method = "icmp"
    if not ok:
        for port in settings.tcp_ping_ports:
            latency = await tcp_ping(ip, port, timeout=1.0)
            if latency is not None:
                ok, method = True, f"tcp/{port}"
                break
    if not ok:
        return None
    return {"ip": ip, "latency_ms": latency, "method": method}


def _arp_table_sync() -> dict[str, str]:
    """خواندن جدول ARP سیستم — خروجی: {ip: mac}."""
    table: dict[str, str] = {}
    try:
        if IS_WINDOWS:
            import subprocess

            out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10).stdout
        else:
            import subprocess

            out = subprocess.run(["ip", "neigh"], capture_output=True, text=True, timeout=10).stdout
            if not out:
                out = subprocess.run(["arp", "-n"], capture_output=True, text=True, timeout=10).stdout
        for line in out.splitlines():
            m = re.search(
                r"(\d{1,3}(?:\.\d{1,3}){3})\s+(?:.*?lladdr\s+)?([0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2}[:\-][0-9a-fA-F]{2})",
                line,
            )
            if m:
                ip, mac = m.group(1), m.group(2).replace("-", ":").upper()
                if mac != "00:00:00:00:00:00":
                    table.setdefault(ip, mac)
    except Exception:
        pass
    return table


async def arp_table() -> dict[str, str]:
    return await asyncio.to_thread(_arp_table_sync)


async def resolve_hostname(ip: str) -> str | None:
    """Reverse DNS با timeout."""
    try:
        loop = asyncio.get_running_loop()
        info = await asyncio.wait_for(
            loop.run_in_executor(None, socket.getnameinfo, (ip, 0)), timeout=4
        )
        name = info[0]
        return name if name and name != ip else None
    except Exception:
        return None


async def discover_host(ip: str) -> dict | None:
    """کشف کامل یک هاست: زنده بودن + hostname."""
    info = await check_alive(ip)
    if not info:
        return None
    info["hostname"] = await resolve_hostname(ip)
    return info


async def sweep(
    spec: str,
    progress_cb=None,  # async cb(done:int, total:int, device:dict|None)
) -> list[dict]:
    """Ping Sweep یک رنج با concurrency؛ سپس تکمیل با ARP و MAC/Vendor."""
    ips = expand_targets(spec)
    if not ips:
        raise ValueError("رنج خالی است")
    total = len(ips)
    sem = asyncio.Semaphore(settings.scan_concurrency)
    found: list[dict] = []
    done = 0
    lock = asyncio.Lock()

    async def one(ip: str) -> None:
        nonlocal done
        async with sem:
            dev = await discover_host(ip)
        async with lock:
            done += 1
            cur, device = done, dev
        if device:
            found.append(device)
        if progress_cb:
            await progress_cb(cur, total, device)

    await asyncio.gather(*(one(ip) for ip in ips))

    # جدول ARP بعد از ping به‌روز است → MAC و سازنده
    arp = await arp_table()
    local_macs = _local_macs()
    for dev in found:
        dev["mac"] = arp.get(dev["ip"]) or local_macs.get(dev["ip"])
        dev["vendor"] = lookup_vendor(dev.get("mac"))
    return found


def _local_macs() -> dict[str, str]:
    """MAC کارت‌های خود سیستم (برای IPهای محلی که در ARP نیستند)."""
    try:
        import psutil

        out: dict[str, str] = {}
        addrs = psutil.net_if_addrs()
        for name, ni in addrs.items():
            ip4 = next((a.address for a in ni if a.family.name == "AF_INET"), None)
            mac = next((a.address for a in ni if a.family.name in ("AF_LINK", "AF_PACKET")), None)
            if ip4 and mac and mac != "00:00:00:00:00:00":
                out[ip4] = mac.upper()
        return out
    except Exception:
        return {}
