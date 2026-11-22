"""بررسی تارگت‌های اینترنتی: IP عمومی و دامنه (با رصد تغییر DNS)."""
from __future__ import annotations

import asyncio
import socket

from .discovery import ping_ip, tcp_ping

TCP_PORTS = (443, 80, 22, 21, 25, 993)


async def resolve_ip(host: str) -> str | None:
    """حل DNS به IPv4 (اولین رکورد A)."""
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.run_in_executor(None, socket.getaddrinfo, host, None, socket.AF_INET), timeout=5
        )
        for info in infos:
            return info[4][0]
    except Exception:
        pass
    return None


async def resolve_all_ips(host: str) -> list[str]:
    """همه رکوردهای A یک دامنه."""
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.run_in_executor(None, socket.getaddrinfo, host, None, socket.AF_INET), timeout=5
        )
        return sorted({info[4][0] for info in infos})
    except Exception:
        return []


async def check_internet_target(address: str) -> dict:
    """چک کامل یک تارگت اینترنتی: DNS + ICMP + TCP.

    خروجی: {ok, latency_ms, method, resolved_ip, all_ips}
    """
    resolved_ip = None
    all_ips: list[str] = []
    host = address

    # اگر دامنه است (نه IP)، ابتدا DNS
    try:
        import ipaddress

        ipaddress.ip_address(address)
    except ValueError:
        resolved_ip = await resolve_ip(address)
        if resolved_ip:
            host = resolved_ip
            all_ips = await resolve_all_ips(address)

    ok, latency, method = False, None, "icmp"
    ok, latency = await ping_ip(host)
    if not ok and resolved_ip is None:
        # شاید ICMP فیلتر است — TCP بزن
        pass
    if not ok:
        for port in TCP_PORTS:
            latency = await tcp_ping(host, port, timeout=2.0)
            if latency is not None:
                ok, method = True, f"tcp/{port}"
                break
        else:
            method = "tcp"
    if ok and latency is None:
        latency = 0.0

    return {
        "ok": ok,
        "latency_ms": latency,
        "method": method,
        "resolved_ip": resolved_ip,
        "all_ips": all_ips,
    }
