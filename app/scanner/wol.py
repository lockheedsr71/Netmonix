"""Wake-on-LAN: ارسال Magic Packet — بدون نیاز به دسترسی Administrator."""
from __future__ import annotations

import asyncio
import socket


def _validate_mac(mac: str) -> bytes:
    hex_mac = mac.replace(":", "").replace("-", "").replace(" ", "").strip()
    if len(hex_mac) != 12:
        raise ValueError("MAC نامعتبر است — مثل AA:BB:CC:DD:EE:FF")
    return bytes.fromhex(hex_mac)


def _send_udp(mac_bytes: bytes, broadcast: str, port: int) -> None:
    packet = b"\xff" * 6 + mac_bytes * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.settimeout(2)
        s.sendto(packet, (broadcast, port))


async def send_wol(mac: str, broadcast: str = "255.255.255.255") -> None:
    """ارسال Magic Packet روی پورت ۹ و ۷ (برخی دستگاه‌ها فقط یکی را می‌شنوند)."""
    mac_bytes = _validate_mac(mac)
    loop = asyncio.get_running_loop()
    last_err: Exception | None = None
    for port in (9, 7):
        try:
            await loop.run_in_executor(None, _send_udp, mac_bytes, broadcast, port)
            return
        except OSError as exc:
            last_err = exc
    raise RuntimeError(f"ارسال Magic Packet ناموفق بود: {last_err!r}")
