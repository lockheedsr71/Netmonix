"""اسکن با Nmap — موتور اختیاری: اگر nmap نصب باشد با تشخیص سرویس/نسخه اسکن می‌کند.

بدون نیاز به Admin: از TCP Connect Scan (-sT) استفاده می‌شود.
خروجی XML مستقیم از stdout خوانده و با پارس استاندارد به ساختار داخلی تبدیل می‌شود.
"""
from __future__ import annotations

import asyncio
import shutil
import sys
import xml.etree.ElementTree as ET

IS_WINDOWS = sys.platform == "win32"

# مسیرهای رایج نصب nmap در ویندوز
_WIN_PATHS = [
    r"C:\Program Files (x86)\Nmap\nmap.exe",
    r"C:\Program Files\Nmap\nmap.exe",
]


def find_nmap() -> str | None:
    """مسیر nmap — PATH یا مسیرهای رایج ویندوز."""
    found = shutil.which("nmap")
    if found:
        return found
    for p in _WIN_PATHS:
        try:
            if __import__("os").path.isfile(p):
                return p
        except OSError:
            pass
    return None


async def version() -> str | None:
    """نسخه nmap نصب‌شده یا None اگر نصب نیست."""
    exe = find_nmap()
    if not exe:
        return None
    try:
        proc = await asyncio.create_subprocess_exec(
            exe, "--version", stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            creationflags=(0x08000000 if IS_WINDOWS else 0),
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
        first = out.decode(errors="ignore").splitlines()[0].strip()
        return first
    except Exception:
        return None


def _build_args(target: str, preset: str, ports: str) -> list[str]:
    """آرگومان‌های nmap بر اساس پریست."""
    args = ["-sT", "-Pn", "-oX", "-"]  # connect scan (بدون Admin) + خروجی XML به stdout
    presets = {
        "quick": ["-F"],                                  # ۱۰۰ پورت رایج
        "standard": ["--top-ports", "1000"],              # ۱۰۰۰ پورت
        "full": ["-p-"],                                  # همه پورت‌ها (کند)
        "service": ["-sV", "--top-ports", "1000"],        # تشخیص سرویس/نسخه
        "custom": [],
    }
    args += presets.get(preset, presets["quick"])
    if preset == "custom":
        args += ["-p", ports or "1-1024"]
    args += ["--host-timeout", "10m"]
    args.append(target)
    return args


async def run_scan(target: str, preset: str = "quick", ports: str = "",
                   progress_cb=None, timeout: int = 900) -> list[dict]:
    """اجرای nmap و پارس خروجی XML — خروجی: [{port, state, service, product, version, banner}].

    progress_cb(done_text) اختیاری است و در پایان فراخوانی می‌شود.
    """
    exe = find_nmap()
    if not exe:
        raise RuntimeError("nmap نصب نشده است")
    argv = [exe] + _build_args(target, preset, ports)
    proc = await asyncio.create_subprocess_exec(
        *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        creationflags=(0x08000000 if IS_WINDOWS else 0),
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        raise RuntimeError("nmap از حد زمان خارج شد")
    if progress_cb:
        progress_cb("پارس خروجی…")

    results: list[dict] = []
    root = ET.fromstring(out.decode(errors="ignore"))
    for host in root.iter("host"):
        ports_el = host.find("ports")
        if ports_el is None:
            continue
        for p in ports_el.iter("port"):
            state_el = p.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            svc = p.find("service")
            port = int(p.get("portid"))
            name = svc.get("name") if svc is not None else None
            product = svc.get("product") if svc is not None else None
            ver = svc.get("version") if svc is not None else None
            banner_parts = [x for x in (product, ver) if x]
            results.append({
                "port": port,
                "state": "open",
                "service": name,
                "product": product,
                "version": ver,
                "banner": " ".join(banner_parts) or None,
            })
    results.sort(key=lambda r: r["port"])
    return results


def parse_summary(results: list[dict]) -> str:
    """خلاصه متنی برای رویداد — مثلاً «۲۲ (OpenSSH 8.9)، 80 (nginx)»."""
    return ", ".join(f"{r['port']} ({r['banner'] or r['service'] or '?'})" for r in results[:10])
