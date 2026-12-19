"""ابزارهای شبکه به سبک MyIP: تست DNS، سرعت اینترنت، دسترسی‌پذیری سرویس‌ها.

همهٔ توابع read-only هستند و از سمت سرور اجرا می‌شوند.
پرس‌وجوهای DNS با UDP خالص (بدون وابستگی به dig/nslookup) ساخته و تجزیه می‌شوند.
"""
from __future__ import annotations

import asyncio
import socket
import struct
import time

# ---------- DNS ----------

# رزولورهای عمومی برای ماتریس تاخیر/قابلیت پاسخ
DNS_SERVERS = (
    ("شکن", "178.22.122.100"),
    ("الکترو", "78.157.42.100"),
    ("رادار گیم", "10.202.10.10"),
    ("Cloudflare", "1.1.1.1"),
    ("Google", "8.8.8.8"),
    ("OpenDNS", "208.67.222.222"),
    ("Quad9", "9.9.9.9"),
    ("AdGuard", "94.140.14.14"),
)


def _build_query(qname: str, qtype: int) -> bytes:
    """بستهٔ DNS query استاندارد (RD=1، یک سوال)."""
    tid = int.from_bytes(socket.os.urandom(2), "big")
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    q = b""
    for part in qname.split("."):
        q += bytes([len(part)]) + part.encode()
    q += b"\x00" + struct.pack(">HH", qtype, 1)
    return header + q


def _parse_answers(payload: bytes) -> list[dict]:
    """تجزیهٔ بخش answer: [{type, value}] — رکوردهای A/AAAA/MX/NS/TXT/CNAME."""
    out: list[dict] = []
    try:
        ancount = struct.unpack(">H", payload[6:8])[0]
        idx = 12
        while payload[idx] != 0:
            idx += payload[idx] + 1
        idx += 5  # ریشهٔ null + qtype + qclass
        for _ in range(ancount):
            if payload[idx] & 0xC0:
                idx += 2
            else:
                while payload[idx] != 0:
                    idx += payload[idx] + 1
                idx += 1
            rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", payload[idx:idx + 10])
            idx += 10
            raw = payload[idx:idx + rdlen]
            if rtype == 1 and rdlen == 4:
                out.append({"type": "A", "value": socket.inet_ntoa(raw)})
            elif rtype == 28 and rdlen == 16:
                out.append({"type": "AAAA", "value": socket.inet_ntop(socket.AF_INET6, raw)})
            elif rtype == 5:
                out.append({"type": "CNAME", "value": "—"})
            elif rtype == 15 and rdlen > 2:
                pref = struct.unpack(">H", raw[:2])[0]
                out.append({"type": "MX", "value": f"{pref}"})
            elif rtype == 16 and rdlen > 0:
                out.append({"type": "TXT", "value": raw[1:1 + raw[0]].decode(errors="replace")})
            idx += rdlen
    except Exception:
        pass
    return out


async def _dns_query(server: str, qname: str, qtype: int, timeout: float = 3.0) -> tuple[float | None, list[dict]]:
    """یک پرس‌وجوی UDP DNS — خروجی: (تاخیر ms یا None، رکوردها)."""
    loop = asyncio.get_running_loop()
    packet = _build_query(qname, qtype)

    def _sync() -> bytes:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(packet, (server, 53))
            data, _addr = s.recvfrom(4096)
            return data
        finally:
            s.close()

    start = time.perf_counter()
    try:
        data = await asyncio.wait_for(loop.run_in_executor(None, _sync), timeout=timeout + 0.5)
        ms = round((time.perf_counter() - start) * 1000)
        return ms, _parse_answers(data)
    except Exception:
        return None, []


async def dns_matrix(domains: list[str] | None = None) -> dict:
    """ماتریس رزولور×دامنه: تاخیر و IP پاسخ‌داده — الگوی MyIP.

    خروجی: {domains, servers: [{name, ip, avg_ms, results: {domain: {ok, ms, ip}}}]}
    """
    domains = domains or ["google.com", "youtube.com", "github.com"]
    servers_out = []
    for name, ip in DNS_SERVERS:
        per: dict = {}
        for d in domains:
            ms, recs = await _dns_query(ip, d, 1)
            per[d] = {"ok": ms is not None, "ms": ms, "ip": next((r["value"] for r in recs if r["type"] == "A"), None)}
        ok_ms = [r["ms"] for r in per.values() if r["ok"]]
        servers_out.append({
            "name": name, "ip": ip,
            "avg_ms": round(sum(ok_ms) / len(ok_ms)) if ok_ms else None,
            "results": per,
        })
    return {"domains": domains, "servers": servers_out}


async def dns_resolve(domain: str, server: str = "") -> dict:
    """استعلام کامل یک دامنه (A/AAAA/MX/NS/TXT) با رزولور دلخواه؛ خالی = رزولور سیستم."""
    domain = domain.strip()
    if not domain:
        return {"ok": False, "error": "دامنه خالی است"}
    if server:
        import ipaddress

        try:
            ipaddress.ip_address(server)
        except ValueError:
            return {"ok": False, "error": "آدرس رزولور نامعتبر است"}

    out: dict = {"ok": True, "domain": domain, "server": server or "سیستم"}
    # NS سرور رزولور سیستم از تنظیمات ویندوز/لینوکس خوانده نمی‌شود؛ فقط A/AAAA/MX/TXT
    for label, n in (("a", 1), ("aaaa", 28), ("mx", 15), ("txt", 16)):
        ms, recs = await _dns_query(server, domain, n) if server else (None, [])
        if not server:
            # رزولور سیستم: getaddrinfo (A/AAAA) — MX/TXT برای سیستم در دسترس نیست
            loop = asyncio.get_running_loop()
            try:
                family = socket.AF_INET6 if n == 28 else socket.AF_INET
                if label in ("a", "aaaa"):
                    infos = await loop.getaddrinfo(domain, None, family=family)
                    recs = [{"type": "A" if n == 1 else "AAAA", "value": infos[0][4][0]}]
                    ms = None
                else:
                    recs, ms = [], None
            except Exception:
                recs, ms = [], None
        vals = [r["value"] for r in recs] if recs else None
        out[label] = vals
        if ms is not None:
            out.setdefault("ms", ms)
    return out


# ---------- سرعت اینترنت (backend رسمی speed.cloudflare.com) ----------

async def speed_test(download_mb: int = 10) -> dict:
    """سرعت دانلود/آپلود/تاخیر/Jitter از speed.cloudflare.com — مستقیم و بدون پروکسی.

    download_mb: حجم تست دانلود (۱ تا ۱۰۰ مگابایت؛ پیش‌فرض ۱۰ مناسب LTE).
    """
    import httpx

    download_mb = max(1, min(download_mb, 100))
    out: dict = {"download_mb": download_mb}
    base = "https://speed.cloudflare.com"
    async with httpx.AsyncClient(timeout=30, trust_env=False) as client:
        # تاخیر: ۴ درخواست ۱ بایتی — میانه + پراکندگی
        latencies = []
        try:
            for _ in range(4):
                t0 = time.perf_counter()
                await client.get(f"{base}/__down?bytes=1")
                latencies.append((time.perf_counter() - t0) * 1000)
        except Exception as exc:
            return {"ok": False, "error": f"اتصال به سرور تست ممکن نشد: {type(exc).__name__}"}
        latencies.sort()
        out["latency_ms"] = round(latencies[len(latencies) // 2], 1)
        out["jitter_ms"] = round(max(latencies) - min(latencies), 1) if len(latencies) > 1 else None

        # دانلود استریمی
        try:
            t0 = time.perf_counter()
            total = 0
            async with client.stream("GET", f"{base}/__down?bytes={download_mb * 1_000_000}") as r:
                async for chunk in r.aiter_bytes(65536):
                    total += len(chunk)
            secs = max(time.perf_counter() - t0, 0.001)
            out["download_mbps"] = round(total * 8 / secs / 1_000_000, 1)
        except Exception as exc:
            return {"ok": False, "error": f"دانلود قطع شد: {type(exc).__name__}", **out}

        # آپلود ثابت ۱ مگابایت
        try:
            payload = b"x" * 1_000_000
            t0 = time.perf_counter()
            r = await client.post(f"{base}/__up", content=payload)
            if r.status_code < 400:
                secs = time.perf_counter() - t0
                out["upload_mbps"] = round(len(payload) * 8 / secs / 1_000_000, 1)
        except Exception:
            pass  # آپلود اختیاری است
    out["ok"] = True
    return out


# ---------- دسترسی‌پذیری سرویس‌ها ----------

# سرویس‌های شاخص از سمت سرور (مستقیم، بدون پروکسی) — HEAD سبک
REACH_TARGETS = (
    ("Google", "https://www.google.com/generate_204"),
    ("YouTube", "https://www.youtube.com/generate_204"),
    ("GitHub", "https://github.com"),
    ("Cloudflare", "https://www.cloudflare.com/cdn-cgi/trace"),
    ("Telegram", "https://api.telegram.org"),
    ("Wikipedia", "https://fa.wikipedia.org"),
    ("داخلی: دیجی‌کالا", "https://www.digikala.com"),
    ("داخلی: gov.ir", "https://www.gov.ir"),
)


async def reachability() -> dict:
    """وضعیت دسترسی سرور به سرویس‌های معروف + تاخیر — موازی با سقف هم‌زمانی."""
    import httpx

    async def check(label: str, url: str) -> dict:
        t0 = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=8, trust_env=False, follow_redirects=False) as client:
                r = await client.head(url)
            return {"ok": r.status_code < 500, "code": r.status_code, "ms": round((time.perf_counter() - t0) * 1000)}
        except Exception as exc:
            return {"ok": False, "code": None, "ms": round((time.perf_counter() - t0) * 1000), "error": type(exc).__name__}

    sem = asyncio.Semaphore(6)

    async def bounded(p):
        async with sem:
            return p[0], await check(p[0], p[1])

    res = await asyncio.gather(*(bounded(p) for p in REACH_TARGETS))
    results = [{"name": k, **v} for k, v in res]
    ok_n = sum(1 for r in results if r["ok"])
    return {"ok": True, "reachable": ok_n, "total": len(results), "results": results}
