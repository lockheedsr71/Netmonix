"""اسکنر پورت TCP با asyncio + تشخیص سرویس + Banner Grabbing."""
from __future__ import annotations

import asyncio
import time

from ..config import settings

# پورت‌های رایج → نام سرویس/پروتکل
SERVICE_PORTS: dict[int, str] = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 43: "whois",
    53: "dns", 67: "dhcp-server", 68: "dhcp-client", 69: "tftp", 80: "http",
    88: "kerberos", 110: "pop3", 113: "ident", 123: "ntp", 135: "msrpc",
    137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn", 143: "imap",
    161: "snmp", 162: "snmp-trap", 179: "bgp", 389: "ldap", 443: "https",
    445: "smb", 465: "smtps", 514: "syslog", 515: "printer", 540: "uucp",
    548: "afp", 554: "rtsp", 587: "smtp-starttls", 623: "ipmi", 631: "ipp",
    636: "ldaps", 993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn",
    1433: "mssql", 1434: "mssql-browser", 1521: "oracle", 1723: "pptp",
    2049: "nfs", 2082: "cpanel", 2083: "cpanel-ssl", 2181: "zookeeper",
    2375: "docker", 2376: "docker-tls", 3000: "node-dev", 3128: "squid-proxy",
    3260: "iscsi", 3268: "ldap-gc", 3306: "mysql", 3389: "rdp", 3690: "svn",
    4444: "metasploit-default", 5060: "sip", 5100: "adx", 5222: "xmpp",
    5432: "postgresql", 5555: "adb", 5601: "kibana", 5672: "rabbitmq",
    5900: "vnc", 5901: "vnc-1", 5985: "winrm", 5986: "winrm-ssl", 6379: "redis",
    6443: "k8s-api", 6667: "irc", 8000: "http-alt", 8008: "http-alt",
    8080: "http-proxy", 8081: "http-alt", 8443: "https-alt", 8500: "consul",
    8800: "http-alt", 8888: "http-alt", 9000: "sonar/php-fpm", 9042: "cassandra",
    9090: "prometheus", 9092: "kafka", 9100: "printer-raw", 9200: "elasticsearch",
    9300: "elasticsearch-cluster", 9418: "git-daemon", 10000: "webmin",
    11211: "memcached", 27017: "mongodb", 27018: "mongodb", 28017: "mongodb-web",
    50000: "db2", 49152: "msrpc-ephemeral",
}

# پریست‌های اسکن
PRESETS: dict[str, list[int]] = {
    "web": [80, 443, 8000, 8008, 8080, 8081, 8443, 8888],
    "remote": [22, 23, 3389, 5900, 5901, 5985, 5986, 5555],
    "db": [1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017, 50000],
    "windows": [135, 139, 445, 3389, 5985, 5986],
    "top50": sorted(set(SERVICE_PORTS))[:60],
    "top100": sorted(set(SERVICE_PORTS)),
}


def parse_ports(spec: str) -> list[int]:
    """تبدیل '80,443,1000-2000' به لیست پورت منحصربه‌فرد مرتب."""
    ports: set[int] = set()
    for part in spec.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            p1, p2 = int(a), int(b)
            if not (0 < p1 <= 65535 and 0 < p2 <= 65535):
                raise ValueError(f"رنج پورت نامعتبر: {part}")
            ports.update(range(min(p1, p2), max(p1, p2) + 1))
        else:
            p = int(part)
            if not (0 < p <= 65535):
                raise ValueError(f"پورت نامعتبر: {part}")
            ports.add(p)
    return sorted(ports)


async def _grab_banner(reader, limit: int = 128, wait: float = 1.2) -> str | None:
    """دریافت بنر سرویس (اگر فوراً چیز بفرستد مثل SSH/SMTP/FTP/HTTP)."""
    try:
        data = await asyncio.wait_for(reader.read(limit), timeout=wait)
        if data:
            return data.decode(errors="replace").strip()[:200]
    except Exception:
        pass
    return None


async def scan_port(address: str, port: int, timeout: float | None = None) -> dict:
    """اسکن یک پورت — خروجی: {port, state, service, banner, latency_ms}."""
    timeout = timeout or settings.port_scan_timeout
    t0 = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(address, port), timeout=timeout
        )
        latency = round((time.perf_counter() - t0) * 1000, 1)
        banner = await _grab_banner(reader)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return {
            "port": port,
            "state": "open",
            "service": SERVICE_PORTS.get(port, f"port-{port}"),
            "banner": banner,
            "latency_ms": latency,
        }
    except (ConnectionRefusedError, OSError):
        return {"port": port, "state": "closed", "service": SERVICE_PORTS.get(port), "banner": None, "latency_ms": None}
    except (asyncio.TimeoutError, TimeoutError):
        return {"port": port, "state": "filtered", "service": SERVICE_PORTS.get(port), "banner": None, "latency_ms": None}
    except Exception:
        return {"port": port, "state": "filtered", "service": SERVICE_PORTS.get(port), "banner": None, "latency_ms": None}


async def scan_ports(address: str, ports: list[int], timeout: float | None = None, result_cb=None) -> list[dict]:
    """اسکن موازی لیست پورت‌ها با محدودیت concurrency."""
    sem = asyncio.Semaphore(settings.port_scan_concurrency)
    results: list[dict] = []
    lock = asyncio.Lock()

    async def one(p: int) -> None:
        async with sem:
            r = await scan_port(address, p, timeout)
        async with lock:
            results.append(r)
        if result_cb:
            await result_cb(r)

    await asyncio.gather(*(one(p) for p in ports))
    results.sort(key=lambda r: r["port"])
    return results
