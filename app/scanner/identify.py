"""شناسایی عمیق دستگاه بدون credential/ایجنت — الهام از امکانات Slitheris.

سیگنال‌ها:
- TTL پاسخ ping → حدس OS (Windows 128 / Linux-Mac 64 / تجهیزات شبکه 255)
- SNMP v2c خالص پایتون (sysDescr/sysObjectID/sysName/sysUpTime) → OS و سخت‌افزار دقیق روتر/سوئیچ/پرینتر
- NBNS (UDP 137) → نام NetBIOS ویندوز +工作组/دامین
- SMB negotiate (445) → پشتیبانی SMBv1 (خطر WannaCry) / SMBv2+ و native OS
- بنر سرویس‌ها (SSH/HTTP Server header/FTP/SMTP) → نسخه‌ها
"""
from __future__ import annotations

import asyncio
import re
import socket
import time

SNMP_PORT = 161
_SNMP_TIMEOUT = 1.2

# نگاشت شروع sysObjectID → سازنده (enterprise number معروف‌ها)
_ENTERPRISE_VENDORS = (
    ("1.3.6.1.4.1.311", "Microsoft"),
    ("1.3.6.1.4.1.9", "Cisco"),
    ("1.3.6.1.4.1.14988", "MikroTik"),
    ("1.3.6.1.4.1.8072", "Linux (net-snmp)"),
    ("1.3.6.1.4.1.2021", "pfSense/FreeBSD"),
    ("1.3.6.1.4.1.2636", "Juniper"),
    ("1.3.6.1.4.1.12356", "Fortinet"),
    ("1.3.6.1.4.1.4526", "Netgear"),
    ("1.3.6.1.4.1.11863", "TP-Link"),
    ("1.3.6.1.4.1.171", "D-Link"),
    ("1.3.6.1.4.1.232", "HP/Compaq"),
    ("1.3.6.1.4.1.11", "HP Printer"),
    ("1.3.6.1.4.1.2435", "Brother"),
    ("1.3.6.1.4.1.1347", "Kyocera"),
    ("1.3.6.1.4.1.367", "Ricoh"),
    ("1.3.6.1.4.1.641", "OKI"),
    ("1.3.6.1.4.1.41112", "Ubiquiti"),
    ("1.3.6.1.4.1.10002", "Ubiquiti"),
    ("1.3.6.1.4.1.6486", "ZTE"),
    ("1.3.6.1.4.1.2011", "Huawei"),
    ("1.3.6.1.4.1.10891", "HPE iLO"),
)

# ---------- TTL / حدس OS ----------


async def ping_ttl(ip: str, timeout_ms: int = 1500) -> int | None:
    """TTL پاسخ ping — با همان دستور ping سیستم‌عامل."""
    import sys

    win = sys.platform == "win32"
    argv = (["ping", "-n", "1", "-w", str(timeout_ms), ip] if win
            else ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip])
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            creationflags=(0x08000000 if win else 0),
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_ms / 1000 + 3)
        m = re.search(r"TTL[=\s](\d+)", out.decode(errors="ignore"), re.IGNORECASE)
        return int(m.group(1)) if m else None
    except Exception:
        return None


def os_from_ttl(ttl: int | None) -> tuple[str, str]:
    """حدس OS از TTL اولیه — خروجی: (نام، برچسب اعتماد)."""
    if ttl is None:
        return "", ""
    if ttl >= 250:
        return "تجهیزات شبکه (IOS/RouterOS/سوئیچ)", "کم‌اعتماد"
    if ttl >= 120:
        return "Windows", "کم‌اعتماد"
    if ttl >= 55:
        return "Linux / macOS / Android", "کم‌اعتماد"
    return f"نامشخص (TTL={ttl})", ""


# ---------- SNMP v2c خالص ----------


def _encode_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.strip(".").split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        if p < 128:
            out.append(p)
        else:
            chunk = []
            while p:
                chunk.insert(0, p & 0x7F)
                p >>= 7
            for i, c in enumerate(chunk):
                out.append(c | (0x80 if i < len(chunk) - 1 else 0))
    return bytes(out)


def _tlv(tag: int, payload: bytes) -> bytes:
    if len(payload) < 128:
        return bytes([tag, len(payload)]) + payload
    length = len(payload)
    longb = b""
    while length:
        longb.insert(0, length & 0xFF)
        length >>= 8
    return bytes([tag, 0x80 | len(longb)]) + longb + payload


def _snmp_get_packet(oids: list[str], community: str) -> bytes:
    req_id = int(time.time()) & 0x7FFFFFFF
    varbinds = b"".join(
        _tlv(0x30, _tlv(0x06, _encode_oid(o)) + _tlv(0x05, b"")) for o in oids
    )
    pdu = _tlv(0xA0, _tlv(0x02, req_id.to_bytes(4, "big"))
               + _tlv(0x02, b"\x00") + _tlv(0x02, b"\x00")
               + _tlv(0x30, varbinds))
    return _tlv(0x30, _tlv(0x02, b"\x01") + _tlv(0x04, community.encode()) + pdu)


def _decode_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    tag = data[pos]
    pos += 1
    length = data[pos]
    pos += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    return tag, data[pos:pos + length], pos + length


def _walk_pdu(data: bytes) -> list[tuple[str, int, object]]:
    """استخراج (OID، تگ، مقدار) از PDU پاسخ."""
    out: list[tuple[str, int, object]] = []
    stack = [data]
    while stack:
        blob = stack.pop()
        pos = 0
        while pos < len(blob):
            try:
                tag, val, nxt = _decode_tlv(blob, pos)
            except Exception:
                break
            pos = nxt
            if tag in (0x30, 0x31, 0xA0, 0xA1, 0xA2):
                stack.append(val)
            elif tag == 0x06:  # OID — مقدار بعدی varbind است
                parts = [val[0] // 40, val[0] % 40]
                cur = 0
                for b in val[1:]:
                    cur = (cur << 7) | (b & 0x7F)
                    if not b & 0x80:
                        parts.append(cur)
                        cur = 0
                oid = ".".join(map(str, parts))
                # مقدار varbind بعدی در همین سطح
                try:
                    vtag, vval, pos = _decode_tlv(blob, pos)
                except Exception:
                    break
                if vtag == 0x04:
                    out.append((oid, vtag, vval.decode(errors="ignore").strip()))
                elif vtag in (0x02, 0x43, 0x42):  # Integer / TimeTicks / Gauge
                    out.append((oid, vtag, int.from_bytes(vval, "big")))
                elif vtag == 0x06:  # مقدار هم OID است (مثل sysObjectID)
                    if vval:
                        parts = [vval[0] // 40, vval[0] % 40]
                        cur = 0
                        for b in vval[1:]:
                            cur = (cur << 7) | (b & 0x7F)
                            if not b & 0x80:
                                parts.append(cur)
                                cur = 0
                        out.append((oid, vtag, ".".join(map(str, parts))))
    return out


def _snmp_query_sync(ip: str, community: str, oids: list[str]) -> dict[str, object]:
    packet = _snmp_get_packet(oids, community)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(_SNMP_TIMEOUT)
    try:
        s.sendto(packet, (ip, SNMP_PORT))
        data, _ = s.recvfrom(4096)
        _, body, _ = _decode_tlv(data, 0)  # کل SNMP message
        results = {}
        for oid, tag, value in _walk_pdu(body):
            results.setdefault(oid, value)
        return results
    finally:
        s.close()


SYS_OIDS = [
    "1.3.6.1.2.1.1.1.0",  # sysDescr
    "1.3.6.1.2.1.1.2.0",  # sysObjectID
    "1.3.6.1.2.1.1.3.0",  # sysUpTime (صدم ثانیه)
    "1.3.6.1.2.1.1.5.0",  # sysName
]


async def snmp_info(ip: str, community: str = "public") -> dict | None:
    """پرس‌وجوی SNMP — None یعنی پاسخی نبود (SNMP غیرفعال یا community اشتباه)."""
    try:
        res = await asyncio.wait_for(
            asyncio.to_thread(_snmp_query_sync, ip, community, SYS_OIDS),
            timeout=_SNMP_TIMEOUT + 1,
        )
    except Exception:
        return None
    if not res:
        return None

    def get(suffix: str):
        for oid, tag, value in res.items():
            if oid.startswith(suffix):
                return value
        return None

    descr = get("1.3.6.1.2.1.1.1.0")
    objid = get("1.3.6.1.2.1.1.2.0")
    uptime = get("1.3.6.1.2.1.1.3.0")
    name = get("1.3.6.1.2.1.1.5.0")
    vendor = None
    if isinstance(objid, str):
        vendor = next((v for prefix, v in _ENTERPRISE_VENDORS if objid.startswith(prefix)), None)
    # objid ممکن است hex برگشته باشد (پاسخ OID نوع 0x06) — vendor از descr هم حدس می‌زنیم
    if not vendor and isinstance(descr, str):
        m = re.search(r"(MikroTik|Cisco|Huawei|Fortinet|Juniper|Mikrotik|RouterOS|Linux|FreeBSD|Windows)", descr)
        vendor = m.group(1) if m else None
    uptime_sec = int(uptime) // 100 if isinstance(uptime, int) else None
    return {
        "sys_name": name if isinstance(name, str) else None,
        "sys_descr": descr if isinstance(descr, str) else None,
        "vendor": vendor,
        "uptime_sec": uptime_sec,
    }


# ---------- NBNS (نام NetBIOS ویندوز) ----------


async def nbns_name(ip: str) -> str | None:
    try:
        loop = asyncio.get_running_loop()
        return await asyncio.wait_for(loop.run_in_executor(None, _nbns_sync, ip), timeout=2.5)
    except Exception:
        return None


def _nbns_sync(ip: str) -> str | None:
    # کوئری نام wildcard '*' — فرمت استاندارد NBNS
    pkt = (b"\x00\x01\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00"
           b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x20\x00\x01")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    try:
        s.sendto(pkt, (ip, 137))
        data, _ = s.recvfrom(1024)
        m = re.search(rb"\x20(.{2,15}?)[\x00-\x1f]\x00", data[56:])
        if m:
            return m.group(1).decode(errors="ignore").strip()
    except Exception:
        return None
    finally:
        s.close()
    return None


# ---------- SMB (وضعیت v1/v2 و native OS) ----------


async def smb_probe(ip: str) -> dict | None:
    """وضعیت SMB روی 445 — None یعنی پورت بسته."""
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_smb_sync, ip), timeout=3.5
        )
    except Exception:
        return None


def _nbss(payload: bytes) -> bytes:
    return b"\x00\x00\x00" + len(payload).to_bytes(1, "big") + payload


def _smb2_negotiate(ip: str) -> bool:
    """سرور SMB2/3 است؟ — پکت negotiate استاندارد SMB2."""
    header = (
        b"\xfeSMB"              # ProtocolId
        + (64).to_bytes(2, "little")  # StructureSize = 64
        + b"\x00\x00"           # CreditCharge
        + b"\x00" * 4           # Status
        + b"\x00\x00"           # Command = NEGOTIATE
        + b"\x01\x00"           # Credits
        + b"\x00" * 4           # Flags
        + b"\x00" * 4           # NextCommand
        + b"\x00" * 8           # MessageId
        + b"\x00" * 4           # Reserved/ProcessId
        + b"\x00" * 4           # TreeId
        + b"\x00" * 8           # SessionId
        + b"\x00" * 16          # Signature
    )
    dialects = b"\x02\x02\x02\x10\x00\x03\x02\x03"  # 2.0.2 / 2.1.0 / 3.0 / 3.0.2
    req = (
        (36).to_bytes(2, "little")       # StructureSize
        + (4).to_bytes(2, "little")      # DialectCount
        + (1).to_bytes(2, "little")      # SecurityMode = signing enabled
        + b"\x00" * 2                    # Reserved
        + b"\x00" * 4                    # Capabilities
        + b"\x00" * 16                   # ClientGuid
        + b"\x00" * 8                    # ClientStartTime
        + dialects
    )
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.5)
    try:
        s.connect((ip, 445))
        s.sendall(_nbss(header + req))
        data = s.recv(1024)
        return len(data) > 8 and data[4:8] == b"\xfeSMB"
    except Exception:
        return False
    finally:
        s.close()


def _smb1_negotiate(ip: str) -> tuple[bool, str | None]:
    """SMBv1 فعال است؟ خروجی: (فعال، native OS)."""
    dialect = b"\x02NT LM 0.12\x00"
    header = (
        b"\xffSMB"              # magic
        b"\x72"                 # command = SMB_COM_NEGOTIATE
        b"\x00\x00\x00\x00"     # status
        b"\x18"                 # flags
        b"\x53\xc8"             # flags2 = 0xC853 (long names | NT status)
        b"\xff\xfe"             # PID high
        + b"\x00" * 8 +         # signature
        b"\x00\x00"             # reserved
        b"\x00\x00"             # TID
        b"\xff\xfe"             # PID low
        b"\x00\x00"             # UID
        b"\x64\x00"             # MID
    )
    assert len(header) == 32
    body = header + b"\x00" + len(dialect).to_bytes(2, "little") + dialect
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.5)
    try:
        s.connect((ip, 445))
        s.sendall(_nbss(body))
        data = s.recv(1024)
        if len(data) > 8 and data[4:8] == b"\xffSMB":
            tail = data[36:].lower()
            os_guess = None
            for candidate in (b"windows 5.1", b"windows 5.0", b"windows 6.1", b"windows nt", b"samba"):
                if candidate in tail:
                    os_guess = candidate.decode().title()
                    break
            return True, os_guess
        return False, None
    except Exception:
        return False, None  # reset/timeout = SMBv1 غیرفعال
    finally:
        s.close()


def _smb_sync(ip: str) -> dict | None:
    """وضعیت SMB: هیچ پاسخی → None (سرویس خاموش/فیلترشده)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.5)
    try:
        s.connect((ip, 445))
        s.close()
    except Exception:
        return None  # پورت 445 بسته — SMB اصلاً ندارد
    finally:
        try:
            s.close()
        except Exception:
            pass
    smb2 = _smb2_negotiate(ip)
    smb1, native_os = _smb1_negotiate(ip)
    if not smb2 and not smb1:
        return {"smb1": False, "smb2": False, "native_os": None}
    return {"smb1": smb1, "smb2": smb2, "native_os": native_os}


# ---------- بنر سرویس‌ها (نسخه‌ها) ----------

_BANNER_PORTS = {
    22: b"",        # SSH — بنر اولیه
    21: b"",        # FTP
    25: b"",        # SMTP
    80: b"GET / HTTP/1.0\r\nHost: scan\r\n\r\n",  # HTTP Server header
}


async def service_banners(ip: str, ports=None) -> list[dict]:
    """دریافت بنر سرویس‌های رایج — خروجی: [{port, service, banner}]."""
    ports = ports or list(_BANNER_PORTS)
    loop = asyncio.get_running_loop()

    async def grab(port: int):
        try:
            def _sync():
                with socket.create_connection((ip, port), timeout=1.5) as s:
                    s.settimeout(1.5)
                    payload = _BANNER_PORTS.get(port, b"")
                    if payload:
                        s.sendall(payload)
                    return s.recv(300).decode(errors="ignore").strip()[:200]
            banner = await asyncio.wait_for(loop.run_in_executor(None, _sync), timeout=3)
            return banner or None
        except Exception:
            return None

    results = await asyncio.gather(*(grab(p) for p in ports))
    out = []
    for port, banner in zip(ports, results):
        if banner:
            svc = {22: "ssh", 21: "ftp", 25: "smtp", 80: "http"}.get(port, str(port))
            out.append({"port": port, "service": svc, "banner": banner})
    return out


# ---------- هماهنگ‌کننده ----------


async def identify_device(ip: str, snmp_community: str = "public") -> dict:
    """اجرای همه پروب‌ها هم‌زمان و ساخت پروفایل دستگاه — community خالی یعنی SNMP غیرفعال."""
    async def _snmp():
        return await snmp_info(ip, snmp_community) if snmp_community else None

    ttl_task, snmp_task, nbns_task, smb_task = await asyncio.gather(
        ping_ttl(ip),
        _snmp(),
        nbns_name(ip),
        smb_probe(ip),
    )
    banners = []
    if ttl_task is not None or snmp_task:  # دستگاه روشن است — بنرها را هم بگیر
        banners = await service_banners(ip)

    os_name, os_conf = os_from_ttl(ttl_task)
    os_detail = None
    if snmp_task and snmp_task.get("sys_descr"):
        os_name = snmp_task["sys_descr"][:200]
        os_detail = snmp_task["sys_descr"][:200]
        os_conf = "بالا (SNMP)"
    elif smb_task and smb_task.get("native_os"):
        os_name = smb_task["native_os"]
        os_conf = "متوسط (SMB)"

    return {
        "os_guess": os_name or None,
        "os_confidence": os_conf or None,
        "os_detail": os_detail,
        "snmp": snmp_task,
        "nbns_name": nbns_task,
        "smb": smb_task,
        "services": banners,
    }
