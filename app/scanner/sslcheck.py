"""مانیتورینگ گواهی SSL تارگت‌های HTTPS — خواندن و پارس گواهی با کتابخانه استاندارد ssl.

چون با CERT_NONE پایتون گواهی را به‌صورت DER باینری می‌دهد، یک پارس‌گر DER
سبک برای X.509 (issuer/subject/validity) هم اینجا هست — بدون وابستگی خارجی.
"""
from __future__ import annotations

import asyncio
import socket
import ssl
import time


def _fetch_cert_sync(host: str, port: int = 443, timeout: float = 8.0) -> tuple[bytes, str | None, str | None]:
    """اتصال TLS و خواندن گواهی DER + نسخه TLS + کیفر — خطا بالا می‌رود."""
    ctx = ssl.create_default_context()
    # گواهی منقضی هم خوانده شود (هدف ما سنجش انقضاست، نه اعتبارسنجی)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            tls_version = tls.version()          # مثل TLSv1.3
            cipher = tls.cipher()[0] if tls.cipher() else None  # مثل TLS_AES_256_GCM_SHA384
            return tls.getpeercert(True), tls_version, cipher  # همیشه DER باینری


# ---------- پارس DER گواهی X.509 (بدون وابستگی) ----------

_CN_OID = bytes([0x55, 0x04, 0x03])    # commonName (محتوای OID TLV)
_O_OID = bytes([0x55, 0x04, 0x0A])     # organizationName

# OIDهای شناخته‌شده (محتوای OID، بدون هدر)
_RSA_OID = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])  # rsaEncryption
_EC_OID = bytes([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01])               # id-ecPublicKey
_SIG_ALGS = {
    bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]): "sha256WithRSAEncryption",
    bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C]): "sha384WithRSAEncryption",
    bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D]): "sha512WithRSAEncryption",
    bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A]): "RSAPSS",
    bytes([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]): "ecdsa-with-SHA256",
    bytes([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03]): "ecdsa-with-SHA384",
}
_EC_CURVES = {
    bytes([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]): "P-256",
    bytes([0x2B, 0x81, 0x04, 0x00, 0x22]): "P-384",
    bytes([0x2B, 0x81, 0x04, 0x00, 0x23]): "P-521",
}


def _der_tlv(data: bytes, pos: int):
    tag = data[pos]
    pos += 1
    length = data[pos]
    pos += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    return tag, data[pos:pos + length], pos + length


def _der_name_fields(rdns: bytes) -> dict:
    """محتوای Name ::= SET OF SEQUENCE { OID, value } — مستقیم روی SETها پیمایش می‌شود."""
    out: dict = {}
    pos = 0
    while pos < len(rdns):
        try:
            _, rdn, pos = _der_tlv(rdns, pos)  # هر SET
        except Exception:
            break
        ipos = 0
        while ipos < len(rdn):
            try:
                _, atv, ipos = _der_tlv(rdn, ipos)
                _, oid, p2 = _der_tlv(atv, 0)
                _, value, _ = _der_tlv(atv, p2)
                if oid == _CN_OID:
                    out.setdefault("CN", value.decode("utf-8", errors="ignore"))
                elif oid == _O_OID:
                    out.setdefault("O", value.decode("utf-8", errors="ignore"))
            except Exception:
                break
    return out


def _der_time(content: bytes):
    """محتوای UTCTime/GeneralizedTime — مستقیم decode می‌شود."""
    from datetime import datetime, timezone

    try:
        text = content.decode()
        if len(text) == 13:  # UTCTime YYMMDDHHMMSSZ
            dt = datetime.strptime(text, "%y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
        else:  # GeneralizedTime YYYYMMDDHHMMSSZ
            dt = datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def _parse_der_cert(der: bytes) -> dict:
    """Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }"""
    _, body, _ = _der_tlv(der, 0)
    _, tbs, _ = _der_tlv(body, 0)
    tpos = 0
    # [0] version — اختیاری؛ با peek تشخیص داده می‌شود نه consume (وگرنه یک عنصر اضافه می‌پرد)
    if tpos < len(tbs) and tbs[tpos] == 0xA0:
        _, _, tpos = _der_tlv(tbs, tpos)
    # serialNumber (INTEGER)
    _, serial_raw, tpos = _der_tlv(tbs, tpos)
    serial = serial_raw.hex()
    # signature AlgorithmIdentifier → الگوریتم امضا
    _, sig_alg_raw, tpos = _der_tlv(tbs, tpos)
    sig_alg = None
    try:
        _, sig_oid, _ = _der_tlv(sig_alg_raw, 0)
        sig_alg = _SIG_ALGS.get(sig_oid) or "OID:" + sig_oid.hex()
    except Exception:
        pass
    # issuer
    _, issuer_raw, tpos = _der_tlv(tbs, tpos)
    # validity ::= SEQUENCE { notBefore, notAfter }
    _, validity, tpos = _der_tlv(tbs, tpos)
    _, nb_raw, vpos = _der_tlv(validity, 0)
    _, na_raw, _ = _der_tlv(validity, vpos)
    # subject
    _, subject_raw, tpos = _der_tlv(tbs, tpos)
    # subjectPublicKeyInfo ::= SEQUENCE { AlgorithmIdentifier, BIT STRING }
    key_type, key_bits, key_curve = None, None, None
    try:
        _, spki, _ = _der_tlv(tbs, tpos)
        _, alg_raw, kpos = _der_tlv(spki, 0)
        _, alg_oid, alg_next = _der_tlv(alg_raw, 0)
        _, keybits_raw, _ = _der_tlv(spki, kpos)  # BIT STRING
        if alg_oid == _RSA_OID:
            key_type = "RSA"
            # BIT STRING: 1 بایت unused + SEQUENCE { modulus INTEGER, ... }
            if len(keybits_raw) > 8:
                _, seq, _ = _der_tlv(keybits_raw, 1)
                _, modulus, _ = _der_tlv(seq, 0)
                n = len(modulus)
                if n and modulus[0] == 0:
                    n -= 1
                key_bits = n * 8
        elif alg_oid == _EC_OID:
            key_type = "EC"
            # پارامترها: NamedCurve OID
            _, param, _ = _der_tlv(alg_raw, alg_next)
            curve = _EC_CURVES.get(param)
            key_curve = curve or param.hex()
            key_bits = {"P-256": 256, "P-384": 384, "P-521": 521}.get(curve)
    except Exception:
        pass

    issuer = _der_name_fields(issuer_raw)
    subject = _der_name_fields(subject_raw)
    return {
        "subject_cn": subject.get("CN"),
        "issuer_cn": issuer.get("CN") or issuer.get("O"),
        "issuer_org": issuer.get("O"),
        "not_before": _der_time(nb_raw),
        "not_after": _der_time(na_raw),
        "serial": serial,
        "sig_alg": sig_alg,
        "key_type": key_type,
        "key_bits": key_bits,
        "key_curve": key_curve,
    }


def _parse_cert(der: bytes) -> dict:
    base = _parse_der_cert(der)
    base["sans"] = []
    return base


async def check_ssl(host: str, port: int = 443) -> dict:
    """چک گواهی — خروجی کامل: CN، صادرکننده، اعتبار، کلید، امضا، TLS، کیفر."""
    try:
        der, tls_version, cipher = await asyncio.wait_for(
            asyncio.to_thread(_fetch_cert_sync, host, port), timeout=12
        )
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200]}
    try:
        info = _parse_cert(der)
    except Exception as exc:
        return {"ok": False, "error": f"پارس گواهی: {exc}"[:200]}
    if not info.get("not_after"):
        return {"ok": False, "error": "تاریخ انقضا در گواهی یافت نشد"}
    info["days_left"] = round((info["not_after"] - time.time()) / 86400, 1)
    info["tls_version"] = tls_version
    info["cipher"] = cipher
    info["ok"] = True
    return info
