"""مدل‌های ORM — دستگاه‌ها، تارگت‌ها، متریک‌ها، رویدادها، پورت‌ها."""
from __future__ import annotations

import time
from sqlalchemy import (
    Boolean, Float, ForeignKey, Integer, String, Text, Index,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def now() -> int:
    return int(time.time())


class Device(Base):
    """دستگاه کشف‌شده در LAN."""
    __tablename__ = "devices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip: Mapped[str] = mapped_column(String(45), unique=True, index=True)
    mac: Mapped[str | None] = mapped_column(String(32), default=None)
    vendor: Mapped[str | None] = mapped_column(String(120), default=None)
    hostname: Mapped[str | None] = mapped_column(String(255), default=None)
    latency_ms: Mapped[float | None] = mapped_column(Float, default=None)
    status: Mapped[str] = mapped_column(String(10), default="unknown")  # up/offline/unknown
    method: Mapped[str | None] = mapped_column(String(20), default=None)  # icmp/tcp
    first_seen: Mapped[int] = mapped_column(Integer, default=now)
    last_seen: Mapped[int] = mapped_column(Integer, default=now, onupdate=now)

    # شناسایی عمیق (Slitheris-like): OS، SNMP، SMB، بنرها
    os_guess: Mapped[str | None] = mapped_column(String(200), default=None)
    os_confidence: Mapped[str | None] = mapped_column(String(30), default=None)  # بالا/متوسط/کم‌اعتماد
    snmp_name: Mapped[str | None] = mapped_column(String(120), default=None)
    snmp_desc: Mapped[str | None] = mapped_column(Text, default=None)
    snmp_vendor: Mapped[str | None] = mapped_column(String(80), default=None)
    snmp_uptime_sec: Mapped[int | None] = mapped_column(Integer, default=None)
    nbns_name: Mapped[str | None] = mapped_column(String(60), default=None)
    smb_info: Mapped[str | None] = mapped_column(String(200), default=None)  # JSON کوچک
    services: Mapped[str | None] = mapped_column(Text, default=None)  # JSON: [{port,service,banner}]
    identified_at: Mapped[int | None] = mapped_column(Integer, default=None)


class Target(Base):
    """مانیتور شده: host (LAN) / internet_ip / domain."""
    __tablename__ = "targets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(15), index=True)   # host | internet_ip | domain
    address: Mapped[str] = mapped_column(String(255), index=True)
    name: Mapped[str] = mapped_column(String(120), default="")
    group_name: Mapped[str] = mapped_column(String(120), default="")
    interval_sec: Mapped[int] = mapped_column(Integer, default=15)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    state: Mapped[str] = mapped_column(String(10), default="unknown")  # up/down/unknown
    last_ip: Mapped[str | None] = mapped_column(String(45), default=None)  # آخرین IP حل‌شده (دامنه)
    last_latency: Mapped[float | None] = mapped_column(Float, default=None)
    last_check: Mapped[int | None] = mapped_column(Integer, default=None)
    created_at: Mapped[int] = mapped_column(Integer, default=now)

    metrics: Mapped[list["Metric"]] = relationship(back_populates="target", cascade="all,delete")
    monitored_ports: Mapped[list["MonitoredPort"]] = relationship(back_populates="target", cascade="all,delete")


class Metric(Base):
    """سری زمانی نتیجه هر چک."""
    __tablename__ = "metrics"
    __table_args__ = (Index("ix_metrics_target_ts", "target_id", "ts"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), index=True)
    ts: Mapped[int] = mapped_column(Integer, default=now)
    ok: Mapped[bool] = mapped_column(Boolean)
    latency_ms: Mapped[float | None] = mapped_column(Float, default=None)
    method: Mapped[str] = mapped_column(String(15), default="icmp")  # icmp/tcp/dns
    resolved_ip: Mapped[str | None] = mapped_column(String(45), default=None)

    target: Mapped[Target] = relationship(back_populates="metrics")


class Event(Base):
    """رویداد: up/down/port_opened/port_closed/dns_changed + مدت قطعی."""
    __tablename__ = "events"
    __table_args__ = (Index("ix_events_ts", "ts"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    target_id: Mapped[int | None] = mapped_column(ForeignKey("targets.id"), index=True, default=None)
    kind: Mapped[str] = mapped_column(String(20), index=True)
    ts: Mapped[int] = mapped_column(Integer, default=now)
    recovered_ts: Mapped[int | None] = mapped_column(Integer, default=None)
    duration_sec: Mapped[int | None] = mapped_column(Integer, default=None)
    detail: Mapped[str | None] = mapped_column(Text, default=None)
    note: Mapped[str | None] = mapped_column(Text, default=None)  # یادداشت دستی کاربر

    target: Mapped[Target | None] = relationship()


class Maintenance(Base):
    """پنجره تعمیرات: در این بازه هشدارهای تارگت ساکت می‌شود و رویداد «معلوم‌العلت» ثبت می‌شود.

    target_id = None یعنی کل تارگت‌ها.
    """
    __tablename__ = "maintenance"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(120), default="")
    target_id: Mapped[int | None] = mapped_column(ForeignKey("targets.id"), index=True, default=None)
    start_ts: Mapped[int] = mapped_column(Integer, index=True)
    end_ts: Mapped[int] = mapped_column(Integer, index=True)
    note: Mapped[str | None] = mapped_column(Text, default=None)
    created_at: Mapped[int] = mapped_column(Integer, default=now)

    target: Mapped[Target | None] = relationship()


class DevicePresence(Base):
    """تاریخچه حضور دستگاه: ورود/خروج در اسکن‌های شبکه."""
    __tablename__ = "device_presence"
    __table_args__ = (Index("ix_devpres_device_ts", "device_id", "ts"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id"), index=True)
    kind: Mapped[str] = mapped_column(String(10))  # up / off
    ts: Mapped[int] = mapped_column(Integer, default=now)
    detail: Mapped[str | None] = mapped_column(Text, default=None)

    device: Mapped["Device"] = relationship()


class PortScan(Base):
    """هر جلسه اسکن پورت."""
    __tablename__ = "port_scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    address: Mapped[str] = mapped_column(String(255), index=True)
    ts: Mapped[int] = mapped_column(Integer, default=now)
    total_ports: Mapped[int] = mapped_column(Integer, default=0)
    open_count: Mapped[int] = mapped_column(Integer, default=0)
    done: Mapped[bool] = mapped_column(Boolean, default=False)
    engine: Mapped[str] = mapped_column(String(20), default="builtin")  # builtin / nmap

    results: Mapped[list["PortResult"]] = relationship(back_populates="scan", cascade="all,delete")


class PortResult(Base):
    """نتیجه هر پورت در یک اسکن."""
    __tablename__ = "port_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("port_scans.id"), index=True)
    port: Mapped[int] = mapped_column(Integer)
    state: Mapped[str] = mapped_column(String(10))       # open/closed/filtered
    service: Mapped[str | None] = mapped_column(String(40), default=None)
    banner: Mapped[str | None] = mapped_column(String(200), default=None)

    scan: Mapped[PortScan] = relationship(back_populates="results")


class MonitoredPort(Base):
    """پورت تحت رصد مستمر برای یک تارگت."""
    __tablename__ = "monitored_ports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), index=True)
    port: Mapped[int] = mapped_column(Integer)
    state: Mapped[str] = mapped_column(String(10), default="unknown")  # open/closed/unknown
    last_change: Mapped[int | None] = mapped_column(Integer, default=None)

    target: Mapped[Target] = relationship(back_populates="monitored_ports")


class Setting(Base):
    """تنظیمات key/value."""
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    value: Mapped[str] = mapped_column(String(255), default="")


class Watchlist(Base):
    """لیست مانیتورینگ: گروهی از مقصدها که هرکدام پورت/سرویس دلخواه دارند.

    هر آیتم هنگام sync به تارگت + MonitoredPort تبدیل می‌شود؛ نتایج زنده از همان
    زیرساخت مانیتورینگ (WebSocket) می‌آیند.
    """
    __tablename__ = "watchlists"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120))
    note: Mapped[str | None] = mapped_column(String(300), default=None)
    created_at: Mapped[int] = mapped_column(Integer, default=now)

    items: Mapped[list["WatchlistItem"]] = relationship(
        back_populates="watchlist", cascade="all,delete"
    )


class WatchlistItem(Base):
    """یک مقصد در لیست: دامنه/IP/میزبان + پورت‌های سرویس (اختیاری، جدا با کاما)."""
    __tablename__ = "watchlist_items"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    watchlist_id: Mapped[int] = mapped_column(ForeignKey("watchlists.id"), index=True)
    label: Mapped[str] = mapped_column(String(120), default="")     # نام نمایشی
    address: Mapped[str] = mapped_column(String(255))               # دامنه یا IP
    kind: Mapped[str] = mapped_column(String(15), default="domain") # domain | internet_ip | host
    ports: Mapped[str | None] = mapped_column(String(255), default=None)  # «80,443»
    interval_sec: Mapped[int] = mapped_column(Integer, default=15)
    # تارگت ساخته‌شده از این آیتم (برای sync و حذف تمیز)
    target_id: Mapped[int | None] = mapped_column(ForeignKey("targets.id"), default=None)

    watchlist: Mapped[Watchlist] = relationship(back_populates="items")


class SslCert(Base):
    """آخرین وضعیت گواهی SSL یک تارگت دامنه — به‌روزرسانی با هر چک دوره‌ای."""
    __tablename__ = "ssl_certs"

    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), primary_key=True)
    host: Mapped[str] = mapped_column(String(255))          # دامنه‌ای که چک می‌شود
    ok: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str | None] = mapped_column(String(200), default=None)
    subject_cn: Mapped[str | None] = mapped_column(String(255), default=None)
    issuer: Mapped[str | None] = mapped_column(String(255), default=None)
    not_before: Mapped[int | None] = mapped_column(Integer, default=None)
    not_after: Mapped[int | None] = mapped_column(Integer, default=None, index=True)
    days_left: Mapped[float | None] = mapped_column(Float, default=None)
    sans: Mapped[str | None] = mapped_column(Text, default=None)      # JSON
    serial: Mapped[str | None] = mapped_column(String(60), default=None)
    # جزئیات فنی اتصال و کلید
    tls_version: Mapped[str | None] = mapped_column(String(20), default=None)
    cipher_name: Mapped[str | None] = mapped_column(String(60), default=None)
    key_type: Mapped[str | None] = mapped_column(String(20), default=None)   # RSA / EC
    key_bits: Mapped[int | None] = mapped_column(Integer, default=None)
    key_curve: Mapped[str | None] = mapped_column(String(30), default=None)  # P-256 / ...
    sig_alg: Mapped[str | None] = mapped_column(String(60), default=None)    # ecdsa-with-SHA384 / ...
    issuer_org: Mapped[str | None] = mapped_column(String(255), default=None)
    # RDAP: اطلاعات ثبت دامنه
    registrar: Mapped[str | None] = mapped_column(String(255), default=None)
    domain_expires: Mapped[int | None] = mapped_column(Integer, default=None)
    domain_days_left: Mapped[float | None] = mapped_column(Float, default=None)
    rdap_ts: Mapped[int | None] = mapped_column(Integer, default=None)
    rdap_error: Mapped[str | None] = mapped_column(String(200), default=None)
    warned_d30: Mapped[bool] = mapped_column(Boolean, default=False)
    warned_d7: Mapped[bool] = mapped_column(Boolean, default=False)
    # «1» یعنی هشدار انقضای این سطح قبلاً ارسال شده (ریست با تمدید گواهی)
    warned_7: Mapped[bool] = mapped_column(Boolean, default=False)
    warned_3: Mapped[bool] = mapped_column(Boolean, default=False)
    last_check: Mapped[int | None] = mapped_column(Integer, default=None)


class LteSample(Base):
    """سری زمانی سیگنال مودم LTE — یک ردیف به‌ازای هر نمونه‌برداری.

    فیلدهای عددی سیگنال برای رسم نمودار؛ ok=False یعنی مودم جواب نداد (error پر است).
    """
    __tablename__ = "lte_samples"
    __table_args__ = (Index("ix_lte_samples_ts", "ts"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[int] = mapped_column(Integer, default=now)
    ok: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str | None] = mapped_column(String(200), default=None)
    # سیگنال (dB / dBm) — واحد هر فیلد در FIELDS فرانت‌اند
    rsrp: Mapped[float | None] = mapped_column(Float, default=None)       # dBm
    rsrp2: Mapped[float | None] = mapped_column(Float, default=None)      # dBm — ساختگاه دوم (MIMO)
    rsrq: Mapped[float | None] = mapped_column(Float, default=None)       # dB
    sinr: Mapped[float | None] = mapped_column(Float, default=None)       # dB
    sinr2: Mapped[float | None] = mapped_column(Float, default=None)      # dB
    cinr: Mapped[float | None] = mapped_column(Float, default=None)       # dB
    rssi: Mapped[float | None] = mapped_column(Float, default=None)       # dBm
    tx_power: Mapped[float | None] = mapped_column(Float, default=None)   # dBm
    # سلول و باند
    earfcn: Mapped[int | None] = mapped_column(Integer, default=None)     # EARFCN/ARFCN
    pci: Mapped[int | None] = mapped_column(Integer, default=None)        # Physical Cell ID
    cell_id: Mapped[int | None] = mapped_column(Integer, default=None)    # Serving Cell ID
    band: Mapped[str | None] = mapped_column(String(20), default=None)    # Frequency Band
    dl_bw: Mapped[str | None] = mapped_column(String(10), default=None)   # Downlink Bandwidth
    ul_bw: Mapped[str | None] = mapped_column(String(10), default=None)   # Uplink Bandwidth
    rrc_state: Mapped[str | None] = mapped_column(String(20), default=None)  # CONNECTED / IDLE
    dl_mcs: Mapped[str | None] = mapped_column(String(10), default=None)
    ul_mcs: Mapped[str | None] = mapped_column(String(10), default=None)
    # وضعیت اتصال داده (از فرمان وضعیت سیستم)
    connect_status: Mapped[str | None] = mapped_column(String(20), default=None)  # connect / disconnect
    wan_ip: Mapped[str | None] = mapped_column(String(45), default=None)
