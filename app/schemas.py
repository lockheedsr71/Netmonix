"""Pydantic schemas برای API."""
from __future__ import annotations

from pydantic import BaseModel, Field, field_validator
import ipaddress


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=60)
    password: str = Field(..., min_length=1, max_length=100)


class ChangePasswordRequest(BaseModel):
    current: str = Field(..., min_length=1, max_length=100)
    new: str = Field(..., min_length=8, max_length=100)


class ScanRequest(BaseModel):
    cidr: str = Field(..., description="رنج شبکه مثل 192.168.1.0/24 یا 192.168.1.10-50")

    @field_validator("cidr")
    @classmethod
    def validate_cidr(cls, v: str) -> str:
        v = v.strip()
        if "/" in v:
            ipaddress.ip_network(v, strict=False)
        elif "-" in v:  # رنج مثل 192.168.1.10-50
            base, end = v.rsplit("-", 1)
            if "." not in base:
                # 192.168.1.10-50 → آخری فقط octet
                prefix, last = base.rsplit(".", 1)
                end_ip = f"{prefix}.{end}"
                ipaddress.ip_address(base)
                ipaddress.ip_address(end_ip)
        else:
            ipaddress.ip_address(v)
        return v


class TargetCreate(BaseModel):
    kind: str = Field(..., pattern="^(host|internet_ip|domain)$")
    address: str = Field(..., min_length=3, max_length=255)
    name: str = Field("", max_length=120)
    group: str = Field("", max_length=120)
    interval_sec: int = Field(15, ge=5, le=3600)


class TargetPatch(BaseModel):
    enabled: bool | None = None
    interval_sec: int | None = Field(None, ge=5, le=3600)
    name: str | None = Field(None, max_length=120)
    group: str | None = Field(None, max_length=120)
    address: str | None = Field(None, min_length=3, max_length=255)


class PortScanRequest(BaseModel):
    address: str = Field(..., min_length=3)
    ports: str = Field(..., description="مثل 80,443 یا 20-1024 یا ترکیبی")
    timeout: float = Field(0.9, gt=0, le=5)


class MonitoredPortAdd(BaseModel):
    ports: str  # مثل 80,443,3389


class SettingsUpdate(BaseModel):
    default_interval: int | None = Field(None, ge=5, le=3600)
    ping_timeout_ms: int | None = Field(None, ge=100, le=10000)
    fail_threshold: int | None = Field(None, ge=1, le=20)
    ok_threshold: int | None = Field(None, ge=1, le=20)
    metric_retention_days: int | None = Field(None, ge=1, le=365)
    default_ports: str | None = None
    # پایش کیفیت
    q_enabled: str | None = Field(None, pattern="^[01]$")
    q_loss_pct: int | None = Field(None, ge=1, le=100)
    q_latency_ms: int | None = Field(None, ge=20, le=10000)
    q_window: int | None = Field(None, ge=5, le=240)
    # تلگرام
    tg_enabled: str | None = Field(None, pattern="^[01]$")
    tg_bot_token: str | None = Field(None, max_length=100)
    tg_chat_id: str | None = Field(None, max_length=60)
    tg_proxy: str | None = Field(None, max_length=200)
    tg_notify_down: str | None = Field(None, pattern="^[01]$")
    tg_notify_up: str | None = Field(None, pattern="^[01]$")
    tg_notify_port: str | None = Field(None, pattern="^[01]$")
    tg_notify_dns: str | None = Field(None, pattern="^[01]$")
    tg_notify_newdev: str | None = Field(None, pattern="^[01]$")
    tg_notify_quality: str | None = Field(None, pattern="^[01]$")
    tg_daily_report: str | None = Field(None, pattern="^[01]$")
    tg_report_hour: int | None = Field(None, ge=0, le=23)
    # وب‌هوک
    wh_enabled: str | None = Field(None, pattern="^[01]$")
    wh_url: str | None = Field(None, max_length=400)
    wh_format: str | None = Field(None, pattern="^(generic|slack|discord)$")
    # شناسایی دستگاه‌ها
    snmp_enabled: str | None = Field(None, pattern="^[01]$")
    snmp_community: str | None = Field(None, max_length=60)
    # مانیتورینگ SSL
    ssl_enabled: str | None = Field(None, pattern="^[01]$")
    ssl_interval_hours: int | None = Field(None, ge=1, le=168)
    tg_notify_ssl: str | None = Field(None, pattern="^[01]$")
    # مانیتورینگ سیگنال LTE
    lte_enabled: str | None = Field(None, pattern="^[01]$")
    lte_modem_url: str | None = Field(None, max_length=200)
    lte_interval_sec: int | None = Field(None, ge=5, le=3600)
    # هشدارهای LTE
    tg_notify_lte: str | None = Field(None, pattern="^[01]$")
    lte_rsrp_min: int | None = Field(None, ge=-140, le=-40)
    lte_sinr_min: int | None = Field(None, ge=-20, le=40)


class EventNote(BaseModel):
    note: str = Field("", max_length=500)


class MaintenanceCreate(BaseModel):
    title: str = Field("", max_length=120)
    target_id: int | None = None
    start_ts: int
    end_ts: int
    note: str = Field("", max_length=300)
