"""API مانیتورینگ سیگنال مودم LTE."""
from __future__ import annotations

from fastapi import APIRouter, Query

from ..monitor import ltemon
from ..services import lte_stats

router = APIRouter(prefix="/api/lte", tags=["lte"])


@router.get("/status")
async def lte_status():
    """آخرین نمونه (از حافظه) — فوری و بدون کوئری."""
    return ltemon.LAST or {"ok": False, "error": "هنوز نمونه‌ای برداشت نشده"}


@router.get("/metrics")
async def lte_metrics(
    minutes: int = Query(1440, ge=1, le=43200),
    fields: str = Query("", description="فیلدهای عددی جدا با کاما؛ خالی = همه"),
):
    """سری زمانی سیگنال (downsample) در بازهٔ minutes اخیر."""
    wanted = [f.strip() for f in fields.split(",") if f.strip()] or None
    return await lte_stats.lte_series(minutes, wanted)


@router.get("/stats")
async def lte_get_stats(minutes: int = Query(1440, ge=1, le=43200)):
    """آمار min/avg/max هر فیلد + درصد دسترسی مودم در بازه."""
    return await lte_stats.lte_stats(minutes)


@router.get("/timeline")
async def lte_get_timeline(minutes: int = Query(1440, ge=1, le=43200)):
    """سگمنت‌های در دسترس بودن مودم و اتصال اینترنت در بازه."""
    return await lte_stats.lte_timeline(minutes)


@router.post("/check-now")
async def lte_check_now():
    """نمونه‌برداری فوری از مودم (خروجی: خود نمونه)."""
    sample = await ltemon.sample_once()
    from .ws import hub

    await hub.broadcast({"type": "lte_sample", "sample": sample})
    return sample
