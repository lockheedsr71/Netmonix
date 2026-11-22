"""پنجره تعمیرات: بررسی فعال بودن با کش کوتاه‌مدت — هشدارها در این بازه ساکت می‌شوند."""
from __future__ import annotations

import time

from sqlalchemy import and_, or_, select

from ..database import SessionLocal
from ..models import Maintenance

# کش در-حافظه: پنجره‌های فعال + زمان آخرین خواندن
_active: list[Maintenance] = []
_loaded_ts: float = 0.0
TTL = 15  # ثانیه


def invalidate() -> None:
    global _loaded_ts
    _loaded_ts = 0.0


async def _load() -> None:
    global _active, _loaded_ts
    now = int(time.time())
    async with SessionLocal() as s:
        res = await s.execute(
            select(Maintenance).where(
                Maintenance.start_ts <= now, Maintenance.end_ts >= now
            )
        )
        _active = list(res.scalars())
    _loaded_ts = time.time()


async def active_window(target_id: int | None) -> Maintenance | None:
    """پنجره تعمیرات فعال برای این تارگت (یا عمومی) — یا None."""
    global _loaded_ts
    if time.time() - _loaded_ts > TTL:
        try:
            await _load()
        except Exception as exc:
            print(f"[maintenance] خطای خواندن: {exc!r}")
            return None
    for w in _active:
        if w.target_id is None or w.target_id == target_id:
            return w
    return None
