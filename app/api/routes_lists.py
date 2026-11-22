"""APIهای لیست‌های مانیتورینگ: CRUD لیست و آیتم + sync + وضعیت زنده."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from ..database import SessionLocal
from ..models import Watchlist, WatchlistItem
from ..services.watchlists import remove_item_cascade, sync_watchlist, watchlist_status

router = APIRouter(prefix="/api/lists", tags=["watchlists"])


class ListCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    note: str = Field("", max_length=300)


class ItemCreate(BaseModel):
    label: str = Field("", max_length=120)
    address: str = Field(..., min_length=3, max_length=255)
    kind: str = Field("domain", pattern="^(domain|internet_ip|host)$")
    ports: str = Field("", max_length=255)  # «80,443» — خالی یعنی فقط پینگ
    interval_sec: int = Field(15, ge=5, le=3600)


@router.get("")
async def list_watchlists():
    async with SessionLocal() as s:
        res = await s.execute(
            select(
                Watchlist.id, Watchlist.name, Watchlist.note, Watchlist.created_at,
                func.count(WatchlistItem.id),
            )
            .outerjoin(WatchlistItem, WatchlistItem.watchlist_id == Watchlist.id)
            .group_by(Watchlist.id)
            .order_by(Watchlist.created_at.desc())
        )
        out = [
            {"id": wid, "name": name, "note": note or "", "created_at": created, "items_count": count}
            for wid, name, note, created, count in res.all()
        ]
    return {"lists": out}


@router.post("")
async def create_list(body: ListCreate):
    async with SessionLocal() as s:
        w = Watchlist(name=body.name.strip(), note=body.note.strip() or None)
        s.add(w)
        await s.commit()
        return {"ok": True, "id": w.id}


@router.delete("/{list_id}")
async def delete_list(list_id: int):
    """حذف لیست + همه آیتم‌ها + تارگت‌های ساخته‌شده از آیتم‌ها."""
    async with SessionLocal() as s:
        if not await s.get(Watchlist, list_id):
            raise HTTPException(404, "لیست یافت نشد")
        res = await s.execute(select(WatchlistItem).where(WatchlistItem.watchlist_id == list_id))
        items = list(res.scalars())
    for it in items:
        await remove_item_cascade(it)
    async with SessionLocal() as s:
        w = await s.get(Watchlist, list_id)
        if w:
            await s.delete(w)  # cascade آیتم‌های باقی‌مانده را هم می‌برد
            await s.commit()
    return {"deleted": True}


@router.get("/{list_id}/items")
async def list_items(list_id: int):
    """آیتم‌های لیست + وضعیت زنده هرکدام."""
    return {"items": await watchlist_status(list_id)}


@router.post("/{list_id}/items")
async def add_item(list_id: int, body: ItemCreate):
    """افزودن مقصد به لیست + sync فوری (ساخت تارگت و پورت‌ها)."""
    async with SessionLocal() as s:
        w = await s.get(Watchlist, list_id)
        if not w:
            raise HTTPException(404, "لیست یافت نشد")
        item = WatchlistItem(
            watchlist_id=list_id, label=body.label.strip(),
            address=body.address.strip(), kind=body.kind,
            ports=body.ports.strip() or None, interval_sec=body.interval_sec,
        )
        s.add(item)
        await s.commit()
    result = await sync_watchlist(list_id)
    return {"ok": True, "item_id": item.id, "sync": result}


@router.delete("/{list_id}/items/{item_id}")
async def delete_item(list_id: int, item_id: int):
    """حذف یک آیتم + تارگت مرتبطش."""
    async with SessionLocal() as s:
        it = await s.get(WatchlistItem, item_id)
        if not it or it.watchlist_id != list_id:
            raise HTTPException(404, "آیتم یافت نشد")
    await remove_item_cascade(it)
    async with SessionLocal() as s:
        it = await s.get(WatchlistItem, item_id)
        if it:
            await s.delete(it)
            await s.commit()
    return {"deleted": True}


@router.post("/{list_id}/sync")
async def sync_now(list_id: int):
    """اجرای دستی sync: آیتم‌های بدون تارگت ساخته می‌شوند و پورت‌ها همگام می‌شوند."""
    async with SessionLocal() as s:
        if not await s.get(Watchlist, list_id):
            raise HTTPException(404, "لیست یافت نشد")
    return await sync_watchlist(list_id)
