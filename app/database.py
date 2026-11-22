"""اتصال دیتابیس SQLite (async)."""
from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from .config import DB_PATH


class Base(DeclarativeBase):
    pass


engine = create_async_engine(f"sqlite+aiosqlite:///{DB_PATH.as_posix()}", echo=False)
SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


from sqlalchemy import event  # noqa: E402


@event.listens_for(engine.sync_engine, "connect")
def _sqlite_pragma(dbapi_connection, connection_record):
    """WAL: نوشتن workerها و خواندن داشبورد همدیگر را قفل نمی‌کنند + busy_timeout."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA busy_timeout=5000")
    cursor.close()


async def _migrate(conn) -> None:
    """مایگریشن سبک: افزودن ستون‌های جدید به دیتابیس‌های موجود."""
    res = await conn.execute(text("PRAGMA table_info(targets)"))
    cols = {row[1] for row in res}
    if "group_name" not in cols:
        await conn.execute(text("ALTER TABLE targets ADD COLUMN group_name VARCHAR(120) DEFAULT ''"))
    res = await conn.execute(text("PRAGMA table_info(events)"))
    cols = {row[1] for row in res}
    if "note" not in cols:
        await conn.execute(text("ALTER TABLE events ADD COLUMN note TEXT"))

    res = await conn.execute(text("PRAGMA table_info(devices)"))
    cols = {row[1] for row in res}
    device_new_cols = {
        "os_guess": "VARCHAR(200)",
        "os_confidence": "VARCHAR(30)",
        "snmp_name": "VARCHAR(120)",
        "snmp_desc": "TEXT",
        "snmp_vendor": "VARCHAR(80)",
        "snmp_uptime_sec": "INTEGER",
        "nbns_name": "VARCHAR(60)",
        "smb_info": "VARCHAR(200)",
        "services": "TEXT",
        "identified_at": "INTEGER",
    }
    for col, ctype in device_new_cols.items():
        if col not in cols:
            await conn.execute(text(f"ALTER TABLE devices ADD COLUMN {col} {ctype}"))

    res = await conn.execute(text("PRAGMA table_info(ssl_certs)"))
    cols = {row[1] for row in res}
    ssl_new_cols = {
        "tls_version": "VARCHAR(20)",
        "cipher_name": "VARCHAR(60)",
        "key_type": "VARCHAR(20)",
        "key_bits": "INTEGER",
        "key_curve": "VARCHAR(30)",
        "sig_alg": "VARCHAR(60)",
        "issuer_org": "VARCHAR(255)",
    }
    for col, ctype in ssl_new_cols.items():
        if col not in cols:
            await conn.execute(text(f"ALTER TABLE ssl_certs ADD COLUMN {col} {ctype}"))

    res = await conn.execute(text("PRAGMA table_info(port_scans)"))
    cols = {row[1] for row in res}
    if "engine" not in cols:
        await conn.execute(text("ALTER TABLE port_scans ADD COLUMN engine VARCHAR(20) DEFAULT 'builtin'"))

    # توجه: cols باید برای جدول ssl_certs تازه خوانده شود (پورت‌اسکن بالا آن را بازنویسی کرد)
    res = await conn.execute(text("PRAGMA table_info(ssl_certs)"))
    cols = {row[1] for row in res}
    rdap_cols = {
        "registrar": "VARCHAR(255)",
        "domain_expires": "INTEGER",
        "domain_days_left": "REAL",
        "rdap_ts": "INTEGER",
        "rdap_error": "VARCHAR(200)",
        "warned_d30": "BOOLEAN",
        "warned_d7": "BOOLEAN",
    }
    for col, ctype in rdap_cols.items():
        if col not in cols:
            await conn.execute(text(f"ALTER TABLE ssl_certs ADD COLUMN {col} {ctype}"))


async def init_db() -> None:
    """ایجاد جداول در صورت نبود + مایگریشن ستون‌ها."""
    from . import models  # noqa: F401

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await _migrate(conn)
