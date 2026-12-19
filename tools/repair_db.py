"""ترمیم دیتابیس خراب NetMoniX — اجرا روی سرور:  python tools/repair_db.py

مراحل:
  1) بکاپ از فایل خراب (بدون دست‌زدن به آن)
  2) بازیابی دادهٔ سالم با sqlite3 .recover (یا fallback: dump)
  3) ساخت دیتابیس تمیز جدید + چک integrity
  4) جایگزینی پس از تأیید کاربر
"""
from __future__ import annotations

import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

DB = Path(r"C:\SAAT\Netmonix\netmonix.db")
BACKUP_DIR = DB.parent / "db_backup"
NEW_DB = DB.with_suffix(".db.repaired")

WAL_FILES = [DB.with_name(DB.name + "-wal"), DB.with_name(DB.name + "-shm")]


def main() -> None:
    if not DB.exists():
        print(f"فایل پیدا نشد: {DB}")
        sys.exit(1)
    BACKUP_DIR.mkdir(exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")

    # 1) بکاپ
    backup = BACKUP_DIR / f"netmonix_corrupt_{stamp}.db"
    shutil.copy2(DB, backup)
    for f in WAL_FILES:
        if f.exists():
            shutil.copy2(f, BACKUP_DIR / f"{f.name}_{stamp}")
    print(f"[1/4] بکاپ گرفته شد: {backup}")

    # 2) بازیابی با .recover (sqlite3 CLI) یا fallback به dump پایتون
    if NEW_DB.exists():
        NEW_DB.unlink()
    recovered = False
    if shutil.which("sqlite3"):
        try:
            src = f"file:{DB.as_posix()}?mode=ro"  # فقط خواندن — فایل خراب دست نخورد
            r = subprocess.run(
                ["sqlite3", src, ".recover"],
                capture_output=True, text=True, timeout=300, check=True,
            )
            out = Path(str(NEW_DB) + ".sql")
            out.write_text(r.stdout, encoding="utf-8")
            con = sqlite3.connect(NEW_DB)
            con.executescript(r.stdout)
            con.close()
            recovered = True
            print("[2/4] بازیابی با sqlite3 .recover انجام شد")
        except Exception as exc:
            print(f"[2/4] .recover ناموفق ({exc!r}) — fallback به dump پایتون")
    if not recovered:
        # بازیابی ردیف‌به‌ردیف: ناحیهٔ خراب فایل فقط چند جدول/محدوده را می‌شکند؛
        # بقیهٔ دادهٔ سالم باید نجات پیدا کند — هر جدول جدا امتحان می‌شود
        src = sqlite3.connect(f"file:{DB.as_posix()}?mode=ro", uri=True)
        dst = sqlite3.connect(NEW_DB)
        saved = {}
        try:
            try:
                names = [r[0] for r in src.execute("select name from sqlite_master where type='table'")]
            except Exception as exc:
                print(f"[2/4] حتی خواندن فهرست جداول ممکن نشد: {exc!r}")
                names = []
            for name in names:
                try:
                    cols = [r[1] for r in src.execute(f"pragma table_info('{name}')")]
                    if not cols:
                        continue
                    rows = []
                    for row in src.execute(f"select * from '{name}'"):
                        rows.append(row)
                    saved[name] = (cols, rows)
                except Exception:
                    # جدولی که داخلش ناحیهٔ خراب است — بخشی از ردیف‌ها را با صفحه‌بندی نجات می‌دهیم
                    try:
                        cols = [r[1] for r in src.execute(f"pragma table_info('{name}')")]
                        rows = []
                        offset = 0
                        while offset < 5_000_000:
                            try:
                                chunk = src.execute(
                                    f"select * from '{name}' limit 500 offset {offset}").fetchall()
                            except Exception:
                                # این محدوده در ناحیهٔ خراب است — به محدودهٔ بعدی می‌پریم
                                offset += 500
                                continue
                            if not chunk:
                                break
                            rows.extend(chunk)
                            offset += 500
                        if rows:
                            saved[name] = (cols, rows)
                            print(f"       بازیابی جزئی جدول {name}: {len(rows)} ردیف نجات یافت")
                    except Exception:
                        pass
            for name, (cols, rows) in saved.items():
                ph = ",".join("?" * len(cols))
                dst.execute(f"create table if not exists '{name}' ({','.join(cols)})")
                dst.executemany(f"insert into '{name}' values({ph})", rows)
            dst.commit()
            recovered = bool(saved)
            total = sum(len(r) for _, r in saved.values())
            print(f"[2/4] بازیابی جدول‌به‌جدول: {len(saved)} جدول، {total} ردیف")
        finally:
            src.close()
            dst.close()
    if not recovered:
        print("بازیابی ناموفق — فایل بکاپ را نگه دارید و با سازنده تماس بگیرید")
        sys.exit(2)

    # 3) چک سلامت + آمار
    con = sqlite3.connect(NEW_DB)
    ic = con.execute("PRAGMA integrity_check").fetchall()
    tables = [r[0] for r in con.execute("select name from sqlite_master where type='table'")]
    counts = {t: con.execute(f"select count(*) from '{t}'").fetchone()[0] for t in tables}
    con.close()
    print(f"[3/4] integrity_check: {ic}")
    print(f"       جداول بازیابی‌شده: {counts}")

    # 4) جایگزینی — فقط با تأیید صریح
    ok = ic == [("ok",)]
    print(f"[4/4] دیتابیس ترمیم‌شده: {NEW_DB}")
    if not ok:
        print("⚠ integrity_check کامل نیست — جایگزینی توصیه نمی‌شود؛ خروجی را بفرستید")
        sys.exit(3)
    if "--yes" in sys.argv:
        DB.rename(BACKUP_DIR / f"netmonix_old_{stamp}.db")
        NEW_DB.rename(DB)
        for f in WAL_FILES:
            f.unlink(missing_ok=True)
        print("جایگزینی انجام شد — حالا start.bat را اجرا کنید")
    else:
        print("برای جایگزینی نهایی اجرا کنید:  python tools/repair_db.py --yes")


if __name__ == "__main__":
    main()
