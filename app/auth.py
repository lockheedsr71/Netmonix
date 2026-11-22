"""احراز هویت تک‌کاربره: هش رمز با PBKDF2 و نشست امضاشده با HMAC."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time

from sqlalchemy import select

from .database import SessionLocal
from .models import Setting

SESSION_TTL = 7 * 86400  # یک هفته
COOKIE_NAME = "netmonix_session"
MIN_PASSWORD_LEN = 8
MAX_LOGIN_ATTEMPTS = 5       # بعد از این تعداد شکست متوالی برای هر IP
LOGIN_LOCK_SECONDS = 300     # مدت قفل ورود

_K_SECRET = "auth_secret"
_K_USER = "auth_username"
_K_PASS = "auth_password_hash"
_K_MUST_CHANGE = "auth_must_change"  # «۱» = رمز هنوز پیش‌فرض است؛ همه صفحات قفل می‌شوند

DEFAULT_USER = "admin"
DEFAULT_PASSWORD = "admin"


# ---------- محدودکننده تلاش ورود (brute force) ----------

_login_failures: dict[str, tuple[int, float]] = {}  # ip -> (شکست‌ها, زمان آخرین تلاش)


def login_blocked(ip: str) -> int:
    """ثانیه‌های باقی‌مانده قفل؛ ۰ یعنی آزاد است."""
    entry = _login_failures.get(ip)
    if not entry:
        return 0
    fails, last = entry
    if fails < MAX_LOGIN_ATTEMPTS:
        return 0
    remaining = int(last + LOGIN_LOCK_SECONDS - time.time())
    if remaining <= 0:
        _login_failures.pop(ip, None)
        return 0
    return remaining


def record_login_failure(ip: str) -> None:
    fails, _ = _login_failures.get(ip, (0, 0.0))
    _login_failures[ip] = (fails + 1, time.time())


def record_login_success(ip: str) -> None:
    _login_failures.pop(ip, None)


def hash_password(password: str, salt_hex: str | None = None) -> str:
    salt = bytes.fromhex(salt_hex or secrets.token_hex(16))
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000).hex()
    return f"{salt.hex()}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, digest = stored.split("$", 1)
    except ValueError:
        return False
    calc = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), 100_000).hex()
    return hmac.compare_digest(calc, digest)


def _make_token(username: str, secret: str) -> str:
    exp = int(time.time()) + SESSION_TTL
    msg = f"{username}:{exp}"
    sig = hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()
    return f"{msg}:{sig}"


def _verify_token(token: str, secret: str) -> str | None:
    """خروجی: username در صورت اعتبار، وگرنه None."""
    try:
        username, exp, sig = token.split(":", 2)
        if int(exp) < int(time.time()):
            return None
        msg = f"{username}:{exp}"
        calc = hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()
        if hmac.compare_digest(calc, sig):
            return username
    except Exception:
        pass
    return None


async def _get_setting(key: str) -> str | None:
    async with SessionLocal() as s:
        row = await s.get(Setting, key)
        return row.value if row else None


async def ensure_defaults() -> None:
    """ایجاد secret و کاربر پیش‌فرض در اولین اجرا."""
    async with SessionLocal() as s:
        if not await s.get(Setting, _K_SECRET):
            s.add(Setting(key=_K_SECRET, value=secrets.token_hex(32)))
        if not await s.get(Setting, _K_USER):
            s.add(Setting(key=_K_USER, value=DEFAULT_USER))
        if not await s.get(Setting, _K_PASS):
            s.add(Setting(key=_K_PASS, value=hash_password(DEFAULT_PASSWORD)))
        # اگر رمز هنوز پیش‌فرض است، تا تغییر آن همه صفحات قفل شوند
        row = await s.get(Setting, _K_MUST_CHANGE)
        if row is None:
            stored = await s.get(Setting, _K_PASS)
            is_default = stored and verify_password(DEFAULT_PASSWORD, stored.value)
            s.add(Setting(key=_K_MUST_CHANGE, value="1" if is_default else "0"))
        await s.commit()


async def needs_password_change() -> bool:
    """آیا رمز هنوز پیش‌فرض است؟ (با کش کوتاه‌مدت — middleware در هر درخواست می‌خواند)"""
    global _must_change_cache
    cached = _must_change_cache
    if cached is not None and time.time() - cached[1] < 5:
        return cached[0]
    value = await _get_setting(_K_MUST_CHANGE)
    result = value == "1"
    _must_change_cache = (result, time.time())
    return result


_must_change_cache: tuple[bool, float] | None = None


def invalidate_must_change_cache() -> None:
    global _must_change_cache
    _must_change_cache = None


async def login(username: str, password: str) -> tuple[str | None, bool]:
    """خروجی: (توکن نشست یا None، آیا باید رمز عوض شود؟)"""
    user = await _get_setting(_K_USER)
    stored = await _get_setting(_K_PASS)
    if not user or not stored or username != user or not verify_password(password, stored):
        return None, False
    secret = await _get_setting(_K_SECRET)
    must_change = await needs_password_change()
    return _make_token(username, secret), must_change


async def verify_session(token: str | None) -> str | None:
    if not token:
        return None
    secret = await _get_setting(_K_SECRET)
    if not secret:
        return None
    return _verify_token(token, secret)


async def change_password(current: str, new_password: str) -> bool:
    """تغییر رمز + چرخش auth_secret → همه نشست‌های قبلی باطل می‌شوند."""
    if len(new_password) < MIN_PASSWORD_LEN:
        raise ValueError(f"رمز باید حداقل {MIN_PASSWORD_LEN} کاراکتر باشد")
    user = await _get_setting(_K_USER)
    stored = await _get_setting(_K_PASS)
    if not stored or not user or not verify_password(current, stored):
        return False
    async with SessionLocal() as s:
        row = await s.get(Setting, _K_PASS)
        row.value = hash_password(new_password)
        # نشست‌های قبلی با کلید قدیمی امضا شده‌اند — با کلید جدید همه نامعتبر می‌شوند
        secret_row = await s.get(Setting, _K_SECRET)
        if secret_row:
            secret_row.value = secrets.token_hex(32)
        mc_row = await s.get(Setting, _K_MUST_CHANGE)
        if mc_row:
            mc_row.value = "0"
        await s.commit()
    invalidate_must_change_cache()
    return True


async def get_username() -> str:
    return await _get_setting(_K_USER) or DEFAULT_USER
