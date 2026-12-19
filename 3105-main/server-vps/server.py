# ============================================================
# SHOP DHP KEY PANEL — SERVER 5050 (v2.0)
#   + License token HMAC (client verify duoc, chong sua token)
#   + Kill switch toan he thong (dong IPA / chan toan bo ket noi)
#   + Giam sat thiet bi la (security_events) + heartbeat
#   + /check_ip cho proxy.py + antiband.py (gate theo IP thiet bi)
# ============================================================

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from urllib.parse import quote

from flask import Flask, Response, jsonify, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
# Cho phep doi file DB (backup / test) bang bien moi truong SHOPDHP_DB.
DB_PATH = Path(os.environ.get("SHOPDHP_DB", str(BASE_DIR / "shopdhp_keys.sqlite3")))
SECRET_KEY_FILE = BASE_DIR / ".secret_key"

app = Flask(__name__)


def get_or_create_secret_key() -> str:
    """Ưu tiên biến môi trường. Nếu không có, dùng 1 file cố định trên đĩa
    để SECRET_KEY không đổi mỗi lần restart server (tránh mất session /
    'Phiên đăng nhập đã hết hạn' ngẫu nhiên)."""
    env_key = os.environ.get("SHOPDHP_SECRET_KEY")
    if env_key:
        return env_key
    try:
        if SECRET_KEY_FILE.exists():
            existing = SECRET_KEY_FILE.read_text(encoding="utf-8").strip()
            if existing:
                return existing
    except OSError:
        pass
    new_key = secrets.token_hex(32)
    try:
        SECRET_KEY_FILE.write_text(new_key, encoding="utf-8")
    except OSError:
        pass
    return new_key


app.config["SECRET_KEY"] = get_or_create_secret_key()
# Session sống lâu (12 tiếng) + cấu hình cookie ổn định để tránh bị đăng xuất
# ngẫu nhiên giữa chừng khi thao tác trên dashboard.
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=12)
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["JSON_AS_ASCII"] = False

HOST = os.environ.get("SHOPDHP_HOST", "0.0.0.0")
PORT = int(os.environ.get("SHOPDHP_PORT", "5050"))

# Đặt tài khoản quản trị bằng biến môi trường khi chạy VPS.
# PowerShell:
#   $env:SHOPDHP_ADMIN_USER="SHOPDHP"
#   $env:SHOPDHP_ADMIN_PASS="MAT_KHAU_CUA_BAN"
ADMIN_USER = os.environ.get("SHOPDHP_ADMIN_USER", "SHOPDHP")
ADMIN_PASS = os.environ.get("SHOPDHP_ADMIN_PASS", "HongPhuc2011")

APP_VERSION = "3.1"

# ── Logo (nhúng sẵn trong server.py — chép mỗi file này lên VPS là có logo) ──
# Ảnh gốc: logo ProXY SaRangXaeyo (người dùng gửi). 160px, nén palette cho nhẹ.
LOGO_PNG_B64 = (
    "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"
    "n/wPFnSGy3QY9//jLrx1XXztCx9h1/5BRsaSjE7kWNgdYdWSdkzLJrFcsuw0GuvCmKZFoWgzKQwOpxkciTGvqwmfV0dVBauWzqOh"
    "cyG///n15Ub1/uEMO3rHmdMSYWlPoByo3PXoTlrq/YRcgnzRLn196toFfPR1t6G5fBiFDN1zG0hYkoAieOGJEWRymPd98fu2Jn+q"
    "yFisSFNxkvkXtCKdsbKrzr6Yu/7xJF/88Y/pbVPAhJEtOfb1xlkyP0x+hQd8gre88c088+CT9K27kBMZ6PEJ8DRB+gRXXPcfZUqP"
    "33zjcc5rHmH+B/6VJ45IenSJ8XISK+LD1a7yxJDggouWc/nll/HDX93ON6//RDVaPjNBNpulkM+SLqg12zZrTkitguSfspTivLiS"
    "AzhXAGd2cDYxaFPTumxmUFfQi8yP8cCmrSxd1IkUCoYlyGVMgkEPr33NSq66eBXf/MJ7ePeHr+fOW/5OoKmJhx9+nLvveZD4+DC5"
    "dJKTfb18/4Zfl7XS1l19+IIRVi2dhyUlRUMSCAS5+66/E3U00aplXaSzBn6vxtbdfTz0wL0AvOm6zzJ48gS5dJKR4QGWnLaa55+4"
    "GbdLkMlbHD24l0s+/nFUVcGrCu55ZAdfvf67nBwY5PNf+M/yGnbsPcx5555t87ZYFpkCXPeJ77H12U20di/gibtvoK3Zh4Vg98t7"
    "WbTwDAwpGc8JhB9a50SqCobpIsRNiCDZt+NRcKncvWOYO99xG8kD2zBThygMj/PFX/ye0942lz4TNh0zuOjqdzLRpnAiA4Un43zp"
    "ve+D9POsef2/8pmb/5MTGZDRBex66C5OZC60lWyPiqoUqV+9gblvaObwkC1su17azrVf+iRPHLGJjbZ/6xZu/d1dKHXzuf53/8W8"
    "FTonMtDYtZD77/or+w8erwpOgTKPolLI2VDqmnps5qQarVrJ1ZJE4UB17ONik1TaOtatjlUwCJgIVSM7nqY+WE9d57L/p703j47k"
    "Lu9+P7+qrqreu9WtljSSRtLs++KxPXjFWwDb7A5rwvoSuEAIWd6QEBIChJcQ4A0vkISwBgz4EAgEA14Jxvsy9ow9uz2rNBppRqNW"
    "S73vVb/7R1VXL2rNjHNyz73nntQ5Ph51V1f9qupbz/58Hz732S/y3O49vOGNb2LtWJRwNEJvT5DZ2SKFap2Q3893v/Yp9h84yOTJ"
    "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"
)



# ── License token ─────────────────────────────────────────────
# Token = base64url(payload) + "." + HMAC-SHA256(payload, PBKDF2(key)).
# Khoá ký suy ra từ CHÍNH cái key của người dùng -> app ký lại được để
# kiểm tra token có bị sửa hay không, mà server không cần lưu secret riêng
# cho từng máy. Còn server thì luôn kiểm tra lại với DB.
TOKEN_SALT = "DHP-LICENSE-V2"
TOKEN_TTL_SECONDS = int(os.environ.get("SHOPDHP_TOKEN_TTL", str(12 * 3600)))

# ── Kill switch ───────────────────────────────────────────────
KILL_MESSAGE_DEFAULT = os.environ.get(
    "SHOPDHP_KILL_MESSAGE", "Đòi crack à thằng óc cứt..!"
)

# ── Chống dò key (brute force) ────────────────────────────────
_ACTIVATE_FAILS: dict[str, deque] = {}
ACTIVATE_FAIL_LIMIT = 12          # số lần sai
ACTIVATE_FAIL_WINDOW = 600        # trong 10 phút
_IP_FAIL_LOCK = {}

# ── Cache cho /check_ip (proxy gọi rất nhiều) ─────────────────
_CHECK_IP_CACHE: dict[str, tuple[float, dict]] = {}
CHECK_IP_CACHE_SECONDS = 2.0

DEFAULT_TYPE_CODE = "vip"
DEFAULT_TYPE_NAME = "KEY IPA Proxy - DHP"

DURATIONS = {
    "1h": ("1 giờ", timedelta(hours=1)),
    "2h": ("2 giờ", timedelta(hours=2)),
    "1d": ("1 ngày", timedelta(days=1)),
    "7d": ("1 tuần", timedelta(days=7)),
    "1m": ("1 tháng", timedelta(days=30)),
    "3m": ("3 tháng", timedelta(days=90)),
    "1y": ("1 năm", timedelta(days=365)),
    "permanent": ("Vĩnh viễn", None),
}

# Thời hạn mà seller được phép chọn khi tạo key (đầy đủ như admin + custom_hours)
SELLER_ALLOWED_DURATIONS = list(DURATIONS.keys())

# Hạn mức tạo key của seller (v2.5: seller KHÔNG giới hạn)
SELLER_MAX_PER_CREATE = 1000        # tối đa mỗi lần bấm "Tạo Key" (1 khối lớn, tránh treo trình duyệt)
SELLER_DEFAULT_DAILY_QUOTA = 0      # 0 = KHÔNG giới hạn số key seller tạo mỗi ngày

BAN_REASON_DEFAULT = (
    "⚠️ key đã bị admin Đỗ Hồng Phúc khoá\n"
    "do vi phạm chính sách quy định hãy liên hệ 0888924907 để được mở!"
)

UID_BAN_MESSAGE_DEFAULT = "UID của bạn đã bị Admin ban, vui lòng liên hệ để được hỗ trợ nhé!"


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT NOT NULL UNIQUE,
            type TEXT NOT NULL DEFAULT 'vip',
            type_name TEXT NOT NULL DEFAULT 'KEY IPA Proxy - DHP',
            duration_code TEXT NOT NULL,
            duration_label TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT,
            max_devices INTEGER NOT NULL DEFAULT 1,
            device TEXT NOT NULL DEFAULT '',
            ip TEXT NOT NULL DEFAULT '',
            banned INTEGER NOT NULL DEFAULT 0,
            locked INTEGER NOT NULL DEFAULT 0,
            ban_reason TEXT NOT NULL DEFAULT '',
            activated_at TEXT,
            duration_seconds INTEGER NOT NULL DEFAULT 0,
            duration_permanent INTEGER NOT NULL DEFAULT 0
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS sellers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT,
            banned INTEGER NOT NULL DEFAULT 0,
            daily_quota INTEGER NOT NULL DEFAULT 500,
            daily_created INTEGER NOT NULL DEFAULT 0,
            daily_date TEXT NOT NULL DEFAULT ''
        )
    """)

    # ------------------------------------------------------------
    # Migration an toàn cho DB CŨ (tạo từ bản trước, thiếu cột mới).
    # Đây là nguyên nhân gây lỗi "IndexError: No item with that key"
    # (VD cột 'daily_date' chưa tồn tại trong bảng sellers cũ).
    # Tự động rà soát và bổ sung MỌI cột còn thiếu cho cả 2 bảng.
    # ------------------------------------------------------------
    _migrate_table_columns(conn, "keys", {
        "type": "TEXT NOT NULL DEFAULT 'vip'",
        "type_name": f"TEXT NOT NULL DEFAULT '{DEFAULT_TYPE_NAME}'",
        "duration_code": "TEXT NOT NULL DEFAULT ''",
        "duration_label": "TEXT NOT NULL DEFAULT ''",
        "created_by": "TEXT NOT NULL DEFAULT ''",
        "created_at": "TEXT NOT NULL DEFAULT ''",
        "expires_at": "TEXT",
        "max_devices": "INTEGER NOT NULL DEFAULT 1",
        "device": "TEXT NOT NULL DEFAULT ''",
        "ip": "TEXT NOT NULL DEFAULT ''",
        "banned": "INTEGER NOT NULL DEFAULT 0",
        "locked": "INTEGER NOT NULL DEFAULT 0",
        "ban_reason": "TEXT NOT NULL DEFAULT ''",
        "activated_at": "TEXT",
        "duration_seconds": "INTEGER NOT NULL DEFAULT 0",
        "duration_permanent": "INTEGER NOT NULL DEFAULT 0",
    })
    _migrate_table_columns(conn, "sellers", {
        "created_at": "TEXT NOT NULL DEFAULT ''",
        "expires_at": "TEXT",
        "banned": "INTEGER NOT NULL DEFAULT 0",
        "daily_quota": f"INTEGER NOT NULL DEFAULT {SELLER_DEFAULT_DAILY_QUOTA}",
        "daily_created": "INTEGER NOT NULL DEFAULT 0",
        "daily_date": "TEXT NOT NULL DEFAULT ''",
    })

    # ------------------------------------------------------------
    # v2.5: danh mục patch (thêm / sửa / ẩn / xoá ngay trên dashboard)
    # + bảng keys cũ: đổi sang tính hạn từ lúc KÍCH HOẠT
    # ------------------------------------------------------------
    _ensure_patch_catalog_table(conn)
    _migrate_key_timers(conn)

    # ------------------------------------------------------------
    # v2.0: trạng thái hệ thống (kill switch) + nhật ký bảo mật
    # ------------------------------------------------------------
    conn.execute("""
        CREATE TABLE IF NOT EXISTS system_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            kill_switch INTEGER NOT NULL DEFAULT 0,
            kill_message TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL DEFAULT ''
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            kind TEXT NOT NULL,
            key TEXT NOT NULL DEFAULT '',
            udid TEXT NOT NULL DEFAULT '',
            ip TEXT NOT NULL DEFAULT '',
            detail TEXT NOT NULL DEFAULT ''
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS banned_uids (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            udid TEXT NOT NULL UNIQUE,
            reason TEXT NOT NULL DEFAULT '',
            banned_by TEXT NOT NULL DEFAULT 'admin',
            created_at TEXT NOT NULL
        )
    """)
    conn.execute(
        "INSERT OR IGNORE INTO system_state (id, kill_switch, kill_message, updated_at) "
        "VALUES (1, 0, ?, ?)",
        (KILL_MESSAGE_DEFAULT, iso(now_utc())),
    )

    conn.commit()
    conn.close()


def _migrate_table_columns(conn, table: str, columns: dict[str, str]):
    """Rà soát bảng `table`, tự động ALTER TABLE ADD COLUMN cho mọi cột
    trong `columns` mà bảng hiện tại còn thiếu. Giúp DB cũ (tạo từ phiên
    bản code trước) luôn tương thích với code mới mà không cần xoá DB."""
    existing = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    for name, decl in columns.items():
        if name not in existing:
            try:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
            except sqlite3.OperationalError:
                # Cột có thể đã được thêm bởi 1 lần chạy song song khác — bỏ qua an toàn.
                pass


def now_utc():
    return datetime.now(timezone.utc)


def parse_dt(value):
    """Doc moc thoi gian trong DB thanh datetime CO timezone (UTC).
    DB cu luu kieu 'YYYY-MM-DDTHH:MM:SS' khong kem tz -> gan UTC, tranh
    loi "can't compare offset-naive and offset-aware datetimes"."""
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def iso(dt):
    return dt.isoformat(timespec="seconds") if dt else None


def today_str():
    return now_utc().date().isoformat()


def make_key(prefix: str | None = None):
    """Sinh key chuẩn dạng IPAXXXXXXXXXXXXXXXX (IPA + 16 ký tự ngẫu nhiên, không dấu gạch).
    Nếu truyền tiền tố tuỳ chỉnh thì sinh PREFIX + 16 ký tự ngẫu nhiên."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

    base = (prefix or "IPA").strip().upper()
    base = re.sub(r"[^A-Z0-9]", "", base) or "IPA"

    while True:
        value = base + "".join(secrets.choice(alphabet) for _ in range(16))
        conn = db()
        found = conn.execute("SELECT 1 FROM keys WHERE key=?", (value,)).fetchone()
        conn.close()
        if not found:
            return value


def get_devices(row) -> list[str]:
    """Trả về danh sách UDID thiết bị đã gắn với key (lưu dạng CSV trong cột device)."""
    raw = (row["device"] or "").strip()
    if not raw:
        return []
    return [d.strip() for d in raw.split(",") if d.strip()]


def devices_to_str(devices: list[str]) -> str:
    return ",".join(devices)


def row_get(row, key: str, default=None):
    """Đọc 1 cột từ sqlite3.Row một cách an toàn — không crash nếu DB cũ
    (được tạo từ 1 bản code trước) thiếu cột này. Luôn nên dùng hàm này
    thay vì row["ten_cot"] trực tiếp ở những chỗ đọc dữ liệu người dùng."""
    try:
        return row[key]
    except (IndexError, KeyError):
        return default


# ============================================================
# v2.0 — LICENSE TOKEN / KILL SWITCH / SECURITY LOG
# ============================================================

def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


TOKEN_HASH_ROUNDS = 20_000


def _key_secret(key: str) -> bytes:
    """Khoá ký suy ra từ chính key người dùng bằng chuỗi SHA-256 lặp 20.000 lần.
    Client (Swift/CryptoKit) tính lại y hệt nên xác minh được token mà không
    cần nhúng secret vào IPA. Server dùng lại để kiểm tra token thật/giả."""
    digest = hashlib.sha256(
        (TOKEN_SALT + "|" + key.strip().upper()).encode("utf-8")
    ).digest()
    for _ in range(TOKEN_HASH_ROUNDS):
        digest = hashlib.sha256(digest).digest()
    return digest


def _digest(value: str) -> str:
    return hashlib.sha256(value.strip().upper().encode("utf-8")).hexdigest()[:16]


def make_license_token(key: str, udid: str) -> str:
    payload = {
        "v": 2,
        "k": _digest(key),
        "u": _digest(udid),
        "e": int(time.time()) + TOKEN_TTL_SECONDS,
        "n": secrets.token_hex(8),
    }
    body = _b64e(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(_key_secret(key), body.encode("ascii"), hashlib.sha256).digest()
    return body + "." + _b64e(sig)


def verify_license_token(token: str, key: str, udid: str = "") -> tuple[bool, str]:
    """(hợp lệ?, lý do sai). Kiểm tra chữ ký, hạn token và ràng buộc key/udid."""
    if not token or "." not in token:
        return False, "missing_token"
    body, _, sig = token.partition(".")
    try:
        expected = _b64e(hmac.new(_key_secret(key), body.encode("ascii"), hashlib.sha256).digest())
    except Exception:
        return False, "bad_token"
    if not hmac.compare_digest(sig, expected):
        return False, "bad_signature"
    try:
        payload = json.loads(_b64d(body).decode("utf-8"))
    except Exception:
        return False, "bad_payload"
    if payload.get("k") != _digest(key):
        return False, "key_mismatch"
    if udid and payload.get("u") != _digest(udid):
        return False, "device_mismatch"
    if int(payload.get("e") or 0) < int(time.time()):
        return False, "token_expired"
    return True, ""


def get_system_state() -> dict:
    conn = db()
    try:
        row = conn.execute("SELECT * FROM system_state WHERE id=1").fetchone()
    except sqlite3.OperationalError:
        init_db()
        conn.close()
        conn = db()
        row = conn.execute("SELECT * FROM system_state WHERE id=1").fetchone()
    conn.close()
    if not row:
        return {"kill_switch": 0, "kill_message": KILL_MESSAGE_DEFAULT, "updated_at": ""}
    return {
        "kill_switch": int(row["kill_switch"] or 0),
        "kill_message": (row["kill_message"] or KILL_MESSAGE_DEFAULT),
        "updated_at": row["updated_at"] or "",
    }


def set_system_state(kill_switch: int, kill_message: str) -> dict:
    conn = db()
    conn.execute(
        "UPDATE system_state SET kill_switch=?, kill_message=?, updated_at=? WHERE id=1",
        (1 if kill_switch else 0, kill_message, iso(now_utc())),
    )
    conn.commit()
    conn.close()
    _CHECK_IP_CACHE.clear()
    return get_system_state()


def normalize_udid(udid: str) -> str:
    return (udid or "").strip().split(" (")[0].strip().upper()


def is_uid_banned(udid: str) -> tuple[bool, str]:
    """Kiểm tra UID thiết bị có đang bị Admin ban hay không."""
    clean = normalize_udid(udid)
    if not clean:
        return False, ""
    conn = db()
    try:
        row = conn.execute("SELECT reason FROM banned_uids WHERE udid=?", (clean,)).fetchone()
    except sqlite3.OperationalError:
        init_db()
        conn.close()
        conn = db()
        row = conn.execute("SELECT reason FROM banned_uids WHERE udid=?", (clean,)).fetchone()
    conn.close()
    if not row:
        return False, ""
    msg = (row["reason"] or "").strip() or UID_BAN_MESSAGE_DEFAULT
    return True, msg


def log_security(kind: str, key="", udid="", ip="", detail="") -> None:
    """Ghi nhật ký bảo mật (kích hoạt, sai key, token sai, crack, ...)."""
    try:
        conn = db()
        conn.execute(
            "INSERT INTO security_events (created_at, kind, key, udid, ip, detail) "
            "VALUES (?,?,?,?,?,?)",
            (iso(now_utc()), kind[:32], str(key)[:64], str(udid)[:80], str(ip)[:64], str(detail)[:400]),
        )
        conn.execute(
            "DELETE FROM security_events WHERE id NOT IN "
            "(SELECT id FROM security_events ORDER BY id DESC LIMIT 2000)"
        )
        conn.commit()
        conn.close()
    except Exception:
        pass


def client_ip() -> str:
    raw = request.headers.get("X-Forwarded-For", request.remote_addr) or ""
    return raw.split(",")[0].strip().replace("::ffff:", "")


def _too_many_failures(ip: str) -> bool:
    now = time.time()
    bucket = _ACTIVATE_FAILS.setdefault(ip or "-", deque(maxlen=64))
    while bucket and now - bucket[0] > ACTIVATE_FAIL_WINDOW:
        bucket.popleft()
    return len(bucket) >= ACTIVATE_FAIL_LIMIT


def _note_failure(ip: str) -> None:
    _ACTIVATE_FAILS.setdefault(ip or "-", deque(maxlen=64)).append(time.time())


def _find_active_key_by_ip(ip: str):
    """Trả về (row, status) của key đang hoạt động gắn với IP này, hoặc (None, '')."""
    if not ip:
        return None, ""
    conn = db()
    rows = conn.execute("SELECT * FROM keys WHERE ip=?", (ip,)).fetchall()
    conn.close()
    for row in rows:
        status = key_status(row)
        if status == "active" and get_devices(row):
            return row, status
    return None, (key_status(rows[0]) if rows else "")


# ============================================================
# AUTH DECORATORS
# ============================================================

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_logged_in"):
            if request.path.startswith("/admin/api/"):
                return jsonify(ok=False, error="Phiên đăng nhập đã hết hạn"), 401
            return redirect(url_for("admin_login"))
        return fn(*args, **kwargs)
    return wrapper


def get_seller_row(username: str):
    conn = db()
    row = conn.execute("SELECT * FROM sellers WHERE username=?", (username,)).fetchone()
    conn.close()
    return row


def seller_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        is_api = request.path.startswith("/seller/api/")

        if not session.get("seller_logged_in"):
            if is_api:
                return jsonify(ok=False, error="Phiên đăng nhập đã hết hạn"), 401
            return redirect(url_for("seller_login"))

        row = get_seller_row(session.get("seller_user", ""))
        if not row:
            session.clear()
            if is_api:
                return jsonify(ok=False, error="Tài khoản không tồn tại"), 403
            return redirect(url_for("seller_login"))

        if row_get(row, "banned", 0):
            session.clear()
            if is_api:
                return jsonify(ok=False, error="Tài khoản seller đã bị khoá"), 403
            return redirect(url_for("seller_login"))

        seller_expires = parse_dt(row_get(row, "expires_at"))
        if seller_expires and seller_expires <= now_utc():
            session.clear()
            if is_api:
                return jsonify(ok=False, error="Tài khoản seller đã hết hạn"), 403
            return redirect(url_for("seller_login"))

        return fn(*args, **kwargs)
    return wrapper


# ============================================================
# LOGIN PAGE (dùng chung cho admin & seller)
# ============================================================

@app.route("/logo.png")
def logo_png():
    """Logo dùng chung cho trang đăng nhập / admin / seller (kèm favicon)."""
    data = base64.b64decode(LOGO_PNG_B64)
    return Response(data, mimetype="image/png",
                    headers={"Cache-Control": "public, max-age=86400"})


@app.route("/favicon.ico")
def favicon():
    data = base64.b64decode(LOGO_PNG_B64)
    return Response(data, mimetype="image/png",
                    headers={"Cache-Control": "public, max-age=86400"})


LOGIN_HTML = r"""
<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<link rel="icon" href="/logo.png">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SHOP DHP · Đăng nhập</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#050509;color:#fff;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Arial}
.card{width:min(420px,92vw);padding:24px;border:1px solid #30264f;border-radius:18px;background:#0b0b11;box-shadow:0 20px 70px #000}
h1{margin:0 0 8px;font-size:22px}
p{color:#8e8da1;font-size:13px}
input{width:100%;padding:12px;margin:7px 0;border-radius:10px;border:1px solid #332957;background:#111117;color:#fff;outline:none}
button{width:100%;padding:12px;margin-top:10px;border:0;border-radius:10px;background:linear-gradient(90deg,#8b5cf6,#3b82f6);color:#fff;font-weight:900;cursor:pointer}
.err{margin-top:10px;color:#fca5a5;font-size:12px}
</style>
</head>
<body>
<form class="card" method="post" action="{{ action }}">
<img src="/logo.png" alt="logo" style="width:74px;height:74px;border-radius:18px;display:block;margin:0 auto 12px;box-shadow:0 10px 30px rgba(139,92,246,.35)">
<h1 style="text-align:center">{{ title }}</h1>
<p>{{ subtitle }}</p>
<input name="username" autocomplete="username" placeholder="Tài khoản" required>
<input name="password" type="password" autocomplete="current-password" placeholder="Mật khẩu" required>
<button>Đăng nhập</button>
{% if error %}<div class="err">{{ error }}</div>{% endif %}
</form>
</body>
</html>
"""


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if secrets.compare_digest(username, ADMIN_USER) and secrets.compare_digest(password, ADMIN_PASS):
            session.clear()
            session.permanent = True
            session["admin_logged_in"] = True
            session["admin_user"] = username
            return redirect(url_for("admin_root"))
        return render_template_string(
            LOGIN_HTML, error="Sai tài khoản hoặc mật khẩu.",
            title="ADMIN DASHBOARD", subtitle="Đăng nhập quản trị SHOP DHP",
            action=url_for("admin_login"),
        )
    return render_template_string(
        LOGIN_HTML, error=None,
        title="ADMIN DASHBOARD", subtitle="Đăng nhập quản trị SHOP DHP",
        action=url_for("admin_login"),
    )


@app.route("/admin/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))


@app.route("/seller/login", methods=["GET", "POST"])
@app.route("/serveripa/login", methods=["GET", "POST"])
def seller_login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        row = get_seller_row(username)

        common = dict(
            title="SELLER DASHBOARD", subtitle="Đăng nhập tài khoản Seller SHOP DHP",
            action=url_for("seller_login"),
        )

        if not row or not check_password_hash(row_get(row, "password_hash", ""), password):
            return render_template_string(LOGIN_HTML, error="Sai tài khoản hoặc mật khẩu.", **common)

        if row_get(row, "banned", 0):
            return render_template_string(LOGIN_HTML, error="Tài khoản seller đã bị khoá.", **common)

        seller_expires = parse_dt(row_get(row, "expires_at"))
        if seller_expires and seller_expires <= now_utc():
            return render_template_string(LOGIN_HTML, error="Tài khoản seller đã hết hạn.", **common)

        session.clear()
        session.permanent = True
        session["seller_logged_in"] = True
        session["seller_user"] = username
        return redirect(url_for("seller_root"))

    return render_template_string(
        LOGIN_HTML, error=None,
        title="SELLER DASHBOARD", subtitle="Đăng nhập tài khoản Seller SHOP DHP",
        action=url_for("seller_login"),
    )


@app.route("/seller/logout")
@app.route("/serveripa/logout")
def seller_logout():
    session.clear()
    return redirect(url_for("seller_login"))


def is_key_activated(row) -> bool:
    """Key đã được kích hoạt chưa (đã gắn thiết bị hoặc có mốc activated_at)."""
    if (row_get(row, "activated_at", "") or "").strip():
        return True
    return bool((row_get(row, "device", "") or "").strip())


def key_duration_seconds(row) -> tuple[int, bool]:
    """Trả (số giây, vĩnh viễn?)."""
    if int(row_get(row, "duration_permanent", 0) or 0):
        return 0, True
    seconds = int(row_get(row, "duration_seconds", 0) or 0)
    if seconds > 0:
        return seconds, False
    item = DURATIONS.get((row_get(row, "duration_code", "") or "").strip())
    if not item:
        return 0, False
    label, delta = item
    if delta is None:
        return 0, True
    return int(delta.total_seconds()), False


def start_countdown(conn, row, when=None) -> str | None:
    """v2.5: đồng hồ CHỈ bắt đầu chạy từ lúc key được kích hoạt lần đầu.

    - Key chưa dùng: chưa có hạn (expires_at = NULL) dù tạo từ bao lâu.
    - Lần kích hoạt đầu tiên: ghi activated_at = bây giờ, expires_at = bây giờ + thời hạn.
    - Gọi lại nhiều lần: giữ nguyên mốc cũ, không reset (trừ khi seller/admin reset key).
    """
    when = when or now_utc()
    activated = (row_get(row, "activated_at", "") or "").strip()
    expires = row_get(row, "expires_at", None)
    if activated and (expires or int(row_get(row, "duration_permanent", 0) or 0)):
        return expires
    seconds, permanent = key_duration_seconds(row)
    if not activated:
        activated = iso(when)
    if not permanent and seconds > 0:
        expires = iso(when + timedelta(seconds=seconds))
    conn.execute(
        "UPDATE keys SET activated_at=?, expires_at=?, duration_seconds=?, duration_permanent=? WHERE key=?",
        (activated, expires, seconds, 1 if permanent else 0, row["key"]),
    )
    return expires


def countdown_text(row) -> str:
    """Chuỗi đếm ngược hiển thị trên dashboard."""
    if not is_key_activated(row):
        return "Chờ kích hoạt"
    expires = row_get(row, "expires_at", None)
    if not expires:
        return "Vĩnh viễn"
    exp = parse_dt(expires)
    if exp is None:
        return "-"
    left = int((exp - now_utc()).total_seconds())
    if left <= 0:
        return "Đã hết hạn"
    days, rem = divmod(left, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return f"{days} ngày {hours} giờ"
    if hours:
        return f"{hours} giờ {minutes} phút"
    return f"{minutes} phút"


def _migrate_key_timers(conn=None) -> int:
    """v2.5: chuyen key cu sang co che dem gio tu luc kich hoat.

    - Key chua dung (chua gan thiet bi, chua co activated_at): xoa expires_at,
      chi giu duration_seconds -> dong ho chi chay khi kich hoat.
    - Key da dung ma thieu activated_at: lay moc kich hoat = now, tinh lai han.
    """
    close = False
    if conn is None:
        conn = db()
        close = True
    fixed = 0
    try:
        rows = conn.execute("SELECT * FROM keys").fetchall()
        stamp = now_utc()
        for row in rows:
            seconds, permanent = key_duration_seconds(row)
            activated = (row_get(row, "activated_at", "") or "").strip()
            used = bool((row_get(row, "device", "") or "").strip())
            if not activated and not used:
                if row_get(row, "expires_at", None) is not None or int(row_get(row, "duration_seconds", 0) or 0) != seconds:
                    conn.execute(
                        "UPDATE keys SET expires_at=NULL, duration_seconds=?, duration_permanent=? WHERE key=?",
                        (seconds, 1 if permanent else 0, row["key"]),
                    )
                    fixed += 1
                continue
            if not activated and used:
                expires = None if permanent else iso(stamp + timedelta(seconds=seconds))
                conn.execute(
                    "UPDATE keys SET activated_at=?, expires_at=?, duration_seconds=?, duration_permanent=? WHERE key=?",
                    (iso(stamp), expires, seconds, 1 if permanent else 0, row["key"]),
                )
                fixed += 1
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        if close:
            conn.close()
    return fixed


migrate_key_timers = _migrate_key_timers


def key_status(row):
    if row_get(row, "banned", 0) or row_get(row, "locked", 0):
        return "banned"
    if not is_key_activated(row):
        return "unused"
    expires = row_get(row, "expires_at", None)
    if expires:
        expiry = parse_dt(expires)
        if expiry is not None and expiry <= now_utc():
            return "expired"
    return "active"


# ============================================================
# ADMIN API — KEYS
# ============================================================

@app.route("/admin/api/keys/all")
@admin_required
def api_keys_all():
    q = request.args.get("q", "").strip().lower()
    status_filter = request.args.get("status", "all")
    type_filter = request.args.get("type", "all")
    seller_filter = request.args.get("seller", "all")

    conn = db()
    rows = conn.execute("SELECT * FROM keys ORDER BY id DESC").fetchall()
    items = []

    for row in rows:
        status = key_status(row)
        haystack = " ".join([
            row["key"] or "", row["device"] or "", row["ip"] or "",
            row["created_by"] or "", row["type_name"] or ""
        ]).lower()

        if q and q not in haystack:
            continue
        if status_filter != "all" and status != status_filter:
            continue
        if type_filter != "all" and row["type"] != type_filter:
            continue
        if seller_filter != "all" and row["created_by"] != seller_filter:
            continue

        devices = get_devices(row)
        items.append({
            "key": row["key"],
            "type": row["type"],
            "type_name": row["type_name"],
            "duration_label": row["duration_label"],
            "status": status,
            "banned": bool(row["banned"]),
            "locked": bool(row["locked"]),
            "ban_reason": row["ban_reason"] or (BAN_REASON_DEFAULT if row["banned"] else ""),
            "device": row["device"] or "",
            "devices": devices,
            "device_count": len(devices),
            "ip": row["ip"] or "",
            "created_by": row["created_by"],
            "expires": row["expires_at"] or ("Vĩnh viễn" if not is_key_activated(row) else "Vĩnh viễn"),
            "activated_at": row_get(row, "activated_at", "") or "",
            "activated": is_key_activated(row),
            "countdown": countdown_text(row),
            "max_devices": row["max_devices"],
        })

    types = [{"code": DEFAULT_TYPE_CODE, "name": DEFAULT_TYPE_NAME}]
    sellers = sorted({x["created_by"] for x in items if x["created_by"]})
    conn.close()

    return jsonify(ok=True, items=items, total=len(items), types=types, sellers=sellers)


@app.route("/admin/api/keys/create_custom", methods=["POST"])
@admin_required
def api_create_custom():
    data = request.get_json(silent=True) or {}
    duration = str(data.get("time_value", "1h"))
    mode = str(data.get("mode", "auto"))  # auto | prefix | custom

    try:
        qty = max(1, min(int(data.get("qty", 1)), 10000))
        max_devices = max(1, min(int(data.get("max_devices", 1)), 1_000_000))
    except (TypeError, ValueError):
        return jsonify(ok=False, error="Số lượng không hợp lệ"), 400

    # Thời hạn theo số giờ tuỳ chỉnh (chỉ admin mới có, nhập số giờ bất kỳ)
    if duration == "custom_hours":
        try:
            hours = float(data.get("custom_hours", 0))
        except (TypeError, ValueError):
            return jsonify(ok=False, error="Số giờ không hợp lệ"), 400
        if hours <= 0 or hours > 24 * 366 * 5:
            return jsonify(ok=False, error="Số giờ phải lớn hơn 0 và hợp lý"), 400
        if hours == int(hours):
            label = f"{int(hours)} giờ (tuỳ chỉnh)"
        else:
            label = f"{hours:g} giờ (tuỳ chỉnh)"
        delta = timedelta(hours=hours)
    elif duration not in DURATIONS:
        return jsonify(ok=False, error="Thời hạn không hợp lệ"), 400
    else:
        label, delta = DURATIONS[duration]

    created_at = now_utc()
    # v2.5: KHÔNG tính hạn từ lúc tạo key — hạn chỉ bắt đầu khi key được kích hoạt.
    duration_seconds = int(delta.total_seconds()) if delta else 0
    duration_permanent = 1 if delta is None else 0
    expires_at = None
    created = []

    conn = db()
    try:
        if mode == "custom":
            # Tạo key tự do, đúng y chang chuỗi nhập vào (VD: DHPDEPTRAI), chỉ 1 key/lần
            raw = str(data.get("custom_key", "")).strip().upper()
            raw = re.sub(r"[^A-Z0-9\-_]", "", raw)
            if not raw:
                conn.close()
                return jsonify(ok=False, error="Vui lòng nhập key tuỳ chỉnh"), 400
            exists = conn.execute("SELECT 1 FROM keys WHERE key=?", (raw,)).fetchone()
            if exists:
                conn.close()
                return jsonify(ok=False, error="Key này đã tồn tại, vui lòng chọn key khác"), 400
            conn.execute("""
                INSERT INTO keys
                (key,type,type_name,duration_code,duration_label,created_by,
                 created_at,expires_at,max_devices,duration_seconds,duration_permanent,activated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL)
            """, (
                raw, DEFAULT_TYPE_CODE, DEFAULT_TYPE_NAME, duration, label,
                session.get("admin_user", "admin"), iso(created_at),
                expires_at, max_devices, duration_seconds, duration_permanent
            ))
            created.append(raw)

        else:
            prefix = None
            if mode == "prefix":
                # Tạo key với tiền tố tự chọn, phần đuôi random: PREFIX-XXXXXX
                prefix = str(data.get("prefix", "")).strip().upper()
                prefix = re.sub(r"[^A-Z0-9]", "", prefix)
                if not prefix:
                    conn.close()
                    return jsonify(ok=False, error="Vui lòng nhập tiền tố key"), 400

            for _ in range(qty):
                value = make_key(prefix)
                conn.execute("""
                    INSERT INTO keys
                    (key,type,type_name,duration_code,duration_label,created_by,
                     created_at,expires_at,max_devices,duration_seconds,duration_permanent,activated_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL)
                """, (
                    value, DEFAULT_TYPE_CODE, DEFAULT_TYPE_NAME, duration, label,
                    session.get("admin_user", "admin"), iso(created_at),
                    expires_at, max_devices, duration_seconds, duration_permanent
                ))
                created.append(value)

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    return jsonify(ok=True, keys=created, count=len(created))


@app.route("/admin/api/keys/ban", methods=["POST"])
@admin_required
def api_ban():
    data = request.get_json(silent=True) or {}
    keys = data.get("keys") or []
    reason = str(data.get("reason") or BAN_REASON_DEFAULT)
    conn = db()
    conn.executemany(
        "UPDATE keys SET banned=1, ban_reason=? WHERE key=?",
        [(reason, str(k)) for k in keys]
    )
    conn.commit()
    conn.close()
    return jsonify(ok=True)


@app.route("/admin/api/keys/unban", methods=["POST"])
@admin_required
def api_unban():
    data = request.get_json(silent=True) or {}
    keys = data.get("keys") or []
    conn = db()
    conn.executemany(
        "UPDATE keys SET banned=0, ban_reason='' WHERE key=?",
        [(str(k),) for k in keys]
    )
    conn.commit()
    conn.close()
    return jsonify(ok=True)


@app.route("/admin/api/keys/lock", methods=["POST"])
@admin_required
def api_lock():
    data = request.get_json(silent=True) or {}
    key = str(data.get("key", ""))
    if not key:
        return jsonify(ok=False, error="Thiếu key cần khoá"), 400

    conn = db()
    conn.execute(
        "UPDATE keys SET locked=1, ban_reason=? WHERE key=?",
        (BAN_REASON_DEFAULT, key)
    )
    conn.commit()
    conn.close()
    return jsonify(ok=True, message="Đã khoá key")


@app.route("/admin/api/keys/unlock", methods=["POST"])
@admin_required
def api_unlock():
    data = request.get_json(silent=True) or {}
    key = str(data.get("key", ""))
    conn = db()
    conn.execute("UPDATE keys SET locked=0 WHERE key=?", (key,))
    conn.commit()
    conn.close()
    return jsonify(ok=True)


@app.route("/admin/api/keys/reset", methods=["POST"])
@admin_required
def api_admin_reset_key():
    """Reset key về trạng thái CHƯA DÙNG (gỡ thiết bị/IP đã gắn)."""
    data = request.get_json(silent=True) or {}
    keys = data.get("keys") or ([data["key"]] if data.get("key") else [])
    if not keys:
        return jsonify(ok=False, error="Thiếu key cần reset"), 400
    conn = db()
    conn.executemany("UPDATE keys SET device='', ip='' WHERE key=?", [(str(k),) for k in keys])
    conn.commit()
    conn.close()
    return jsonify(ok=True)


@app.route("/admin/api/keys/delete", methods=["POST"])
@admin_required
def api_delete_key():
    data = request.get_json(silent=True) or {}
    keys = data.get("keys") or ([data["key"]] if data.get("key") else [])
    if not keys:
        return jsonify(ok=False, error="Thiếu key cần xoá"), 400
    conn = db()
    conn.executemany("DELETE FROM keys WHERE key=?", [(str(k),) for k in keys])
    conn.commit()
    conn.close()
    return jsonify(ok=True)


@app.route("/admin/api/keys/delete_all", methods=["POST"])
@admin_required
def api_delete_all_keys():
    conn = db()
    conn.execute("DELETE FROM keys")
    conn.commit()
    conn.close()
    return jsonify(ok=True)


@app.route("/admin/api/keys/bulk_extend", methods=["POST"])
@admin_required
def api_bulk_extend():
    """Cộng thêm thời hạn cho TẤT CẢ key phù hợp bộ lọc (loại key, thời hạn hiện tại, trạng thái)."""
    data = request.get_json(silent=True) or {}

    unit = str(data.get("unit", "1d"))
    if unit not in DURATIONS:
        return jsonify(ok=False, error="Đơn vị thời gian không hợp lệ"), 400

    try:
        multiplier = max(1, min(int(data.get("multiplier", 1)), 999))
    except (TypeError, ValueError):
        return jsonify(ok=False, error="Số lượng cộng không hợp lệ"), 400

    type_filter = str(data.get("type", "all"))
    current_duration_filter = str(data.get("current_duration", "all"))
    activity_filter = str(data.get("activity", "all"))  # all | active | unused

    _, unit_delta = DURATIONS[unit]

    conn = db()
    rows = conn.execute("SELECT * FROM keys").fetchall()

    matched = 0
    updated = 0
    now = now_utc()

    for row in rows:
        if type_filter != "all" and row["type"] != type_filter:
            continue
        if current_duration_filter != "all" and row["duration_code"] != current_duration_filter:
            continue

        status = key_status(row)
        if activity_filter == "active" and status != "active":
            continue
        if activity_filter == "unused" and status != "unused":
            continue

        matched += 1

        if unit == "permanent":
            # Cộng "Vĩnh viễn" nghĩa là biến key đó thành vĩnh viễn (bỏ hạn dùng)
            conn.execute("UPDATE keys SET expires_at=NULL WHERE key=?", (row["key"],))
            updated += 1
            continue

        if row["expires_at"] is None:
            # Key đang vĩnh viễn thì không có gì để cộng thêm
            continue

        current_expiry = parse_dt(row["expires_at"]) or now

        base = current_expiry if current_expiry > now else now
        new_expiry = base + (unit_delta * multiplier)

        conn.execute("UPDATE keys SET expires_at=? WHERE key=?", (iso(new_expiry), row["key"]))
        updated += 1

    conn.commit()
    conn.close()

    return jsonify(ok=True, matched=matched, updated=updated)


@app.route("/admin/api/stats/overview")
@admin_required
def api_stats():
    """v2.5: đủ số liệu cho khối Tổng User / Đã kích hoạt / Seller / Tổng Key / Toàn hệ thống."""
    conn = db()
    try:
        rows = conn.execute("SELECT * FROM keys").fetchall()
    except sqlite3.OperationalError:
        init_db()
        rows = conn.execute("SELECT * FROM keys").fetchall()

    statuses = [key_status(r) for r in rows]
    devices = set()
    active_devices = set()
    for r in rows:
        if not is_key_activated(r):
            continue
        for d in get_devices(r):
            clean = normalize_udid(d)
            if not clean:
                continue
            devices.add(clean)
            active_devices.add(clean)

    try:
        total_sellers = conn.execute("SELECT COUNT(*) FROM sellers").fetchone()[0]
        banned_sellers = conn.execute("SELECT COUNT(*) FROM sellers WHERE banned=1").fetchone()[0]
    except sqlite3.OperationalError:
        total_sellers, banned_sellers = 0, 0

    today = today_str()
    created_today = conn.execute(
        "SELECT COUNT(*) FROM keys WHERE substr(created_at,1,10)=?", (today,)
    ).fetchone()[0]
    conn.close()

    data = dict(
        total_users=len(devices),
        activated_users=len(active_devices),
        sellers=total_sellers,
        sellers_banned=banned_sellers,
        total_keys=len(rows),
        active=statuses.count("active"),
        unused=statuses.count("unused"),
        expired=statuses.count("expired"),
        banned=statuses.count("banned"),
        locked=statuses.count("banned"),
        created_today=created_today,
    )
    return jsonify(ok=True, today={"total": len(devices)}, **data)


# ============================================================
# v2.0 — ADMIN: KILL SWITCH + NHẬT KÝ BẢO MẬT
# ============================================================

@app.route("/admin/api/security/state")
@admin_required
def api_security_state():
    state = get_system_state()
    conn = db()
    try:
        events = conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
        suspects = conn.execute(
            "SELECT COUNT(DISTINCT udid) FROM security_events "
            "WHERE kind IN ('token_invalid','app_tamper','activate_fail','heartbeat_fail','activate_locked_ip') "
            "AND udid <> ''"
        ).fetchone()[0]
    except sqlite3.OperationalError:
        events, suspects = 0, 0
    conn.close()
    return jsonify(
        ok=True,
        kill_switch=bool(state["kill_switch"]),
        kill_message=state["kill_message"],
        updated_at=state["updated_at"],
        version=APP_VERSION,
        events=events,
        suspects=suspects,
    )


@app.route("/admin/api/security/kill", methods=["POST"])
@admin_required
def api_security_kill():
    """Bật / tắt kill switch. Bật = TOÀN BỘ app (mọi key) bị đóng ngay,
    proxy.py + antiband.py cũng chặn hết."""
    data = request.get_json(silent=True) or {}
    enabled = bool(data.get("enabled"))
    message = str(data.get("message") or "").strip() or KILL_MESSAGE_DEFAULT
    state = set_system_state(1 if enabled else 0, message[:300])
    log_security(
        "kill_switch_on" if enabled else "kill_switch_off",
        ip=client_ip(), detail=session.get("admin_user", "admin"),
    )
    return jsonify(ok=True, kill_switch=bool(state["kill_switch"]),
                   kill_message=state["kill_message"], updated_at=state["updated_at"])


@app.route("/admin/api/security/events")
@admin_required
def api_security_events():
    try:
        limit = max(1, min(int(request.args.get("limit", 60)), 300))
    except ValueError:
        limit = 60
    conn = db()
    try:
        rows = conn.execute(
            "SELECT * FROM security_events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    except sqlite3.OperationalError:
        rows = []
    conn.close()
    return jsonify(ok=True, events=[
        {
            "id": r["id"], "created_at": r["created_at"], "kind": r["kind"],
            "key": r["key"], "udid": r["udid"], "ip": r["ip"], "detail": r["detail"],
        }
        for r in rows
    ])


@app.route("/admin/api/security/clear", methods=["POST"])
@admin_required
def api_security_clear():
    conn = db()
    conn.execute("DELETE FROM security_events")
    conn.commit()
    conn.close()
    return jsonify(ok=True)


@app.route("/admin/api/uids/list")
@admin_required
def admin_uids_list():
    conn = db()
    rows = conn.execute(
        "SELECT id, udid, reason, banned_by, created_at FROM banned_uids ORDER BY id DESC"
    ).fetchall()
    conn.close()
    items = [
        {
            "id": r["id"],
            "udid": r["udid"],
            "reason": (r["reason"] or "").strip() or UID_BAN_MESSAGE_DEFAULT,
            "banned_by": r["banned_by"] or "admin",
            "created_at": r["created_at"] or "",
        }
        for r in rows
    ]
    return jsonify(ok=True, items=items, total=len(items))


@app.route("/admin/api/uids/ban", methods=["POST"])
@admin_required
def admin_uids_ban():
    data = request.get_json(silent=True) or {}
    udid = normalize_udid(str(data.get("udid") or data.get("uid") or ""))
    reason = str(data.get("reason") or "").strip()[:300] or UID_BAN_MESSAGE_DEFAULT
    if not udid or len(udid) < 4:
        return jsonify(ok=False, error="UID thiết bị không hợp lệ"), 400

    conn = db()
    conn.execute(
        "INSERT INTO banned_uids (udid, reason, banned_by, created_at) VALUES (?,?,?,?) "
        "ON CONFLICT(udid) DO UPDATE SET reason=excluded.reason, banned_by=excluded.banned_by, created_at=excluded.created_at",
        (udid, reason, session.get("admin_user", "admin"), iso(now_utc())),
    )
    conn.commit()
    conn.close()
    _CHECK_IP_CACHE.clear()
    log_security("uid_ban", udid=udid, ip=client_ip(), detail=reason)
    return jsonify(ok=True, udid=udid, reason=reason)


@app.route("/admin/api/uids/unban", methods=["POST"])
@admin_required
def admin_uids_unban():
    data = request.get_json(silent=True) or {}
    udid = normalize_udid(str(data.get("udid") or data.get("uid") or ""))
    if not udid:
        return jsonify(ok=False, error="Thiếu UID cần gỡ ban"), 400
    conn = db()
    conn.execute("DELETE FROM banned_uids WHERE udid=?", (udid,))
    conn.commit()
    conn.close()
    _CHECK_IP_CACHE.clear()
    log_security("uid_unban", udid=udid, ip=client_ip(), detail="unbanned_by_admin")
    return jsonify(ok=True, udid=udid)


@app.route("/admin/api/sellers/list")
@admin_required
def api_sellers_list_legacy():
    """Danh sách tên seller đã từng tạo key (giữ để tương thích ngược)."""
    conn = db()
    rows = conn.execute(
        "SELECT DISTINCT created_by FROM keys WHERE created_by <> ''"
    ).fetchall()
    conn.close()
    return jsonify(ok=True, items=[{"username": r["created_by"]} for r in rows])


# ============================================================
# ADMIN API — SELLER ACCOUNT MANAGEMENT
# ============================================================

@app.route("/admin/api/sellers/create", methods=["POST"])
@admin_required
def api_sellers_create():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", "")).strip()

    try:
        days = int(data.get("days", 30))
    except (TypeError, ValueError):
        return jsonify(ok=False, error="Thời hạn không hợp lệ"), 400

    if not username or not password:
        return jsonify(ok=False, error="Vui lòng nhập tài khoản và mật khẩu"), 400
    if len(password) < 4:
        return jsonify(ok=False, error="Mật khẩu tối thiểu 4 ký tự"), 400

    conn = db()
    try:
        exists = conn.execute("SELECT 1 FROM sellers WHERE username=?", (username,)).fetchone()
        if exists:
            return jsonify(ok=False, error="Tài khoản seller đã tồn tại"), 400

        created_at = now_utc()
        expires_at = iso(created_at + timedelta(days=days)) if days > 0 else None

        conn.execute("""
            INSERT INTO sellers
            (username,password_hash,created_at,expires_at,banned,daily_quota,daily_created,daily_date)
            VALUES (?,?,?,?,0,?,0,'')
        """, (
            username, generate_password_hash(password), iso(created_at), expires_at,
            SELLER_DEFAULT_DAILY_QUOTA
        ))
        conn.commit()
    except Exception as exc:
        conn.rollback()
        return jsonify(ok=False, error=f"Không tạo được seller: {exc}"), 500
    finally:
        conn.close()

    return jsonify(ok=True)


@app.route("/admin/api/sellers/all")
@admin_required
def api_sellers_all():
    conn = db()
    try:
        rows = conn.execute("SELECT * FROM sellers ORDER BY id DESC").fetchall()
        today = today_str()

        items = []
        for r in rows:
            daily_quota = row_get(r, "daily_quota", SELLER_DEFAULT_DAILY_QUOTA) or SELLER_DEFAULT_DAILY_QUOTA
            daily_created = row_get(r, "daily_created", 0) or 0
            daily_date = row_get(r, "daily_date", "") or ""
            expires_at = row_get(r, "expires_at")
            username = row_get(r, "username", "")

            created_today = daily_created if daily_date == today else 0
            remaining = max(0, daily_quota - created_today)

            device_count = conn.execute(
                "SELECT COUNT(*) FROM keys WHERE created_by=? AND device<>''", (username,)
            ).fetchone()[0]
            key_count = conn.execute(
                "SELECT COUNT(*) FROM keys WHERE created_by=?", (username,)
            ).fetchone()[0]

            expired = False
            if expires_at:
                parsed_expiry = parse_dt(expires_at)
                if parsed_expiry is not None:
                    expired = parsed_expiry <= now_utc()

            items.append({
                "id": row_get(r, "id"),
                "username": username,
                "created_at": row_get(r, "created_at", "") or "",
                "expires_at": expires_at or "Vĩnh viễn",
                "banned": bool(row_get(r, "banned", 0)),
                "expired": expired,
                "remaining": remaining,
                "quota": daily_quota,
                "device_count": device_count,
                "key_count": key_count,
            })

        return jsonify(ok=True, items=items, total=len(items))
    except Exception as exc:
        return jsonify(ok=False, error=f"Lỗi máy chủ khi tải danh sách seller: {exc}"), 500
    finally:
        conn.close()


@app.route("/admin/api/sellers/ban_keys", methods=["POST"])
@admin_required
def api_sellers_ban_keys():
    """Admin khoá TOÀN BỘ key của 1 seller."""
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))
    if not username:
        return jsonify(ok=False, error="Thiếu username"), 400
    conn = db()
    conn.execute(
        "UPDATE keys SET banned=1, ban_reason=? WHERE created_by=?",
        (BAN_REASON_DEFAULT, username)
    )
    conn.commit()
    conn.close()
    return jsonify(ok=True)


@app.route("/admin/api/sellers/toggle_ban", methods=["POST"])
@admin_required
def api_sellers_toggle_ban():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))
    banned = 1 if data.get("banned") else 0
    conn = db()
    conn.execute("UPDATE sellers SET banned=? WHERE username=?", (banned, username))
    conn.commit()
    conn.close()
    return jsonify(ok=True)


@app.route("/admin/api/sellers/delete", methods=["POST"])
@admin_required
def api_sellers_delete():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))
    conn = db()
    conn.execute("DELETE FROM sellers WHERE username=?", (username,))
    conn.commit()
    conn.close()
    return jsonify(ok=True)


# ============================================================
# SELLER API — chỉ thao tác trên key của chính seller đó
# ============================================================

@app.route("/seller/api/keys/mine")
@seller_required
def api_seller_keys_mine():
    username = session.get("seller_user")
    q = request.args.get("q", "").strip().lower()
    status_filter = request.args.get("status", "all")

    conn = db()
    rows = conn.execute(
        "SELECT * FROM keys WHERE created_by=? ORDER BY id DESC", (username,)
    ).fetchall()

    items = []
    for row in rows:
        status = key_status(row)
        haystack = " ".join([row["key"] or "", row["device"] or "", row["ip"] or ""]).lower()

        if q and q not in haystack:
            continue
        if status_filter != "all" and status != status_filter:
            continue

        devices = get_devices(row)
        items.append({
            "key": row["key"],
            "type_name": row["type_name"],
            "duration_label": row["duration_label"],
            "status": status,
            "banned": bool(row["banned"]),
            "ban_reason": row["ban_reason"] or (BAN_REASON_DEFAULT if row["banned"] else ""),
            "device": row["device"] or "",
            "devices": devices,
            "device_count": len(devices),
            "max_devices": row["max_devices"],
            "created_by": row["created_by"],
            "expires": row["expires_at"] or "Vĩnh viễn",
            "activated": is_key_activated(row),
            "activated_at": row_get(row, "activated_at", "") or "",
            "countdown": countdown_text(row),
            "locked": bool(row_get(row, "locked", 0)),
        })

    conn.close()
    return jsonify(ok=True, items=items, total=len(items))


@app.route("/seller/api/keys/create", methods=["POST"])
@seller_required
def api_seller_create_keys():
    username = session.get("seller_user")
    data = request.get_json(silent=True) or {}
    duration = str(data.get("time_value", "1d"))

    if duration == "custom_hours":
        try:
            hours = float(data.get("custom_hours", 0))
        except (TypeError, ValueError):
            return jsonify(ok=False, error="Số giờ không hợp lệ"), 400
        if hours <= 0 or hours > 24 * 366 * 5:
            return jsonify(ok=False, error="Số giờ phải lớn hơn 0 và hợp lý"), 400
        label = f"{int(hours)} giờ (tuỳ chỉnh)" if hours == int(hours) else f"{hours:g} giờ (tuỳ chỉnh)"
        delta = timedelta(hours=hours)
    elif duration not in SELLER_ALLOWED_DURATIONS:
        return jsonify(ok=False, error="Thời hạn không hợp lệ"), 400
    else:
        label, delta = DURATIONS[duration]

    try:
        qty = int(data.get("qty", 1))
        max_devices = max(1, min(int(data.get("max_devices", 1)), 100))
    except (TypeError, ValueError):
        return jsonify(ok=False, error="Số lượng hoặc số thiết bị không hợp lệ"), 400

    if qty < 1 or qty > SELLER_MAX_PER_CREATE:
        return jsonify(ok=False, error=f"Mỗi lần chỉ được tạo tối đa {SELLER_MAX_PER_CREATE} key"), 400

    conn = db()
    row = conn.execute("SELECT * FROM sellers WHERE username=?", (username,)).fetchone()
    if not row:
        conn.close()
        return jsonify(ok=False, error="Tài khoản không tồn tại"), 403

    today = today_str()
    daily_quota = row_get(row, "daily_quota", SELLER_DEFAULT_DAILY_QUOTA)
    daily_quota = SELLER_DEFAULT_DAILY_QUOTA if daily_quota is None else int(daily_quota)
    daily_created = row_get(row, "daily_created", 0) or 0
    daily_date = row_get(row, "daily_date", "") or ""
    created_today = daily_created if daily_date == today else 0
    # v2.5: daily_quota <= 0 = KHÔNG GIỚI HẠN (seller tạo bao nhiêu key cũng được)
    unlimited = daily_quota <= 0
    remaining = None if unlimited else daily_quota - created_today

    if not unlimited and qty > remaining:
        conn.close()
        return jsonify(
            ok=False,
            error=f"Bạn chỉ còn tạo được {max(0, remaining)} key trong hôm nay "
                  f"(giới hạn {daily_quota} key/ngày)"
        ), 400

    created_at = now_utc()
    # v2.5: KHÔNG tính hạn từ lúc tạo key — hạn chỉ bắt đầu khi key được kích hoạt.
    duration_seconds = int(delta.total_seconds()) if delta else 0
    duration_permanent = 1 if delta is None else 0
    expires_at = None
    created = []
    created_details = []

    try:
        for _ in range(qty):
            value = make_key()
            conn.execute("""
                INSERT INTO keys
                (key,type,type_name,duration_code,duration_label,created_by,
                 created_at,expires_at,max_devices,duration_seconds,duration_permanent,activated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL)
            """, (
                value, DEFAULT_TYPE_CODE, DEFAULT_TYPE_NAME, duration, label,
                username, iso(created_at), expires_at, max_devices,
                duration_seconds, duration_permanent
            ))
            created.append(value)
            created_details.append({
                "key": value,
                "duration_label": label,
                "expires_at": "Chờ kích hoạt" if expires_at is None else expires_at,
                "status": "unused",
                "max_devices": max_devices,
            })

        conn.execute(
            "UPDATE sellers SET daily_created=?, daily_date=? WHERE username=?",
            (created_today + qty, today, username)
        )
        conn.commit()
    except Exception:
        conn.rollback()
        conn.close()
        raise

    conn.close()
    return jsonify(ok=True, keys=created, items=created_details, count=len(created),
                   remaining=None if unlimited else max(0, remaining - qty), unlimited=unlimited)


@app.route("/seller/api/keys/reset", methods=["POST"])
@seller_required
def api_seller_reset_key():
    """Seller chỉ được reset (đưa về chưa dùng) key do chính mình tạo. Không được ban/unban."""
    username = session.get("seller_user")
    data = request.get_json(silent=True) or {}
    key = str(data.get("key", ""))

    conn = db()
    row = conn.execute(
        "SELECT * FROM keys WHERE key=? AND created_by=?", (key, username)
    ).fetchone()
    if not row:
        conn.close()
        return jsonify(ok=False, error="Không tìm thấy key hoặc key không thuộc về bạn"), 404

    if row["banned"]:
        conn.close()
        return jsonify(ok=False, error="Key đã bị admin khoá, không thể reset. Vui lòng liên hệ admin."), 403

    # v2.5: reset = trả key về "chờ kích hoạt", đồng hồ đếm lại từ lần kích hoạt sau
    conn.execute(
        "UPDATE keys SET device='', ip='', activated_at=NULL, expires_at=NULL WHERE key=?",
        (key,),
    )
    conn.commit()
    conn.close()
    return jsonify(ok=True)


@app.route("/seller/api/stats")
@seller_required
def api_seller_stats():
    username = session.get("seller_user")
    conn = db()
    try:
        row = conn.execute("SELECT * FROM sellers WHERE username=?", (username,)).fetchone()
        if not row:
            return jsonify(ok=False, error="Tài khoản không tồn tại"), 403

        today = today_str()
        daily_quota = row_get(row, "daily_quota", SELLER_DEFAULT_DAILY_QUOTA)
        daily_quota = SELLER_DEFAULT_DAILY_QUOTA if daily_quota is None else int(daily_quota)
        daily_created = row_get(row, "daily_created", 0) or 0
        daily_date = row_get(row, "daily_date", "") or ""
        created_today = daily_created if daily_date == today else 0
        total_keys = conn.execute(
            "SELECT COUNT(*) FROM keys WHERE created_by=?", (username,)
        ).fetchone()[0]

        return jsonify(
            ok=True,
            username=username,
            quota=daily_quota,
            unlimited=daily_quota <= 0,
            created_today=created_today,
            remaining=None if daily_quota <= 0 else max(0, daily_quota - created_today),
            total_keys=total_keys,
            max_per_create=SELLER_MAX_PER_CREATE,
            expires_at=row_get(row, "expires_at") or "Vĩnh viễn",
        )
    except Exception as exc:
        return jsonify(ok=False, error=f"Lỗi máy chủ: {exc}"), 500
    finally:
        conn.close()


@app.route("/seller/api/keys/lock", methods=["POST"])
@seller_required
def api_seller_lock_key():
    """Seller tự khoá / mở khoá key do chính mình tạo (v2.5)."""
    username = session.get("seller_user")
    data = request.get_json(silent=True) or {}
    key = str(data.get("key", "")).strip()
    unlock = bool(data.get("unlock"))

    conn = db()
    row = conn.execute(
        "SELECT * FROM keys WHERE key=? AND created_by=?", (key, username)
    ).fetchone()
    if not row:
        conn.close()
        return jsonify(ok=False, error="Không tìm thấy key hoặc key không thuộc về bạn"), 404

    if row_get(row, "banned", 0):
        conn.close()
        return jsonify(ok=False, error="Key đã bị admin khoá, bạn không thể mở"), 403

    if unlock:
        conn.execute("UPDATE keys SET locked=0, ban_reason='' WHERE key=?", (key,))
        message = "Đã mở khoá key"
    else:
        conn.execute(
            "UPDATE keys SET locked=1, ban_reason=? WHERE key=?",
            ("Key đã bị seller khoá, liên hệ người bán để mở lại.", key),
        )
        message = "Đã khoá key"

    conn.commit()
    conn.close()
    return jsonify(ok=True, message=message, locked=not unlock)


# ============================================================
# PUBLIC API — kích hoạt key trên thiết bị (nhập UDID)
# ============================================================

@app.route("/api/keys/activate", methods=["POST"])
def api_key_activate():
    """Client (app / thiết bị) gọi API này khi người dùng nhập key để dùng.
    UDID thiết bị sẽ được gắn vào key và hiển thị ở cột 'Thiết bị' trên dashboard.

    v2.0: có kill switch toàn hệ thống, chống dò key, cấp license token HMAC,
    và ghi nhật ký bảo mật."""
    data = request.get_json(silent=True) or {}
    key = str(data.get("key", "")).strip()
    udid = str(data.get("udid") or data.get("device_id") or "").strip()
    device_name = str(data.get("device_name", "")).strip()
    ip = client_ip()

    # 1) Kill switch — chặn toàn bộ, kể cả key đúng.
    state = get_system_state()
    if state["kill_switch"]:
        log_security("activate_killed", key=key, udid=udid, ip=ip, detail=device_name)
        return jsonify(
            ok=False, shutdown=True, status="shutdown",
            error=state["kill_message"], message=state["kill_message"],
        ), 423

    if udid:
        uid_is_banned, uid_ban_msg = is_uid_banned(udid)
        if uid_is_banned:
            log_security("uid_banned_block", key=key, udid=udid, ip=ip, detail="activate")
            return jsonify(
                ok=False, status="uid_banned", uid_banned=True,
                uid_ban_message=uid_ban_msg, error=uid_ban_msg, message=uid_ban_msg,
            ), 403

    if not key:
        return jsonify(ok=False, error="Thiếu key"), 400
    if not udid:
        return jsonify(ok=False, error="Thiếu UDID thiết bị"), 400

    # 2) Chống dò key: sai quá nhiều lần -> tạm khoá IP
    if _too_many_failures(ip):
        log_security("activate_locked_ip", key=key, udid=udid, ip=ip, detail="too_many_failures")
        return jsonify(ok=False, error="Bạn thử sai quá nhiều lần, vui lòng đợi ít phút"), 429

    conn = db()
    row = conn.execute("SELECT * FROM keys WHERE key=?", (key,)).fetchone()
    if not row:
        conn.close()
        _note_failure(ip)
        log_security("activate_fail", key=key, udid=udid, ip=ip, detail="key_not_found")
        return jsonify(ok=False, error="Key không tồn tại"), 404

    status = key_status(row)
    if status == "banned":
        conn.close()
        log_security("activate_fail", key=key, udid=udid, ip=ip, detail="banned")
        return jsonify(ok=False, error=row["ban_reason"] or BAN_REASON_DEFAULT), 403
    if status == "expired":
        conn.close()
        log_security("activate_fail", key=key, udid=udid, ip=ip, detail="expired")
        return jsonify(ok=False, error="Key đã hết hạn"), 403

    devices = get_devices(row)
    label = f"{udid}" + (f" ({device_name})" if device_name else "")
    existing_udids = [d.split(" (")[0] for d in devices]

    if udid in existing_udids:
        conn.execute("UPDATE keys SET ip=? WHERE key=?", (ip, key))
        # v2.5: key cũ (tạo trước bản này) chưa có mốc kích hoạt -> bắt đầu đếm từ đây
        expires_at = start_countdown(conn, conn.execute("SELECT * FROM keys WHERE key=?", (key,)).fetchone())
        conn.commit()
        conn.close()
        log_security("activate_ok", key=key, udid=udid, ip=ip, detail="already_bound")
        return jsonify(
            ok=True, message="Thiết bị đã được kích hoạt trước đó",
            expires_at=expires_at or "Vĩnh viễn",
            device_count=len(devices), max_devices=row["max_devices"],
            token=make_license_token(key, udid),
            token_expires_in=TOKEN_TTL_SECONDS,
            shutdown=False, server_time=iso(now_utc()),
        )

    if len(devices) >= row["max_devices"]:
        conn.close()
        _note_failure(ip)
        log_security("activate_fail", key=key, udid=udid, ip=ip, detail="device_limit")
        if row["max_devices"] == 1:
            return jsonify(ok=False, error="Key đã sử dụng cho thiết bị khác", code="DEVICE_BOUND"), 403
        return jsonify(ok=False, error="Key đã đạt giới hạn số thiết bị được phép dùng chung", code="DEVICE_LIMIT"), 403

    devices.append(label)
    conn.execute("UPDATE keys SET device=?, ip=? WHERE key=?", (devices_to_str(devices), ip, key))
    # v2.5: ĐỒNG HỒ CHỈ BẮT ĐẦU CHẠY TỪ ĐÂY (lần kích hoạt đầu tiên), không tính từ lúc tạo key
    expires_at = start_countdown(conn, conn.execute("SELECT * FROM keys WHERE key=?", (key,)).fetchone())
    conn.commit()
    conn.close()
    log_security("activate_ok", key=key, udid=udid, ip=ip, detail=device_name or "new_device")

    return jsonify(
        ok=True, message="Kích hoạt key thành công",
        expires_at=expires_at or "Vĩnh viễn",
        device_count=len(devices), max_devices=row["max_devices"],
        token=make_license_token(key, udid),
        token_expires_in=TOKEN_TTL_SECONDS,
        shutdown=False, server_time=iso(now_utc()),
    )


@app.route("/api/keys/verify", methods=["POST"])
def api_key_verify():
    """Kiểm tra trạng thái key (không gắn thiết bị mới)."""
    data = request.get_json(silent=True) or {}
    key = str(data.get("key", "")).strip()
    udid = str(data.get("udid") or data.get("device_id") or "").strip()
    ip = client_ip()

    state = get_system_state()
    if state["kill_switch"]:
        log_security("verify_killed", key=key, udid=udid, ip=ip)
        return jsonify(
            ok=False, shutdown=True, status="shutdown",
            error=state["kill_message"], message=state["kill_message"],
        ), 423

    if udid:
        uid_is_banned, uid_ban_msg = is_uid_banned(udid)
        if uid_is_banned:
            log_security("uid_banned_block", key=key, udid=udid, ip=ip, detail="verify")
            return jsonify(
                ok=False, status="uid_banned", uid_banned=True,
                uid_ban_message=uid_ban_msg, error=uid_ban_msg, message=uid_ban_msg,
            ), 403

    if not key:
        return jsonify(ok=False, error="Thiếu key"), 400

    conn = db()
    row = conn.execute("SELECT * FROM keys WHERE key=?", (key,)).fetchone()
    conn.close()
    if not row:
        _note_failure(ip)
        log_security("verify_fail", key=key, udid=udid, ip=ip, detail="key_not_found")
        return jsonify(ok=False, status="not_found", error="Key không tồn tại"), 404

    status = key_status(row)
    if status == "banned":
        error = row["ban_reason"] or BAN_REASON_DEFAULT
    elif status == "expired":
        error = "Key đã hết hạn"
    else:
        error = ""

    ok = status not in ("banned", "expired")
    body = dict(
        ok=ok, status=status, error=error,
        expires_at=row["expires_at"] or "Vĩnh viễn",
        device_count=len(get_devices(row)),
        max_devices=row["max_devices"],
        ban_reason=row["ban_reason"] if status == "banned" else "",
        shutdown=False, server_time=iso(now_utc()),
    )
    if ok and udid:
        body["token"] = make_license_token(key, udid)
        body["token_expires_in"] = TOKEN_TTL_SECONDS
    return jsonify(body)


@app.route("/api/keys/heartbeat", methods=["POST"])
def api_key_heartbeat():
    """App gọi định kỳ (60s). Trả về: còn dùng được không, kill switch, token mới.

    Token cũ hết hạn (hoặc sắp hết) thì heartbeat tự cấp token mới -> app
    không cần tự tính thời điểm làm mới."""
    data = request.get_json(silent=True) or {}
    key = str(data.get("key", "")).strip()
    udid = str(data.get("udid") or data.get("device_id") or "").strip()
    token = str(data.get("token") or "").strip()
    ip = client_ip()

    state = get_system_state()
    if state["kill_switch"]:
        log_security("heartbeat_killed", key=key, udid=udid, ip=ip)
        return jsonify(
            ok=False, shutdown=True, status="shutdown",
            error=state["kill_message"], message=state["kill_message"],
        ), 423

    if udid:
        uid_is_banned, uid_ban_msg = is_uid_banned(udid)
        if uid_is_banned:
            log_security("uid_banned_block", key=key, udid=udid, ip=ip, detail="heartbeat")
            return jsonify(
                ok=False, status="uid_banned", uid_banned=True,
                uid_ban_message=uid_ban_msg, error=uid_ban_msg, message=uid_ban_msg,
            ), 403

    if not key or not udid:
        return jsonify(ok=False, error="Thiếu key hoặc UDID"), 400

    conn = db()
    row = conn.execute("SELECT * FROM keys WHERE key=?", (key,)).fetchone()
    conn.close()
    if not row:
        log_security("heartbeat_fail", key=key, udid=udid, ip=ip, detail="key_not_found")
        return jsonify(ok=False, status="not_found", error="Key không tồn tại"), 404

    status = key_status(row)
    if status in ("banned", "expired"):
        log_security("heartbeat_fail", key=key, udid=udid, ip=ip, detail=status)
        return jsonify(
            ok=False, status=status,
            error=(row["ban_reason"] or BAN_REASON_DEFAULT) if status == "banned" else "Key đã hết hạn",
            shutdown=False,
        ), 403

    if udid not in [d.split(" (")[0] for d in get_devices(row)]:
        log_security("heartbeat_fail", key=key, udid=udid, ip=ip, detail="device_not_bound")
        return jsonify(ok=False, status="device_mismatch", error="Thiết bị chưa kích hoạt key này"), 403

    # Token sai chữ ký / hết hạn: vẫn cho gia hạn nhưng GHI LOG để admin thấy
    # (thiết bị đang sửa token hoặc dùng bản crack -> hiện ngay trên dashboard).
    token_ok, reason = verify_license_token(token, key, udid)
    if not token_ok:
        log_security("token_invalid", key=key, udid=udid, ip=ip, detail=reason)

    conn = db()
    conn.execute("UPDATE keys SET ip=? WHERE key=?", (ip, key))
    conn.commit()
    conn.close()

    return jsonify(
        ok=True, status="active", shutdown=False,
        expires_at=row["expires_at"] or "Vĩnh viễn",
        token_ok=token_ok, token_error=reason,
        token=make_license_token(key, udid),
        token_expires_in=TOKEN_TTL_SECONDS,
        server_time=iso(now_utc()),
    )


@app.route("/api/system/status", methods=["GET", "POST"])
def api_system_status():
    """App hỏi trạng thái hệ thống (kill switch + ban UID) — không cần key."""
    data = request.get_json(silent=True) or {}
    udid = str(request.args.get("udid") or data.get("udid") or data.get("device_id") or "").strip()
    uid_is_banned, uid_ban_msg = is_uid_banned(udid) if udid else (False, "")
    state = get_system_state()
    return jsonify(
        ok=True, version=APP_VERSION,
        shutdown=bool(state["kill_switch"]),
        message=state["kill_message"] if state["kill_switch"] else "",
        uid_banned=bool(uid_is_banned),
        uid_ban_message=uid_ban_msg if uid_is_banned else "",
        updated_at=state["updated_at"],
        server_time=iso(now_utc()),
    )


@app.route("/api/security/report", methods=["POST"])
def api_security_report():
    """App báo về khi phát hiện bị can thiệp (debugger, dylib lạ, app sửa...)."""
    data = request.get_json(silent=True) or {}
    log_security(
        "app_tamper",
        key=str(data.get("key", "")),
        udid=str(data.get("udid", "")),
        ip=client_ip(),
        detail=str(data.get("detail") or data.get("reason") or "tamper")[:300],
    )
    return jsonify(ok=True)


@app.route("/check_ip", methods=["GET"])
def check_ip():
    """proxy.py + antiband.py gọi: IP này có đang có key hợp lệ không?

    Trả JSON: {approved, status, shutdown, message, key (đã ẩn), expires_at}"""
    ip = (request.args.get("ip") or client_ip()).strip().replace("::ffff:", "")
    now = time.time()

    # Kill switch phải được kiểm tra TRƯỚC cache: bật kill là mọi IP bị chặn ngay,
    # không chờ cache hết hạn (trước đây cache 10 phút làm kill switch trễ).
    state = get_system_state()
    if state["kill_switch"]:
        _CHECK_IP_CACHE.clear()
        payload = {
            "approved": False, "status": "shutdown", "shutdown": True,
            "message": state["kill_message"], "server_time": iso(now_utc()),
        }
        _CHECK_IP_CACHE[ip] = (now, payload)
        return jsonify(payload)

    cached = _CHECK_IP_CACHE.get(ip)
    if cached and now - cached[0] < CHECK_IP_CACHE_SECONDS:
        return jsonify(cached[1])

    if not ip:
        return jsonify(approved=False, status="no_ip", shutdown=False)

    row, status = _find_active_key_by_ip(ip)
    if row is not None:
        payload = {
            "approved": True, "status": "active", "shutdown": False,
            "expires_at": row["expires_at"] or "Vĩnh viễn",
            "key": (str(row["key"])[:6] + "••••" + str(row["key"])[-4:]),
            "server_time": iso(now_utc()),
        }
    else:
        payload = {
            "approved": False, "status": status or "not_found", "shutdown": False,
            "message": "IP này chưa được kích hoạt key hoặc key đã hết hạn",
            "server_time": iso(now_utc()),
        }
    _CHECK_IP_CACHE[ip] = (now, payload)
    return jsonify(payload)



# ============================================================
# v2.4 — KHO PATCH .3105 TRÊN SERVER-VPS + API TẢI & QUẢN LÝ
# ============================================================

PATCHES_DIR = Path(os.environ.get("SHOPDHP_PATCHES_DIR", str(BASE_DIR / "patches")))
PATCHES_DIR.mkdir(parents=True, exist_ok=True)
PATCH_MAGIC = b"3105PATCH\x00"
PATCH_MAX_BYTES = 64 * 1024 * 1024

PATCH_CATALOG = [
    {"key": "dinh-vi-sung",     "name": "FFVN Định vị súng",             "file_name": "FFVN Định vị súng.3105",             "group": "shaders",    "tab": "Định vị"},
    {"key": "dinh-vi-sung-do",  "name": "FFVN Định vị súng - Đỏ -",      "file_name": "FFVN Định vị súng - Đỏ -.3105",      "group": "shaders",    "tab": "Định vị"},
    {"key": "dinh-vi-mau",      "name": "FFVN Định vị màu",              "file_name": "FFVN Định vị màu.3105",              "group": "shaders",    "tab": "Định vị"},
    {"key": "aim-drag",         "name": "FFVN AIM DRAG",                 "file_name": "FFVN AIM DRAG.3105",                 "group": "assetindex", "tab": "Proxy"},
    {"key": "body",             "name": "FFVN BODY",                     "file_name": "FFVN BODY.3105",                     "group": "assetindex", "tab": "Proxy"},
    {"key": "antena-aim-lock",  "name": "FFVN ANTENA - AIM LOCK - Cổ -", "file_name": "FFVN ANTENA - AIM LOCK - Cổ -.3105", "group": "assetindex", "tab": "Proxy"},
    {"key": "aim-lock-dau",     "name": "Aim Lock - Đầu -",              "file_name": "Aim Lock - Đầu -.3105",              "group": "assetindex", "tab": "Proxy"},
    {"key": "legit-smooth-aim", "name": "Legit Smooth - Aim -",          "file_name": "Legit Smooth - Aim -.3105",          "group": "assetindex", "tab": "Proxy"},
    {"key": "face-lock-aim",    "name": "Face Lock - Aim -",             "file_name": "Face Lock - Aim -.3105",             "group": "assetindex", "tab": "Proxy"},
    {"key": "magic-bullet",     "name": "FFVN Magic Bullet",             "file_name": "FFVN Magic Bullet.3105",             "group": "assetindex", "tab": "Proxy"},
    {"key": "mod-alok-ffvn",    "name": "Mod Alok FFVN",                 "file_name": "Mod Alok FFVN.3105",                 "group": "mod",        "tab": "Mod FFVN"},
    {"key": "mod-ignis-ffvn",   "name": "Mod IGNIS FFVN",                "file_name": "Mod IGNIS FFVN.3105",                "group": "mod",        "tab": "Mod FFVN"},
    {"key": "antiband",         "name": "FFVN Antiband",                 "file_name": "FFVN Antiband.3105",                 "group": "antiband",   "tab": "Antiband"},
]
PATCH_CATALOG_MAP = {item["key"]: item for item in PATCH_CATALOG}

# v2.5 — danh mục patch lưu trong DB: admin thêm gói mới (kèm file) ngay trên
# dashboard, không cần build lại IPA. Danh sách mặc định ở trên chỉ là seed.
_PATCH_CATALOG_READY = False


def _ensure_patch_catalog_table(conn=None):
    global _PATCH_CATALOG_READY
    if _PATCH_CATALOG_READY and conn is None:
        return
    own = conn is None
    if own:
        conn = db()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS patch_catalog (
                key TEXT PRIMARY KEY,
                name TEXT NOT NULL DEFAULT '',
                file_name TEXT NOT NULL DEFAULT '',
                group_name TEXT NOT NULL DEFAULT 'assetindex',
                tab TEXT NOT NULL DEFAULT 'Proxy',
                sort_order INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT '',
                builtin INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        existing = {
            r["key"] for r in conn.execute("SELECT key FROM patch_catalog").fetchall()
        }
        for idx, item in enumerate(PATCH_CATALOG):
            if item["key"] in existing:
                continue
            conn.execute(
                "INSERT INTO patch_catalog (key,name,file_name,group_name,tab,sort_order,created_at,builtin) "
                "VALUES (?,?,?,?,?,?,?,1)",
                (
                    item["key"], item["name"], item["file_name"], item["group"],
                    item["tab"], idx, iso(now_utc()),
                ),
            )
        if own:
            conn.commit()
    finally:
        if own:
            conn.close()
    _PATCH_CATALOG_READY = True


def patch_catalog_all():
    """Toàn bộ danh mục patch (DB + seed), sắp theo sort_order."""
    _ensure_patch_catalog_table()
    conn = db()
    try:
        rows = conn.execute(
            "SELECT * FROM patch_catalog ORDER BY sort_order, name"
        ).fetchall()
    finally:
        conn.close()
    out = []
    for r in rows:
        out.append({
            "key": r["key"],
            "name": r["name"],
            "file_name": r["file_name"] or f"{r['name']}.3105",
            "group": r["group_name"] or "assetindex",
            "tab": r["tab"] or "Proxy",
        })
    return out


def patch_catalog_map():
    return {item["key"]: item for item in patch_catalog_all()}


def _slugify_patch_key(value: str) -> str:
    import unicodedata
    s = (value or "").strip().lower()
    for ext in (".3105", ".3106", ".dat", ".ipa"):
        if s.endswith(ext):
            s = s[:-len(ext)]
    s = s.replace("đ", "d")
    s = unicodedata.normalize("NFKD", s)
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    return s or "patch"


def add_patch_catalog_entry(name, tab="Proxy", group="assetindex", key=""):
    """Thêm 1 gói patch mới vào danh mục. Trả về dict entry (đã lưu DB)."""
    _ensure_patch_catalog_table()
    clean_name = str(name or "").strip()
    if not clean_name:
        clean_name = "Patch mới"
    base_key = str(key or "").strip().lower() or _slugify_patch_key(clean_name)
    conn = db()
    try:
        existing = {r["key"] for r in conn.execute("SELECT key FROM patch_catalog").fetchall()}
        final_key = base_key
        n = 2
        while final_key in existing:
            final_key = f"{base_key}-{n}"
            n += 1
        max_order = conn.execute(
            "SELECT COALESCE(MAX(sort_order),0) FROM patch_catalog"
        ).fetchone()[0]
        conn.execute(
            "INSERT INTO patch_catalog (key,name,file_name,group_name,tab,sort_order,created_at,builtin) "
            "VALUES (?,?,?,?,?,?,?,0)",
            (
                final_key, clean_name, f"{clean_name}.3105",
                str(group or "assetindex"), str(tab or "Proxy"),
                int(max_order) + 1, iso(now_utc()),
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return {
        "key": final_key, "name": clean_name, "file_name": f"{clean_name}.3105",
        "group": str(group or "assetindex"), "tab": str(tab or "Proxy"),
    }


def _normalize_patch_name(value: str) -> str:
    import unicodedata
    s = value.lower()
    for ext in (".3105", ".3106", ".dat"):
        if s.endswith(ext):
            s = s[:-len(ext)]
    s = s.replace("đ", "d")
    s = unicodedata.normalize("NFKD", s)
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    return re.sub(r"[^a-z0-9]+", " ", s).strip()


def _match_patch_key_from_filename(filename: str) -> str:
    """Nhận diện file .3105 người dùng upload là gói nào (khớp tuyệt đối trước, gần đúng sau)."""
    target = _normalize_patch_name(filename or "")
    if not target:
        return ""
    catalog = patch_catalog_all()
    for item in catalog:
        if target in (
            _normalize_patch_name(item["key"]),
            _normalize_patch_name(item["name"]),
            _normalize_patch_name(item["file_name"]),
        ):
            return item["key"]
    for item in catalog:
        norm = _normalize_patch_name(item["name"])
        if norm and (target.startswith(norm + " ") or target.startswith(norm)):
            return item["key"]
    # khớp theo từ khoá rời (tên file có thêm hậu tố lạ)
    for item in catalog:
        norm = _normalize_patch_name(item["name"])
        if norm and norm in target:
            return item["key"]
    return ""


def _decode_patch_prefix(data: bytes) -> bytes:
    if data.startswith(PATCH_MAGIC):
        return data[:len(PATCH_MAGIC)]
    return bytes(b ^ 0x5A for b in data[:len(PATCH_MAGIC)])


def _is_valid_patch_bytes(data: bytes) -> bool:
    """Gói chuẩn của panel (có magic 3105PATCH)."""
    return len(PATCH_MAGIC) < len(data) <= PATCH_MAX_BYTES and _decode_patch_prefix(data).startswith(PATCH_MAGIC)


def _patch_accept_bytes(data: bytes) -> tuple[bool, str]:
    """v2.5: nhận MỌI file .3105 người dùng tải lên.

    - '3105pkg': gói do panel đóng (có magic) -> giải nén bình thường.
    - 'raw'    : file .3105 gốc của app (định dạng riêng) -> phục vụ nguyên byte.
    Chỉ chặn file rỗng hoặc vượt giới hạn dung lượng.
    """
    if not data:
        return False, "File rỗng"
    if len(data) > PATCH_MAX_BYTES:
        return False, "File vượt giới hạn dung lượng"
    return True, "3105pkg" if _is_valid_patch_bytes(data) else "raw"


def _patch_entry_info(item: dict) -> dict:
    path = PATCHES_DIR / f"{item['key']}.3105"
    info = {
        "key": item["key"],
        "name": item["name"],
        "file_name": item["file_name"],
        "group": item["group"],
        "tab": item["tab"],
        "size": 0,
        "sha256": "",
        "updated_at": "",
        "available": False,
    }
    info["format"] = ""
    if path.is_file():
        try:
            raw = path.read_bytes()
            ok, fmt = _patch_accept_bytes(raw)
            if ok:
                st = path.stat()
                info.update({
                    "size": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "updated_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
                    "available": True,
                    "format": fmt,
                })
        except OSError:
            pass
    return info


def _authorize_patch_client():
    state = get_system_state()
    ip = client_ip()
    payload = request.get_json(silent=True) or {}
    key = str(request.headers.get("X-License-Key") or request.args.get("key") or payload.get("key") or "").strip().upper()
    udid = str(request.headers.get("X-Device-UDID") or request.args.get("udid") or payload.get("udid") or "").strip()
    token = str(request.headers.get("X-License-Token") or request.args.get("token") or payload.get("token") or "").strip()

    if udid:
        uid_is_banned, uid_ban_msg = is_uid_banned(udid)
        if uid_is_banned:
            log_security("uid_banned_block", key=key, udid=udid, ip=ip, detail="patch")
            return None, (jsonify(ok=False, status="uid_banned", uid_banned=True, uid_ban_message=uid_ban_msg, error=uid_ban_msg, message=uid_ban_msg), 403)

    if state["kill_switch"]:
        log_security("patch_killed", key=key, udid=udid, ip=ip)
        return None, (jsonify(ok=False, shutdown=True, status="shutdown", error=state["kill_message"], message=state["kill_message"]), 423)

    if not key:
        return None, (jsonify(ok=False, status="unauthorized", error="Thiếu key bản quyền"), 401)

    conn = db()
    row = conn.execute("SELECT * FROM keys WHERE key=?", (key,)).fetchone()
    conn.close()
    if not row:
        log_security("patch_fail", key=key, udid=udid, ip=ip, detail="key_not_found")
        return None, (jsonify(ok=False, status="not_found", error="Key không tồn tại"), 401)

    status = key_status(row)
    if status in ("banned", "expired"):
        err_msg = (row["ban_reason"] or BAN_REASON_DEFAULT) if status == "banned" else "Key đã hết hạn"
        log_security("patch_fail", key=key, udid=udid, ip=ip, detail=status)
        return None, (jsonify(ok=False, status=status, error=err_msg), 403)

    bound = [d.split(" (")[0] for d in get_devices(row)]
    if udid and bound and udid not in bound:
        log_security("patch_fail", key=key, udid=udid, ip=ip, detail="device_not_bound")
        return None, (jsonify(ok=False, status="device_mismatch", error="Thiết bị chưa kích hoạt key này"), 403)

    if token and udid:
        token_ok, reason = verify_license_token(token, key, udid)
        if not token_ok:
            log_security("token_invalid", key=key, udid=udid, ip=ip, detail=f"patch:{reason}")

    return {"key": key, "udid": udid, "ip": ip}, None


@app.route("/api/patches/manifest", methods=["GET", "POST"])
def api_patches_manifest():
    _, err = _authorize_patch_client()
    if err:
        return err
    patches = [_patch_entry_info(item) for item in patch_catalog_all()]
    return jsonify(
        ok=True,
        count=sum(1 for p in patches if p["available"]),
        total=len(patches),
        catalog_version=int(time.time()),
        patches=patches,
        server_time=iso(now_utc()),
    )


@app.route("/api/patches/download/<patch_key>", methods=["GET", "POST"])
def api_patches_download(patch_key: str):
    _, err = _authorize_patch_client()
    if err:
        return err

    clean_key = patch_key.strip().lower()
    catalog_map = patch_catalog_map()
    if not re.fullmatch(r"[a-z0-9-]+", clean_key) or clean_key not in catalog_map:
        return jsonify(ok=False, error="Gói patch không hợp lệ"), 404

    path = PATCHES_DIR / f"{clean_key}.3105"
    if not path.is_file():
        return jsonify(ok=False, error="Chưa có file patch này trên máy chủ"), 404

    data = path.read_bytes()
    accepted, fmt = _patch_accept_bytes(data)
    if not accepted:
        return jsonify(ok=False, error="File patch trên máy chủ bị lỗi: " + fmt), 500

    sha = hashlib.sha256(data).hexdigest()
    resp = Response(data, mimetype="application/octet-stream")
    resp.headers["X-Patch-Key"] = clean_key
    resp.headers["X-Patch-Format"] = fmt
    # v2.6: tên file có thể chứa tiếng Việt -> header HTTP chỉ nhận latin-1,
    # phải percent-encode để không làm gãy kết nối (curl/iOS tải về bị treo).
    raw_name = str(catalog_map[clean_key].get("file_name", "") or "")
    resp.headers["X-Patch-Name"] = quote(raw_name, safe="")
    resp.headers["X-Patch-Name-B64"] = base64.b64encode(raw_name.encode("utf-8")).decode("ascii")
    resp.headers["X-Patch-SHA256"] = sha
    resp.headers["X-Patch-Size"] = str(len(data))
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/admin/api/patches/list")
@admin_required
def admin_patches_list():
    patches = [_patch_entry_info(item) for item in patch_catalog_all()]
    return jsonify(
        ok=True,
        available_count=sum(1 for p in patches if p["available"]),
        total=len(patches),
        patches=patches,
    )


@app.route("/admin/api/patches/upload", methods=["POST"])
@admin_required
def admin_patches_upload():
    key = str(request.form.get("key") or "").strip().lower()
    uploaded = request.files.get("file")
    if not uploaded:
        return jsonify(ok=False, error="Vui lòng chọn file .3105"), 400

    data = uploaded.read()
    accepted, fmt = _patch_accept_bytes(data)
    if not accepted:
        return jsonify(ok=False, error=f"File .3105 không hợp lệ: {fmt}"), 400

    if not key or key == "auto":
        key = _match_patch_key_from_filename(uploaded.filename or "")

    catalog_map = patch_catalog_map()
    created = False
    if key not in catalog_map:
        # v2.5: file lạ -> tự tạo gói mới trong danh mục rồi gắn file vào luôn
        raw_name = str(request.form.get("name") or "").strip()
        if not raw_name:
            raw_name = re.sub(r"\.3105$", "", uploaded.filename or "", flags=re.I).strip()
        if not raw_name:
            return jsonify(ok=False, error="Không đọc được tên gói từ file — hãy nhập tên gói"), 400
        entry = add_patch_catalog_entry(
            raw_name,
            tab=str(request.form.get("tab") or "Proxy"),
            group=str(request.form.get("group") or "assetindex"),
        )
        key = entry["key"]
        catalog_map = patch_catalog_map()
        created = True

    PATCHES_DIR.mkdir(parents=True, exist_ok=True)
    tmp = PATCHES_DIR / f".{key}.3105.tmp"
    dst = PATCHES_DIR / f"{key}.3105"
    tmp.write_bytes(data)
    os.replace(tmp, dst)
    return jsonify(ok=True, created=created, patch=_patch_entry_info(catalog_map[key]))


@app.route("/admin/api/patches/add", methods=["POST"])
@admin_required
def admin_patches_add():
    """v2.5: thêm gói patch mới vào danh mục (kèm file nếu có)."""
    if request.files.get("file"):
        # có file -> đi qua luồng upload (tự nhận diện / tự tạo gói)
        return admin_patches_upload()

    payload = request.get_json(silent=True) or request.form or {}
    name = str(payload.get("name") or "").strip()
    if not name:
        return jsonify(ok=False, error="Thiếu tên gói patch"), 400
    entry = add_patch_catalog_entry(
        name,
        tab=str(payload.get("tab") or "Proxy"),
        group=str(payload.get("group") or "assetindex"),
        key=str(payload.get("key") or ""),
    )
    return jsonify(ok=True, created=True, patch=_patch_entry_info(entry))


@app.route("/admin/api/patches/rename", methods=["POST"])
@admin_required
def admin_patches_rename():
    payload = request.get_json(silent=True) or {}
    key = str(payload.get("key") or "").strip().lower()
    name = str(payload.get("name") or "").strip()
    tab = str(payload.get("tab") or "").strip()
    group = str(payload.get("group") or "").strip()
    if not key or not name:
        return jsonify(ok=False, error="Thiếu key hoặc tên mới"), 400
    catalog_map = patch_catalog_map()
    if key not in catalog_map:
        return jsonify(ok=False, error="Key patch không hợp lệ"), 404
    conn = db()
    conn.execute(
        "UPDATE patch_catalog SET name=?, file_name=?, tab=?, group_name=? WHERE key=?",
        (
            name, f"{name}.3105",
            tab or catalog_map[key]["tab"],
            group or catalog_map[key]["group"],
            key,
        ),
    )
    conn.commit()
    conn.close()
    return jsonify(ok=True, patch=_patch_entry_info(patch_catalog_map()[key]))


@app.route("/admin/api/patches/delete", methods=["POST"])
@admin_required
def admin_patches_delete():
    payload = request.get_json(silent=True) or {}
    key = str(payload.get("key") or "").strip().lower()
    catalog_map = patch_catalog_map()
    if key not in catalog_map:
        return jsonify(ok=False, error="Key patch không hợp lệ"), 400
    dst = PATCHES_DIR / f"{key}.3105"
    if dst.is_file():
        dst.unlink()
    return jsonify(ok=True, key=key)


# Trả JSON thay vì trang lỗi HTML cho mọi API khi có exception ngoài ý muốn
@app.errorhandler(500)
def handle_500(err):
    if request.path.startswith(("/admin/api/", "/seller/api/", "/api/")):
        return jsonify(ok=False, error="Lỗi máy chủ, vui lòng thử lại"), 500
    return err


# ============================================================
# ADMIN DASHBOARD (/admin & /admin/dashboard)
# ============================================================

ADMIN_DASHBOARD_HTML = r"""
<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<link rel="icon" href="/logo.png">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>SHOP DHP · Admin Dashboard v2.6</title>
<style>
*{box-sizing:border-box;margin:0;padding:0;font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
body{background:#090b11;color:#f3f4f6;min-height:100vh;padding:16px;-webkit-font-smoothing:antialiased}
.wrap{max-width:1240px;margin:0 auto;display:flex;flex-direction:column;gap:14px}
.header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;background:#111521;border:1px solid #1f2536;border-radius:16px;padding:14px 18px}
.brand-group{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.brand{font-size:20px;font-weight:900;letter-spacing:.3px;background:linear-gradient(90deg,#60a5fa,#a78bfa,#22d3ee);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.ver-pill{font-size:11px;font-weight:800;padding:3px 9px;border-radius:999px;background:rgba(34,211,238,.12);color:#67e8f9;border:1px solid rgba(34,211,238,.28)}
.headerbtns{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.linkbtn{display:inline-flex;align-items:center;gap:6px;background:rgba(99,102,241,.14);color:#c7d2fe;border:1px solid rgba(99,102,241,.35);border-radius:10px;padding:8px 13px;font-size:12px;font-weight:700;text-decoration:none}
.linkbtn:hover{background:rgba(99,102,241,.24)}
.logout{background:rgba(239,68,68,.12);color:#fca5a5;border:1px solid rgba(239,68,68,.3);border-radius:10px;padding:8px 13px;font-size:12px;font-weight:700;cursor:pointer}
.logout:hover{background:rgba(239,68,68,.22)}
.nav-tabs{display:flex;gap:8px;flex-wrap:wrap;background:#111521;border:1px solid #1f2536;border-radius:14px;padding:6px}
.nav-tab{flex:1;min-width:140px;padding:10px 14px;border-radius:10px;border:1px solid transparent;background:transparent;color:#9ca3af;font-size:13px;font-weight:700;cursor:pointer;transition:.15s;display:flex;align-items:center;justify-content:center;gap:7px}
.nav-tab:hover{color:#fff;background:rgba(255,255,255,.04)}
.nav-tab.active{background:linear-gradient(135deg,rgba(99,102,241,.28),rgba(34,211,238,.18));color:#fff;border-color:rgba(99,102,241,.48)}
.tab-pane{display:none;flex-direction:column;gap:14px}
.tab-pane.active{display:flex}
.card{background:#111521;border:1px solid #1f2536;border-radius:16px;padding:16px}
.card-title{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:14px}
.card-title h3{font-size:15px;font-weight:800;color:#fff;display:flex;align-items:center;gap:8px}
.stats{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:10px}
.stat{background:#0b0e17;border:1px solid #1d2333;border-radius:12px;padding:12px 13px;position:relative;overflow:hidden}
.stat::before{content:"";position:absolute;top:0;left:0;right:0;height:2.5px}
.stat.blue::before{background:#3b82f6}.stat.purple::before{background:#8b5cf6}.stat.cyan::before{background:#06b6d4}
.stat.green::before{background:#22c55e}.stat.yellow::before{background:#eab308}.stat.red::before{background:#ef4444}
.stat .label{font-size:11px;color:#94a3b8;font-weight:600}
.stat .value{font-size:22px;font-weight:900;margin-top:4px;color:#fff}
.stat .sub{font-size:10.5px;color:#64748b;margin-top:2px}
.mode-pills{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:14px;background:#0b0e17;padding:5px;border-radius:12px;border:1px solid #1d2333}
.mode-pill{padding:8px 13px;border-radius:9px;border:1px solid transparent;background:transparent;color:#94a3b8;font-size:12px;font-weight:700;cursor:pointer;transition:.15s}
.mode-pill:hover{color:#fff}
.mode-pill.active{background:#1d2538;color:#67e8f9;border-color:rgba(34,211,238,.4)}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;align-items:end}
.field{display:flex;flex-direction:column;gap:5px}
.field label{font-size:11.5px;color:#94a3b8;font-weight:700}
.input,.select{width:100%;padding:10px 12px;border-radius:10px;border:1px solid #263046;background:#0b0e17;color:#fff;font-size:13px;outline:none;transition:.15s}
.input:focus,.select:focus{border-color:#6366f1;box-shadow:0 0 0 3px rgba(99,102,241,.16)}
.stag{font-size:11px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#67e8f9;background:rgba(34,211,238,.10);border:1px solid rgba(34,211,238,.28);padding:3px 9px;border-radius:999px;font-weight:700}
.btn{padding:9px 13px;border-radius:10px;border:none;font-weight:700;font-size:12px;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:6px;transition:.15s;white-space:nowrap}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btn-primary{background:linear-gradient(135deg,#6366f1,#8b5cf6);color:#fff}
.btn-primary:hover{filter:brightness(1.1)}
.btn-cyan{background:linear-gradient(135deg,#0891b2,#06b6d4);color:#fff}
.btn-green{background:rgba(34,197,94,.16);color:#4ade80;border:1px solid rgba(34,197,94,.35)}
.btn-red{background:rgba(239,68,68,.16);color:#f87171;border:1px solid rgba(239,68,68,.35)}
.btn-blue{background:rgba(59,130,246,.16);color:#60a5fa;border:1px solid rgba(59,130,246,.35)}
.btn-yellow{background:rgba(234,179,8,.16);color:#facc15;border:1px solid rgba(234,179,8,.35)}
.btn-pink{background:linear-gradient(135deg,#db2777,#9333ea);color:#fff}
.btn-gray{background:#192030;color:#cbd5e1;border:1px solid #283147}
.btn-gray:hover{background:#232c42;color:#fff}
.btn-full{width:100%;height:39px}
.output-wrap{margin-top:12px;display:flex;flex-direction:column;gap:8px}
.output{width:100%;min-height:84px;max-height:180px;background:#080a10;border:1px solid #232b3e;border-radius:10px;color:#4ade80;padding:10px 12px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;resize:vertical;outline:none}
.output-bar{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.hint{font-size:11.5px;color:#94a3b8;line-height:1.45}
.danger-note{margin-top:10px;padding:10px 12px;border-radius:10px;background:rgba(239,68,68,.09);border:1px solid rgba(239,68,68,.26);color:#fca5a5;font-size:11.5px}
.status-tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px}
.status-tab{padding:7px 12px;border-radius:999px;border:1px solid #263046;background:#0b0e17;color:#94a3b8;font-size:12px;font-weight:700;cursor:pointer}
.status-tab.active{background:rgba(99,102,241,.22);color:#fff;border-color:#6366f1}
.filters{display:grid;grid-template-columns:2fr 1fr 1fr auto auto;gap:8px}
.table-wrap{overflow-x:auto;border:1px solid #1d2333;border-radius:12px;background:#0b0e17}
.keys-scroll{max-height:540px;overflow-y:auto}
table{width:100%;border-collapse:collapse;font-size:12px}
thead th{position:sticky;top:0;background:#131826;color:#94a3b8;text-align:left;padding:10px 11px;font-size:11px;font-weight:800;text-transform:uppercase;letter-spacing:.35px;border-bottom:1px solid #1f273a;z-index:1}
tbody td{padding:9px 11px;border-bottom:1px solid #161c2b;vertical-align:middle}
tbody tr:hover{background:rgba(255,255,255,.02)}
.key{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-weight:800;color:#67e8f9;font-size:12px;cursor:pointer}
.key:hover{text-decoration:underline}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;color:#cbd5e1}
.device{max-width:190px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#cbd5e1;font-size:11px}
.device-count{display:inline-block;margin-top:2px;font-size:10px;padding:1px 6px;border-radius:999px;background:#1b2234;color:#94a3b8;font-weight:700}
.badge{display:inline-block;padding:3px 9px;border-radius:999px;font-size:10.5px;font-weight:800}
.badge.active{background:rgba(34,197,94,.16);color:#4ade80;border:1px solid rgba(34,197,94,.32)}
.badge.unused{background:rgba(59,130,246,.16);color:#60a5fa;border:1px solid rgba(59,130,246,.32)}
.badge.expired{background:rgba(234,179,8,.16);color:#facc15;border:1px solid rgba(234,179,8,.32)}
.badge.banned{background:rgba(239,68,68,.16);color:#f87171;border:1px solid rgba(239,68,68,.32)}
.actions{display:flex;gap:5px;flex-wrap:wrap}
.loading,.empty{text-align:center;color:#64748b;padding:24px!important}
.toast-box{position:fixed;top:16px;right:16px;z-index:9999;display:flex;flex-direction:column;gap:8px;max-width:340px}
.toast-item{background:#161d2f;color:#fff;border:1px solid rgba(99,102,241,.45);padding:10px 14px;border-radius:12px;font-size:12.5px;font-weight:700;box-shadow:0 10px 28px rgba(0,0,0,.45)}
@media(max-width:900px){.stats{grid-template-columns:repeat(3,minmax(0,1fr))}.filters{grid-template-columns:1fr 1fr}}
@media(max-width:560px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}.filters{grid-template-columns:1fr}.nav-tab{min-width:calc(50% - 4px);font-size:12px}}
</style>
</head>
<body>
<div class="toast-box" id="toast_box"></div>
<div class="wrap">
    <div class="header">
        <div class="brand-group">
            <img src="/logo.png" alt="SHOP DHP" style="width:38px;height:38px;border-radius:11px;object-fit:cover;border:1px solid #263049;background:#0b1020;box-shadow:0 0 0 3px rgba(96,165,250,.12)">
            <div class="brand">SHOP DHP · ADMIN</div>
            <span class="ver-pill">v2.6</span>
        </div>
        <div class="headerbtns">
            <button class="btn btn-gray" onclick="loadAll()">🔄 Làm mới</button>
            <a class="linkbtn" href="/seller" target="_blank">🧑‍💼 Panel Seller</a>
            <button class="logout" onclick="location.href='/admin/logout'">Đăng xuất</button>
        </div>
    </div>

    <div class="nav-tabs">
        <button class="nav-tab active" data-pane="pane_keys" onclick="switchPane('pane_keys', this)">🔑 Tạo &amp; Quản Lý Key</button>
        <button class="nav-tab" data-pane="pane_patches" onclick="switchPane('pane_patches', this)">📦 Kho Patch .3105</button>
        <button class="nav-tab" data-pane="pane_sellers" onclick="switchPane('pane_sellers', this)">🧑‍💼 Seller &amp; Cộng Giờ</button>
        <button class="nav-tab" data-pane="pane_security" onclick="switchPane('pane_security', this)">🛡️ Bảo Mật</button>
    </div>

    <!-- TAB 1: KEY -->
    <div class="tab-pane active" id="pane_keys">
        <div class="stats">
            <div class="stat blue"><div class="label">Tổng User</div><div class="value" id="st_users">0</div><div class="sub">Đã kích hoạt</div></div>
            <div class="stat purple"><div class="label">Seller</div><div class="value" id="st_sellers">0</div><div class="sub">Tài khoản bán</div></div>
            <div class="stat cyan"><div class="label">Tổng Key</div><div class="value" id="st_keys">0</div><div class="sub">Toàn hệ thống</div></div>
            <div class="stat green"><div class="label">Đang Active</div><div class="value" id="st_active">0</div><div class="sub">Đang hoạt động</div></div>
            <div class="stat yellow"><div class="label">Chưa Dùng</div><div class="value" id="st_unused">0</div><div class="sub">Sẵn sàng cấp</div></div>
            <div class="stat red"><div class="label">Hết Hạn / Khoá</div><div class="value" id="st_locked">0</div><div class="sub" id="st_locked_sub">Cần kiểm tra</div></div>
            <div class="stat blue"><div class="label">Đã Kích Hoạt</div><div class="value" id="st_activated">0</div><div class="sub">Thiết bị đang dùng</div></div>
            <div class="stat yellow"><div class="label">Tạo Hôm Nay</div><div class="value" id="st_today">0</div><div class="sub">Key mới trong ngày</div></div>
        </div>

        <div class="card">
            <div class="card-title">
                <h3>✨ Tạo Key Mới</h3>
                <span class="stag" id="key_format_tag">IPAXXXXXXXXXXXXXXXX</span>
            </div>

            <div class="mode-pills">
                <button class="mode-pill active" data-mode="auto" onclick="setCreateMode('auto', this)">🎲 Random chuẩn</button>
                <button class="mode-pill" data-mode="prefix" onclick="setCreateMode('prefix', this)">🔤 Tiền tố tuỳ chọn</button>
                <button class="mode-pill" data-mode="custom" onclick="setCreateMode('custom', this)">✍️ Nhập tay tự do</button>
                <button class="mode-pill" data-mode="hours" onclick="setCreateMode('hours', this)">⏱️ Số giờ tuỳ chỉnh</button>
            </div>

            <div class="form-grid">
                <div class="field" id="f_prefix" style="display:none">
                    <label>Tiền tố key</label>
                    <input class="input" id="k_prefix" placeholder="VD: IPAVIP hoặc DHP">
                </div>
                <div class="field" id="f_custom" style="display:none">
                    <label>Key tự do (1 key/lần)</label>
                    <input class="input" id="k_custom" placeholder="VD: IPASHOPDHP9999">
                </div>
                <div class="field" id="f_duration">
                    <label>Thời hạn key</label>
                    <select class="select" id="k_duration">
                        <option value="1h">1 giờ</option>
                        <option value="2h">2 giờ</option>
                        <option value="1d" selected>1 ngày</option>
                        <option value="7d">1 tuần</option>
                        <option value="1m">1 tháng</option>
                        <option value="3m">3 tháng</option>
                        <option value="1y">1 năm</option>
                        <option value="permanent">Vĩnh viễn</option>
                    </select>
                </div>
                <div class="field" id="f_hours" style="display:none">
                    <label>Số giờ tuỳ chỉnh</label>
                    <input class="input" id="k_hours" type="number" min="0.5" step="0.5" value="5" placeholder="VD: 5">
                </div>
                <div class="field" id="f_qty">
                    <label>Số lượng key</label>
                    <input class="input" id="k_qty" type="number" min="1" max="10000" value="1">
                </div>
                <div class="field">
                    <label>Số thiết bị / key</label>
                    <input class="input" id="k_devices" type="number" min="1" value="1">
                </div>
                <div class="field">
                    <button class="btn btn-primary btn-full" onclick="createUnifiedKeys()">🔑 Tạo Key</button>
                </div>
            </div>

            <div class="output-wrap">
                <textarea id="out_keys" class="output" readonly placeholder="Key vừa tạo (dạng IPAXXXXXXXXXXXXXXXX) sẽ hiển thị ở đây..."></textarea>
                <div class="output-bar">
                    <span class="hint" id="create_hint">Key tạo xong dùng được ngay — <b>thời hạn chỉ bắt đầu tính từ lúc kích hoạt</b> trên thiết bị.</span>
                    <div class="actions">
                        <span class="stag" id="out_count">0 key</span>
                        <button class="btn btn-gray" onclick="copyOut('out_keys')">📋 Sao chép</button>
                    </div>
                </div>
            </div>
        </div>

        <div class="card">
            <div class="card-title">
                <h3>📋 Danh Sách Key <span id="key_total" style="color:#64748b;font-size:12px">(0)</span></h3>
                <div class="actions">
                    <button class="btn btn-gray" onclick="loadKeys()">🔄 Làm mới</button>
                    <button class="btn btn-red" onclick="deleteAllKeys()">🗑️ Xoá all key</button>
                </div>
            </div>

            <div class="status-tabs">
                <button class="status-tab active" data-status="all" onclick="setStatus('all',this)">Tất cả</button>
                <button class="status-tab" data-status="active" onclick="setStatus('active',this)">Đang Active</button>
                <button class="status-tab" data-status="unused" onclick="setStatus('unused',this)">Chưa dùng</button>
                <button class="status-tab" data-status="expired" onclick="setStatus('expired',this)">Hết hạn</button>
                <button class="status-tab" data-status="banned" onclick="setStatus('banned',this)">Đã khoá</button>
            </div>

            <div class="filters">
                <input class="input" id="filter_q" placeholder="Tìm key / IP / thiết bị / seller" onkeydown="if(event.key==='Enter')loadKeys()">
                <select class="select" id="filter_type"><option value="all">-- Tất cả loại --</option></select>
                <select class="select" id="filter_seller"><option value="all">-- Tất cả người tạo --</option></select>
                <button class="btn btn-primary" onclick="loadKeys()">🔎 Lọc</button>
                <button class="btn btn-gray" onclick="resetFilters()">Xoá lọc</button>
            </div>

            <div class="table-wrap keys-scroll" style="margin-top:12px">
                <table>
                    <thead>
                        <tr>
                            <th>Key (bấm để copy)</th><th>Thời hạn</th><th>Trạng thái</th>
                            <th>Thiết bị</th><th>Người tạo</th><th>Hết hạn</th><th>Hành động</th>
                        </tr>
                    </thead>
                    <tbody id="keys_body"><tr><td colspan="7" class="loading">Đang tải dữ liệu...</td></tr></tbody>
                </table>
            </div>
        </div>
    </div>

    <!-- TAB 2: KHO PATCH .3105 -->
    <div class="tab-pane" id="pane_patches">
        <div class="card">
            <div class="card-title">
                <h3>📦 Kho File Patch .3105 Trên VPS</h3>
                <div class="actions">
                    <span class="stag" id="patch_ready_badge">0/13 sẵn sàng</span>
                    <button class="btn btn-gray" onclick="loadPatches()">🔄 Làm mới</button>
                </div>
            </div>

            <div class="form-grid" style="margin-bottom:12px">
                <div class="field">
                    <label>Chức năng cần cập nhật</label>
                    <select class="select" id="patch_target_key">
                        <option value="auto">✨ Tự động nhận diện theo tên file</option>
                    </select>
                </div>
                <div class="field">
                    <label>Chọn file .3105 mới</label>
                    <input class="input" id="patch_file_input" type="file" accept=".3105,.3106,.dat">
                </div>
                <div class="field">
                    <label>Tab hiển thị trên app (nếu là gói mới)</label>
                    <select class="select" id="patch_new_tab">
                        <option value="Proxy">Proxy</option>
                        <option value="Định vị">Định vị</option>
                        <option value="Mod FFVN">Mod FFVN</option>
                        <option value="Antiband">Antiband</option>
                    </select>
                </div>
                <div class="field">
                    <button class="btn btn-cyan btn-full" onclick="uploadPatch()">⬆️ Tải lên VPS</button>
                </div>
            </div>
            <div class="hint" style="margin-bottom:10px">
                File <b>.3105</b> nằm trên VPS, không nhúng trong IPA — cập nhật ở đây là mọi máy khách nhận bản mới ngay (app so SHA-256 rồi tự tải), <b>không cần build lại IPA</b>.
            </div>

            <div class="form-grid" style="margin-bottom:12px;border-top:1px dashed #1f2536;padding-top:12px">
                <div class="field">
                    <label>Tên gói patch mới</label>
                    <input class="input" id="patch_new_name" placeholder="VD: FFVN Định vị súng - Xanh">
                </div>
                <div class="field">
                    <label>Nhóm (group)</label>
                    <select class="select" id="patch_new_group">
                        <option value="assetindex">assetindex (Proxy / Aim / Mod)</option>
                        <option value="shaders">shaders (Định vị)</option>
                        <option value="mod">mod (Mod FFVN)</option>
                        <option value="antiband">antiband (Antiband)</option>
                    </select>
                </div>
                <div class="field">
                    <button class="btn btn-primary btn-full" onclick="addPatchEntry()">➕ Thêm gói vào danh mục</button>
                </div>
            </div>

            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>Chức năng</th><th>Tab App</th><th>File trên VPS</th><th>Dung lượng</th><th>SHA-256</th><th>Định dạng</th><th>Trạng thái</th><th>Hành động</th>
                        </tr>
                    </thead>
                    <tbody id="patches_body"><tr><td colspan="8" class="loading">Đang tải danh sách patch...</td></tr></tbody>
                </table>
            </div>
        </div>
    </div>

    <!-- TAB 3: SELLER & CỘNG GIỜ -->
    <div class="tab-pane" id="pane_sellers">
        <div class="card">
            <div class="card-title">
                <h3>🧑‍💼 Quản Lý Tài Khoản Seller</h3>
                <button class="btn btn-gray" onclick="loadSellers()">🔄 Làm mới</button>
            </div>

            <div class="form-grid" style="margin-bottom:12px">
                <div class="field"><label>Tài khoản</label><input class="input" id="seller_username" placeholder="VD: seller01"></div>
                <div class="field"><label>Mật khẩu</label><input class="input" id="seller_password" placeholder="Nhập mật khẩu"></div>
                <div class="field"><label>Thời hạn (ngày, 0 = vĩnh viễn)</label><input class="input" id="seller_days" type="number" min="0" value="30"></div>
                <div class="field"><button class="btn btn-primary btn-full" onclick="createSeller()">➕ Tạo Seller</button></div>
            </div>
            <div id="seller_create_msg" class="hint" style="margin-bottom:10px"></div>

            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>Tên Seller</th><th>UID</th><th>Còn hôm nay</th><th>Trạng thái</th><th>Hết hạn</th><th>Ngày tạo</th><th>Hành động</th>
                        </tr>
                    </thead>
                    <tbody id="sellers_body"><tr><td colspan="7" class="loading">Đang tải...</td></tr></tbody>
                </table>
            </div>
        </div>

        <div class="card">
            <div class="card-title"><h3>⏰ Cộng Thời Gian Cho ALL Key</h3></div>
            <div class="form-grid">
                <div class="field">
                    <label>Thời gian cộng</label>
                    <select class="select" id="extend_unit">
                        <option value="1h">1 giờ</option>
                        <option value="2h" selected>2 giờ</option>
                        <option value="1d">1 ngày</option>
                        <option value="7d">1 tuần</option>
                        <option value="1m">1 tháng</option>
                        <option value="3m">3 tháng</option>
                        <option value="1y">1 năm</option>
                        <option value="permanent">Vĩnh viễn</option>
                    </select>
                </div>
                <div class="field"><label>Số lần cộng</label><input class="input" id="extend_multiplier" type="number" min="1" value="1"></div>
                <div class="field">
                    <label>Loại key</label>
                    <select class="select" id="extend_type"><option value="all">-- Tất cả --</option><option value="vip">KEY IPA Proxy - DHP</option></select>
                </div>
                <div class="field">
                    <label>Lọc thời hạn hiện tại</label>
                    <select class="select" id="extend_current_duration">
                        <option value="all">-- Tất cả --</option>
                        <option value="1h">1 giờ</option><option value="2h">2 giờ</option>
                        <option value="1d">1 ngày</option><option value="7d">1 tuần</option>
                        <option value="1m">1 tháng</option><option value="3m">3 tháng</option>
                        <option value="1y">1 năm</option><option value="permanent">Vĩnh viễn</option>
                    </select>
                </div>
                <div class="field">
                    <label>Áp dụng cho</label>
                    <select class="select" id="extend_activity">
                        <option value="all">Tất cả</option>
                        <option value="active">Chỉ key đang Active</option>
                        <option value="unused">Chỉ key chưa dùng</option>
                    </select>
                </div>
                <div class="field"><button class="btn btn-pink btn-full" onclick="bulkExtend()">➕ Cộng ALL</button></div>
            </div>
            <div class="danger-note">⚠️ Hành động này cộng thời gian ngay cho toàn bộ key khớp bộ lọc và không thể hoàn tác.</div>
        </div>
    </div>

    <!-- TAB 4: BẢO MẬT -->
    <div class="tab-pane" id="pane_security">
        <div class="card">
            <div class="card-title">
                <h3>🛡️ Bảo Mật &amp; Kill Switch</h3>
                <span id="sec_badge" class="badge active">ĐANG MỞ</span>
            </div>

            <div class="stats" style="grid-template-columns:repeat(3,minmax(0,1fr));margin-bottom:14px">
                <div class="stat red"><div class="label">Thiết bị đáng ngờ</div><div class="value" id="sec_suspects">0</div><div class="sub">Token sai / can thiệp</div></div>
                <div class="stat yellow"><div class="label">Sự kiện ghi nhận</div><div class="value" id="sec_events_count">0</div><div class="sub">Nhật ký bảo mật</div></div>
                <div class="stat cyan"><div class="label">Phiên bản</div><div class="value" id="sec_version">3.1</div><div class="sub">Server-VPS Patch</div></div>
            </div>

            <div class="field" style="margin-bottom:10px">
                <label>Câu thông báo hiện trên app khi đóng hệ thống</label>
                <input class="input" id="kill_message" placeholder="Hệ thống đang bảo trì...">
            </div>

            <div class="actions">
                <button class="btn btn-red" onclick="setKill(true)">🔒 ĐÓNG TOÀN BỘ APP</button>
                <button class="btn btn-green" onclick="setKill(false)">🔓 MỞ LẠI BÌNH THƯỜNG</button>
                <button class="btn btn-gray" onclick="loadSecurity()">🔄 Làm mới</button>
                <button class="btn btn-gray" onclick="clearEvents()">🧹 Xoá nhật ký</button>
            </div>
        </div>

        <div class="card">
            <div class="card-title">
                <h3>🚫 Quản Lý Ban UID Thiết Bị</h3>
                <div class="actions">
                    <span class="stag" id="uid_ban_count">0 UID</span>
                    <button class="btn btn-gray" onclick="loadBannedUids()">🔄 Làm mới</button>
                </div>
            </div>

            <div class="form-grid" style="margin-bottom:12px">
                <div class="field">
                    <label>UID thiết bị cần ban</label>
                    <input class="input" id="ban_uid_input" placeholder="Dán Device UID của khách...">
                </div>
                <div class="field">
                    <label>Thông báo hiện trên máy khách</label>
                    <input class="input" id="ban_uid_reason" value="UID của bạn đã bị Admin ban, vui lòng liên hệ để được hỗ trợ nhé!">
                </div>
                <div class="field">
                    <button class="btn btn-red btn-full" onclick="banUidFromForm()">🚫 Ban UID</button>
                </div>
            </div>

            <div class="table-wrap">
                <table>
                    <thead><tr><th>UID Thiết Bị</th><th>Thông Báo</th><th>Người Ban</th><th>Thời Gian</th><th>Hành Động</th></tr></thead>
                    <tbody id="uids_body"><tr><td colspan="5" class="loading">Đang tải...</td></tr></tbody>
                </table>
            </div>
        </div>

        <div class="card">
            <div class="card-title"><h3>📜 Nhật Ký Bảo Mật <span style="color:#64748b;font-size:11px">(60 sự kiện gần nhất)</span></h3></div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>Thời gian</th><th>Loại</th><th>Key</th><th>UDID</th><th>IP</th><th>Chi tiết</th></tr></thead>
                    <tbody id="sec_body"><tr><td colspan="6" class="loading">Đang tải...</td></tr></tbody>
                </table>
            </div>
        </div>
    </div>

    <div style="text-align:center;color:#475569;font-size:11px;padding:6px">SHOP DHP · Admin Panel v2.4 (/admin · /admin/dashboard)</div>
</div>

<script>
let currentStatus = "all";
let createMode = "auto";

function toast(msg){
    const box = document.getElementById("toast_box");
    const el = document.createElement("div");
    el.className = "toast-item";
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(()=>{ el.remove(); }, 3200);
}

function switchPane(id, btn){
    document.querySelectorAll(".tab-pane").forEach(p=>p.classList.remove("active"));
    document.querySelectorAll(".nav-tab").forEach(b=>b.classList.remove("active"));
    const pane = document.getElementById(id);
    if(pane) pane.classList.add("active");
    if(btn) btn.classList.add("active");
    if(id === "pane_patches") loadPatches();
    if(id === "pane_sellers") loadSellers();
    if(id === "pane_security") { loadSecurity(); loadBannedUids(); }
}

function setCreateMode(mode, btn){
    createMode = mode;
    document.querySelectorAll(".mode-pill").forEach(b=>b.classList.remove("active"));
    if(btn) btn.classList.add("active");
    document.getElementById("f_prefix").style.display = mode === "prefix" ? "flex" : "none";
    document.getElementById("f_custom").style.display = mode === "custom" ? "flex" : "none";
    document.getElementById("f_duration").style.display = mode === "hours" ? "none" : "flex";
    document.getElementById("f_hours").style.display = mode === "hours" ? "flex" : "none";
    document.getElementById("f_qty").style.display = mode === "custom" ? "none" : "flex";
    const tag = document.getElementById("key_format_tag");
    const hint = document.getElementById("create_hint");
    if(mode === "auto"){
        tag.textContent = "IPAXXXXXXXXXXXXXXXX";
        hint.innerHTML = "Key tạo xong dùng được ngay — <b>thời hạn chỉ bắt đầu tính từ lúc kích hoạt</b> trên thiết bị.";
    } else if(mode === "prefix"){
        tag.textContent = "PREFIX + 16 KÝ TỰ";
        hint.innerHTML = "Nhập tiền tố tuỳ chọn, phần đuôi 16 ký tự tự động sinh (VD: <b>VIP</b> → <b>VIPXXXXXXXXXXXXXXXX</b>).";
    } else if(mode === "custom"){
        tag.textContent = "NHẬP TAY (1 KEY)";
        hint.innerHTML = "Giữ nguyên chuỗi bạn nhập (chữ in hoa, số, dấu - hoặc _).";
    } else {
        tag.textContent = "IPAXXXXXXXXXXXXXXXX · GIỜ TUỲ CHỈNH";
        hint.innerHTML = "Nhập số giờ bất kỳ (VD: 5, 12.5, 36...) — đồng hồ chạy từ lúc kích hoạt.";
    }
}

async function api(url, options={}){
    const headers = options.body instanceof FormData ? {} : {"Content-Type":"application/json"};
    const response = await fetch(url, Object.assign({credentials:"same-origin", headers}, options));
    const contentType = response.headers.get("content-type") || "";
    if(!contentType.includes("application/json")){
        if(response.status === 401 || response.redirected) throw new Error("Phiên đăng nhập đã hết hạn, vui lòng đăng nhập lại.");
        throw new Error("Phản hồi không hợp lệ (mã " + response.status + ")");
    }
    const payload = await response.json();
    if(response.status === 401) throw new Error(payload.error || "Phiên đăng nhập đã hết hạn");
    return payload;
}
async function post(url, data={}){ return api(url, {method:"POST", body:JSON.stringify(data)}); }

function legacyCopy(text){
    // Fallback cho trình duyệt không có clipboard API / chạy trên HTTP (không phải https)
    try{
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.top = "-2000px";
        ta.style.left = "-2000px";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        ta.setSelectionRange(0, text.length);
        const ok = document.execCommand("copy");
        ta.remove();
        return ok;
    } catch(e){ return false; }
}
function copyText(text, label="Đã sao chép"){
    text = String(text == null ? "" : text);
    if(!text.trim()){ toast("⚠️ Chưa có nội dung để sao chép"); return; }
    const done = ()=>toast("✅ " + label);
    if(navigator.clipboard && window.isSecureContext){
        navigator.clipboard.writeText(text).then(done).catch(()=>{
            if(legacyCopy(text)) done();
            else toast("⚠️ Trình duyệt chặn copy — bấm giữ vào ô chữ rồi chọn Sao chép");
        });
    } else {
        if(legacyCopy(text)) done();
        else toast("⚠️ Trình duyệt chặn copy — bấm giữ vào ô chữ rồi chọn Sao chép");
    }
}
function copyOut(id){
    const el = document.getElementById(id);
    const val = (el?.value || "").trim();
    if(!val){ toast("⚠️ Chưa có key nào để sao chép — tạo key trước đã"); return; }
    if(el){ el.focus(); el.select(); }
    copyText(val, "Đã sao chép danh sách key");
}

async function createUnifiedKeys(){
    const out = document.getElementById("out_keys");
    const devices = Math.max(1, parseInt(document.getElementById("k_devices").value) || 1);
    let body = { max_devices: devices };

    if(createMode === "auto"){
        body.mode = "auto";
        body.time_value = document.getElementById("k_duration").value;
        body.qty = Math.max(1, parseInt(document.getElementById("k_qty").value) || 1);
    } else if(createMode === "prefix"){
        const prefix = document.getElementById("k_prefix").value.trim();
        if(!prefix){ toast("⚠️ Vui lòng nhập tiền tố key"); return; }
        body.mode = "prefix";
        body.prefix = prefix;
        body.time_value = document.getElementById("k_duration").value;
        body.qty = Math.max(1, parseInt(document.getElementById("k_qty").value) || 1);
    } else if(createMode === "custom"){
        const customKey = document.getElementById("k_custom").value.trim();
        if(!customKey){ toast("⚠️ Vui lòng nhập key tự do"); return; }
        body.mode = "custom";
        body.custom_key = customKey;
        body.time_value = document.getElementById("k_duration").value;
        body.qty = 1;
    } else {
        const hours = parseFloat(document.getElementById("k_hours").value);
        if(!hours || hours <= 0){ toast("⚠️ Vui lòng nhập số giờ hợp lệ"); return; }
        body.mode = "auto";
        body.time_value = "custom_hours";
        body.custom_hours = hours;
        body.qty = Math.max(1, parseInt(document.getElementById("k_qty").value) || 1);
    }

    out.value = "Đang tạo key...";
    try{
        const result = await post("/admin/api/keys/create_custom", body);
        if(!result.ok){ out.value = result.error || "Không tạo được key"; toast("⚠️ " + out.value); return; }
        const keys = result.keys || [];
        out.value = keys.join("\n");
        document.getElementById("out_count").textContent = keys.length + " key";
        toast("✅ Đã tạo " + keys.length + " key");
        await Promise.all([loadStats(), loadKeys()]);
    } catch(e){ out.value = "Lỗi: " + e.message; toast("⚠️ " + e.message); }
}

function setStatus(status, el){
    currentStatus = status;
    document.querySelectorAll(".status-tab").forEach(x=>x.classList.remove("active"));
    if(el) el.classList.add("active");
    loadKeys();
}
function resetFilters(){
    document.getElementById("filter_q").value = "";
    document.getElementById("filter_type").value = "all";
    document.getElementById("filter_seller").value = "all";
    currentStatus = "all";
    document.querySelectorAll(".status-tab").forEach(x=>x.classList.remove("active"));
    const first = document.querySelector(".status-tab[data-status='all']");
    if(first) first.classList.add("active");
    loadKeys();
}
async function loadKeys(){
    const body = document.getElementById("keys_body");
    try{
        const q = document.getElementById("filter_q").value.trim();
        const type = document.getElementById("filter_type").value;
        const seller = document.getElementById("filter_seller").value;
        const params = new URLSearchParams({ q, status: currentStatus, type, seller });
        const data = await api("/admin/api/keys/all?" + params.toString());
        if(!data.ok) throw new Error(data.error || "Không tải được key");
        document.getElementById("key_total").textContent = "(" + (data.total || 0) + ")";
        syncFilterOptions("filter_type", data.types || [], "-- Tất cả loại --");
        syncFilterOptions("filter_seller", data.sellers || [], "-- Tất cả người tạo --");
        renderKeys(data.items || []);
    } catch(e){
        body.innerHTML = `<tr><td colspan="8" class="empty">❌ ${escapeHtml(e.message)}</td></tr>`;
    }
}
function syncFilterOptions(id, list, placeholder){
    const sel = document.getElementById(id);
    if(!sel) return;
    const prev = sel.value;
    // v2.6: API trả về object {code,name} -> hiển thị tên, giá trị là mã (tránh lỗi [object Object])
    const opts = (list || []).map(v => (v && typeof v === "object")
        ? { value: String(v.code ?? v.value ?? v.name ?? ""), label: String(v.name ?? v.label ?? v.code ?? "") }
        : { value: String(v), label: String(v) }
    ).filter(o => o.value !== "");
    sel.innerHTML = `<option value="all">${placeholder}</option>` + opts.map(o=>`<option value="${escapeHtml(o.value)}">${escapeHtml(o.label)}</option>`).join("");
    if(opts.some(o => o.value === prev)) sel.value = prev;
}
function renderKeys(items){
    const body = document.getElementById("keys_body");
    if(!items.length){ body.innerHTML = `<tr><td colspan="8" class="empty">Không có key nào phù hợp.</td></tr>`; return; }
    body.innerHTML = items.map(item=>{
        const sc = {active:"active",unused:"unused",expired:"expired",banned:"banned"}[item.status] || "banned";
        const st = {active:"Đang Active",unused:"Chờ kích hoạt",expired:"Hết hạn",banned:"Đã khoá"}[item.status] || item.status;
        const devList = (item.devices && item.devices.length) ? item.devices.join(" | ") : "-";
        const kEsc = escapeJs(item.key);
        const firstUdid = (item.devices && item.devices.length) ? String(item.devices[0]).split(" (")[0].trim() : "";
        const banBtn = item.banned
            ? `<button class="btn btn-green" onclick="unbanKey('${kEsc}')">Mở</button>`
            : `<button class="btn btn-red" onclick="banKey('${kEsc}')">Khoá</button>`;
        const banUidBtn = firstUdid
            ? `<button class="btn btn-yellow" onclick="quickBanUid('${escapeJs(firstUdid)}')" title="Ban thẳng UID thiết bị này">Ban UID</button>`
            : "";
        return `<tr>
            <td><div class="key" title="Bấm để sao chép" onclick="copyText('${kEsc}','Đã copy ${kEsc}')">${escapeHtml(item.key)}</div></td>
            <td>${escapeHtml(item.duration_label || "-")}</td>
            <td><span class="badge ${sc}">${escapeHtml(st)}</span></td>
            <td><div class="device" title="${escapeHtml(devList)}">${escapeHtml(devList)}</div><span class="device-count">${item.device_count||0}/${item.max_devices||1}</span></td>
            <td>${escapeHtml(item.created_by || "-")}</td>
            <td class="mono" title="${escapeHtml(item.expires || "-")}">${escapeHtml(item.countdown || "Chờ kích hoạt")}</td>
            <td><div class="actions">
                ${banBtn}
                ${banUidBtn}
                <button class="btn btn-blue" onclick="resetKey('${kEsc}')">Reset</button>
                <button class="btn btn-gray" onclick="deleteKey('${kEsc}')">Xoá</button>
            </div></td>
        </tr>`;
    }).join("");
}
async function banKey(key){
    if(!confirm("Khoá key " + key + "?")) return;
    const r = await post("/admin/api/keys/ban", { keys:[key], reason:"Key đã bị admin khoá do vi phạm quy định." });
    if(!r.ok) return toast("⚠️ " + (r.error || "Lỗi"));
    toast("🔒 Đã khoá " + key); await Promise.all([loadStats(), loadKeys()]);
}
async function unbanKey(key){
    const r = await post("/admin/api/keys/unban", { keys:[key] });
    if(!r.ok) return toast("⚠️ " + (r.error || "Lỗi"));
    toast("🔓 Đã mở khoá " + key); await Promise.all([loadStats(), loadKeys()]);
}
async function resetKey(key){
    if(!confirm("Reset thiết bị của key " + key + "?")) return;
    const r = await post("/admin/api/keys/reset", { key });
    if(!r.ok) return toast("⚠️ " + (r.error || "Lỗi"));
    toast("↺ Đã reset " + key); await Promise.all([loadStats(), loadKeys()]);
}
async function deleteKey(key){
    if(!confirm("Xoá vĩnh viễn key " + key + "?")) return;
    const r = await post("/admin/api/keys/delete", { key });
    if(!r.ok) return toast("⚠️ " + (r.error || "Lỗi"));
    toast("🗑️ Đã xoá " + key); await Promise.all([loadStats(), loadKeys()]);
}
async function deleteAllKeys(){
    if(!confirm("XOÁ TOÀN BỘ KEY TRONG HỆ THỐNG?\nHành động này không thể hoàn tác!")) return;
    const r = await post("/admin/api/keys/delete_all", {});
    if(!r.ok) return toast("⚠️ " + (r.error || "Lỗi"));
    toast("🗑️ Đã xoá toàn bộ key"); await Promise.all([loadStats(), loadKeys()]);
}

function formatBytes(b){
    if(!b) return "-";
    if(b >= 1048576) return (b/1048576).toFixed(2) + " MB";
    return (b/1024).toFixed(1) + " KB";
}
async function loadPatches(){
    const body = document.getElementById("patches_body");
    try{
        const data = await api("/admin/api/patches/list");
        if(!data.ok) throw new Error(data.error || "Không tải được danh sách patch");
        const list = data.patches || [];
        document.getElementById("patch_ready_badge").textContent = `${data.available_count || 0}/${data.total || list.length} sẵn sàng`;
        const sel = document.getElementById("patch_target_key");
        const prev = sel.value;
        sel.innerHTML = `<option value="auto">✨ Tự động nhận diện theo tên file</option>` + list.map(p=>`<option value="${escapeHtml(p.key)}">[${escapeHtml(p.tab)}] ${escapeHtml(p.name)}</option>`).join("");
        if(prev) sel.value = prev;
        body.innerHTML = list.map(p=>{
            const badge = p.available ? `<span class="badge active">Sẵn sàng</span>` : `<span class="badge banned">Chưa có</span>`;
            const fmt = (p.format || "").toLowerCase();
            const fmtBadge = !p.available ? `<span class="hint">-</span>`
                : fmt === "3105pkg" ? `<span class="badge active" title="Gói chuẩn của app — app tải về dùng được ngay">✅ Chuẩn app</span>`
                : fmt === "raw" ? `<span class="badge banned" title="File gốc chưa đóng gói 3105PATCH — app sẽ không dùng được, cần đóng gói lại trong app rồi upload lại">⚠️ Raw (chưa đóng gói)</span>`
                : `<span class="badge banned">? Không nhận diện</span>`;
            const sha = p.sha256 ? p.sha256.slice(0, 14) + "…" : "-";
            const delBtn = p.available ? `<button class="btn btn-red" onclick="deletePatch('${escapeJs(p.key)}','${escapeJs(p.name)}')">Xoá</button>` : `<span class="hint">-</span>`;
            return `<tr>
                <td><b>${escapeHtml(p.name)}</b></td>
                <td><span class="stag">${escapeHtml(p.tab)}</span></td>
                <td class="mono">${escapeHtml(p.key)}.3105</td>
                <td class="mono">${formatBytes(p.size)}</td>
                <td class="mono" title="${escapeHtml(p.sha256||'')}">${escapeHtml(sha)}</td>
                <td>${fmtBadge}</td>
                <td>${badge}</td>
                <td>${delBtn}</td>
            </tr>`;
        }).join("");
    } catch(e){ body.innerHTML = `<tr><td colspan="8" class="empty">❌ ${escapeHtml(e.message)}</td></tr>`; }
}
async function uploadPatch(){
    const fileInput = document.getElementById("patch_file_input");
    const targetKey = document.getElementById("patch_target_key").value;
    if(!fileInput.files || !fileInput.files.length){ toast("⚠️ Vui lòng chọn file .3105"); return; }
    const form = new FormData();
    form.append("key", targetKey);
    form.append("file", fileInput.files[0]);
    form.append("name", (document.getElementById("patch_new_name")?.value || "").trim());
    form.append("tab", document.getElementById("patch_new_tab")?.value || "Proxy");
    form.append("group", document.getElementById("patch_new_group")?.value || "assetindex");
    try{
        const res = await api("/admin/api/patches/upload", { method:"POST", body: form });
        if(!res.ok){ toast("⚠️ " + (res.error || "Upload thất bại")); return; }
        fileInput.value = "";
        const nm = document.getElementById("patch_new_name"); if(nm) nm.value = "";
        const fmtd = (res.patch?.format || "").toLowerCase();
        const base = (res.created ? "✅ Đã thêm gói mới: " : "✅ Đã cập nhật ") + (res.patch?.name || "patch");
        toast(fmtd === "raw" ? base + " — ⚠️ file RAW, app KHÔNG dùng được: hãy đóng gói trong app rồi upload lại bản .3105 chuẩn." : base);
        await loadPatches();
    } catch(e){ toast("⚠️ " + e.message); }
}
async function addPatchEntry(){
    const name = (document.getElementById("patch_new_name")?.value || "").trim();
    if(!name){ toast("⚠️ Nhập tên gói patch trước"); return; }
    try{
        const res = await post("/admin/api/patches/add", {
            name,
            tab: document.getElementById("patch_new_tab")?.value || "Proxy",
            group: document.getElementById("patch_new_group")?.value || "assetindex",
        });
        if(!res.ok){ toast("⚠️ " + (res.error || "Không thêm được")); return; }
        document.getElementById("patch_new_name").value = "";
        toast("➕ Đã thêm gói: " + (res.patch?.name || name));
        await loadPatches();
    } catch(e){ toast("⚠️ " + e.message); }
}
async function deletePatch(key, name){
    if(!confirm("Xoá file patch " + name + " khỏi VPS?")) return;
    try{
        const res = await post("/admin/api/patches/delete", { key });
        if(!res.ok){ toast("⚠️ " + (res.error || "Không xoá được")); return; }
        toast("🗑️ Đã xoá " + name);
        await loadPatches();
    } catch(e){ toast("⚠️ " + e.message); }
}

async function loadSellers(){
    const body = document.getElementById("sellers_body");
    try{
        const data = await api("/admin/api/sellers/all");
        if(!data.ok) throw new Error(data.error || "Không tải được seller");
        const items = data.items || [];
        if(!items.length){ body.innerHTML = `<tr><td colspan="8" class="empty">Chưa có tài khoản seller nào.</td></tr>`; return; }
        body.innerHTML = items.map(s=>{
            const uEsc = escapeJs(s.username);
            const stBadge = s.banned ? `<span class="badge banned">Đã khoá</span>` : (s.expired ? `<span class="badge expired">Hết hạn</span>` : `<span class="badge active">Hoạt động</span>`);
            return `<tr>
                <td><b>${escapeHtml(s.username)}</b></td>
                <td class="mono">${escapeHtml(s.uid || s.id)}</td>
                <td class="mono">${s.remaining_today ?? 0}/${s.daily_quota ?? 500}</td>
                <td>${stBadge}</td>
                <td class="mono">${escapeHtml(s.expires_at || "Vĩnh viễn")}</td>
                <td class="mono">${escapeHtml(s.created_at || "-")}</td>
                <td><div class="actions">
                    <button class="btn ${s.banned ? 'btn-green' : 'btn-yellow'}" onclick="toggleSellerBan('${uEsc}', ${s.banned ? 'false' : 'true'})">${s.banned ? 'Mở' : 'Khoá'}</button>
                    <button class="btn btn-red" onclick="banSellerKeys('${uEsc}')">Khoá key</button>
                    <button class="btn btn-gray" onclick="deleteSeller('${uEsc}')">Xoá</button>
                </div></td>
            </tr>`;
        }).join("");
    } catch(e){ body.innerHTML = `<tr><td colspan="8" class="empty">❌ ${escapeHtml(e.message)}</td></tr>`; }
}
async function createSeller(){
    const username = document.getElementById("seller_username").value.trim();
    const password = document.getElementById("seller_password").value.trim();
    const days = parseInt(document.getElementById("seller_days").value);
    const msg = document.getElementById("seller_create_msg");
    if(!username || !password){ msg.textContent = "⚠️ Nhập đủ tài khoản và mật khẩu."; return; }
    try{
        const r = await post("/admin/api/sellers/create", { username, password, days: isNaN(days) ? 30 : days });
        if(!r.ok){ msg.textContent = "❌ " + (r.error || "Không tạo được"); return; }
        document.getElementById("seller_username").value = "";
        document.getElementById("seller_password").value = "";
        msg.textContent = "✅ Đã tạo seller " + username;
        toast("✅ Đã tạo seller " + username);
        await Promise.all([loadStats(), loadSellers()]);
    } catch(e){ msg.textContent = "❌ " + e.message; }
}
async function toggleSellerBan(username, banned){
    const r = await post("/admin/api/sellers/toggle_ban", { username, banned });
    if(!r.ok) return toast("⚠️ " + (r.error || "Lỗi"));
    toast(banned ? "🔒 Đã khoá seller " + username : "🔓 Đã mở seller " + username);
    await loadSellers();
}
async function banSellerKeys(username){
    if(!confirm("Khoá toàn bộ key do seller " + username + " tạo?")) return;
    const r = await post("/admin/api/sellers/ban_keys", { username });
    if(!r.ok) return toast("⚠️ " + (r.error || "Lỗi"));
    toast("🔒 Đã khoá toàn bộ key của " + username);
    await Promise.all([loadStats(), loadKeys()]);
}
async function deleteSeller(username){
    if(!confirm("Xoá tài khoản seller " + username + "?")) return;
    const r = await post("/admin/api/sellers/delete", { username });
    if(!r.ok) return toast("⚠️ " + (r.error || "Lỗi"));
    toast("🗑️ Đã xoá seller " + username);
    await Promise.all([loadStats(), loadSellers()]);
}
async function bulkExtend(){
    const unit = document.getElementById("extend_unit").value;
    const multiplier = Math.max(1, parseInt(document.getElementById("extend_multiplier").value) || 1);
    const type = document.getElementById("extend_type").value;
    const currentDuration = document.getElementById("extend_current_duration").value;
    const activity = document.getElementById("extend_activity").value;
    if(!confirm("Xác nhận cộng thời gian cho tất cả key khớp bộ lọc?")) return;
    try{
        const r = await post("/admin/api/keys/bulk_extend", { unit, multiplier, type, current_duration: currentDuration, activity });
        if(!r.ok){ toast("⚠️ " + (r.error || "Lỗi")); return; }
        toast("✅ Đã cộng thời gian cho " + (r.updated || 0) + " key");
        await Promise.all([loadStats(), loadKeys()]);
    } catch(e){ toast("⚠️ " + e.message); }
}

async function loadStats(){
    try{
        const d = await api("/admin/api/stats/overview");
        if(!d.ok) return;
        const set = (id, v)=>{ const el = document.getElementById(id); if(el) el.textContent = v; };
        set("st_users", d.total_users || 0);
        set("st_activated", d.activated_users || 0);
        set("st_sellers", d.sellers || 0);
        set("st_keys", d.total_keys || 0);
        set("st_active", d.active || 0);
        set("st_unused", d.unused || 0);
        set("st_locked", (d.expired || 0) + (d.banned || 0));
        set("st_today", d.created_today || 0);
        const sub = document.getElementById("st_locked_sub");
        if(sub) sub.textContent = `Hết hạn ${d.expired || 0} · Khoá ${d.banned || 0}`;
    } catch(e){ console.error(e); }
}
function secBadge(on){
    const b = document.getElementById("sec_badge");
    if(!b) return;
    b.textContent = on ? "ĐANG ĐÓNG TOÀN BỘ" : "ĐANG MỞ";
    b.className = "badge " + (on ? "banned" : "active");
}
async function loadSecurity(){
    try{
        const d = await api("/admin/api/security/state");
        if(d.ok){
            secBadge(!!d.kill_switch);
            document.getElementById("sec_suspects").textContent = d.suspects || 0;
            document.getElementById("sec_events_count").textContent = d.events || 0;
            document.getElementById("sec_version").textContent = d.version || "3.1";
            const msg = document.getElementById("kill_message");
            if(msg && document.activeElement !== msg) msg.value = d.kill_message || "";
        }
        const ev = await api("/admin/api/security/events?limit=60");
        const body = document.getElementById("sec_body");
        if(!ev.ok || !(ev.events||[]).length){
            body.innerHTML = `<tr><td colspan="6" class="empty">Chưa có sự kiện bảo mật nào.</td></tr>`;
            return;
        }
        body.innerHTML = ev.events.map(e=>{
            const bad = ["token_invalid","app_tamper","activate_fail","verify_fail","heartbeat_fail","patch_fail","patch_killed","activate_locked_ip","activate_killed","heartbeat_killed","verify_killed"].includes(e.kind);
            return `<tr>
                <td class="mono">${escapeHtml(e.created_at)}</td>
                <td><span style="color:${bad?'#f87171':'#4ade80'};font-weight:800">${escapeHtml(e.kind)}</span></td>
                <td class="mono">${escapeHtml(e.key || "-")}</td>
                <td class="mono">${escapeHtml(e.udid || "-")}</td>
                <td class="mono">${escapeHtml(e.ip || "-")}</td>
                <td>${escapeHtml(e.detail || "-")}</td>
            </tr>`;
        }).join("");
    } catch(e){ console.error(e); }
}
async function setKill(enabled){
    const msg = (document.getElementById("kill_message").value || "").trim();
    if(enabled && !confirm("ĐÓNG TOÀN BỘ APP?\nMọi thiết bị sẽ bị khoá ngay lập tức.")) return;
    const r = await post("/admin/api/security/kill", { enabled, message: msg });
    if(!r.ok) return toast("⚠️ " + (r.error || "Lỗi"));
    secBadge(!!r.kill_switch);
    toast(enabled ? "🔒 Đã đóng toàn bộ app" : "🔓 Đã mở lại bình thường");
    await loadSecurity();
}
async function clearEvents(){
    if(!confirm("Xoá toàn bộ nhật ký bảo mật?")) return;
    await post("/admin/api/security/clear", {});
    toast("🧹 Đã xoá nhật ký bảo mật");
    await loadSecurity();
}
function escapeHtml(v){ return String(v ?? "").replace(/[&<>"']/g, c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function escapeJs(v){ return String(v ?? "").replace(/\\/g,"\\\\").replace(/'/g,"\\'"); }

async function loadBannedUids(){
    const body = document.getElementById("uids_body");
    try{
        const d = await api("/admin/api/uids/list");
        if(!d.ok) throw new Error(d.error || "Không tải được danh sách UID");
        const items = d.items || [];
        const badge = document.getElementById("uid_ban_count");
        if(badge) badge.textContent = items.length + " UID";
        if(!items.length){
            body.innerHTML = `<tr><td colspan="5" class="empty">Chưa có UID thiết bị nào bị ban.</td></tr>`;
            return;
        }
        body.innerHTML = items.map(u=>{
            const uEsc = escapeJs(u.udid);
            return `<tr>
                <td class="mono" style="color:#f87171;font-weight:800">${escapeHtml(u.udid)}</td>
                <td>${escapeHtml(u.reason)}</td>
                <td>${escapeHtml(u.banned_by)}</td>
                <td class="mono">${escapeHtml(u.created_at)}</td>
                <td><button class="btn btn-green" onclick="unbanUid('${uEsc}')">🔓 Gỡ Ban</button></td>
            </tr>`;
        }).join("");
    } catch(e){
        if(body) body.innerHTML = `<tr><td colspan="5" class="empty">❌ ${escapeHtml(e.message)}</td></tr>`;
    }
}
async function banUidFromForm(){
    const udid = (document.getElementById("ban_uid_input").value || "").trim();
    const reason = (document.getElementById("ban_uid_reason").value || "").trim();
    if(!udid){ toast("⚠️ Vui lòng nhập UID thiết bị"); return; }
    if(!confirm("Ban thiết bị có UID: " + udid + "?")) return;
    try{
        const r = await post("/admin/api/uids/ban", { udid, reason });
        if(!r.ok) return toast("⚠️ " + (r.error || "Không ban được UID"));
        document.getElementById("ban_uid_input").value = "";
        toast("🚫 Đã ban UID " + r.udid);
        await loadBannedUids();
    } catch(e){ toast("⚠️ " + e.message); }
}
async function quickBanUid(udid){
    if(!confirm("Ban thẳng UID thiết bị này?\n" + udid)) return;
    try{
        const r = await post("/admin/api/uids/ban", { udid });
        if(!r.ok) return toast("⚠️ " + (r.error || "Không ban được UID"));
        toast("🚫 Đã ban UID " + r.udid);
        await loadBannedUids();
    } catch(e){ toast("⚠️ " + e.message); }
}
async function unbanUid(udid){
    if(!confirm("Gỡ ban cho UID " + udid + "?")) return;
    try{
        const r = await post("/admin/api/uids/unban", { udid });
        if(!r.ok) return toast("⚠️ " + (r.error || "Lỗi"));
        toast("🔓 Đã gỡ ban UID " + udid);
        await loadBannedUids();
    } catch(e){ toast("⚠️ " + e.message); }
}
async function loadAll(){ await Promise.all([loadStats(), loadKeys(), loadPatches(), loadSellers(), loadSecurity(), loadBannedUids()]); }
loadAll();
setInterval(loadStats, 30000);
</script>
</body>
</html>
"""


# ============================================================
# SELLER DASHBOARD (/seller & /seller/dashboard & /serveripa)
# ============================================================

SELLER_DASHBOARD_HTML = r"""
<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<link rel="icon" href="/logo.png">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>SHOP DHP · Seller Dashboard v2.6</title>
<style>
*{box-sizing:border-box;margin:0;padding:0;font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
body{background:#090b11;color:#f3f4f6;min-height:100vh;padding:16px;-webkit-font-smoothing:antialiased}
.wrap{max-width:1120px;margin:0 auto;display:flex;flex-direction:column;gap:14px}
.header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;background:#111521;border:1px solid #1f2536;border-radius:16px;padding:14px 18px}
.brand{font-size:19px;font-weight:900;background:linear-gradient(90deg,#60a5fa,#a78bfa,#22d3ee);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.logout{background:rgba(239,68,68,.12);color:#fca5a5;border:1px solid rgba(239,68,68,.3);border-radius:10px;padding:8px 13px;font-size:12px;font-weight:700;cursor:pointer}
.card{background:#111521;border:1px solid #1f2536;border-radius:16px;padding:16px}
.card-title{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:14px}
.card-title h3{font-size:15px;font-weight:800;color:#fff}
.stats{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px}
.stat{background:#0b0e17;border:1px solid #1d2333;border-radius:12px;padding:12px;position:relative;overflow:hidden}
.stat::before{content:"";position:absolute;top:0;left:0;right:0;height:2.5px}
.stat.blue::before{background:#3b82f6}.stat.purple::before{background:#8b5cf6}.stat.cyan::before{background:#06b6d4}
.stat.green::before{background:#22c55e}.stat.yellow::before{background:#eab308}
.stat .label{font-size:11px;color:#94a3b8;font-weight:600}
.stat .value{font-size:21px;font-weight:900;margin-top:4px;color:#fff}
.stat .sub{font-size:10.5px;color:#64748b;margin-top:2px}
.stag{font-size:11px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#67e8f9;background:rgba(34,211,238,.10);border:1px solid rgba(34,211,238,.28);padding:3px 9px;border-radius:999px;font-weight:700}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:10px;align-items:end}
.field{display:flex;flex-direction:column;gap:5px}
.field label{font-size:11.5px;color:#94a3b8;font-weight:700}
.input,.select{width:100%;padding:10px 12px;border-radius:10px;border:1px solid #263046;background:#0b0e17;color:#fff;font-size:13px;outline:none}
.input:focus,.select:focus{border-color:#6366f1;box-shadow:0 0 0 3px rgba(99,102,241,.16)}
.btn{padding:9px 13px;border-radius:10px;border:none;font-weight:700;font-size:12px;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:6px;white-space:nowrap}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btn-primary{background:linear-gradient(135deg,#6366f1,#8b5cf6);color:#fff}
.btn-blue{background:rgba(59,130,246,.16);color:#60a5fa;border:1px solid rgba(59,130,246,.35)}
.btn-gray{background:#192030;color:#cbd5e1;border:1px solid #283147}
.btn-full{width:100%;height:39px}
.output{width:100%;min-height:80px;margin-top:12px;background:#080a10;border:1px solid #232b3e;border-radius:10px;color:#4ade80;padding:10px 12px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;resize:vertical}
.output-bar{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-top:8px}
.hint{font-size:11.5px;color:#94a3b8}
.created-key-info{display:grid;gap:7px;margin-top:10px}
.created-key-row{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:9px 12px;background:#0b0e17;border:1px solid #1d2333;border-radius:10px}
.created-key-value{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-weight:800;color:#67e8f9;font-size:12.5px}
.created-key-meta{font-size:11px;color:#94a3b8;margin-top:2px}
.status-tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px}
.status-tab{padding:7px 12px;border-radius:999px;border:1px solid #263046;background:#0b0e17;color:#94a3b8;font-size:12px;font-weight:700;cursor:pointer}
.status-tab.active{background:rgba(99,102,241,.22);color:#fff;border-color:#6366f1}
.filters{display:grid;grid-template-columns:1fr auto auto;gap:8px}
.table-wrap{overflow-x:auto;border:1px solid #1d2333;border-radius:12px;background:#0b0e17;margin-top:12px}
.keys-scroll{max-height:500px;overflow-y:auto}
table{width:100%;border-collapse:collapse;font-size:12px}
thead th{position:sticky;top:0;background:#131826;color:#94a3b8;text-align:left;padding:10px 11px;font-size:11px;font-weight:800;text-transform:uppercase;border-bottom:1px solid #1f273a}
tbody td{padding:9px 11px;border-bottom:1px solid #161c2b;vertical-align:middle}
.key{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-weight:800;color:#67e8f9;cursor:pointer}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;color:#cbd5e1}
.device{max-width:190px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#cbd5e1;font-size:11px}
.device-count{display:inline-block;margin-top:2px;font-size:10px;padding:1px 6px;border-radius:999px;background:#1b2234;color:#94a3b8;font-weight:700}
.badge{display:inline-block;padding:3px 9px;border-radius:999px;font-size:10.5px;font-weight:800}
.badge.active{background:rgba(34,197,94,.16);color:#4ade80;border:1px solid rgba(34,197,94,.32)}
.badge.unused{background:rgba(59,130,246,.16);color:#60a5fa;border:1px solid rgba(59,130,246,.32)}
.badge.expired{background:rgba(234,179,8,.16);color:#facc15;border:1px solid rgba(234,179,8,.32)}
.badge.banned{background:rgba(239,68,68,.16);color:#f87171;border:1px solid rgba(239,68,68,.32)}
.ban-note{display:block;font-size:10px;color:#fca5a5;margin-top:3px;max-width:200px}
.loading,.empty{text-align:center;color:#64748b;padding:22px!important}
.toast-box{position:fixed;top:16px;right:16px;z-index:9999;display:flex;flex-direction:column;gap:8px;max-width:320px}
.toast-item{background:#161d2f;color:#fff;border:1px solid rgba(99,102,241,.45);padding:10px 14px;border-radius:12px;font-size:12.5px;font-weight:700;box-shadow:0 10px 28px rgba(0,0,0,.45)}
@media(max-width:860px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:520px){.filters{grid-template-columns:1fr}}
</style>
</head>
<body>
<div class="toast-box" id="toast_box"></div>
<div class="wrap">
    <div class="header">
        <div style="display:flex;align-items:center;gap:10px">
            <img src="/logo.png" alt="SHOP DHP" style="width:38px;height:38px;border-radius:11px;object-fit:cover;border:1px solid #263049;background:#0b1020;box-shadow:0 0 0 3px rgba(96,165,250,.12)">
            <div class="brand">SHOP DHP · SELLER PANEL</div>
            <span class="ver-pill">v2.6</span>
        </div>
        <div style="display:flex;gap:8px">
            <button class="btn btn-gray" onclick="loadAll()">🔄 Làm mới</button>
            <button class="logout" onclick="location.href='/seller/logout'">Đăng xuất</button>
        </div>
    </div>

    <div class="stats">
        <div class="stat blue"><div class="label">Tổng key của bạn</div><div class="value" id="s_total_keys">0</div><div class="sub">Đã tạo từ trước đến nay</div></div>
        <div class="stat cyan"><div class="label">Đã tạo hôm nay</div><div class="value" id="s_created_today">0</div><div class="sub">Trong ngày hôm nay</div></div>
        <div class="stat purple"><div class="label">Hạn mức ngày</div><div class="value" id="s_quota">500</div><div class="sub">Key / ngày</div></div>
        <div class="stat green"><div class="label">Còn lại hôm nay</div><div class="value" id="s_remaining">500</div><div class="sub">Có thể tạo thêm</div></div>
        <div class="stat yellow"><div class="label">Hết hạn tài khoản</div><div class="value" id="s_expires" style="font-size:13px">-</div><div class="sub">Tài khoản seller</div></div>
    </div>

    <div class="card">
        <div class="card-title">
            <h3>✨ Tạo Key Mới</h3>
            <span class="stag">IPAXXXXXXXXXXXXXXXX</span>
        </div>

        <div class="form-grid">
            <div class="field">
                <label>Thời hạn key (đầy đủ như Admin)</label>
                <select class="select" id="s_duration" onchange="toggleSellerHours()">
                    <option value="1h">1 Giờ</option>
                    <option value="2h">2 Giờ</option>
                    <option value="1d" selected>1 Ngày</option>
                    <option value="7d">1 Tuần</option>
                    <option value="1m">1 Tháng</option>
                    <option value="3m">3 Tháng</option>
                    <option value="1y">1 Năm</option>
                    <option value="permanent">Vĩnh viễn</option>
                    <option value="custom_hours">⏱️ Tuỳ chỉnh theo giờ</option>
                </select>
            </div>
            <div class="field" id="s_hours_wrap" style="display:none">
                <label>Số giờ tuỳ chỉnh</label>
                <input class="input" id="s_custom_hours" type="number" min="0.5" step="0.5" value="6" placeholder="VD: 6">
            </div>
            <div class="field">
                <label>Số lượng (tối đa 10/lần)</label>
                <input class="input" id="s_qty" type="number" min="1" max="10" value="1">
            </div>
            <div class="field">
                <label>Thiết bị / key</label>
                <input class="input" id="s_devices" type="number" min="1" max="100" value="1">
            </div>
            <div class="field">
                <button class="btn btn-primary btn-full" onclick="createKeys()">🔑 Tạo Key</button>
            </div>
        </div>

        <textarea id="created_keys" class="output" readonly placeholder="Key vừa tạo (IPAXXXXXXXXXXXXXXXX) sẽ hiển thị ở đây..."></textarea>
        <div class="output-bar">
            <span class="hint">Mỗi lần tạo tối đa 10 key · Chuẩn định dạng <b>IPAXXXXXXXXXXXXXXXX</b></span>
            <div style="display:flex;gap:8px;align-items:center">
                <span class="stag" id="created_qty_value">0 key</span>
                <button class="btn btn-gray" onclick="copyCreatedKeys()">📋 Sao chép</button>
            </div>
        </div>
        <div id="created_key_info" class="created-key-info" style="display:none"></div>
    </div>

    <div class="card">
        <div class="card-title">
            <h3>📋 Key Của Bạn <span id="key_total" style="color:#64748b;font-size:12px">(0)</span></h3>
            <button class="btn btn-gray" onclick="loadKeys()">🔄 Làm mới</button>
        </div>

        <div class="status-tabs">
            <button class="status-tab active" data-status="all" onclick="setStatus('all',this)">Tất cả</button>
            <button class="status-tab" data-status="active" onclick="setStatus('active',this)">Đang Active</button>
            <button class="status-tab" data-status="unused" onclick="setStatus('unused',this)">Chưa dùng</button>
            <button class="status-tab" data-status="expired" onclick="setStatus('expired',this)">Hết hạn</button>
            <button class="status-tab" data-status="banned" onclick="setStatus('banned',this)">Đã khoá</button>
        </div>

        <div class="filters">
            <input class="input" id="filter_q" placeholder="Tìm key / thiết bị" onkeydown="if(event.key==='Enter')loadKeys()">
            <button class="btn btn-primary" onclick="loadKeys()">🔎 Lọc</button>
            <button class="btn btn-gray" onclick="resetFilters()">Xoá lọc</button>
        </div>

        <div class="table-wrap keys-scroll">
            <table>
                <thead>
                    <tr><th>Key (bấm để copy)</th><th>Thời hạn</th><th>Trạng thái</th><th>Thiết bị</th><th>Hết hạn</th><th>Hành động</th></tr>
                </thead>
                <tbody id="keys_body"><tr><td colspan="6" class="loading">Đang tải...</td></tr></tbody>
            </table>
        </div>
    </div>

    <div style="text-align:center;color:#475569;font-size:11px;padding:6px">SHOP DHP · Seller Panel v2.6 (/seller · /seller/dashboard)</div>
</div>

<script>
let currentStatus = "all";

function toast(msg){
    const box = document.getElementById("toast_box");
    const el = document.createElement("div");
    el.className = "toast-item";
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(()=>{ el.remove(); }, 3000);
}
function toggleSellerHours(){
    const isCustom = document.getElementById("s_duration").value === "custom_hours";
    document.getElementById("s_hours_wrap").style.display = isCustom ? "flex" : "none";
}
async function api(url, options={}){
    const response = await fetch(url, Object.assign({credentials:"same-origin",headers:{"Content-Type":"application/json"}}, options));
    const ct = response.headers.get("content-type") || "";
    if(!ct.includes("application/json")) throw new Error("Phiên đăng nhập đã hết hạn");
    return await response.json();
}
async function post(url, data={}){ return api(url, {method:"POST", body:JSON.stringify(data)}); }

function legacyCopy(text){
    // Fallback cho trình duyệt không có clipboard API / chạy trên HTTP (không phải https)
    try{
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.top = "-2000px";
        ta.style.left = "-2000px";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        ta.setSelectionRange(0, text.length);
        const ok = document.execCommand("copy");
        ta.remove();
        return ok;
    } catch(e){ return false; }
}
function copyText(text, label="Đã sao chép"){
    text = String(text == null ? "" : text);
    if(!text.trim()){ toast("⚠️ Chưa có nội dung để sao chép"); return; }
    const done = ()=>toast("✅ " + label);
    if(navigator.clipboard && window.isSecureContext){
        navigator.clipboard.writeText(text).then(done).catch(()=>{
            if(legacyCopy(text)) done();
            else toast("⚠️ Trình duyệt chặn copy — bấm giữ vào ô chữ rồi chọn Sao chép");
        });
    } else {
        if(legacyCopy(text)) done();
        else toast("⚠️ Trình duyệt chặn copy — bấm giữ vào ô chữ rồi chọn Sao chép");
    }
}

async function createKeys(){
    const duration = document.getElementById("s_duration").value;
    let qty = Math.max(1, parseInt(document.getElementById("s_qty").value) || 1);
    if(qty > 10) qty = 10;
    const max_devices = Math.max(1, Math.min(100, parseInt(document.getElementById("s_devices").value) || 1));
    const body = { time_value: duration, qty, max_devices };
    if(duration === "custom_hours"){
        const hours = parseFloat(document.getElementById("s_custom_hours").value);
        if(!hours || hours <= 0){ toast("⚠️ Nhập số giờ hợp lệ"); return; }
        body.custom_hours = hours;
    }

    const output = document.getElementById("created_keys");
    output.value = "Đang tạo key...";
    try{
        const result = await post("/seller/api/keys/create", body);
        if(!result.ok){ output.value = result.error || "Không tạo được key"; toast("⚠️ " + output.value); return; }
        const items = result.items || (result.keys || []).map(k=>({key:k, duration_label:duration, expires_at:"-"}));
        output.value = items.map(i=>i.key).join("\n");
        document.getElementById("created_qty_value").textContent = (result.count ?? items.length) + " key";
        renderCreatedKeyInfo(items);
        toast("✅ Đã tạo " + items.length + " key");
        await loadAll();
    } catch(e){ output.value = "Lỗi: " + e.message; toast("⚠️ " + e.message); }
}

function renderCreatedKeyInfo(items){
    const box = document.getElementById("created_key_info");
    if(!box) return;
    if(!items.length){ box.innerHTML = ""; box.style.display = "none"; return; }
    box.style.display = "grid";
    box.innerHTML = items.map(item=>`
        <div class="created-key-row">
            <div>
                <div class="created-key-value" style="cursor:pointer" onclick="copyText('${escapeJs(item.key)}','Đã copy ${escapeJs(item.key)}')">${escapeHtml(item.key)}</div>
                <div class="created-key-meta">${escapeHtml(item.duration_label || "-")} · ${item.max_devices || 1} thiết bị · ${escapeHtml(item.expires_at || "Chờ kích hoạt")}</div>
            </div>
            <span class="badge unused">Chờ kích hoạt</span>
        </div>`).join("");
}

function copyCreatedKeys(){
    const val = (document.getElementById("created_keys").value || "").trim();
    if(!val) return;
    copyText(val, "Đã sao chép danh sách key");
}
function setStatus(status, el){
    currentStatus = status;
    document.querySelectorAll(".status-tab").forEach(x=>x.classList.remove("active"));
    if(el) el.classList.add("active");
    loadKeys();
}
async function loadKeys(){
    const body = document.getElementById("keys_body");
    try{
        const q = document.getElementById("filter_q").value.trim();
        const params = new URLSearchParams({ q, status: currentStatus });
        const data = await api("/seller/api/keys/mine?" + params.toString());
        if(!data.ok) throw new Error(data.error || "Không tải được key");
        document.getElementById("key_total").textContent = "(" + (data.total || 0) + ")";
        renderKeys(data.items || []);
    } catch(e){ body.innerHTML = `<tr><td colspan="6" class="empty">❌ ${escapeHtml(e.message)}</td></tr>`; }
}
function renderKeys(items){
    const body = document.getElementById("keys_body");
    if(!items.length){ body.innerHTML = `<tr><td colspan="6" class="empty">Bạn chưa có key nào.</td></tr>`; return; }
    body.innerHTML = items.map(item=>{
        const sc = {active:"active",unused:"unused",expired:"expired",banned:"banned"}[item.status] || "banned";
        const st = {active:"Đang Active",unused:"Chờ kích hoạt",expired:"Hết hạn",banned:"Đã khoá"}[item.status] || item.status;
        const devList = (item.devices && item.devices.length) ? item.devices.join(" | ") : "-";
        const kEsc = escapeJs(item.key);
        const banNote = item.banned ? `<span class="ban-note">${escapeHtml(item.ban_reason || "Key đã bị admin khoá.")}</span>` : "";
        const resetBtn = item.banned ? `<button class="btn btn-gray" disabled>Reset</button>` : `<button class="btn btn-blue" onclick="resetKey('${kEsc}')">↺ Reset</button>`;
        const lockBtn = item.banned
            ? `<button class="btn btn-gray" disabled>Khoá</button>`
            : (item.locked
                ? `<button class="btn btn-green" onclick="lockKey('${kEsc}', true)">🔓 Mở khoá</button>`
                : `<button class="btn btn-red" onclick="lockKey('${kEsc}', false)">🔒 Khoá</button>`);
        const expireText = item.countdown ? item.countdown : (item.expires || "Vĩnh viễn");
        return `<tr>
            <td><div class="key" title="Bấm để sao chép" onclick="copyText('${kEsc}','Đã copy ${kEsc}')">${escapeHtml(item.key)}</div></td>
            <td>${escapeHtml(item.duration_label || "-")}</td>
            <td><span class="badge ${sc}">${escapeHtml(st)}</span>${banNote}</td>
            <td><div class="device" title="${escapeHtml(devList)}">${escapeHtml(devList)}</div><span class="device-count">${item.device_count||0}/${item.max_devices||1}</span></td>
            <td class="mono">${escapeHtml(expireText)}</td>
            <td style="white-space:nowrap">${resetBtn} ${lockBtn}</td>
        </tr>`;
    }).join("");
}
async function lockKey(key, unlock){
    if(!confirm((unlock ? "Mở khoá" : "Khoá") + " key " + key + "?")) return;
    try{
        const r = await post("/seller/api/keys/lock", { key, unlock: !!unlock });
        if(!r.ok){ toast("⚠️ " + (r.error || "Không thực hiện được")); return; }
        toast(r.message || "OK");
        await loadKeys();
    } catch(e){ toast("⚠️ " + e.message); }
}
async function resetKey(key){
    if(!confirm("Reset key " + key + " về trạng thái CHƯA DÙNG?")) return;
    try{
        const r = await post("/seller/api/keys/reset", { key });
        if(!r.ok){ toast("⚠️ " + (r.error || "Không thể reset")); return; }
        toast("↺ Đã reset " + key);
        await loadKeys();
    } catch(e){ toast("⚠️ " + e.message); }
}
function resetFilters(){
    document.getElementById("filter_q").value = "";
    currentStatus = "all";
    document.querySelectorAll(".status-tab").forEach(x=>x.classList.remove("active"));
    const first = document.querySelector(".status-tab[data-status='all']");
    if(first) first.classList.add("active");
    loadKeys();
}
async function loadStats(){
    try{
        const d = await api("/seller/api/stats");
        if(!d.ok) return;
        document.getElementById("s_total_keys").textContent = d.total_keys || 0;
        document.getElementById("s_created_today").textContent = d.created_today || 0;
        document.getElementById("s_quota").textContent = d.unlimited ? "∞" : (d.quota || 0);
        document.getElementById("s_remaining").textContent = d.unlimited ? "∞" : (d.remaining || 0);
        document.getElementById("s_expires").textContent = d.expires_at || "Vĩnh viễn";
    } catch(e){ console.error(e); }
}
function escapeHtml(v){ return String(v ?? "").replace(/[&<>"']/g, c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function escapeJs(v){ return String(v ?? "").replace(/\\/g,"\\\\").replace(/'/g,"\\'"); }

async function loadAll(){ await Promise.all([loadStats(), loadKeys()]); }
loadAll();
setInterval(loadAll, 30000);
</script>
</body>
</html>
"""


@app.route("/admin")
@app.route("/admin/dashboard")
@admin_required
def admin_root():
    return Response(ADMIN_DASHBOARD_HTML, mimetype="text/html")


@app.route("/seller")
@app.route("/seller/dashboard")
@app.route("/serveripa")
@seller_required
def seller_root():
    return Response(SELLER_DASHBOARD_HTML, mimetype="text/html")


@app.route("/")
def home():
    """Mở thẳng vào dashboard admin cho tiện."""
    return redirect(url_for("admin_root"))


@app.route("/health")
def health():
    state = get_system_state()
    return jsonify(ok=True, service="SHOPDHP Key Panel", version=APP_VERSION,
                   port=PORT, kill_switch=bool(state["kill_switch"]))


try:
    init_db()
    migrate_key_timers()
except Exception:
    pass


if __name__ == "__main__":
    init_db()
    migrate_key_timers()
    print("=" * 60)
    print(f"SHOP DHP KEY PANEL v{APP_VERSION}")
    print(f"Admin      : http://127.0.0.1:{PORT}/admin")
    print(f"Admin login: http://127.0.0.1:{PORT}/admin/login")
    print(f"Seller     : http://127.0.0.1:{PORT}/seller")
    print(f"Seller login: http://127.0.0.1:{PORT}/seller/login")
    print(f"Database   : {DB_PATH}")
    print("=" * 60)
    app.run(host=HOST, port=PORT, debug=False, threaded=True)