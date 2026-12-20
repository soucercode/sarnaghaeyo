# ============================================================
# REZZV KEY PANEL — SERVER 6060 (v3.3)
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
PORT = int(os.environ.get("REZZV_PORT") or os.environ.get("SHOPDHP_PORT", "6060"))

# Đặt tài khoản quản trị bằng biến môi trường khi chạy VPS.
# PowerShell:
#   $env:SHOPDHP_ADMIN_USER="SHOPDHP"
#   $env:SHOPDHP_ADMIN_PASS="MAT_KHAU_CUA_BAN"
ADMIN_USER = os.environ.get("SHOPDHP_ADMIN_USER", "SHOPDHP")
ADMIN_PASS = os.environ.get("SHOPDHP_ADMIN_PASS", "HongPhuc2011")

APP_VERSION = "3.3"

# ── Logo (nhúng sẵn trong server.py — chép mỗi file này lên VPS là có logo) ──
# Ảnh gốc: logo ProXY SaRangXaeyo (người dùng gửi). 160px, nén palette cho nhẹ.
LOGO_PNG_B64 = (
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
DEFAULT_TYPE_NAME = "KEY Proxy RezzV"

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
    "⚠️ Key đã bị admin RezzV khoá\n"
    "do vi phạm chính sách quy định, vui lòng liên hệ Zalo 0378263098 hoặc Tele @zupzup_mm để được mở!"
)

UID_BAN_MESSAGE_DEFAULT = "UID của bạn đã bị Admin RezzV ban, liên hệ Zalo 0378263098 hoặc Tele @zupzup_mm để được hỗ trợ!"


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


def find_key_row(conn, key: str):
    """Tìm key không phân biệt hoa/thường để hỗ trợ định dạng RezzV-XXXXXXXXXX trên cả app lẫn web."""
    clean = (key or "").strip()
    if not clean:
        return None
    row = conn.execute("SELECT * FROM keys WHERE key=?", (clean,)).fetchone()
    if row:
        return row
    return conn.execute("SELECT * FROM keys WHERE UPPER(key)=UPPER(?)", (clean,)).fetchone()


def make_key(prefix: str | None = None):
    """Sinh key chuẩn dạng RezzV-XXXXXXXXXX (RezzV- + 10 ký tự ngẫu nhiên).
    Nếu truyền tiền tố tuỳ chỉnh thì sinh PREFIX- + 10 ký tự ngẫu nhiên."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

    if prefix and prefix.strip():
        base = re.sub(r"[^A-Za-z0-9]", "", prefix.strip()) or "RezzV"
    else:
        base = "RezzV"

    while True:
        value = f"{base}-" + "".join(secrets.choice(alphabet) for _ in range(10))
        conn = db()
        found = conn.execute("SELECT 1 FROM keys WHERE UPPER(key)=UPPER(?)", (value,)).fetchone()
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

def _safe_next_url(raw: str | None, fallback: str) -> str:
    val = (raw or "").strip()
    if val.startswith("/") and not val.startswith("//") and not val.startswith("/\\"):
        return val
    return fallback


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_logged_in"):
            if request.path.startswith("/admin/api/"):
                return jsonify(ok=False, error="Phiên đăng nhập đã hết hạn"), 401
            next_target = request.full_path.rstrip("?")
            return redirect(url_for("admin_login", next=next_target))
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
<title>RezzV · Đăng nhập</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(circle at top center,#0b2530 0%,#060a12 52%,#030508 100%);color:#fff;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Arial}
.card{width:min(420px,92vw);padding:24px;border:1px solid #1e3a3a;border-radius:18px;background:rgba(9,14,22,.94);box-shadow:0 20px 70px #000}
h1{margin:0 0 8px;font-size:22px}
p{color:#94a3b8;font-size:13px;text-align:center}
input{width:100%;padding:12px;margin:7px 0;border-radius:10px;border:1px solid #233845;background:#070c14;color:#fff;outline:none}
button{width:100%;padding:12px;margin-top:10px;border:0;border-radius:10px;background:linear-gradient(90deg,#10b981,#06b6d4);color:#041317;font-weight:900;cursor:pointer}
.err{margin-top:10px;color:#fca5a5;font-size:12px}
</style>
</head>
<body>
<form class="card" method="post" action="{{ action }}">
<input type="hidden" name="next" value="{{ next_url or '' }}">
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
    next_url = _safe_next_url(request.values.get("next"), url_for("admin_root"))
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if secrets.compare_digest(username, ADMIN_USER) and secrets.compare_digest(password, ADMIN_PASS):
            session.clear()
            session.permanent = True
            session["admin_logged_in"] = True
            session["admin_user"] = username
            return redirect(next_url)
        return render_template_string(
            LOGIN_HTML, error="Sai tài khoản hoặc mật khẩu.",
            title="REZZV ADMIN", subtitle="Đăng nhập quản trị Proxy RezzV",
            action=url_for("admin_login"), next_url=next_url,
        )
    return render_template_string(
        LOGIN_HTML, error=None,
        title="REZZV ADMIN", subtitle="Đăng nhập quản trị Proxy RezzV",
        action=url_for("admin_login"), next_url=next_url,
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
            title="REZZV SELLER", subtitle="Đăng nhập tài khoản Seller RezzV",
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
        title="REZZV SELLER", subtitle="Đăng nhập tài khoản Seller RezzV",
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


def compute_overview_stats(conn) -> dict:
    """Tính chuẩn toàn bộ thống kê trực tiếp từ DB (đồng bộ 100% với bảng key)."""
    try:
        rows = conn.execute("SELECT * FROM keys").fetchall()
    except sqlite3.OperationalError:
        init_db()
        rows = conn.execute("SELECT * FROM keys").fetchall()

    statuses = [key_status(r) for r in rows]
    devices = set()
    activated_key_count = 0
    for r in rows:
        if not is_key_activated(r):
            continue
        activated_key_count += 1
        for d in get_devices(r):
            clean = normalize_udid(d.split(" (")[0])
            if clean:
                devices.add(clean)

    try:
        total_sellers = conn.execute("SELECT COUNT(*) FROM sellers").fetchone()[0]
        banned_sellers = conn.execute("SELECT COUNT(*) FROM sellers WHERE banned=1").fetchone()[0]
    except sqlite3.OperationalError:
        total_sellers, banned_sellers = 0, 0

    today = today_str()
    created_today = conn.execute(
        "SELECT COUNT(*) FROM keys WHERE substr(created_at,1,10)=?", (today,)
    ).fetchone()[0]

    total_users = len(devices) if devices else activated_key_count
    return dict(
        total_users=total_users,
        activated_users=activated_key_count,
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
            "expires": "Chờ kích hoạt" if not is_key_activated(row) else (row["expires_at"] or "Vĩnh viễn"),
            "activated_at": row_get(row, "activated_at", "") or "",
            "activated": is_key_activated(row),
            "countdown": countdown_text(row),
            "max_devices": row["max_devices"],
        })

    types = [{"code": DEFAULT_TYPE_CODE, "name": DEFAULT_TYPE_NAME}]
    sellers = sorted({x["created_by"] for x in items if x["created_by"]})
    stats = compute_overview_stats(conn)
    conn.close()

    resp = jsonify(ok=True, items=items, total=len(items), types=types, sellers=sellers, stats=stats)
    resp.headers["Cache-Control"] = "no-store"
    return resp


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
            raw = str(data.get("custom_key", "")).strip()
            raw = re.sub(r"[^A-Za-z0-9\-_]", "", raw)
            if not raw:
                conn.close()
                return jsonify(ok=False, error="Vui lòng nhập key tuỳ chỉnh"), 400
            exists = conn.execute("SELECT 1 FROM keys WHERE UPPER(key)=UPPER(?)", (raw,)).fetchone()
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
                prefix = str(data.get("prefix", "")).strip()
                prefix = re.sub(r"[^A-Za-z0-9]", "", prefix)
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
        "UPDATE keys SET banned=1, ban_reason=? WHERE UPPER(key)=UPPER(?)",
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
        "UPDATE keys SET banned=0, locked=0, ban_reason='' WHERE UPPER(key)=UPPER(?)",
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
        "UPDATE keys SET locked=1, ban_reason=? WHERE UPPER(key)=UPPER(?)",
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
    conn.execute("UPDATE keys SET locked=0, ban_reason='' WHERE UPPER(key)=UPPER(?)", (key,))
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
    conn.executemany("UPDATE keys SET device='', ip='', activated_at=NULL, expires_at=NULL WHERE UPPER(key)=UPPER(?)", [(str(k),) for k in keys])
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
    conn.executemany("DELETE FROM keys WHERE UPPER(key)=UPPER(?)", [(str(k),) for k in keys])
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
    """Thống kê tổng quan chính xác trực tiếp từ DB."""
    conn = db()
    data = compute_overview_stats(conn)
    conn.close()
    resp = jsonify(ok=True, today={"total": data["total_users"]}, **data)
    resp.headers["Cache-Control"] = "no-store"
    return resp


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
            "expires": "Chờ kích hoạt" if not is_key_activated(row) else (row["expires_at"] or "Vĩnh viễn"),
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
        "SELECT * FROM keys WHERE UPPER(key)=UPPER(?) AND created_by=?", (key, username)
    ).fetchone()
    if not row:
        conn.close()
        return jsonify(ok=False, error="Không tìm thấy key hoặc key không thuộc về bạn"), 404

    if row["banned"]:
        conn.close()
        return jsonify(ok=False, error="Key đã bị admin khoá, không thể reset. Vui lòng liên hệ admin."), 403

    canon_key = row["key"]
    conn.execute(
        "UPDATE keys SET device='', ip='', activated_at=NULL, expires_at=NULL WHERE key=?",
        (canon_key,),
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
        "SELECT * FROM keys WHERE UPPER(key)=UPPER(?) AND created_by=?", (key, username)
    ).fetchone()
    if not row:
        conn.close()
        return jsonify(ok=False, error="Không tìm thấy key hoặc key không thuộc về bạn"), 404

    if row_get(row, "banned", 0):
        conn.close()
        return jsonify(ok=False, error="Key đã bị admin khoá, bạn không thể mở"), 403

    canon_key = row["key"]
    if unlock:
        conn.execute("UPDATE keys SET locked=0, ban_reason='' WHERE key=?", (canon_key,))
        message = "Đã mở khoá key"
    else:
        conn.execute(
            "UPDATE keys SET locked=1, ban_reason=? WHERE key=?",
            ("Key đã bị seller khoá, liên hệ người bán để mở lại.", canon_key),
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
    row = find_key_row(conn, key)
    if not row:
        conn.close()
        _note_failure(ip)
        log_security("activate_fail", key=key, udid=udid, ip=ip, detail="key_not_found")
        return jsonify(ok=False, error="Key không tồn tại"), 404

    canon_key = row["key"]
    status = key_status(row)
    if status == "banned":
        conn.close()
        log_security("activate_fail", key=canon_key, udid=udid, ip=ip, detail="banned")
        return jsonify(ok=False, error=row["ban_reason"] or BAN_REASON_DEFAULT), 403
    if status == "expired":
        conn.close()
        log_security("activate_fail", key=canon_key, udid=udid, ip=ip, detail="expired")
        return jsonify(ok=False, error="Key đã hết hạn"), 403

    devices = get_devices(row)
    label = f"{udid}" + (f" ({device_name})" if device_name else "")
    existing_udids = [d.split(" (")[0] for d in devices]

    if udid in existing_udids:
        conn.execute("UPDATE keys SET ip=? WHERE key=?", (ip, canon_key))
        expires_at = start_countdown(conn, conn.execute("SELECT * FROM keys WHERE key=?", (canon_key,)).fetchone())
        conn.commit()
        conn.close()
        log_security("activate_ok", key=canon_key, udid=udid, ip=ip, detail="already_bound")
        return jsonify(
            ok=True, key=canon_key, message="Thiết bị đã được kích hoạt trước đó",
            expires_at=expires_at or "Vĩnh viễn",
            device_count=len(devices), max_devices=row["max_devices"],
            token=make_license_token(canon_key, udid),
            token_expires_in=TOKEN_TTL_SECONDS,
            shutdown=False, server_time=iso(now_utc()),
        )

    if len(devices) >= row["max_devices"]:
        conn.close()
        _note_failure(ip)
        log_security("activate_fail", key=canon_key, udid=udid, ip=ip, detail="device_limit")
        if row["max_devices"] == 1:
            return jsonify(ok=False, error="Key đã sử dụng cho thiết bị khác", code="DEVICE_BOUND"), 403
        return jsonify(ok=False, error="Key đã đạt giới hạn số thiết bị được phép dùng chung", code="DEVICE_LIMIT"), 403

    devices.append(label)
    conn.execute("UPDATE keys SET device=?, ip=? WHERE key=?", (devices_to_str(devices), ip, canon_key))
    # ĐỒNG HỒ CHỈ BẮT ĐẦU CHẠY TỪ ĐÂY (lần kích hoạt đầu tiên), không tính từ lúc tạo key
    expires_at = start_countdown(conn, conn.execute("SELECT * FROM keys WHERE key=?", (canon_key,)).fetchone())
    conn.commit()
    conn.close()
    log_security("activate_ok", key=canon_key, udid=udid, ip=ip, detail=device_name or "new_device")

    return jsonify(
        ok=True, key=canon_key, message="Kích hoạt key thành công",
        expires_at=expires_at or "Vĩnh viễn",
        device_count=len(devices), max_devices=row["max_devices"],
        token=make_license_token(canon_key, udid),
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
    row = find_key_row(conn, key)
    conn.close()
    if not row:
        _note_failure(ip)
        log_security("verify_fail", key=key, udid=udid, ip=ip, detail="key_not_found")
        return jsonify(ok=False, status="not_found", error="Key không tồn tại"), 404

    key = row["key"]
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
    row = find_key_row(conn, key)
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

PATCHES_DIR = Path(os.environ.get("REZZV_PATCHES_DIR") or os.environ.get("SHOPDHP_PATCHES_DIR", str(BASE_DIR / "patches")))
PATCHES_DIR.mkdir(parents=True, exist_ok=True)
PATCH_PREVIEWS_DIR = PATCHES_DIR / "previews"
PATCH_PREVIEWS_DIR.mkdir(parents=True, exist_ok=True)
PATCH_MAGIC = b"3105PATCH\x00"
PATCH_MAX_BYTES = 64 * 1024 * 1024
PREVIEW_MAX_BYTES = 10 * 1024 * 1024
PREVIEW_ALLOWED_EXTS = (".png", ".jpg", ".jpeg", ".webp")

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
            "sort_order": int(r["sort_order"] or 0),
            "builtin": bool(r["builtin"]),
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


def _tab_to_group(tab: str, fallback: str = "assetindex") -> str:
    t = (tab or "").strip().lower()
    if "mod" in t:
        return "mod"
    if "định vị" in t or "dinh vi" in t or "shader" in t:
        return "shaders"
    if "antiband" in t:
        return "antiband"
    if "proxy" in t:
        return "assetindex"
    return fallback


def _find_preview_file(patch_key: str) -> Path | None:
    PATCH_PREVIEWS_DIR.mkdir(parents=True, exist_ok=True)
    for ext in PREVIEW_ALLOWED_EXTS:
        cand = PATCH_PREVIEWS_DIR / f"{patch_key}{ext}"
        if cand.is_file():
            return cand
    return None


def _save_preview_file(patch_key: str, uploaded_img) -> tuple[bool, str]:
    raw = uploaded_img.read()
    if not raw:
        return False, "Ảnh preview rỗng"
    if len(raw) > PREVIEW_MAX_BYTES:
        return False, "Ảnh preview vượt quá 10 MB"
    fname = (uploaded_img.filename or "").lower()
    ext = Path(fname).suffix
    if ext not in PREVIEW_ALLOWED_EXTS:
        if raw.startswith(b"\x89PNG\r\n\x1a\n"):
            ext = ".png"
        elif raw.startswith(b"\xff\xd8\xff"):
            ext = ".jpg"
        elif raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
            ext = ".webp"
        else:
            return False, "Chỉ hỗ trợ ảnh PNG / JPG / WEBP"
    PATCH_PREVIEWS_DIR.mkdir(parents=True, exist_ok=True)
    for old_ext in PREVIEW_ALLOWED_EXTS:
        old_p = PATCH_PREVIEWS_DIR / f"{patch_key}{old_ext}"
        if old_p.is_file():
            old_p.unlink()
    dst = PATCH_PREVIEWS_DIR / f"{patch_key}{ext}"
    tmp = PATCH_PREVIEWS_DIR / f".{patch_key}{ext}.tmp"
    tmp.write_bytes(raw)
    os.replace(tmp, dst)
    return True, ""


def _delete_preview_file(patch_key: str) -> None:
    for ext in PREVIEW_ALLOWED_EXTS:
        p = PATCH_PREVIEWS_DIR / f"{patch_key}{ext}"
        if p.is_file():
            p.unlink()


def _patch_entry_info(item: dict) -> dict:
    path = PATCHES_DIR / f"{item['key']}.3105"
    info = {
        "key": item["key"],
        "name": item["name"],
        "file_name": item["file_name"],
        "group": item["group"],
        "tab": item["tab"],
        "sort_order": int(item.get("sort_order", 0) or 0),
        "builtin": bool(item.get("builtin", False)),
        "size": 0,
        "sha256": "",
        "updated_at": "",
        "available": False,
        "format": "",
        "has_preview": False,
        "preview_url": "",
        "preview_sha256": "",
    }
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
    prev = _find_preview_file(item["key"])
    if prev is not None:
        try:
            pbytes = prev.read_bytes()
            psha = hashlib.sha256(pbytes).hexdigest()[:16]
            info["has_preview"] = True
            info["preview_url"] = f"/api/patches/preview/{item['key']}"
            info["preview_sha256"] = psha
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
    row = find_key_row(conn, key)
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


@app.route("/api/patches/preview/<patch_key>", methods=["GET"])
def api_patches_preview(patch_key: str):
    clean_key = (patch_key or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9-]+", clean_key):
        return Response("Not found", status=404)
    prev = _find_preview_file(clean_key)
    if prev is None:
        return Response("Not found", status=404)
    ext = prev.suffix.lower()
    mime = {
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".webp": "image/webp",
    }.get(ext, "application/octet-stream")
    resp = Response(prev.read_bytes(), mimetype=mime)
    resp.headers["Cache-Control"] = "public, max-age=86400"
    return resp


@app.route("/admin/api/patches/upload", methods=["POST"])
@admin_required
def admin_patches_upload():
    key = str(request.form.get("key") or "").strip().lower()
    uploaded = request.files.get("file")
    preview_img = request.files.get("preview")
    raw_name = str(request.form.get("name") or "").strip()
    tab_val = str(request.form.get("tab") or "Proxy").strip() or "Proxy"
    group_val = str(request.form.get("group") or "").strip() or _tab_to_group(tab_val)

    has_patch_file = bool(uploaded and uploaded.filename)
    has_preview_file = bool(preview_img and preview_img.filename)
    if not has_patch_file and not has_preview_file:
        return jsonify(ok=False, error="Vui lòng chọn file .3105 hoặc ảnh preview"), 400

    data = b""
    if has_patch_file:
        data = uploaded.read()
        accepted, fmt = _patch_accept_bytes(data)
        if not accepted:
            return jsonify(ok=False, error=f"File .3105 không hợp lệ: {fmt}"), 400

    if key == "new":
        key = ""
    elif (not key or key == "auto") and has_patch_file:
        if raw_name:
            key = _match_patch_key_from_filename(raw_name)
        if not key:
            key = _match_patch_key_from_filename(uploaded.filename or "")

    catalog_map = patch_catalog_map()
    created = False
    if key not in catalog_map:
        if not has_patch_file:
            return jsonify(ok=False, error="Hãy chọn gói cần cập nhật ảnh hoặc tải kèm file .3105 cho gói mới"), 400
        if not raw_name:
            raw_name = re.sub(r"\.(3105|3106|dat)$", "", uploaded.filename or "", flags=re.I).strip()
        if not raw_name:
            return jsonify(ok=False, error="Không đọc được tên chức năng — hãy nhập tên"), 400
        entry = add_patch_catalog_entry(raw_name, tab=tab_val, group=group_val)
        key = entry["key"]
        catalog_map = patch_catalog_map()
        created = True
    else:
        if raw_name or request.form.get("update_meta") == "1":
            new_name = raw_name or catalog_map[key]["name"]
            new_tab = tab_val or catalog_map[key]["tab"]
            new_group = _tab_to_group(new_tab, catalog_map[key]["group"])
            conn = db()
            conn.execute(
                "UPDATE patch_catalog SET name=?, file_name=?, tab=?, group_name=? WHERE key=?",
                (new_name, f"{new_name}.3105", new_tab, new_group, key),
            )
            conn.commit()
            conn.close()
            catalog_map = patch_catalog_map()

    if has_patch_file:
        PATCHES_DIR.mkdir(parents=True, exist_ok=True)
        tmp = PATCHES_DIR / f".{key}.3105.tmp"
        dst = PATCHES_DIR / f"{key}.3105"
        tmp.write_bytes(data)
        os.replace(tmp, dst)

    if has_preview_file:
        ok_img, img_err = _save_preview_file(key, preview_img)
        if not ok_img:
            return jsonify(ok=False, error=img_err), 400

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
    remove_entry = bool(payload.get("remove_entry"))
    only_preview = bool(payload.get("only_preview"))
    catalog_map = patch_catalog_map()
    if key not in catalog_map:
        return jsonify(ok=False, error="Key patch không hợp lệ"), 400
    if only_preview:
        _delete_preview_file(key)
        return jsonify(ok=True, key=key)
    dst = PATCHES_DIR / f"{key}.3105"
    if dst.is_file():
        dst.unlink()
    if remove_entry:
        _delete_preview_file(key)
        conn = db()
        conn.execute("DELETE FROM patch_catalog WHERE key=?", (key,))
        conn.commit()
        conn.close()
    return jsonify(ok=True, key=key, removed=remove_entry)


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
<title>RezzV · Admin Dashboard v3.3</title>
<style>
*{box-sizing:border-box;margin:0;padding:0;font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
body{background:radial-gradient(circle at top center,#0b2530 0%,#060a12 45%,#030508 100%);color:#f3f4f6;min-height:100vh;padding:16px;-webkit-font-smoothing:antialiased}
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
            <img src="/logo.png" alt="RezzV" style="width:38px;height:38px;border-radius:11px;object-fit:cover;border:1px solid #1e3a3a;background:#05070d;box-shadow:0 0 0 3px rgba(16,185,129,.16)">
            <div class="brand">REZZV · ADMIN</div>
            <span class="ver-pill">v3.3</span>
        </div>
        <div class="headerbtns">
            <button class="btn btn-gray" onclick="loadAll()">🔄 Làm mới</button>
            <a class="linkbtn" href="/seller" target="_blank">🧑‍💼 Panel Seller</a>
            <button class="logout" onclick="location.href='/admin/logout'">Đăng xuất</button>
        </div>
    </div>

    <div class="nav-tabs">
        <button class="nav-tab active" data-pane="pane_keys" onclick="switchPane('pane_keys', this)">🔑 Tạo &amp; Quản Lý Key</button>
        <button class="nav-tab" data-pane="pane_sellers" onclick="switchPane('pane_sellers', this)">🧑‍💼 Seller &amp; Cộng Giờ</button>
        <button class="nav-tab" data-pane="pane_security" onclick="switchPane('pane_security', this)">🛡️ Bảo Mật &amp; Ban UID</button>
    </div>

    <!-- TAB 1: KEY -->
    <div class="tab-pane active" id="pane_keys">
        <div class="stats">
            <div class="stat blue"><div class="label">Tổng User</div><div class="value" id="st_users">0</div><div class="sub" id="st_users_sub">Đã kích hoạt</div></div>
            <div class="stat purple"><div class="label">Seller</div><div class="value" id="st_sellers">0</div><div class="sub">Tài khoản bán</div></div>
            <div class="stat cyan"><div class="label">Tổng Key</div><div class="value" id="st_keys">0</div><div class="sub" id="st_keys_sub">Toàn hệ thống</div></div>
            <div class="stat green"><div class="label">Đang Active</div><div class="value" id="st_active">0</div><div class="sub">Đang hoạt động</div></div>
            <div class="stat yellow"><div class="label">Chưa Dùng</div><div class="value" id="st_unused">0</div><div class="sub">Sẵn sàng cấp</div></div>
            <div class="stat red"><div class="label">Hết Hạn / Khoá</div><div class="value" id="st_locked">0</div><div class="sub" id="st_locked_sub">Cần kiểm tra</div></div>
        </div>

        <div class="card">
            <div class="card-title">
                <h3>✨ Tạo Key Mới</h3>
                <span class="stag" id="key_format_tag">RezzV-XXXXXXXXXX</span>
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
                    <input class="input" id="k_prefix" placeholder="VD: RezzV hoặc VIP">
                </div>
                <div class="field" id="f_custom" style="display:none">
                    <label>Key tự do (1 key/lần)</label>
                    <input class="input" id="k_custom" placeholder="VD: RezzV-VIP2026">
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
                <textarea id="out_keys" class="output" readonly placeholder="Key vừa tạo (dạng RezzV-XXXXXXXXXX) sẽ hiển thị ở đây..."></textarea>
                <div class="output-bar">
                    <span class="hint" id="create_hint">Key tạo xong dùng được ngay — <b>thời hạn chỉ bắt đầu tính từ lúc kích hoạt</b> trên thiết bị.</span>
                    <div class="actions">
                        <span class="stag" id="out_count">0 key</span>
                        <button class="btn btn-cyan" onclick="copyOut('out_keys')">📋 Sao chép tất cả</button>
                    </div>
                </div>
                <div id="out_keys_chips" style="display:flex;flex-wrap:wrap;gap:6px;margin-top:8px"></div>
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
                    <select class="select" id="extend_type"><option value="all">-- Tất cả --</option><option value="vip">KEY Proxy RezzV</option></select>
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
                <div class="stat cyan"><div class="label">Phiên bản</div><div class="value" id="sec_version">3.3</div><div class="sub">Server-VPS Patch</div></div>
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
                    <input class="input" id="ban_uid_reason" value="UID của bạn đã bị Admin RezzV ban, liên hệ Zalo 0378263098 hoặc Tele @zupzup_mm để được hỗ trợ!">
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

    <div style="text-align:center;color:#475569;font-size:11px;padding:6px">RezzV · Admin Panel v3.3 · Zalo 0378263098 · Tele @zupzup_mm</div>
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
        tag.textContent = "RezzV-XXXXXXXXXX";
        hint.innerHTML = "Key tạo xong dùng được ngay — <b>thời hạn chỉ bắt đầu tính từ lúc kích hoạt</b> trên thiết bị.";
    } else if(mode === "prefix"){
        tag.textContent = "PREFIX-XXXXXXXXXX";
        hint.innerHTML = "Nhập tiền tố tuỳ chọn, phần đuôi 10 ký tự tự động sinh (VD: <b>RezzV</b> → <b>RezzV-XXXXXXXXXX</b>).";
    } else if(mode === "custom"){
        tag.textContent = "NHẬP TAY (1 KEY)";
        hint.innerHTML = "Giữ nguyên chuỗi bạn nhập (chữ, số, dấu - hoặc _).";
    } else {
        tag.textContent = "RezzV-XXXXXXXXXX · GIỜ TUỲ CHỈNH";
        hint.innerHTML = "Nhập số giờ bất kỳ (VD: 5, 12.5, 36...) — đồng hồ chỉ chạy từ lúc kích hoạt.";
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
        const chips = document.getElementById("out_keys_chips");
        if(chips){
            chips.innerHTML = keys.slice(0, 20).map(k => {
                const ke = escapeJs(k);
                return `<button type="button" class="btn btn-gray" style="padding:5px 9px;font-family:monospace;font-size:11.5px" onclick="copyText('${ke}','Đã sao chép ${ke}')">📋 ${escapeHtml(k)}</button>`;
            }).join("") + (keys.length > 20 ? `<span class="stag">+${keys.length - 20} key khác (bấm Sao chép tất cả)</span>` : "");
        }
        toast("✅ Đã tạo " + keys.length + " key — bấm vào key hoặc Sao chép tất cả");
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
        if(data.stats) applyStats(data.stats);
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

function applyStats(d){
    if(!d) return;
    const set = (id, v)=>{ const el = document.getElementById(id); if(el) el.textContent = v; };
    set("st_users", d.total_users || 0);
    set("st_sellers", d.sellers || 0);
    set("st_keys", d.total_keys || 0);
    set("st_active", d.active || 0);
    set("st_unused", d.unused || 0);
    set("st_locked", (d.expired || 0) + (d.banned || 0));
    const ksub = document.getElementById("st_keys_sub");
    if(ksub) ksub.textContent = `Toàn hệ thống · Hôm nay +${d.created_today || 0}`;
    const sub = document.getElementById("st_locked_sub");
    if(sub) sub.textContent = `Hết hạn ${d.expired || 0} · Khoá ${d.banned || 0}`;
}
async function loadStats(){
    try{
        const d = await api("/admin/api/stats/overview");
        if(!d.ok) return;
        applyStats(d);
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
async function loadAll(){ await Promise.all([loadStats(), loadKeys(), loadSellers(), loadSecurity(), loadBannedUids()]); }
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
<title>RezzV · Seller Dashboard v3.3</title>
<style>
*{box-sizing:border-box;margin:0;padding:0;font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
body{background:radial-gradient(circle at top center,#0b2530 0%,#060a12 45%,#030508 100%);color:#f3f4f6;min-height:100vh;padding:16px;-webkit-font-smoothing:antialiased}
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
            <img src="/logo.png" alt="RezzV" style="width:38px;height:38px;border-radius:11px;object-fit:cover;border:1px solid #1e3a3a;background:#05070d;box-shadow:0 0 0 3px rgba(16,185,129,.16)">
            <div class="brand">REZZV · SELLER PANEL</div>
            <span class="ver-pill">v3.3</span>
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
            <span class="stag">RezzV-XXXXXXXXXX</span>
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

        <textarea id="created_keys" class="output" readonly placeholder="Key vừa tạo (RezzV-XXXXXXXXXX) sẽ hiển thị ở đây..."></textarea>
        <div class="output-bar">
            <span class="hint">Mỗi lần tạo tối đa 10 key · Chuẩn định dạng <b>RezzV-XXXXXXXXXX</b></span>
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

    <div style="text-align:center;color:#475569;font-size:11px;padding:6px">RezzV · Seller Panel v3.3 · Zalo 0378263098 · Tele @zupzup_mm</div>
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
        await Promise.all([loadStats(), loadKeys()]);
    } catch(e){ toast("⚠️ " + e.message); }
}
async function resetKey(key){
    if(!confirm("Reset key " + key + " về trạng thái CHƯA DÙNG?")) return;
    try{
        const r = await post("/seller/api/keys/reset", { key });
        if(!r.ok){ toast("⚠️ " + (r.error || "Không thể reset")); return; }
        toast("↺ Đã reset " + key);
        await Promise.all([loadStats(), loadKeys()]);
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




PATCHES_DASHBOARD_HTML = r"""<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>RezzV · Kho Patches .3105</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:radial-gradient(circle at top center,#0b2530 0%,#060a12 45%,#030508 100%);color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:13.5px;min-height:100vh}
.wrap{max-width:1180px;margin:0 auto;padding:18px 16px 40px}
.header{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:16px;padding:14px 16px;background:rgba(11,15,24,.92);border:1px solid #1e293b;border-radius:16px}
.brand-group{display:flex;align-items:center;gap:11px}
.brand{font-size:17px;font-weight:900;letter-spacing:.4px;color:#fff}
.ver-pill{font-size:11px;font-weight:800;padding:3px 9px;border-radius:999px;background:rgba(16,185,129,.16);color:#34d399;border:1px solid rgba(16,185,129,.35)}
.actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.card{background:rgba(11,15,24,.92);border:1px solid #1e293b;border-radius:16px;padding:16px;margin-bottom:16px}
.card-title{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:14px}
.card-title h3{font-size:15px;font-weight:800;color:#fff}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-bottom:12px}
.field{display:flex;flex-direction:column;gap:6px}
.field label{font-size:11.5px;font-weight:700;color:#94a3b8}
.input,.select{width:100%;padding:10px 12px;border-radius:11px;border:1px solid #263248;background:#070b13;color:#fff;font-size:13px;outline:none}
.input:focus,.select:focus{border-color:#10b981}
.btn{padding:9px 14px;border-radius:11px;border:none;font-size:12.5px;font-weight:800;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:6px;transition:opacity .15s}
.btn:hover{opacity:.9}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btn-emerald{background:linear-gradient(135deg,#10b981,#06b6d4);color:#041317}
.btn-blue{background:#2563eb;color:#fff}
.btn-gray{background:#1e293b;color:#e2e8f0;border:1px solid #334155}
.btn-red{background:rgba(239,68,68,.18);color:#f87171;border:1px solid rgba(239,68,68,.38)}
.stag{font-size:11px;font-weight:700;padding:4px 10px;border-radius:999px;background:rgba(6,182,212,.14);color:#22d3ee;border:1px solid rgba(6,182,212,.3)}
.tab-pill{font-size:11px;font-weight:800;padding:3px 9px;border-radius:999px;display:inline-block}
.tab-proxy{background:rgba(6,182,212,.16);color:#22d3ee;border:1px solid rgba(6,182,212,.35)}
.tab-dinhvi{background:rgba(168,85,247,.16);color:#c084fc;border:1px solid rgba(168,85,247,.35)}
.tab-mod{background:rgba(16,185,129,.16);color:#34d399;border:1px solid rgba(16,185,129,.35)}
.tab-anti{background:rgba(245,158,11,.16);color:#fbbf24;border:1px solid rgba(245,158,11,.35)}
.badge{font-size:11px;font-weight:800;padding:3px 9px;border-radius:999px;display:inline-block}
.badge.ok{background:rgba(16,185,129,.16);color:#34d399}
.badge.miss{background:rgba(245,158,11,.16);color:#fbbf24}
.table-wrap{overflow-x:auto;border:1px solid #1e293b;border-radius:12px}
table{width:100%;border-collapse:collapse;min-width:860px}
th,td{padding:10px 11px;text-align:left;border-bottom:1px solid #151d2e;vertical-align:middle}
th{font-size:11px;text-transform:uppercase;letter-spacing:.4px;color:#94a3b8;background:#080c15}
tr:hover td{background:rgba(255,255,255,.02)}
.thumb{width:78px;height:44px;object-fit:cover;border-radius:8px;border:1px solid #263248;background:#070b13;cursor:pointer;display:block}
.no-thumb{width:78px;height:44px;border-radius:8px;border:1px dashed #263248;display:flex;align-items:center;justify-content:center;color:#64748b;font-size:10.5px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;color:#94a3b8}
.hint{font-size:12px;color:#94a3b8;line-height:1.5;padding:10px 12px;background:rgba(16,185,129,.07);border:1px solid rgba(16,185,129,.22);border-radius:11px;margin-bottom:12px}
.preview-box{display:none;align-items:center;gap:12px;padding:10px;border-radius:11px;background:#070b13;border:1px solid #263248;margin-bottom:12px}
.preview-box img{width:110px;height:62px;object-fit:cover;border-radius:8px;border:1px solid #334155}
.toast-box{position:fixed;top:16px;right:16px;z-index:999;display:flex;flex-direction:column;gap:8px}
.toast-item{background:#0f172a;color:#fff;padding:10px 14px;border-radius:12px;border:1px solid #10b981;font-size:12.5px;font-weight:700;box-shadow:0 10px 26px rgba(0,0,0,.45)}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.78);display:none;align-items:center;justify-content:center;z-index:1000;padding:20px}
.modal.open{display:flex}
.modal img{max-width:92vw;max-height:84vh;border-radius:14px;border:1px solid #334155}
</style>
</head>
<body>
<div class="toast-box" id="toast_box"></div>
<div class="modal" id="img_modal" onclick="this.classList.remove('open')"><img id="img_modal_src" src="" alt="Preview"></div>
<div class="wrap">
    <div class="header">
        <div class="brand-group">
            <img src="/logo.png" alt="RezzV" style="width:40px;height:40px;border-radius:11px;object-fit:cover;border:1px solid #1e3a3a;background:#05070d">
            <div>
                <div class="brand">REZZV · KHO PATCHES (.3105)</div>
                <div style="font-size:11.5px;color:#94a3b8">Đường dẫn riêng /patches — Cập nhật trực tiếp lên App RezzV không cần build lại IPA</div>
            </div>
            <span class="ver-pill" id="patch_ready_badge">0/0 sẵn sàng</span>
        </div>
        <div class="actions">
            <button class="btn btn-gray" onclick="loadPatches()">🔄 Làm mới</button>
            <a class="btn btn-gray" style="text-decoration:none" href="/admin">⬅️ Admin Key</a>
            <button class="btn btn-red" onclick="location.href='/admin/logout'">Đăng xuất</button>
        </div>
    </div>

    <div class="card">
        <div class="card-title">
            <h3>⬆️ Tải File .3105 &amp; Ảnh Preview Lên Server</h3>
            <span class="stag">App tự nhận diện chức năng mới + ảnh ngay</span>
        </div>

        <div class="hint">
            Chọn mục <b>Proxy</b>, <b>Định vị</b> hoặc <b>Mod FFVN</b>, nhập tên chức năng (hoặc để trống sẽ tự lấy theo tên file <code>.3105</code>), chọn file <b>.3105</b> và tuỳ chọn kèm <b>ảnh xem trước</b>. Khi tải xong, mở lại app <b>RezzV</b> hoặc kéo làm mới là hiện đầy đủ tên + ảnh và bật dùng ngay.
        </div>

        <div class="grid">
            <div class="field">
                <label>Chế độ cập nhật</label>
                <select class="select" id="p_target_key" onchange="onTargetChange()">
                    <option value="new">✨ Thêm chức năng mới</option>
                    <option value="auto">🔎 Tự khớp gói đã có theo tên file</option>
                </select>
            </div>
            <div class="field">
                <label>Chọn mục hiển thị trên App</label>
                <select class="select" id="p_tab">
                    <option value="Proxy">Proxy</option>
                    <option value="Định vị">Định vị</option>
                    <option value="Mod FFVN">Mod FFVN</option>
                    <option value="Antiband">Antiband</option>
                </select>
            </div>
            <div class="field">
                <label>Tên chức năng hiển thị trên App</label>
                <input class="input" id="p_name" placeholder="VD: Mod Alok VIP hoặc FFVN Aim Mới">
            </div>
        </div>

        <div class="grid">
            <div class="field">
                <label>File patch (.3105)</label>
                <input class="input" id="p_file" type="file" accept=".3105,.3106,.dat" onchange="onPatchFilePick()">
            </div>
            <div class="field">
                <label>Ảnh kèm theo (tuỳ chọn · PNG / JPG / WEBP)</label>
                <input class="input" id="p_preview" type="file" accept="image/png,image/jpeg,image/webp" onchange="onPreviewPick()">
            </div>
            <div class="field" style="justify-content:flex-end">
                <button class="btn btn-emerald" id="btn_upload" style="height:40px" onclick="submitPatchUpload()">🚀 Tải Lên &amp; Cập Nhật Ngay</button>
            </div>
        </div>

        <div class="preview-box" id="local_preview_box">
            <img id="local_preview_img" src="" alt="Preview">
            <div style="font-size:12px;color:#cbd5e1">
                <div style="font-weight:800;color:#fff">Ảnh preview đã chọn</div>
                <div id="local_preview_name" class="mono"></div>
            </div>
        </div>
    </div>

    <div class="card">
        <div class="card-title">
            <h3>📦 Danh Sách Chức Năng Đang Phục Vụ Trên Server</h3>
            <div class="actions">
                <select class="select" id="p_filter_tab" style="width:160px;padding:7px 10px" onchange="renderPatches()">
                    <option value="all">Tất cả mục</option>
                    <option value="Proxy">Proxy</option>
                    <option value="Định vị">Định vị</option>
                    <option value="Mod FFVN">Mod FFVN</option>
                    <option value="Antiband">Antiband</option>
                </select>
            </div>
        </div>

        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Ảnh</th>
                        <th>Tên chức năng</th>
                        <th>Mục App</th>
                        <th>Key / File</th>
                        <th>Dung lượng</th>
                        <th>Trạng thái</th>
                        <th>Hành động</th>
                    </tr>
                </thead>
                <tbody id="patches_body"><tr><td colspan="7" style="text-align:center;color:#64748b;padding:24px">Đang tải...</td></tr></tbody>
            </table>
        </div>
    </div>

    <div style="text-align:center;color:#64748b;font-size:11.5px;padding:6px">RezzV · Kho Patches (/patches) · Zalo 0378263098 · Tele @zupzup_mm</div>
</div>

<script>
let allPatches = [];

function toast(msg){
    const box = document.getElementById("toast_box");
    const el = document.createElement("div");
    el.className = "toast-item";
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(()=>el.remove(), 3400);
}
function escapeHtml(v){ return String(v ?? "").replace(/[&<>"']/g, c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function escapeJs(v){ return String(v ?? "").replace(/\\/g,"\\\\").replace(/'/g,"\\'"); }
function formatBytes(b){
    if(!b) return "-";
    if(b >= 1048576) return (b/1048576).toFixed(2) + " MB";
    if(b >= 1024) return (b/1024).toFixed(1) + " KB";
    return b + " B";
}
function tabToGroup(tab){
    if(tab === "Mod FFVN") return "mod";
    if(tab === "Định vị") return "shaders";
    if(tab === "Antiband") return "antiband";
    return "assetindex";
}
function onTargetChange(){
    const k = document.getElementById("p_target_key").value;
    const found = allPatches.find(x => x.key === k);
    if(found){
        document.getElementById("p_name").value = found.name || "";
        document.getElementById("p_tab").value = found.tab || "Proxy";
    }
}
function onPatchFilePick(){
    const fi = document.getElementById("p_file");
    const nm = document.getElementById("p_name");
    if(fi.files && fi.files[0] && !nm.value.trim()){
        nm.value = fi.files[0].name.replace(/\.(3105|3106|dat)$/i, "").trim();
    }
}
function onPreviewPick(){
    const pi = document.getElementById("p_preview");
    const box = document.getElementById("local_preview_box");
    if(pi.files && pi.files[0]){
        const f = pi.files[0];
        document.getElementById("local_preview_img").src = URL.createObjectURL(f);
        document.getElementById("local_preview_name").textContent = f.name + " (" + formatBytes(f.size) + ")";
        box.style.display = "flex";
    } else {
        box.style.display = "none";
    }
}
function openImageModal(src){
    document.getElementById("img_modal_src").src = src;
    document.getElementById("img_modal").classList.add("open");
}

async function api(url, options={}){
    const r = await fetch(url, options);
    const data = await r.json().catch(()=>({ok:false,error:"Lỗi phản hồi (" + r.status + ")"}));
    if(r.status === 401){ location.href = "/admin/login?next=/patches"; throw new Error("Hết phiên đăng nhập"); }
    return data;
}

async function loadPatches(){
    try{
        const data = await api("/admin/api/patches/list");
        if(!data.ok) throw new Error(data.error || "Không tải được danh sách");
        allPatches = data.patches || [];
        document.getElementById("patch_ready_badge").textContent = `${data.available_count || 0}/${data.total || allPatches.length} sẵn sàng`;
        const sel = document.getElementById("p_target_key");
        const cur = sel.value;
        sel.innerHTML = `<option value="new">✨ Thêm chức năng mới</option><option value="auto">🔎 Tự khớp gói đã có theo tên file</option>` +
            allPatches.map(p => `<option value="${escapeHtml(p.key)}">[${escapeHtml(p.tab)}] ${escapeHtml(p.name)}</option>`).join("");
        if(cur && Array.from(sel.options).some(o=>o.value === cur)) sel.value = cur;
        renderPatches();
    } catch(e){
        toast("⚠️ " + e.message);
    }
}

function tabBadgeClass(tab){
    if(tab === "Mod FFVN") return "tab-mod";
    if(tab === "Định vị") return "tab-dinhvi";
    if(tab === "Antiband") return "tab-anti";
    return "tab-proxy";
}

function renderPatches(){
    const filter = document.getElementById("p_filter_tab").value;
    const list = filter === "all" ? allPatches : allPatches.filter(p => p.tab === filter);
    const body = document.getElementById("patches_body");
    if(!list.length){
        body.innerHTML = `<tr><td colspan="7" style="text-align:center;color:#64748b;padding:24px">Chưa có gói nào trong mục này.</td></tr>`;
        return;
    }
    body.innerHTML = list.map(p => {
        const kEsc = escapeJs(p.key);
        const nEsc = escapeJs(p.name);
        const tEsc = escapeJs(p.tab);
        const prevSrc = p.has_preview ? `${p.preview_url}?v=${encodeURIComponent(p.preview_sha256 || Date.now())}` : "";
        const thumb = p.has_preview
            ? `<img class="thumb" src="${escapeHtml(prevSrc)}" alt="${escapeHtml(p.name)}" onclick="openImageModal('${escapeJs(prevSrc)}')">`
            : `<div class="no-thumb">Chưa có</div>`;
        const statusHtml = p.available
            ? `<span class="badge ok">✅ Sẵn sàng</span>`
            : `<span class="badge miss">⚠️ Thiếu .3105</span>`;
        const delBtn = p.builtin
            ? `<button class="btn btn-red" style="padding:5px 9px;font-size:11.5px" onclick="deletePatch('${kEsc}','${nEsc}',false)">Xoá file</button>`
            : `<button class="btn btn-red" style="padding:5px 9px;font-size:11.5px" onclick="deletePatch('${kEsc}','${nEsc}',true)">🗑️ Xoá hẳn</button>`;
        return `<tr>
            <td>${thumb}</td>
            <td><div style="font-weight:800;color:#fff">${escapeHtml(p.name)}</div><div class="mono">${escapeHtml(p.sha256 ? p.sha256.slice(0,14)+"…" : "-")}</div></td>
            <td><span class="tab-pill ${tabBadgeClass(p.tab)}">${escapeHtml(p.tab)}</span></td>
            <td><div class="mono">${escapeHtml(p.key)}.3105</div><div style="font-size:11px;color:#64748b">${escapeHtml(p.group)}</div></td>
            <td class="mono">${formatBytes(p.size)}</td>
            <td>${statusHtml}</td>
            <td style="white-space:nowrap">
                <button class="btn btn-blue" style="padding:5px 9px;font-size:11.5px" onclick="pickToEdit('${kEsc}')">✏️ Cập nhật</button>
                <button class="btn btn-gray" style="padding:5px 9px;font-size:11.5px" onclick="renamePatch('${kEsc}','${nEsc}','${tEsc}')">Đổi tên</button>
                ${delBtn}
            </td>
        </tr>`;
    }).join("");
}

function pickToEdit(key){
    document.getElementById("p_target_key").value = key;
    onTargetChange();
    window.scrollTo({top: 0, behavior: "smooth"});
    toast("✏️ Đã chọn gói để cập nhật file .3105 hoặc ảnh mới");
}

async function submitPatchUpload(){
    const btn = document.getElementById("btn_upload");
    const targetKey = document.getElementById("p_target_key").value;
    const name = document.getElementById("p_name").value.trim();
    const tab = document.getElementById("p_tab").value;
    const fileInput = document.getElementById("p_file");
    const prevInput = document.getElementById("p_preview");
    const hasFile = fileInput.files && fileInput.files[0];
    const hasPrev = prevInput.files && prevInput.files[0];

    if(!hasFile && !hasPrev){
        toast("⚠️ Hãy chọn file .3105 hoặc ảnh preview");
        return;
    }

    const form = new FormData();
    form.append("key", targetKey);
    form.append("name", name);
    form.append("tab", tab);
    form.append("group", tabToGroup(tab));
    form.append("update_meta", "1");
    if(hasFile) form.append("file", fileInput.files[0]);
    if(hasPrev) form.append("preview", prevInput.files[0]);

    btn.disabled = true;
    btn.textContent = "⏳ Đang tải lên...";
    try{
        const res = await api("/admin/api/patches/upload", { method: "POST", body: form });
        if(!res.ok) throw new Error(res.error || "Tải lên thất bại");
        fileInput.value = "";
        prevInput.value = "";
        document.getElementById("local_preview_box").style.display = "none";
        if(targetKey === "new" || targetKey === "auto") document.getElementById("p_name").value = "";
        toast((res.created ? "✅ Đã thêm chức năng mới: " : "✅ Đã cập nhật: ") + (res.patch?.name || "OK"));
        await loadPatches();
    } catch(e){
        toast("⚠️ " + e.message);
    } finally {
        btn.disabled = false;
        btn.textContent = "🚀 Tải Lên & Cập Nhật Ngay";
    }
}

async function renamePatch(key, oldName, oldTab){
    const name = prompt("Nhập tên chức năng mới:", oldName);
    if(name === null || !name.trim()) return;
    const tab = prompt("Nhập mục App (Proxy / Định vị / Mod FFVN / Antiband):", oldTab) || oldTab;
    try{
        const res = await api("/admin/api/patches/rename", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ key, name: name.trim(), tab: tab.trim(), group: tabToGroup(tab.trim()) })
        });
        if(!res.ok) throw new Error(res.error || "Không đổi được tên");
        toast("✅ Đã cập nhật tên & mục hiển thị");
        await loadPatches();
    } catch(e){ toast("⚠️ " + e.message); }
}

async function deletePatch(key, name, removeEntry){
    const msg = removeEntry ? `Xoá hẳn chức năng "${name}" khỏi danh mục & app?` : `Xoá file .3105 của "${name}" khỏi VPS?`;
    if(!confirm(msg)) return;
    try{
        const res = await api("/admin/api/patches/delete", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ key, remove_entry: !!removeEntry })
        });
        if(!res.ok) throw new Error(res.error || "Không xoá được");
        toast("🗑️ Đã xoá " + name);
        await loadPatches();
    } catch(e){ toast("⚠️ " + e.message); }
}

loadPatches();
</script>
</body>
</html>
"""


@app.route("/patches")
@app.route("/patches/")
@admin_required
def patches_root():
    return Response(PATCHES_DASHBOARD_HTML, mimetype="text/html")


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
    return jsonify(ok=True, service="RezzV Key Panel", version=APP_VERSION,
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
    print(f"REZZV KEY PANEL v{APP_VERSION}")
    print(f"Admin      : http://127.0.0.1:{PORT}/admin")
    print(f"Patches    : http://127.0.0.1:{PORT}/patches")
    print(f"Admin login: http://127.0.0.1:{PORT}/admin/login")
    print(f"Seller     : http://127.0.0.1:{PORT}/seller")
    print(f"Seller login: http://127.0.0.1:{PORT}/seller/login")
    print(f"Database   : {DB_PATH}")
    print("=" * 60)
    app.run(host=HOST, port=PORT, debug=False, threaded=True)