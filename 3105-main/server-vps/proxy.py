#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# pyright: reportMissingImports=false
# type: ignore

import base64
import datetime
import gzip
import hashlib
import io
import json
import os
import re
import sys
import zlib

try:
    import urllib.request
except Exception:  # pragma: no cover
    urllib = None

try:
    from mitmproxy import http, ctx  # type: ignore
    from mitmproxy.exceptions import OptionsError  # type: ignore
    HAVE_MITM = True
except Exception:  # cho phep chay --check tren may khong co mitmproxy
    HAVE_MITM = False
    http = None          # type: ignore
    ctx = None           # type: ignore

    class OptionsError(Exception):
        pass


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
VIPTXT_DIR = os.path.join(BASE_DIR, "viptxt")
LOG_FILE = os.path.join(BASE_DIR, "dhp.txt")

VERSION = "v20"

# ================== CAU HINH NHANH ==================
# Bat/tat patch
ENABLE_FILEINFO_PATCH = True
ENABLE_MENU_PATCH = True

# Chan IP chua duoc duyet (he thong key cua ban). Test mot minh thi dat False.
REQUIRE_APPROVAL = True
# License server (server.py) chay cung may, mac dinh cong 6060.
# Doi cong thi sua o day hoac dat bien moi truong SHOPDHP_LICENSE_URL.
LICENSE_SERVER = os.environ.get("SHOPDHP_LICENSE_URL", "http://127.0.0.1:6060").rstrip("/")
APPROVAL_URL = LICENSE_SERVER + "/check_ip?ip={ip}"

# Tu kiem tra luc khoi dong
SELF_CHECK_ON_START = True

# Ten file can patch (dung de tim dong trong fileinfo va bat request)
PATCH_BASENAME = "assembly-csharp-patch"

# Log moi request (tat di cho gon thi dat False)
LOG_VERBOSE = True

# Neu client xin Range thi bo qua, tra full file (an toan hon cho file nho)
IGNORE_RANGE = True
# ====================================================

ERROR_MSG = "PROXY VIP-"
ERROR_MSG_403 = (
    "PROXY VIP-\n"
    "Thiet bi nay chua duoc kich hoat hoac da het han.\n"
    "Lien he admin de duoc cap key."
)

ERROR_MSG_KILL = "PROXY VIP-\n{msg}\n"

# Trang hien khi admin bat kill switch (chuoi nay gui thang ve app)
KILL_HTML_TEMPLATE = """<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Proxy VIP</title></head>
<body style="margin:0;background:#05050a;color:#f5f5fa;font-family:-apple-system,system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;text-align:center;padding:24px">
<div>
<div style="font-size:52px;margin-bottom:14px">&#128274;</div>
<div style="font-size:20px;font-weight:900;margin-bottom:10px">He thong da bi khoa</div>
<div style="font-size:15px;color:#ff5c5c;font-weight:700;line-height:1.5">{msg}</div>
<div style="margin-top:18px;font-size:12px;color:#6b6b7b">Lien he admin de duoc mo lai.</div>
</div></body></html>"""

WARN_VPN_HTML = r"""<!doctype html>
<html><head><meta charset="utf-8"><title>Proxy</title></head>
<body style="font-family:sans-serif;padding:24px">
<h3>Proxy VIP dang chay</h3>
<p>Hay ket noi qua dung proxy duoc cap.</p>
</body></html>"""


# ==========================================
# LOG
# ==========================================
def write_log(content: str):
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(content + "\n")
    except Exception:
        pass


def log(title: str, data: str = ""):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    preview = (data or "")[:400]
    line = f"[{ts}] {title}: {preview}"
    write_log(line)
    try:
        print(line, flush=True)
    except Exception:
        pass


# ==========================================
# DOC DU LIEU PATCH
# ==========================================
def _viptxt_path(name: str) -> str:
    path = os.path.join(VIPTXT_DIR, name)
    if not os.path.exists(path):
        path = os.path.join(BASE_DIR, name)
    return path


def _read_text(name: str) -> str:
    try:
        with open(_viptxt_path(name), "r", encoding="utf-8", errors="ignore") as f:
            return f.read().strip()
    except Exception as e:
        log("VIPTXT_READ_ERROR", f"Khong doc duoc {name}: {e}")
        return ""


def hex_to_bytes(hex_str: str) -> bytes:
    """Chuoi hex (co khoang trang / xuong dong) -> bytes."""
    if not hex_str:
        return b""
    compact = re.sub(r"\s+", "", hex_str)
    if compact and len(compact) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", compact):
        try:
            return bytes.fromhex(compact)
        except Exception:
            pass
    tokens = re.findall(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{2}(?![0-9A-Fa-f])", hex_str)
    if tokens:
        try:
            return bytes.fromhex("".join(tokens))
        except Exception:
            return b""
    return b""


def _sha1_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha1(data).digest()).decode()


def _decompress_any(data: bytes) -> bytes:
    if not data:
        return data
    if data[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(data)
        except Exception:
            return data
    if data[:1] == b"\x78":
        try:
            return zlib.decompress(data)
        except Exception:
            pass
    return data


_CACHE = {"sig": None, "raw": b"", "gz": b""}


def load_menu_payload():
    """Doc menu.txt -> (raw_bundle, gzip_stream).

    Chap nhan: hex cua gzip / hex cua file .bytes tho / file nhi phan.
    """
    path = _viptxt_path("menu.txt")
    try:
        st = os.stat(path)
        sig = (st.st_mtime, st.st_size)
    except Exception as e:
        log("MENU_MISSING", f"Khong thay menu.txt: {e}")
        return None

    if _CACHE["sig"] == sig and _CACHE["raw"]:
        return _CACHE["raw"], _CACHE["gz"]

    with open(path, "rb") as f:
        data = f.read()
    if not data:
        log("MENU_EMPTY", path)
        return None

    if data[:2] == b"\x1f\x8b":                     # file gzip nhi phan
        gz = data
        raw = _decompress_any(data)
    else:
        text = data.decode("utf-8", errors="ignore")
        decoded = hex_to_bytes(text)
        if not decoded:
            log("MENU_DECODE_FAIL", "menu.txt khong phai hex hop le")
            return None
        if decoded[:2] == b"\x1f\x8b":              # hex cua gzip
            gz = decoded
            raw = _decompress_any(decoded)
        else:                                       # hex cua .bytes tho
            raw = decoded
            gz = gzip.compress(raw, 9, mtime=0)

    if not raw or raw == gz:
        log("MENU_BAD", "Khong giai nen duoc menu.txt")
        return None

    # --- chan doan bundle: game OB55 chay Unity 2018.4.x ---
    uver = read_unityfs_version(raw)
    if uver:
        log("MENU_BUNDLE_UNITY", f"unityVersion={uver} (game dung 2018.4.12f1)")
        if not uver.startswith("2018.4"):
            log("MENU_BUNDLE_WARN",
                f"Bundle build bang Unity {uver} -> Unity 2018.4 cua game "
                f"KHONG load duoc. Can build lai bang dung 2018.4.x.")
    else:
        log("MENU_BUNDLE_WARN", "Khong thay magic UnityFS - khong phai AssetBundle?")

    _CACHE.update({"sig": sig, "raw": raw, "gz": gz})
    return raw, gz


def read_unityfs_versions(data: bytes):
    """Doc header UnityFS -> (unityVersion, unityRevision).

    Header: "UnityFS\0" + u32 version + cstr unityVersion + cstr unityRevision + i64 size ...
    unityRevision moi la phien ban Unity editor dung de build (vd 2018.4.12f1).
    """
    try:
        if not data.startswith(b"UnityFS\x00"):
            return "", ""
        p = 12                       # magic(8) + format version(4)
        out = []
        for _ in range(2):
            end = data.index(b"\x00", p)
            out.append(data[p:end].decode("ascii", "ignore"))
            p = end + 1
        return out[0], out[1]
    except Exception:
        return "", ""


def read_unityfs_version(data: bytes) -> str:
    """Tra ve phien ban Unity editor (unityRevision), vd 2018.4.12f1."""
    return read_unityfs_versions(data)[1]


def menu_fields(raw: bytes, gz: bytes) -> dict:
    return {
        "sha1_raw": _sha1_b64(raw),
        "size_raw": len(raw),
        "sha1_gz": _sha1_b64(gz),
        "size_gz": len(gz),
    }


def rebuild_fileinfo_line(orig_line: str, f: dict):
    """Giu nguyen path + cac cot khac, chi thay sha1/size.

    Dinh dang Garena: path,sha1_raw,size_raw,0,sha1_gz,size_gz,True,0
    """
    parts = orig_line.split(",")
    if len(parts) < 8:
        return None
    parts[1] = f["sha1_raw"]
    parts[2] = str(f["size_raw"])
    parts[4] = f["sha1_gz"]
    parts[5] = str(f["size_gz"])
    return ",".join(parts)


def override_line_from_viptxt(raw: bytes, gz: bytes):
    """fileinfomenu.txt (neu co) - chi lay path goc, con lai tu tinh."""
    txt = _read_text("fileinfomenu.txt")
    if not txt:
        return None
    first = txt.splitlines()[0].strip()
    parts = first.split(",")
    if len(parts) < 8:
        return None
    f = menu_fields(raw, gz)
    parts[1] = f["sha1_raw"]
    parts[2] = str(f["size_raw"])
    parts[4] = f["sha1_gz"]
    parts[5] = str(f["size_gz"])
    return ",".join(parts)


# ==========================================
# KEY / IP (giu nguyen co che cua ban)
# ==========================================
_IP_CACHE = {}
_LAST_CHECK_TIME = {}


def _get_client_ip(flow) -> str:
    ip = ""
    try:
        ip = flow.client_conn.peername[0] if flow.client_conn.peername else ""
    except Exception:
        pass
    if not ip:
        try:
            ip = flow.request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        except Exception:
            pass
    return ip.replace("::ffff:", "").strip()


# ==========================================
# KILL SWITCH (admin tat ca tu dashboard)
# ==========================================
_SERVER_STATE = {"shutdown": False, "message": "", "checked": 0.0}
SERVER_STATE_TTL = 5.0


def _set_server_state(shutdown: bool, message: str = "") -> None:
    _SERVER_STATE["shutdown"] = bool(shutdown)
    if message:
        _SERVER_STATE["message"] = message
    _SERVER_STATE["checked"] = datetime.datetime.now().timestamp()


def _refresh_server_state() -> bool:
    """Hoi server xem kill switch co bat khong. Tra ve True neu dang bi khoa."""
    now = datetime.datetime.now().timestamp()
    if now - _SERVER_STATE["checked"] < SERVER_STATE_TTL:
        return _SERVER_STATE["shutdown"]
    if urllib is not None:
        try:
            url = APPROVAL_URL.rsplit("/", 1)[0] + "/api/system/status"
            with urllib.request.urlopen(url, timeout=3) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            _set_server_state(bool(data.get("shutdown")), str(data.get("message") or ""))
            return _SERVER_STATE["shutdown"]
        except Exception:
            pass
    _SERVER_STATE["checked"] = now
    return _SERVER_STATE["shutdown"]


def _kill_message() -> str:
    return _SERVER_STATE["message"] or "He thong tam thoi bi khoa."


def _block_killed(flow) -> None:
    """Tra ve trang khoa cho ca HTTP lan HTTPS tunnelling."""
    msg = _kill_message()
    if flow.request.scheme == "https" and hasattr(flow, "response"):
        body = (KILL_HTML_TEMPLATE.format(msg=msg)).encode("utf-8")
        flow.response = http.Response.make(
            423, body,
            {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Connection": "close"},
        )
        return
    body = KILL_HTML_TEMPLATE.format(msg=msg).encode("utf-8")
    flow.response = http.Response.make(
        423, body,
        {"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Connection": "close"},
    )


def _is_ip_approved(client_ip: str) -> bool:
    if not REQUIRE_APPROVAL:
        return True

    now = datetime.datetime.now().timestamp()
    if now - _LAST_CHECK_TIME.get(client_ip, 0) < 1:
        return _IP_CACHE.get(client_ip, False)
    _LAST_CHECK_TIME[client_ip] = now

    if urllib is not None:
        try:
            url = APPROVAL_URL.format(ip=client_ip)
            with urllib.request.urlopen(url, timeout=2) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8"))
                    status = data.get("status", "")
                    approved = data.get("approved", False)
                    if data.get("shutdown"):
                        _set_server_state(True, str(data.get("message") or ""))
                        _IP_CACHE[client_ip] = False
                        log("KILL_SWITCH", f"{client_ip} -> {status}")
                        return False
                    if status == "active" or approved:
                        _IP_CACHE[client_ip] = True
                        return True
                    if status in ("inactive", "expired", "locked", "banned", "not_found"):
                        _IP_CACHE[client_ip] = False
                        return False
        except Exception:
            pass

    # fallback: file approved_ips.json
    path = os.path.join(VIPTXT_DIR, "approved_ips.json")
    if not os.path.exists(path):
        path = os.path.join(BASE_DIR, "approved_ips.json")
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            for _k, rec in (data.get("keys", {}) or {}).items():
                try:
                    ips = []
                    rip = str(rec.get("ip", "")).replace("::ffff:", "").strip()
                    if rip:
                        ips.append(rip)
                    for uip in (rec.get("device_ips") or {}).values():
                        su = str(uip or "").replace("::ffff:", "").strip()
                        if su and su not in ips:
                            ips.append(su)
                    if client_ip in ips:
                        if rec.get("locked") or rec.get("banned"):
                            _IP_CACHE[client_ip] = False
                            return False
                        if rec.get("activated_at"):
                            exp_ts = float(rec.get("expires_at") or 0)
                            if not exp_ts or exp_ts >= now:
                                _IP_CACHE[client_ip] = True
                                return True
                except Exception:
                    continue
        except Exception:
            pass

    _IP_CACHE[client_ip] = False
    return False


# ==========================================
# HOOK
# ==========================================
def running():
    log("PROXY_STARTED", f"{VERSION} - Proxy da khoi dong.")
    if not (ENABLE_FILEINFO_PATCH or ENABLE_MENU_PATCH):
        log("CONFIG_WARN", "Ca hai patch deu dang tat.")
    if SELF_CHECK_ON_START:
        try:
            self_check()
        except Exception as e:
            log("SELF_CHECK_ERROR", f"{type(e).__name__}: {e}")


def self_check() -> bool:
    payload = load_menu_payload()
    if not payload:
        log("SELF_CHECK_FAIL", "Thieu menu.txt")
        return False
    raw, gz = payload
    f = menu_fields(raw, gz)
    log("SELF_CHECK_OK",
        f"raw={f['size_raw']} sha1_raw={f['sha1_raw']} | "
        f"gz={f['size_gz']} sha1_gz={f['sha1_gz']}")
    return True


def _is_menu_auth_connect(flow) -> bool:
    try:
        host = (getattr(flow.request, "host", "") or "").lower()
        return host == "proxyvip.click" or host.endswith(".proxyvip.click")
    except Exception:
        return False


def _is_menu_auth_request(flow) -> bool:
    try:
        host = (getattr(flow.request, "host", "") or "").lower()
        path = (getattr(flow.request, "path", "") or "").lower()
        if path.startswith("/api/check-ip") and (
            host == "proxyvip.click"
            or host.endswith(".proxyvip.click")
            or str(getattr(flow.request, "port", 0)) == LICENSE_SERVER.rsplit(":", 1)[-1]
        ):
            return True
    except Exception:
        pass
    return False


def _handle_menu_auth(flow, client_ip: str) -> bool:
    if not _is_menu_auth_request(flow):
        return False
    if urllib is None:
        return False
    try:
        path = flow.request.path or "/api/check-ip"
        sep = "&" if "?" in path else "?"
        target = f"{LICENSE_SERVER}{path}"
        if "ip=" not in path.lower() and client_ip:
            target = f"{target}{sep}ip={client_ip}"
        method = (flow.request.method or "GET").upper()
        body_bytes = flow.request.raw_content if method in ("POST", "PUT") else None
        headers = {"X-Real-IP": client_ip or ""}
        if body_bytes is not None:
            ct = flow.request.headers.get("content-type", "")
            if ct:
                headers["Content-Type"] = ct
        req = urllib.request.Request(target, data=body_bytes, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=4) as resp:
            raw = resp.read()
            code = getattr(resp, "status", 200) or 200
        flow.response = http.Response.make(
            code,
            raw,
            {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "Connection": "close"},
        )
        return True
    except Exception as e:
        err_json = json.dumps({"ok": False, "allowed": False, "approved": False, "web_approved": False, "error": str(e)}).encode("utf-8")
        flow.response = http.Response.make(
            502,
            err_json,
            {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "Connection": "close"},
        )
        return True


def http_connect(flow):
    if _is_menu_auth_connect(flow):
        return
    if _refresh_server_state():
        _block_killed(flow)
        log("BLOCK_KILL_SWITCH", flow.request.host)
        return
    if not REQUIRE_APPROVAL:
        return
    ip = _get_client_ip(flow)
    if not _is_ip_approved(ip):
        flow.response = http.Response.make(
            403,
            ERROR_MSG_403.encode("utf-8"),
            {"Content-Type": "text/plain; charset=utf-8", "Connection": "close"},
        )


def request(flow):
    ip = _get_client_ip(flow)
    if _refresh_server_state():
        _block_killed(flow)
        log("BLOCK_KILL_SWITCH", f"{ip} -> {flow.request.pretty_url}")
        return
    if _handle_menu_auth(flow, ip):
        return
    if not REQUIRE_APPROVAL:
        if LOG_VERBOSE:
            log("REQUEST", flow.request.pretty_url)
        return
    if not _is_ip_approved(ip):
        flow.response = http.Response.make(
            403,
            ERROR_MSG_403.encode("utf-8"),
            {"Content-Type": "text/plain; charset=utf-8", "Connection": "close"},
        )
        log("BLOCK_CHUA_DUYET_KEY", f"IP chua duyet {ip} -> {flow.request.pretty_url}")
        return
    if LOG_VERBOSE:
        log("REQUEST", flow.request.pretty_url)


def _decoded_body(flow):
    resp = flow.response
    if resp is None:
        return b"", False
    enc = (resp.headers.get("content-encoding") or "").lower()
    try:
        data = resp.get_content(strict=False) or b""
    except Exception:
        data = resp.raw_content or b""
    was_gzip = "gzip" in enc or data[:2] == b"\x1f\x8b"
    if data[:2] == b"\x1f\x8b":
        data = _decompress_any(data)
    return data, was_gzip


def _patch_fileinfo(flow) -> bool:
    body, was_gzip = _decoded_body(flow)
    url = flow.request.pretty_url
    if not body:
        log("FILEINFO_EMPTY", url)
        return False

    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        log("FILEINFO_BINARY", url)
        return False

    if PATCH_BASENAME not in text.lower():
        log("FILEINFO_KHONG_CO_DONG_PATCH", f"{url} (len={len(body)})")
        return False

    payload = load_menu_payload()
    if not payload:
        log("PATCH_FILEINFO_THAT_BAI", "Khong doc duoc menu.txt")
        return False
    raw, gz = payload
    f = menu_fields(raw, gz)

    # Tach theo tung dong nhung GIU NGUYEN dau xuong dong goc (LF/CRLF)
    chunks = re.split(r"(\r\n|\n)", text)
    hit = 0
    out = []
    for i, ch in enumerate(chunks):
        if i % 2 == 0 and PATCH_BASENAME in ch.lower():
            new_line = rebuild_fileinfo_line(ch, f)
            if new_line is None:
                log("FILEINFO_DONG_SAI_DINH_DANG", ch[:120])
                out.append(ch)
                continue
            out.append(new_line)
            hit += 1
            if hit == 1:
                log("FILEINFO_DONG_GOC", ch)
                log("FILEINFO_DONG_MOI", new_line)
        else:
            out.append(ch)
    if hit == 0:
        log("PATCH_FILEINFO_KHONG_THAY_DONG", url)
        return False

    data = "".join(out).encode("utf-8")
    headers = {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
        "Connection": "close",
    }
    if was_gzip:
        payload_bytes = gzip.compress(data, 9, mtime=0)
        headers["Content-Encoding"] = "gzip"
    else:
        payload_bytes = data
    headers["Content-Length"] = str(len(payload_bytes))

    flow.response = http.Response.make(200, payload_bytes, headers)
    log("PATCH_FILEINFO_THANH_CONG",
        f"{hit} dong | len={len(payload_bytes)} gzip={was_gzip} | "
        f"sha1_raw={f['sha1_raw']} sha1_gz={f['sha1_gz']}")
    return True


def _patch_menu(flow) -> bool:
    payload = load_menu_payload()
    if not payload:
        log("PATCH_MENU_THAT_BAI", "Khong doc duoc menu.txt")
        return False

    raw, gz = payload
    url = flow.request.pretty_url

    if flow.request.method.upper() == "HEAD":
        headers = {
            "Content-Type": "binary/octet-stream",
            "Content-Length": str(len(gz)),
            "Cache-Control": "no-store",
            "Connection": "close",
        }
        flow.response = http.Response.make(200, b"", headers)
        log("PATCH_MENU_HEAD", url)
        return True

    if IGNORE_RANGE and flow.request.headers.get("range"):
        log("MENU_IGNORE_RANGE", flow.request.headers.get("range", ""))

    # QUAN TRONG: body la gzip nhung KHONG gan Content-Encoding.
    # CDN that cua Garena cung tra ve dung nhu vay.
    headers = {
        "Content-Type": "binary/octet-stream",
        "Content-Length": str(len(gz)),
        "Cache-Control": "no-store",
        "Connection": "close",
    }
    flow.response = http.Response.make(200, gz, headers)
    log("PATCH_MENU_THANH_CONG",
        f"{url} -> {len(gz)} bytes (raw={len(raw)}) "
        f"sha1_gz={_sha1_b64(gz)}")
    return True


def response(flow):
    if _is_menu_auth_request(flow):
        return
    if REQUIRE_APPROVAL:
        ip = _get_client_ip(flow)
        if not _is_ip_approved(ip):
            flow.response = http.Response.make(
                403,
                ERROR_MSG_403.encode("utf-8"),
                {"Content-Type": "text/plain; charset=utf-8", "Connection": "close"},
            )
            return

    if flow.response is None:
        return

    url = flow.request.pretty_url
    low = url.lower()

    if LOG_VERBOSE:
        log("RESPONSE_URL", url)

    try:
        if "/checkhackbehavior" in low or "/getmatchmakingblacklist" in low:
            flow.response = http.Response.make(
                403,
                ERROR_MSG.encode("utf-8"),
                {"Content-Type": "text/plain; charset=utf-8", "Connection": "close"},
            )
            log("BLOCKED_ENDPOINT", url)
            return

        if "/ver.php" in low:
            return

        # ---------- FILEINFO ----------
        if ENABLE_FILEINFO_PATCH and re.search(r"/fileinfo($|[?&])", low):
            if "optional" in low:
                return
            if _patch_fileinfo(flow):
                return
            return

        # ---------- MENU BUNDLE ----------
        if ENABLE_MENU_PATCH and PATCH_BASENAME in low:
            _patch_menu(flow)
            return

    except Exception as e:
        log("ERROR", f"{type(e).__name__}: {e}")


# ==========================================
# CLI --check
# ==========================================
def cli_check():
    print(f"== {VERSION} self check ==")
    payload = load_menu_payload()
    if not payload:
        print("FAIL: khong doc duoc viptxt/menu.txt")
        return 1
    raw, gz = payload
    f = menu_fields(raw, gz)
    print(f"raw : {f['size_raw']} bytes  sha1(b64)={f['sha1_raw']}")
    print(f"gz  : {f['size_gz']} bytes  sha1(b64)={f['sha1_gz']}")
    print(f"unityVersion: {read_unityfs_version(raw) or '(khong ro)'}")
    ov = override_line_from_viptxt(raw, gz)
    if ov:
        print(f"fileinfo line (tinh lai): {ov}")
    exp = "codepatch/assembly-csharp-patch"
    print(f"path fileinfo phai la: {exp}   (khong '/', khong '.bytes')")
    uver = read_unityfs_version(raw)
    if uver and not uver.startswith("2018.4"):
        print(f"CANH BAO: bundle build bang Unity {uver}, game dung 2018.4.12f1 "
              f"-> game se khong load duoc bundle nay.")
        return 2
    print("OK")
    return 0


if __name__ == "__main__" and "--check" in sys.argv:
    sys.exit(cli_check())
