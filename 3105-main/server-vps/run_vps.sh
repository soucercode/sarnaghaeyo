#!/usr/bin/env bash
# ==============================================================================
#  run_vps.sh — KHỞI ĐỘNG 24/24 HỆ THỐNG REZZV VPS (v3.0)
#  - Chạy server.py 24/24: nohup python3 -u server.py > server.log 2>&1 &
#  - Nhận diện kho 13 file .3105 trong thư mục patches/
#  - Chạy mitmdump (proxy.py + antiband.py) 24/24 trên cổng 9999
#  - Kèm watchdog 24/24 tự bật lại sau 5 giây nếu server.py hoặc mitmdump dừng
# ==============================================================================

set -uo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$BASE_DIR" || exit 1

# ================== CẤU HÌNH ==================
API_HOST="${SHOPDHP_HOST:-0.0.0.0}"
API_PORT="${REZZV_PORT:-${SHOPDHP_PORT:-6666}}"
PROXY_HOST="${PROXY_HOST:-0.0.0.0}"
PROXY_PORT="${PROXY_PORT:-9999}"
PATCHES_DIR="${SHOPDHP_PATCHES_DIR:-$BASE_DIR/patches}"

SERVER_LOG="$BASE_DIR/server.log"
PROXY_LOG="$BASE_DIR/proxy.log"
PID_DIR="$BASE_DIR/.pids"
SERVER_PID_FILE="$PID_DIR/server.pid"
PROXY_PID_FILE="$PID_DIR/proxy.pid"
WATCHDOG_PID_FILE="$PID_DIR/watchdog.pid"

mkdir -p "$PID_DIR"

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# Tìm python3 (ưu tiên .venv nếu có)
if [ -x "$BASE_DIR/.venv/bin/python3" ]; then
  PY_BIN="$BASE_DIR/.venv/bin/python3"
elif [ -x "$BASE_DIR/.venv/bin/python" ]; then
  PY_BIN="$BASE_DIR/.venv/bin/python"
else
  PY_BIN="$(command -v python3 2>/dev/null || true)"
fi

# Tìm mitmdump
MITM_BIN=""
for cand in \
  "$BASE_DIR/.venv/bin/mitmdump" \
  "$(command -v mitmdump 2>/dev/null || true)" \
  "${HOME:-/root}/.local/bin/mitmdump" \
  "/usr/local/bin/mitmdump" \
  "/usr/bin/mitmdump"; do
  if [ -n "$cand" ] && [ -x "$cand" ]; then
    MITM_BIN="$cand"
    break
  fi
done

# Tìm file proxy (proxy.py hoặc proxyv1.py)
PROXY_SCRIPT=""
for cand in "proxy.py" "proxyv1.py"; do
  if [ -f "$BASE_DIR/$cand" ]; then
    PROXY_SCRIPT="$BASE_DIR/$cand"
    break
  fi
done

is_alive() {
  local p="$1"
  [ -n "$p" ] && kill -0 "$p" 2>/dev/null || return 1
  local st
  st="$(ps -o stat= -p "$p" 2>/dev/null | tr -d ' ')"
  [ -n "$st" ] && [[ "$st" != Z* ]]
}

# ================== CHẾ ĐỘ WATCHDOG 24/24 (chạy ngầm tự hồi phục) ==================
if [ "${1:-}" = "--watchdog" ]; then
  export SHOPDHP_HOST="$API_HOST"
  export SHOPDHP_PORT="$API_PORT"
  export SHOPDHP_PATCHES_DIR="$PATCHES_DIR"
  export SHOPDHP_LICENSE_URL="http://127.0.0.1:${API_PORT}"

  while true; do
    sleep 5

    # Tự khởi động lại server.py nếu bị crash
    SPID="$(tr -dc '0-9' < "$SERVER_PID_FILE" 2>/dev/null || true)"
    if ! is_alive "$SPID"; then
      echo "[$(date '+%F %T')] [WATCHDOG] server.py dừng -> tự khởi động lại 24/24..." >> "$SERVER_LOG"
      nohup "$PY_BIN" -u "$BASE_DIR/server.py" >> "$SERVER_LOG" 2>&1 &
      echo "$!" > "$SERVER_PID_FILE"
    fi

    # Tự khởi động lại mitmdump (proxy.py + antiband.py) nếu bị crash
    if [ -n "$MITM_BIN" ] && { [ -n "$PROXY_SCRIPT" ] || [ -f "$BASE_DIR/antiband.py" ]; }; then
      PPID_VAL="$(tr -dc '0-9' < "$PROXY_PID_FILE" 2>/dev/null || true)"
      if ! is_alive "$PPID_VAL"; then
        ADDONS=()
        [ -n "$PROXY_SCRIPT" ] && ADDONS+=(-s "$PROXY_SCRIPT")
        [ -f "$BASE_DIR/antiband.py" ] && ADDONS+=(-s "$BASE_DIR/antiband.py")
        echo "[$(date '+%F %T')] [WATCHDOG] mitmdump dừng -> tự khởi động lại 24/24..." >> "$PROXY_LOG"
        nohup "$MITM_BIN" \
          --listen-host "$PROXY_HOST" \
          --listen-port "$PROXY_PORT" \
          --ssl-insecure \
          --set block_global=false \
          "${ADDONS[@]}" \
          >> "$PROXY_LOG" 2>&1 &
        echo "$!" > "$PROXY_PID_FILE"
      fi
    fi
  done
  exit 0
fi

# ================== KHỞI ĐỘNG CHÍNH ==================
if [ -z "$PY_BIN" ]; then
  echo -e "${RED}❌ Không tìm thấy python3. Hãy cài: sudo apt install -y python3 python3-pip${NC}"
  exit 1
fi

if [ ! -f "$BASE_DIR/server.py" ]; then
  echo -e "${RED}❌ Không tìm thấy $BASE_DIR/server.py${NC}"
  exit 1
fi

# 1. Dừng sạch tiến trình cũ trước để tránh lỗi trùng cổng 6666 / 9999
echo -e "${CYAN}[1/4] Dừng tiến trình cũ (nếu đang chạy)...${NC}"
if [ -x "$BASE_DIR/stop_vps.sh" ]; then
  "$BASE_DIR/stop_vps.sh" >/dev/null 2>&1 || true
else
  pkill -f "run_vps\.sh --watchdog" 2>/dev/null || true
  pkill -f "server\.py" 2>/dev/null || true
  pkill -f "mitmdump.*(proxy|antiband)\.py" 2>/dev/null || true
  sleep 1
fi

# 2. Kiểm tra thư viện & thư mục patches/ (13 file .3105)
echo -e "${CYAN}[2/4] Kiểm tra thư viện và kho 13 file .3105...${NC}"
if ! "$PY_BIN" -c "import flask, werkzeug" >/dev/null 2>&1; then
  echo -e "${RED}❌ Thiếu Flask/Werkzeug. Cài bằng lệnh sau rồi chạy lại ./run_vps.sh:${NC}"
  echo "   pip3 install --upgrade Flask Werkzeug"
  exit 1
fi

if [ ! -d "$PATCHES_DIR" ] && [ -d "$BASE_DIR/Patches" ]; then
  mv "$BASE_DIR/Patches" "$PATCHES_DIR"
  echo -e "${YELLOW}[i] Đã tự đổi tên Patches/ -> patches/ cho chuẩn Linux.${NC}"
fi
mkdir -p "$PATCHES_DIR"

PATCH_COUNT="$(find "$PATCHES_DIR" -maxdepth 1 -type f -name '*.3105' 2>/dev/null | wc -l | tr -d ' ')"
if [ "$PATCH_COUNT" -ge 13 ]; then
  echo -e "${GREEN}✅ Đã nhận diện đủ ${PATCH_COUNT}/13 file .3105 tại: $PATCHES_DIR${NC}"
else
  echo -e "${YELLOW}⚠️  Đang thấy ${PATCH_COUNT}/13 file .3105 tại: $PATCHES_DIR${NC}"
fi

# 3. Chạy server.py 24/24 bằng lệnh chuẩn: nohup python3 -u server.py > server.log 2>&1 &
echo -e "${CYAN}[3/4] Khởi động server.py 24/24 (cổng $API_PORT)...${NC}"
export SHOPDHP_HOST="$API_HOST"
export SHOPDHP_PORT="$API_PORT"
export SHOPDHP_PATCHES_DIR="$PATCHES_DIR"

nohup "$PY_BIN" -u "$BASE_DIR/server.py" > "$SERVER_LOG" 2>&1 &
SERVER_PID=$!
echo "$SERVER_PID" > "$SERVER_PID_FILE"

check_server_health() {
  if command -v curl >/dev/null 2>&1; then
    curl -s --max-time 1 "http://127.0.0.1:${API_PORT}/health" 2>/dev/null | grep -Eq '"ok":[[:space:]]*true'
  else
    "$PY_BIN" -c "import urllib.request, json; d=json.loads(urllib.request.urlopen('http://127.0.0.1:${API_PORT}/health', timeout=1).read().decode()); raise SystemExit(0 if d.get('ok') else 1)" >/dev/null 2>&1
  fi
}

SERVER_OK=0
for _ in $(seq 1 16); do
  if ! is_alive "$SERVER_PID"; then
    break
  fi
  if check_server_health; then
    SERVER_OK=1
    break
  fi
  sleep 0.5
done

if [ "$SERVER_OK" -eq 1 ]; then
  echo -e "${GREEN}✅ server.py ĐANG CHẠY 24/24 (PID $SERVER_PID, cổng $API_PORT)${NC}"
else
  echo -e "${RED}❌ server.py khởi động lỗi! Xem 15 dòng log cuối ($SERVER_LOG):${NC}"
  tail -n 15 "$SERVER_LOG" 2>/dev/null || true
  exit 1
fi

# 4. Chạy mitmdump (proxy.py + antiband.py) 24/24 trên cổng 9999
echo -e "${CYAN}[4/4] Khởi động Proxy + Antiband 24/24 (cổng $PROXY_PORT)...${NC}"
ADDON_ARGS=()
[ -n "$PROXY_SCRIPT" ] && ADDON_ARGS+=(-s "$PROXY_SCRIPT")
[ -f "$BASE_DIR/antiband.py" ] && ADDON_ARGS+=(-s "$BASE_DIR/antiband.py")

PROXY_STARTED=0
if [ -z "$MITM_BIN" ]; then
  echo -e "${YELLOW}⚠️  Chưa cài mitmdump — bỏ qua cổng $PROXY_PORT (server.py 6666 vẫn chạy 24/24 bình thường).${NC}"
elif [ "${#ADDON_ARGS[@]}" -eq 0 ]; then
  echo -e "${YELLOW}⚠️  Không thấy proxy.py hay antiband.py trong $BASE_DIR — bỏ qua cổng $PROXY_PORT.${NC}"
else
  export SHOPDHP_LICENSE_URL="http://127.0.0.1:${API_PORT}"
  nohup "$MITM_BIN" \
    --listen-host "$PROXY_HOST" \
    --listen-port "$PROXY_PORT" \
    --ssl-insecure \
    --set block_global=false \
    "${ADDON_ARGS[@]}" \
    > "$PROXY_LOG" 2>&1 &
  PROXY_PID=$!
  echo "$PROXY_PID" > "$PROXY_PID_FILE"
  sleep 2
  if is_alive "$PROXY_PID"; then
    PROXY_STARTED=1
    echo -e "${GREEN}✅ mitmdump Proxy/Antiband ĐANG CHẠY 24/24 (PID $PROXY_PID, cổng $PROXY_PORT)${NC}"
  else
    echo -e "${RED}❌ mitmdump dừng đột ngột! Xem 15 dòng log cuối ($PROXY_LOG):${NC}"
    tail -n 15 "$PROXY_LOG" 2>/dev/null || true
  fi
fi

# 5. Bật Watchdog nền 24/24 tự hồi phục nếu tiến trình bị crash
nohup bash "$BASE_DIR/run_vps.sh" --watchdog >/dev/null 2>&1 &
WATCHDOG_PID=$!
echo "$WATCHDOG_PID" > "$WATCHDOG_PID_FILE"

PUB_IP=""
if command -v curl >/dev/null 2>&1; then
  PUB_IP="$(curl -s --max-time 2 https://api.ipify.org 2>/dev/null || true)"
fi
if [ -z "$PUB_IP" ]; then
  PUB_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
fi
PUB_IP="${PUB_IP:-IP_VPS}"

echo
echo -e "${BOLD}${GREEN}================ VPS ĐÃ CHẠY 24/24 ================${NC}"
echo -e "  Admin Panel : ${CYAN}http://${PUB_IP}:${API_PORT}/admin${NC}"
echo -e "  Kho Patch   : ${CYAN}http://${PUB_IP}:${API_PORT}/patches${NC}"
echo -e "  Seller Panel: ${CYAN}http://${PUB_IP}:${API_PORT}/seller${NC}"
echo -e "  Health Check: ${CYAN}http://${PUB_IP}:${API_PORT}/health${NC}"
if [ "$PROXY_STARTED" -eq 1 ]; then
  echo -e "  Proxy Game  : ${GREEN}${PUB_IP}:${PROXY_PORT}${NC}"
fi
echo -e "  Watchdog 24h: PID ${WATCHDOG_PID} (tự bật lại nếu crash)"
echo -e "  Xem log API : tail -f $SERVER_LOG"
echo -e "  Xem log PRX : tail -f $PROXY_LOG"
echo -e "  Tắt toàn bộ : ./stop_vps.sh"
echo -e "${BOLD}${GREEN}===================================================${NC}"
