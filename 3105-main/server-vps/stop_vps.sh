#!/usr/bin/env bash
# ==============================================================================
#  stop_vps.sh — TẮT SẠCH TOÀN BỘ DỊCH VỤ REZZV VPS
#  - Tắt watchdog 24/24 trước (tránh tự bật lại)
#  - Tắt sạch server.py (cổng 6666)
#  - Tắt sạch mitmdump proxy.py + antiband.py (cổng 9999)
#  - Giải phóng triệt để cổng 6666 & 9999
# ==============================================================================

set -uo pipefail

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$BASE_DIR" || exit 1

API_PORT="${REZZV_PORT:-${SHOPDHP_PORT:-6666}}"
PROXY_PORT="${PROXY_PORT:-9999}"
PID_DIR="$BASE_DIR/.pids"

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

kill_pid_file() {
  local pf="$1"
  if [ -f "$pf" ]; then
    local pid
    pid="$(tr -dc '0-9' < "$pf" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      sleep 0.3
      kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$pf"
  fi
}

free_port() {
  local port="$1"
  if command -v fuser >/dev/null 2>&1; then
    fuser -k "${port}/tcp" >/dev/null 2>&1 || true
  elif command -v lsof >/dev/null 2>&1; then
    local pids
    pids="$(lsof -tiTCP:"$port" -sTCP:LISTEN 2>/dev/null || true)"
    if [ -n "$pids" ]; then
      kill $pids 2>/dev/null || true
      sleep 0.4
      kill -9 $pids 2>/dev/null || true
    fi
  fi
}

echo -e "${CYAN}=== ĐANG TẮT TOÀN BỘ DỊCH VỤ VPS ===${NC}"

# 1. PHẢI tắt watchdog trước để không tự bật lại server.py / mitmdump
kill_pid_file "$PID_DIR/watchdog.pid"
pkill -f "run_vps\.sh --watchdog" 2>/dev/null || true
sleep 0.3
pkill -9 -f "run_vps\.sh --watchdog" 2>/dev/null || true

# 2. Tắt server.py (cổng 6666)
kill_pid_file "$PID_DIR/server.pid"
pkill -f "server\.py" 2>/dev/null || true

# 3. Tắt mitmdump proxy.py + antiband.py (cổng 9999)
kill_pid_file "$PID_DIR/proxy.pid"
pkill -f "mitmdump.*--listen-port[= ]${PROXY_PORT}" 2>/dev/null || true
pkill -f "mitmdump.*(proxy|antiband)\.py" 2>/dev/null || true

sleep 1

# 4. Dọn sạch nếu còn tiến trình treo & giải phóng cổng
pkill -9 -f "server\.py" 2>/dev/null || true
pkill -9 -f "mitmdump.*(proxy|antiband)\.py" 2>/dev/null || true
free_port "$API_PORT"
free_port "$PROXY_PORT"

rm -f "$PID_DIR/watchdog.pid" "$PID_DIR/server.pid" "$PID_DIR/proxy.pid" 2>/dev/null || true

# 5. Xác nhận kết quả
LEFT_SRV="$(pgrep -af 'server\.py' 2>/dev/null || true)"
LEFT_MITM="$(pgrep -af 'mitmdump.*(proxy|antiband)\.py' 2>/dev/null || true)"
if [ -z "$LEFT_SRV" ] && [ -z "$LEFT_MITM" ]; then
  echo -e "${GREEN}✅ Đã tắt sạch 100%: watchdog, server.py (cổng $API_PORT) và mitmdump (cổng $PROXY_PORT).${NC}"
else
  echo -e "${YELLOW}⚠️  Còn tiến trình chưa tắt hết:${NC}"
  [ -n "$LEFT_SRV" ] && echo "$LEFT_SRV"
  [ -n "$LEFT_MITM" ] && echo "$LEFT_MITM"
fi
