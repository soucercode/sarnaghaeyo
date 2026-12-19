#!/bin/bash
# Build IPA Proxy SaRangHaeyo 3105 (v3.0) — KHÔNG nhúng .3105 vào IPA.
set -euo pipefail
cd "$(dirname "$0")"

SCHEME="3105"
PROJECT="ThreeOneOSFive.xcodeproj"
OUT="build"

if [ "${1:-}" = "--clean" ]; then
  rm -rf "$OUT" "$PROJECT"/*.xcworkspace 2>/dev/null || true
  xcodebuild -project "$PROJECT" -scheme "$SCHEME" clean >/dev/null
  echo "[1/4] Đã xoá build cũ"
fi

mkdir -p "$OUT"

echo "[1/4] Build archive (Release)…"
xcodebuild \
  -project "$PROJECT" \
  -scheme "$SCHEME" \
  -configuration Release \
  -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  -archivePath "$OUT/ProxySHOPDHP.xcarchive" \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" \
  archive

APP_PATH="$OUT/ProxySHOPDHP.xcarchive/Products/Applications/ProxySHOPDHP.app"

echo "[2/4] Kiểm tra sạch file .3105 trong app bundle…"
rm -rf "$APP_PATH/Patches"
LEAKED=$(find "$APP_PATH" -type f \( -name '*.3105' -o -name '*.3106' \) 2>/dev/null || true)
if [ -n "$LEAKED" ]; then
  echo "❌ LỖI: Phát hiện file patch còn sót trong .app:"
  echo "$LEAKED"
  exit 1
fi
echo "✅ App bundle sạch 100% — không có thư mục Patches hay file .3105"

echo "[3/4] Đóng gói IPA…"
rm -rf "$OUT/Payload" "$OUT/ProxySHOPDHP.ipa"
mkdir -p "$OUT/Payload"
cp -R "$APP_PATH" "$OUT/Payload/"
(cd "$OUT" && zip -qry "ProxySHOPDHP.ipa" Payload)
rm -rf "$OUT/Payload"

echo "[4/4] Xác minh IPA đầu ra:"
if unzip -l "$OUT/ProxySHOPDHP.ipa" | grep -E '(\.3105|\.3106|/Patches/)' >/dev/null 2>&1; then
  echo "❌ LỖI: IPA vẫn chứa file .3105 hoặc thư mục Patches!"
  exit 1
fi
ls -lh "$OUT/ProxySHOPDHP.ipa"
echo "✅ IPA sạch patch 100% — sẵn sàng phát hành."
