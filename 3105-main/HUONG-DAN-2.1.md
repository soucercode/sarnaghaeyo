# Proxy SaRangHaeyo 3105 — Bản 2.1 (12 patch sẵn trong app + build bằng lệnh)

Bản 2.0 (server VPS, key, kill switch) vẫn đúng — xem `HUONG-DAN-2.0.md`.
File này chỉ nói phần **thay đổi ở bản 2.1**.

---

## 1. Bản 2.1 có gì mới

**a) 12 chức năng patch nằm sẵn trong app, bấm là thấy — không cần nhập file**

| # | Chức năng | Nhóm đích |
|---|---|---|
| 1 | FFVN Định vị súng | shaders |
| 2 | FFVN Định vị súng – Đỏ | shaders |
| 3 | FFVN Định vị màu | shaders |
| 4 | FFVN AIM DRAG | aim |
| 5 | FFVN BODY | aim |
| 6 | FFVN ANTENA – AIM LOCK – Cổ | aim |
| 7 | Aim Lock – Đầu | aim |
| 8 | Legit Smooth – Aim | aim |
| 9 | Face Lock – Aim | aim |
| 10 | FFVN Magic Bullet | aim |
| 11 | Mod Alok FFVN | opt_66 |
| 12 | Mod IGNIS FFVN | opt_68 |

**Nhóm đích là gì?** Game chỉ có **một** file `assetindexer…` cho toàn bộ phần aim, và
**một** file `shaders…` cho phần định vị. Nên trong cùng một nhóm, **mỗi lúc chỉ bật được 1 cái**:
bật cái thứ 2 thì app tự khôi phục cái đang bật rồi mới ghi cái mới (không bao giờ ghi đè chồng
làm hỏng file game). Hai mod Alok / Ignis là 2 file riêng nên bật cùng lúc được.

Màn hình patch hiện đúng như bạn muốn: danh sách, ảnh xem trước, trạng thái, nút bật/tắt,
nút chẩn đoán — mỗi chức năng đều có dữ liệu thật trong app.

**b) Sửa lỗi gói patch "Định vị súng – Đỏ"**

Gói này đóng gói sai: tên file đích bị dính hậu tố ` 2` ở cuối
(`shaders…~3D 2`) — do lúc đóng gói file bị nhân bản. Game không có file tên như vậy nên trước
đây bật lên là báo "không tìm thấy file đích".
Đã sửa **trong chính gói patch** (giải mã → sửa đường dẫn → mã hoá lại, giữ nguyên dữ liệu patch),
và thêm lớp chặn ở app: đường dẫn dính ` 2`, ` (1)`, ` copy` thì tự bỏ hậu tố rồi ghi vào bản
chính, kèm cảnh báo. Nên dù sau này bạn nhận gói mới bị dính hậu tố, app vẫn ghi đúng.

**c) Không còn IP máy chủ dạng chữ thường trong app**

Trước đây `Info.plist` và 2 chỗ code ghi thẳng `http://<IP>:5050`, ai giải nén IPA là `strings`
ra được cả IP VPS + cổng license (rồi gọi thẳng API cấp key, hoặc biết IP để quét).
Nay IP được lưu **mã hoá (XOR + Base64)** trong `helpers/ServerEndpoint.swift`, giải mã lúc chạy:

- Link license: dựng từ IP đã giải mã + `:5050`
- Cấu hình proxy (nút "Mở VPN"): `http://<IP>:9999#FFVN%20Proxy`
- `Info.plist` → `LicenseServerURL` để **rỗng** (vẫn ưu tiên đọc plist trước, nên nếu sau này
  cần đổi server mà không build lại thì chỉ cần sửa plist)
- Nút "sao chép IP" và phần hướng dẫn vẫn hiện IP cho khách như cũ — khách cần nó để cấu hình
  Wi-Fi proxy; cái bị ẩn là **trong mã nguồn / trong file IPA**.

Muốn đổi sang VPS khác: mở `helpers/ServerEndpoint.swift`, thay chuỗi blob bằng blob mới
(hoặc sửa nhanh `Info.plist` → `LicenseServerURL`, app sẽ dùng giá trị đó trước).

**d) App chạy được trên iOS 15**

- Deployment target toàn project: **iOS 15.0**
- `Info.plist` `MinimumOSVersion` cũng hạ về **15.0** (trước là 16.0 — iOS 15 sẽ từ chối cài)
- Thêm `helpers/CompatShims.swift`: các API iOS 16 (`NavigationStack`, `scrollDismissesKeyboard`,
  `scrollContentBackground`, `presentationDetents`, gradient nền…) đều có bản thay thế cho iOS 15,
  nên giao diện trên iOS 15 và iOS 16+ giống nhau.

**e) Phần key không làm app "sập" khi mạng hỏng**

`LicenseGuard` chỉ khoá app khi server **trả lời rõ ràng** là key bị ban / hết hạn / kill switch.
Mất mạng, timeout, server tắt → giữ nguyên trạng thái, **không tự khoá khách** (đã kiểm tra cả
`pollStatus` và `heartbeat`). Key lưu Keychain, token ký HMAC chống sửa response.

**f) Build bằng lệnh cho gọn**

Thêm `build.sh` ở gốc repo — chạy 1 lệnh ra IPA, in luôn version / build / iOS min để kiểm tra.

---

## 2. Build (phía bạn, máy Mac có Xcode 15+)

```bash
cd 3105-main
chmod +x build.sh
./build.sh            # Release → build/ipa/*.ipa
./build.sh --clean    # xoá build cũ rồi build lại
```

Hoặc gõ tay:

```bash
xcodebuild -project ThreeOneOSFive.xcodeproj -scheme ThreeOneOSFive \
  -configuration Release -sdk iphoneos -destination 'generic/platform=iOS' \
  -archivePath build/ProxySaRangHaeyo.xcarchive archive

xcodebuild -exportArchive -archivePath build/ProxySaRangHaeyo.xcarchive \
  -exportPath build/ipa -exportOptionsPlist ExportOptions.plist
```

**Bắt buộc giữ khi ký** (không có là mở không được container game):
- Bundle ID như bản trước
- Entitlement `com.apple.mobile.MobileHouseArrest`
- Entitlements container (`com.apple.private.security.container-required`)

Đổi IP server khác: `helpers/ServerEndpoint.swift` (hoặc `Info.plist` → `LicenseServerURL`).
Đổi port / tên proxy: `ServerEndpoint.proxyConfig`.

---

## 3. Cách dùng trong app

1. Mở app → nhập key → Kích hoạt (đúng key thì vào được phần proxy).
2. Tab **Patch** → thấy 12 chức năng. Bấm 1 cái → app kiểm tra quyền ghi container game,
   ghi file thật, đọc lại từ đĩa, so **SHA-256** rồi mới báo:
   - `ĐÃ BẬT` + `ĐÃ XÁC MINH` = file trong game khớp đúng bản patch
   - `GAME ĐÃ GHI ĐÈ` = game tự ghi lại file gốc (thường do game cập nhật / vào lại game)
   - `CHƯA BẬT` = chưa patch
3. Bấm nút **chẩn đoán** (icon ống nghe) nếu patch không vào: nó chỉ đúng đang tắc ở đâu —
   giải mã gói patch / mở container / quyền ghi / tìm file đích / SHA-256 hiện tại.
   Gửi mình ảnh màn hình đó là biết phải xử tiếp chỗ nào.

---

## 4. Đã kiểm tra / chưa kiểm tra

**Đã kiểm tra ở đây (Linux, không có Xcode):**
- Toàn bộ 46 file Swift parse sạch bằng parser thật (tree-sitter), 0 lỗi cú pháp
- `project.pbxproj`: mọi file trong Sources đều có buildFile, không ID treo
- 12/12 gói patch giải mã được, đúng bundle `com.garena.ffvn`, đường dẫn đích nằm trong
  container game; gói vừa sửa vẫn giữ nguyên dữ liệu patch (1.650.997 byte)
- Không còn chuỗi IP trần trong `.swift` / `.plist` của app
- Không còn `fatalError` / force-unwrap `URL(string:)!` trong code

**Chưa kiểm tra được:** build IPA + cài lên iPhone thật (ở đây không có Xcode/thiết bị).
Bước build + ký + mở container game phải chạy trên máy bạn. Nếu Xcode báo lỗi dòng nào,
gửi mình ảnh dòng đó mình sửa tiếp.
