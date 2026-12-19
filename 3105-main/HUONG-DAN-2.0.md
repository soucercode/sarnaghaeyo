# Proxy SaRangHaeyo 3105 — Bản 2.0 (khoá key thật + gate proxy)

## 1. Bản này sửa gì

**App (iOS)**
- Toàn bộ màn "Tài khoản / Khoá" đã bị chặn sau cổng bản quyền: chưa nhập key đúng thì chỉ thấy màn kích hoạt, không xem được IP, cổng, hướng dẫn, không bấm được "Mở VPN".
- `LicenseGuard` mới: kiểm tra key với server mỗi 60 giây, xác minh **token ký HMAC** (chống sửa response bằng proxy giả), key lưu trong **Keychain** (không sửa được bằng file UserDefaults).
- Kill switch của admin: bật là app hiện màn khoá kèm đúng câu thông báo của admin, chặn luôn phần proxy. Tắt là app tự mở lại.
- Key bị ban / hết hạn / bind sang máy khác → app khoá phần proxy và báo lý do.
- Bỏ nút mở các URL rác; menu patch chạy bằng câu lệnh cho gọn.
- Đã bỏ 3 file patch: Aimbot + Antenna, Aim Neck, Neck Lock.

**Server (server-vps)**
- `system_state` (kill switch + lời nhắn), `security_events` (log bảo mật), token HMAC cho key.
- API: `/api/keys/activate`, `/api/keys/verify`, `/api/keys/heartbeat`, `/api/system/status`, `/check_ip`, `/admin/api/security/kill`, `/admin/api/security/events`.
- Admin panel: bật/tắt kill switch, xem sự kiện bảo mật, danh sách key, ban/unban, gia hạn, seller.
- `check_ip` trả về `approved` + `shutdown` + `message`, có cache 10 giây, kill switch được kiểm tra **trước** cache nên chặn tức thì.
- **Sửa lỗi crash 500 ở `/check_ip`**: DB cũ lưu `expires_at` không kèm timezone, so sánh với giờ UTC bị `TypeError` → key nào có hạn cũng bị từ chối. Nay mọi mốc thời gian được chuẩn hoá về UTC trước khi so sánh.
- `proxy.py` giờ gọi license server qua `LICENSE_SERVER` (mặc định `http://127.0.0.1:5050`, đổi bằng biến môi trường `SHOPDHP_LICENSE_URL`) — trước đây hard-code 9090 nên gate IP không chạy.
- `server.py` cho phép đổi file DB bằng biến môi trường `SHOPDHP_DB` (tiện backup / test).

## 2. Chạy server trên VPS

```bash
cd server-vps
python3 -m venv .venv && . .venv/bin/activate
pip install flask werkzeug
export SHOPDHP_PORT=5050
python3 server.py
```

- Panel admin: `http://<IP-VPS>:5050/admin`
- Mở port 5050 (và port proxy) ở firewall/security group.
- Muốn dùng systemd: file mẫu trong `README_VPS.txt`.

## 3. Luồng cấp key

1. Vào `/admin` tạo key (chọn loại: ngày / tháng / vĩnh viễn).
2. Gửi key cho khách.
3. Khách mở app → dán key → `Kích hoạt`. Lúc này server ghi **IP + UDID** của máy đó.
4. Máy khác nhập cùng key → bị chặn (giới hạn số thiết bị trong cột `max_devices`).
5. Muốn đổi máy: admin xoá thiết bị trong panel rồi khách kích hoạt lại.

## 4. Kill switch (tắt cả app khi cần)

Panel admin → mục bảo mật → bật kill switch, nhập lời nhắn.
- App đang mở: tối đa 60 giây sau hiện màn khoá + lời nhắn.
- `check_ip` trả `shutdown: true` ngay → proxy chặn mọi IP.
- Tắt kill switch là app tự mở lại, không cần cài lại.

## 5. Build IPA (phía bạn)

Repo có sẵn `ThreeOneOSFive.xcodeproj`. Cần:
- Xcode 15+, iOS 16+.
- Bundle id + provisioning như bản trước (quyền `com.apple.mobile.MobileHouseArrest` + entitlements container).
- `Info.plist` → `LicenseServerURL` = `http://<IP-VPS>:5050` (mặc định đang là `http://<IP-VPS>:5050`).
- Màn "Mở VPN" đang mở `http://<IP-VPS>:9999#FFVN%20Proxy` — sửa đúng IP/port proxy của bạn ở `ContentView.swift` nếu khác.

## 6. Đã test được gì / chưa test được gì

Đã chạy thật trên máy chủ Linux:
- Kích hoạt key → ghi IP + UDID, trả token HMAC.
- `/check_ip`: IP có key hợp lệ → `approved: true`; IP lạ → `false`.
- Heartbeat: token đúng → `token_ok: true`.
- Kill switch bật → `check_ip` trả `shutdown: true` kèm lời nhắn; tắt → về bình thường.
- `proxy.py` gọi đúng license server, trả `approved` theo key.

**Chưa test được**: build IPA + chạy trên iPhone thật (ở đây không có Xcode / thiết bị). Phần Swift đã rà cú pháp và kiểm tra cấu trúc, nhưng bước build + ký phải làm phía bạn. Nếu Xcode báo lỗi dòng nào, gửi mình ảnh dòng đó để sửa tiếp.
