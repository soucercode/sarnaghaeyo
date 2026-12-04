# ProxyVN — trạng thái bản sửa (2026-12-04)

## Phiên bản
- Bản nguồn: `ProxyVN-main.zip` (người dùng tải lên 2026-12-04)
- Bản sửa: chỉ hỗ trợ **Free Fire VN** — `com.garena.ffvn`

## Đã sửa
1. **Bỏ Free Fire Max / Free Fire TH**: xoá 8 patch `.3105` (FFTH/FFMAX), xoá case game tương ứng,
   icon FreeFireMax, sửa danh sách game và nút mở game.
2. **Tên chức năng = tên file patch**: 7 mục `FFVN AIMBODY`, `FFVN AIMNECK`, `FFVN AIMDRAG`,
   `FFVN AIMBỤNG`, `FFVN HEAD - MAGIC`, `FFVN MAGIC - ANTEN`, `FFVN NECK - ANTEN` (đều `.3106`).
3. **Không nhận được file patch** (nguyên nhân gốc):
   - Codec chỉ hiểu envelope schema v1; patch FFVN dùng **schema v3** với AAD `3105PATCH/v3/...`.
   - Codec giờ đọc được cả v1 và v3, ghi mới bằng v3.
   - Loader chuẩn hoá Unicode NFD/NFC nên tên có dấu (`FFVN AIMBỤNG.3106`) vẫn tìm thấy.
   - `project.pbxproj` chưa nhúng file `.3106`; CI chỉ copy `*.3105` → đã bổ sung cả hai.
4. **Patch vào đúng đường dẫn trong file**: engine mới (`LocalPatchEngine`) đọc `relativePath`
   từ chính package, tạo thư mục cha nếu thiếu, và chuẩn hoá `bundleID` về `com.garena.ffvn`.
5. **Toggle trước đây chỉ là demo** (`DevicePatchService` ghi vào sandbox của app):
   nay toggle gọi `PatchTransaction` thật, có backup + rollback, trạng thái lưu qua receipt.
6. **Mỗi lần chỉ bật 1 patch** (các patch cùng ghi một file asset) — bật patch khác sẽ tự khôi phục patch cũ.
7. **Patch có mật khẩu**: 3 file `HEAD - MAGIC`, `MAGIC - ANTEN`, `NECK - ANTEN` được bảo vệ;
   app sẽ hỏi mật khẩu và lưu vào Keychain.
8. **Bundle ID**: đặt `com.apple.mobile.MobileHouseArrest` (theo README) — bắt buộc để
   `MCMActivateContainerPath` hoạt động; trước đó là `com.shopdhp...` nên không lấy được container game.
9. Dọn các ID resource treo trong `project.pbxproj`; CI nhúng `*.310*` và kiểm tra lại trong IPA.

## Còn lại
- 3 patch có mật khẩu cần đúng mật khẩu của người tạo patch mới áp được.
- Không build được IPA trên môi trường Linux này; dùng GitHub Actions (`build-ipa.yml`) hoặc Xcode.
