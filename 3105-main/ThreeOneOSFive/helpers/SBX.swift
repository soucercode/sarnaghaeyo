import Foundation
import Darwin

func sandbox_extension_consume(_ token: String) -> Int64? {
    typealias Fn = @convention(c) (UnsafePointer<CChar>?) -> Int64
    guard let lib = dlopen("/usr/lib/system/libsystem_sandbox.dylib", RTLD_NOW) else { return nil }
    defer { dlclose(lib) }
    guard let sym = dlsym(lib, "sandbox_extension_consume") else { return nil }
    let fn = unsafeBitCast(sym, to: Fn.self)
    return fn(token)
}

func sandbox_extension_issue_file(path: String) -> String? {
    typealias Fn = @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, Int32, Int32) -> UnsafeMutablePointer<CChar>?
    guard let lib = dlopen("/usr/lib/system/libsystem_sandbox.dylib", RTLD_NOW) else { return nil }
    defer { dlclose(lib) }
    guard let sym = dlsym(lib, "sandbox_extension_issue_file") else { return nil }
    let fn = unsafeBitCast(sym, to: Fn.self)
    guard let ptr = fn("com.apple.app-sandbox.read-write", path, 0, 0) else { return nil }
    defer { free(ptr) }
    return String(cString: ptr)
}

// MARK: - Kernel exploit (iOS 17.0 – 18.7.1 và iOS 26+)
//
// Luồng lấy quyền ghi (giống hệt nguồn 3105 gốc):
//   BƯỚC 1: kexploit_opa334()  -> kernel read/write
//   BƯỚC 2: sandbox_escape()   -> đọc/ghi được ngoài sandbox
//
// BƯỚC 2 là **bắt buộc trên mọi bản iOS**, không riêng iOS 26+.
// Lý do: patch ghi vào data container của game bằng `open()/write()` thật
// (LocalPatchEngine.write). `open()` chỉ thành công khi tiến trình đã ra khỏi
// sandbox — mà ra khỏi sandbox chính là việc `sandbox_escape()` làm. Chỉ có
// kernel R/W mà bỏ bước 2 thì `open()` vẫn trả EPERM, `bad_query()` trả -1,
// app báo "không mở được data container" và **không patch được gì cả** — đúng
// hiện tượng "bật chức năng lên vẫn không chạy" trên iOS 17–18.7.1.

enum KernelExploit {

    /// Có cần escape sandbox không. Giữ lại cho UI cũ; trên thực tế **luôn cần**.
    static var requiresSandboxEscape: Bool { true }

    /// Bản iOS này có đi được nhánh kernel exploit không.
    static func isApplicable(major: Int, minor: Int, patch: Int, build: String) -> Bool {
        return ExploitSupportPolicy.isVerified(major: major, minor: minor, patch: patch, build: build)
    }

    /// Đã thật sự có quyền ghi ngoài sandbox chưa.
    ///
    /// Probe này (bên C) tạo/ghi/đọc/xoá file thật trong 2 thư mục chỉ mở được
    /// sau khi escape — không dựa vào "/var/mobile" để tránh báo dương tính giả.
    static func hasSandboxAccess() -> Bool {
        return canWriteOutsideSandbox()
    }

    /// Đã có quyền ghi thật hay chưa — dùng cho badge + cảnh báo trước khi patch.
    ///
    /// Đây là **nguồn duy nhất** quyết định "đã bật hay chưa": probe thật, không
    /// suy ra từ việc "exploit đã chạy hay chưa". Nhờ vậy app không bao giờ hiện
    /// "Đã bật" trong khi patch vẫn ghi hỏng.
    static var isActive: Bool { canWriteOutsideSandbox() }

    /// Ghi thử một file thật vào thư mục chứa data container của các app khác.
    ///
    /// Đây chính là nơi patch cần ghi (`.../Containers/Data/Application/<UUID>/…`).
    /// Trước khi escape sandbox thì `open()` trả EPERM; sau khi escape thì ghi
    /// được. Dùng đúng thư mục này (thay vì AND với `Data/System` — thư mục có
    /// thể thuộc root) để không báo hỏng oan khi quyền đã có thật.
    static func canWriteOutsideSandbox() -> Bool {
#if targetEnvironment(simulator)
        return ProcessInfo.processInfo.arguments.contains("--simulate-access")
#else
        let directories = [
            "/private/var/mobile/Containers/Data/Application",
            "/var/mobile/Containers/Data/Application"
        ]
        for directory in directories {
            let probe = (directory as NSString)
                .appendingPathComponent(".3105-probe-\(UUID().uuidString)")
            let fd = open(probe, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
            guard fd >= 0 else { continue }

            var byte: UInt8 = 0x31
            let wrote = write(fd, &byte, 1) == 1
            close(fd)
            _ = unlink(probe)
            if wrote { return true }
        }
        return false
#endif
    }

    /// Kernel read/write đã sẵn sàng (do chính app này bật trong phiên chạy hiện tại).
    static var isKernelRWReady: Bool {
#if targetEnvironment(simulator)
        return false
#else
        return krw_is_ready() == 1
#endif
    }

    /// Số lần chạy. **1 lần duy nhất**: sau khi `kexploit_opa334()` longjmp về,
    /// socket/thread của race đã bị dọn nên chạy lại trong cùng tiến trình là
    /// không an toàn (dễ panic/respring). Thua race thì mở lại app rồi chạy tiếp.
    private static let maxAttempts = 1

    /// Mã trả về của lần chạy gần nhất (0 = chưa chạy / thành công).
    private(set) static var lastReturnCode: Int32 = 0

    /// Cổng chống chạy song song (app tự chạy lúc mở + nút bấm tay).
    private static let runLock = NSLock()
    private static var isRunning = false

    /// Chạy cả chuỗi exploit. Phải gọi ở luồng nền (nặng, 10–30 giây, máy có thể khựng).
    /// Trả về true **chỉ khi** đã ghi được file ngoài app thật (probe qua).
    ///
    /// Có cổng chống chạy song song: app tự chạy lúc mở **và** người dùng có thể
    /// bấm nút chạy lại. Hai lần exploit cùng lúc là panic máy, nên lần gọi thứ
    /// hai bị bỏ qua ngay.
    static func run() -> Bool {
#if targetEnvironment(simulator)
        log("kexploit: không chạy trên Simulator — cần máy thật trong dải hỗ trợ")
        return false
#else
        runLock.lock()
        if isRunning {
            runLock.unlock()
            log("kexploit: đang chạy rồi — bỏ qua lần gọi trùng")
            return false
        }
        isRunning = true
        runLock.unlock()

        defer {
            runLock.lock()
            isRunning = false
            runLock.unlock()
        }

        let version = ProcessInfo.processInfo.operatingSystemVersion
        lastReturnCode = 0

        log("kexploit: ===== BƯỚC 1/2: kernel r/w (kexploit_opa334) — iOS \(version.majorVersion).\(version.minorVersion).\(version.patchVersion) =====")
        log("kexploit: đang chạy… (10–30 giây, máy có thể khựng)")
        guard runKernelExploitWithRetry() else { return false }

        // BƯỚC 2 chạy trên MỌI bản iOS. Bọc trong guard riêng ở phía C để nếu
        // một primitive kernel hỏng giữa chừng thì trả mã lỗi, không exit(1).
        log("kexploit: ===== BƯỚC 2/2: escape sandbox =====")
        let selfProc = proc_self()
        log("kexploit: self_proc=0x\(String(selfProc, radix: 16))")
        guard selfProc != 0 else {
            lastReturnCode = -104
            log("kexploit: THẤT BẠI — proc_self() trả về 0")
            return false
        }

        let sbxRet = kexploit_sandbox_escape(selfProc)

        // `sandbox_escape()` tự kiểm tra bằng probe nội bộ của nó (AND hai thư mục,
        // trong đó có `Data/System` — thư mục có thể thuộc root), nên nó có thể
        // trả -1 dù quyền ghi đã có thật. Kết luận cuối cùng lấy từ việc **ghi thử
        // đúng nơi patch cần ghi**, không tin lời hứa của exploit.
        if sbxRet == 0 {
            log("kexploit: sandbox_escape báo OK — xác minh lại bằng probe ghi thật")
        } else {
            log("kexploit: sandbox_escape trả \(sbxRet) — vẫn kiểm tra bằng probe ghi thật")
        }

        guard canWriteOutsideSandbox() else {
            lastReturnCode = (sbxRet != 0) ? sbxRet : -103
            log("kexploit: THẤT BẠI — không ghi được vào thư mục data container của app khác")
            return false
        }

        log("kexploit: OK — đã escape sandbox (đọc/ghi file ngoài app)")
        log("kexploit: ===== XONG — sẵn sàng patch =====")
        return true
#endif
    }

    /// Chạy kexploit_opa334.
    private static func runKernelExploitWithRetry() -> Bool {
#if targetEnvironment(simulator)
        return false
#else
        for attempt in 1...maxAttempts {
            log("kexploit: lần thử \(attempt)/\(maxAttempts) — kernel r/w…")
            let ret = kexploit_opa334()
            lastReturnCode = ret
            if ret == 0 {
                log("kexploit: OK — đã có kernel read/write")
                return true
            }
            log("kexploit: THẤT BẠI lần \(attempt) — mã \(ret): \(errorDescription(code: ret))")
        }
        log("kexploit: đã dừng — thoát hẳn app rồi mở lại để chạy lại từ đầu.")
        return false
#endif
    }

    /// Dịch mã lỗi C sang câu tiếng Việt để người dùng biết hỏng ở đâu.
    static func errorDescription(code: Int32) -> String {
        switch Int(code) {
        case -101:
            return "bản iOS này ngoài dải offset của exploit (offsets_init huỷ)"
        case -102:
            return "không tìm thấy kernel base trong 128MB quanh zv_name (header kernelcache không khớp)"
        case -103:
            return "escape báo xong nhưng probe ghi ngoài sandbox không qua"
        case -104:
            return "không lấy được proc của chính app (proc_self trả 0)"
        default:
            return "exploit dừng ở bước nội bộ (mã \(code)) — thường là thua race hoặc sai offset SoC"
        }
    }
}

// MARK: - Tương thích tên cũ
//
// Trước đây `KernelExploit` nằm trong SBX.swift (bản 3.1 gộp từ
// helpers/KernelExploit.swift). Giữ nguyên tên để các chỗ gọi cũ không vỡ.
