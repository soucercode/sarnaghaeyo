import SwiftUI

@main
struct ThreeOneOSFiveApp: App {
    @StateObject private var appState = AppState()
    @StateObject private var patchDraftCoordinator = PatchDraftCoordinator()
    @AppStorage(AppLanguage.storageKey) private var languageCode = AppLanguage.english.rawValue

    private var language: AppLanguage {
        AppLanguage(rawValue: languageCode) ?? .english
    }

    init() {
        // Chuyển printf/NSLog của C vào log trong app TRƯỚC khi bất kỳ thứ gì
        // chạy — nếu không, toàn bộ tiến trình kernel exploit sẽ câm lặng.
        setupLogCapture()
        log("app: 3105 launching — iOS \(AppInfo.osVersion) (\(AppInfo.osBuild)) \(AppInfo.machineName)")
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color.black)
                .ignoresSafeArea(.container, edges: [.top, .bottom])
                .environmentObject(appState)
                .environmentObject(patchDraftCoordinator)
                .environment(\.appLanguage, language)
                .environment(\.locale, language.locale)
                .onAppear {
                    appState.detectSupport()
                }
        }
    }
}

class AppState: ObservableObject {
    @Published var exploitStatus: ExploitStatus = .notStarted
    @Published var unsupportedMessage: String?
    /// Kết luận tương thích iOS của máy đang chạy (đã xác minh / chưa xác minh / không hỗ trợ).
    @Published var capability: IOSCapabilityState = .unverified("Đang kiểm tra bản iOS…")

    var isSupported: Bool { unsupportedMessage == nil }

    /// Máy đang chạy có nằm trong dải đã xác minh (patch chạy được) hay không.
    var isVerified: Bool { capability.isVerified }

    /// Đường khai thác tương ứng với bản iOS hiện tại.
    var exploitPath: ExploitPath { capability.path }

    /// Exploit đang chạy (tránh bấm/chạy trùng).
    @Published private(set) var kernelExploitRunning = false
    private var autoRunAttempted = false

    func detectSupport() {
        let v = AppInfo.versionTuple

        // Ma trận tương thích: 15.0–15.8.x · 16.0–16.7.x · 17.0–17.7.x ·
        // 18.0–18.7.1 · 26.0–26.6.2 · 27.0 beta 1–4 (đúng danh sách build).
        let state = ExploitSupportPolicy.capability(
            major: v.major,
            minor: v.minor,
            patch: v.patch,
            build: AppInfo.osBuild
        )
        capability = state

#if targetEnvironment(simulator)
        if ProcessInfo.processInfo.arguments.contains("--simulate-access") {
            exploitStatus = .success(method: "Simulator preview")
        }
#endif

        // Chỉ chặn hẳn khi máy thấp hơn iOS 15.0. Bản iOS mới hơn dải xác minh vẫn mở app,
        // nhưng UI hiện rõ "Chưa xác minh" kèm lý do thay vì hứa 100%.
        if state.isUnsupported {
            let message = "iOS \(AppInfo.osVersion) (\(AppInfo.osBuild))"
            unsupportedMessage = message
            exploitStatus = .unsupported(message)
        } else {
            unsupportedMessage = nil
            maybeAutoRunKernelExploit()
        }
    }

    // MARK: - Tự chạy exploit cho nhánh iOS 17 – 18.7.1

    /// Trên iOS 17–18, patch **chỉ** ghi được sau khi đã có kernel R/W + escape
    /// sandbox. Trước đây app để người dùng tự tìm nút, mà bấm nút ấy lại hỏng
    /// (bỏ qua bước escape) → "bật chức năng lên vẫn không chạy". Giờ chạy luôn
    /// một lần lúc mở app, đúng như nguồn 3105 gốc.
    private func maybeAutoRunKernelExploit() {
        guard capability.path == .kernelOpa334 else { return }
        guard !kernelExploitRunning, !autoRunAttempted else { return }
        guard !exploitStatus.isSuccess else { return }
        autoRunAttempted = true
        log("app: iOS 17–18 → tự chạy kernel exploit + escape sandbox")
        runKernelExploit()
    }

    /// Chạy chuỗi exploit ở luồng nền; cập nhật trạng thái thật khi xong.
    func runKernelExploit() {
        guard !kernelExploitRunning else { return }
        kernelExploitRunning = true
        exploitStatus = .running

        DispatchQueue.global(qos: .userInitiated).async {
            let ok = KernelExploit.run()
            let code = KernelExploit.lastReturnCode
            DispatchQueue.main.async {
                self.kernelExploitRunning = false
                if ok {
                    self.exploitStatus = .success(method: "kexploit+sbx")
                    log("app: exploit OK — patch ghi được")
                } else {
                    self.exploitStatus = .failed(method: "kexploit", code: Int64(code))
                    log("app: exploit THẤT BẠI — thoát hẳn app rồi mở lại để chạy lại")
                }
            }
        }
    }
}
