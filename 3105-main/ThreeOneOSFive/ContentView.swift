import SwiftUI
import UIKit

// MARK: - License state / API

@MainActor
final class ProxyDemoState: ObservableObject {
    @Published var activatedKey: String? = UserDefaults.standard.string(forKey: "proxy.demo.activatedKey")
    @Published var licenseExpiryText: String? = UserDefaults.standard.string(forKey: "proxy.demo.expiryText")
    @Published var toast: String?
    @Published var isBusy = false
    @Published var isActivated = false
    @Published var activationChecked = false
    @Published var licenseRemainingText: String? = UserDefaults.standard.string(forKey: "proxy.demo.remainingText")

    private var toastTask: Task<Void, Never>?

    private let serverURL: URL = {
        // Chỉ chứa URL API public của license server.
        // Không nhúng tài khoản/mật khẩu Admin vào IPA.
        if let value = Bundle.main.object(forInfoDictionaryKey: "LicenseServerURL") as? String,
           !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           let url = URL(string: value) {
            return url
        }
        return ServerEndpoint.licenseURL
    }()

    var maskedKey: String {
        guard let key = activatedKey, !key.isEmpty else { return "••••" }
        let value = key.trimmingCharacters(in: .whitespacesAndNewlines)
        guard value.count > 8 else { return "••••" }
        if let dash = value.firstIndex(of: "-") {
            let prefixEnd = value.index(after: dash)
            let prefix = String(value[..<prefixEnd])
            let suffix = String(value.suffix(min(5, value.count)))
            return prefix + "••••" + suffix
        }
        return String(value.prefix(min(6, value.count))) + "••••" + String(value.suffix(min(4, value.count)))
    }

    private static let isoFormatterFractional: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()

    private static let isoFormatterStandard: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }()

    private static func parseISODate(_ raw: String) -> Date? {
        let value = raw.replacingOccurrences(of: "Z", with: "+00:00")
        return isoFormatterFractional.date(from: value) ?? isoFormatterStandard.date(from: value)
    }

    var isLicenseExpired: Bool {
        guard let expiresAt = licenseExpiryText, !expiresAt.isEmpty, expiresAt != "Vĩnh viễn" else {
            return false
        }
        guard let date = Self.parseISODate(expiresAt) else { return false }
        return date <= Date()
    }

    var canUseFeatures: Bool {
        isActivated && !isLicenseExpired
    }

    func remainingText(from expiresAt: String?) -> String {
        guard let expiresAt, !expiresAt.isEmpty, expiresAt != "Vĩnh viễn" else {
            return "Vĩnh viễn"
        }

        guard let date = Self.parseISODate(expiresAt) else { return expiresAt }

        let seconds = max(0, Int(date.timeIntervalSinceNow))
        if seconds == 0 { return "Hết hạn" }

        let days = seconds / 86_400
        let hours = (seconds % 86_400) / 3_600
        let minutes = (seconds % 3_600) / 60

        if days > 0 { return "Còn \(days) ngày \(hours) giờ" }
        if hours > 0 { return "Còn \(hours) giờ \(minutes) phút" }
        return "Còn \(max(1, minutes)) phút"
    }

    var deviceID: String {
        // identifierForVendor là ID riêng theo app/vendor trên từng thiết bị.
        // Đây không phải UDID hệ thống của Apple.
        if let vendor = UIDevice.current.identifierForVendor?.uuidString {
            return vendor.uppercased()
        }

        let key = "proxy.demo.deviceID"
        if let saved = UserDefaults.standard.string(forKey: key), !saved.isEmpty {
            return saved
        }

        let created = UUID().uuidString.uppercased()
        UserDefaults.standard.set(created, forKey: key)
        return created
    }

    var deviceName: String {
        UIDevice.current.name
    }

    var currentLicenseKey: String? {
        if let key = activatedKey?.trimmingCharacters(in: .whitespacesAndNewlines), !key.isEmpty {
            return key
        }
        if let stored = SecureStore.get("license.key")?.trimmingCharacters(in: .whitespacesAndNewlines), !stored.isEmpty {
            return stored
        }
        return nil
    }

    var currentLicenseToken: String? {
        SecureStore.get("license.token")
    }

    func showToast(_ message: String) {
        toastTask?.cancel()
        withAnimation(.easeOut(duration: 0.15)) {
            toast = message
        }

        let current = message
        toastTask = Task { @MainActor in
            try? await Task.sleep(nanoseconds: 4_000_000_000)
            guard !Task.isCancelled, toast == current else { return }
            withAnimation(.easeOut(duration: 0.18)) {
                toast = nil
            }
        }
    }

    func copyDeviceID() {
        UIPasteboard.general.string = deviceID
        showToast("Đã sao chép Device ID")
    }

    func activate(_ key: String) async {
        guard !isBusy else { return }

        let cleaned = key.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else {
            showToast("⚠️ Vui lòng nhập Key")
            return
        }

        isBusy = true
        defer { isBusy = false }

        // Không thêm delay giả; chỉ chờ phản hồi thật từ License Server.

        do {
            let result = try await LicenseAPI.activate(
                baseURL: serverURL,
                key: cleaned,
                deviceID: deviceID,
                deviceName: deviceName
            )

            guard result.ok else {
                isActivated = false

                if result.uidBanned == true || result.status == "uid_banned" {
                    let banMsg = result.uidBanMessage ?? result.message ?? result.error ?? LicenseGuard.defaultUIDBanMessage
                    clearStoredLicense()
                    LicenseGuard.shared.applyUIDBan(banMsg)
                    return
                }

                let message = result.error ?? result.message ?? "Key không tồn tại"
                let code = (result.code ?? "").uppercased()

                if result.status == "banned" || code == "BANNED" || message.localizedCaseInsensitiveContains("admin") || message.localizedCaseInsensitiveContains("khoá") || message.localizedCaseInsensitiveContains("khóa") {
                    showToast("⚠️ Key đã bị admin RezzV khoá\ndo vi phạm chính sách quy định, hãy liên hệ Zalo 0378263098 hoặc Tele @zupzup_mm để được mở!")
                } else if code == "DEVICE_BOUND" || message.lowercased().contains("thiết bị khác") {
                    showToast("Key đã sử dụng cho thiết bị khác")
                } else if result.status == "expired" || message.lowercased().contains("hết hạn") {
                    showToast("Key đã hết hạn")
                } else {
                    showToast(message)
                }
                return
            }

            let canonicalKey = (result.key?.trimmingCharacters(in: .whitespacesAndNewlines)).flatMap { $0.isEmpty ? nil : $0 } ?? cleaned
            activatedKey = canonicalKey
            licenseExpiryText = result.expiresAt ?? "Vĩnh viễn"
            licenseRemainingText = remainingText(from: result.expiresAt)
            isActivated = true

            SecureStore.set(canonicalKey, account: "license.key")
            if let token = result.token, !token.isEmpty {
                SecureStore.set(token, account: "license.token")
            }
            UserDefaults.standard.set(canonicalKey, forKey: "proxy.demo.activatedKey")
            UserDefaults.standard.set(licenseExpiryText, forKey: "proxy.demo.expiryText")
            UserDefaults.standard.set(licenseRemainingText, forKey: "proxy.demo.remainingText")

            showToast("Kích hoạt thành công")

            Task { await LicenseGuard.shared.refreshNow() }
        } catch {
            isActivated = false
            showToast("⚠️ Không kết nối được License Server")
        }
    }

    func validateStoredKey() async {
        guard !activationChecked else { return }
        activationChecked = true

        // Key trong Keychain là bản chuẩn; nếu có mà UserDefaults trống thì khôi phục.
        if let stored = SecureStore.get("license.key"), !stored.isEmpty, (activatedKey ?? "").isEmpty {
            activatedKey = stored
        }

        guard let key = activatedKey, !key.isEmpty else {
            isActivated = false
            return
        }

        do {
            let result = try await LicenseAPI.verify(
                baseURL: serverURL,
                key: key,
                deviceID: deviceID
            )

            if result.uidBanned == true || result.status == "uid_banned" {
                let banMsg = result.uidBanMessage ?? result.message ?? result.error ?? LicenseGuard.defaultUIDBanMessage
                clearStoredLicense()
                LicenseGuard.shared.applyUIDBan(banMsg)
            } else if result.ok {
                isActivated = true
                if let token = result.token, !token.isEmpty {
                    SecureStore.set(token, account: "license.token")
                }
                licenseExpiryText = result.expiresAt ?? licenseExpiryText
                licenseRemainingText = remainingText(from: result.expiresAt ?? licenseExpiryText)
                UserDefaults.standard.set(licenseExpiryText, forKey: "proxy.demo.expiryText")
                UserDefaults.standard.set(licenseRemainingText, forKey: "proxy.demo.remainingText")
            } else {
                // Xoá sạch cả Keychain lẫn UserDefaults để người dùng nhập key mới luôn, không bao giờ kẹt màn hình khoá.
                clearStoredLicense()
            }
        } catch {
            isActivated = false
            showToast("⚠️ Không kết nối được License Server")
        }
    }

    func clearStoredLicense(toastMessage: String? = nil) {
        isActivated = false
        activatedKey = nil
        licenseExpiryText = nil
        licenseRemainingText = nil
        SecureStore.remove(account: "license.key")
        SecureStore.remove(account: "license.token")
        UserDefaults.standard.removeObject(forKey: "proxy.demo.activatedKey")
        UserDefaults.standard.removeObject(forKey: "proxy.demo.expiryText")
        UserDefaults.standard.removeObject(forKey: "proxy.demo.remainingText")
        if let toastMessage, !toastMessage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            showToast("⚠️ \(toastMessage)")
        }
    }

    func clearCache() {
        let fm = FileManager.default
        let cacheURL = fm.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("ProxyRezzV", isDirectory: true)
        try? fm.removeItem(at: cacheURL)
        showToast("✅ Đã xóa bộ nhớ đệm")
    }

    func checkServer() async {
        do {
            var request = URLRequest(url: serverURL.appendingPathComponent("health"))
            request.httpMethod = "GET"
            request.timeoutInterval = 8
            let (data, response) = try await URLSession.shared.data(for: request)
            guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
                throw URLError(.badServerResponse)
            }
            _ = data
            showToast("✅ License Server đang hoạt động")
        } catch {
            showToast("⚠️ Không kết nối được License Server")
        }
    }
}

struct LicenseAPIResult: Decodable {
    let ok: Bool
    let key: String?
    let status: String?
    let error: String?
    let message: String?
    let code: String?
    let expiresAt: String?
    let token: String?
    let uidBanned: Bool?
    let uidBanMessage: String?

    enum CodingKeys: String, CodingKey {
        case ok, key, status, error, message, code, token
        case expiresAt = "expires_at"
        case uidBanned = "uid_banned"
        case uidBanMessage = "uid_ban_message"
    }
}

enum LicenseAPI {
    static func activate(
        baseURL: URL,
        key: String,
        deviceID: String,
        deviceName: String
    ) async throws -> LicenseAPIResult {
        var url = baseURL
        if url.path.hasSuffix("/") {
            url.deleteLastPathComponent()
        }
        url.appendPathComponent("api/keys/activate")

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.timeoutInterval = 12
        request.httpBody = try JSONSerialization.data(withJSONObject: [
            "key": key,
            "udid": deviceID,
            "device_name": deviceName
        ])

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw URLError(.badServerResponse)
        }

        let result = try JSONDecoder().decode(LicenseAPIResult.self, from: data)

        guard (200...499).contains(http.statusCode) else {
            throw URLError(.badServerResponse)
        }

        return result
    }

    static func verify(baseURL: URL, key: String, deviceID: String = "") async throws -> LicenseAPIResult {
        var url = baseURL
        if url.path.hasSuffix("/") {
            url.deleteLastPathComponent()
        }
        url.appendPathComponent("api/keys/verify")

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.timeoutInterval = 10
        var payload: [String: Any] = ["key": key]
        if !deviceID.isEmpty {
            payload["udid"] = deviceID
        }
        request.httpBody = try JSONSerialization.data(withJSONObject: payload)

        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw URLError(.badServerResponse)
        }

        let result = try JSONDecoder().decode(LicenseAPIResult.self, from: data)

        guard (200...499).contains(http.statusCode) else {
            throw URLError(.badServerResponse)
        }

        return result
    }
}

// MARK: - Home

struct ContentView: View {
    @StateObject private var state = ProxyDemoState()
    @ObservedObject private var guardState = LicenseGuard.shared

    var body: some View {
        ZStack {
            Group {
                if !ExploitSupportPolicy.isCurrentOSSupported {
                    UnsupportedOSView()
                } else if state.isActivated {
                    ProxyShopHomeView(state: state)
                } else {
                    LicenseGateView(state: state, isChangingKey: false)
                }
            }

            // Chỉ hiện màn hình khoá khi UID bị Admin ban hoặc hệ thống bật Kill Switch.
            if let message = guardState.blockMessage {
                ShutdownLockView(
                    message: message,
                    lockKind: guardState.lockKind ?? .systemKill,
                    deviceUID: state.deviceID,
                    retry: {
                        await guardState.refreshNow()
                    },
                    onEnterNewKey: {
                        state.clearStoredLicense()
                        guardState.dismissForNewKey()
                    }
                )
                .transition(.opacity)
                .zIndex(10)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color.black)
        .ignoresSafeArea(.container, edges: [.top, .bottom])
        .onChange(of: guardState.keyInvalidationNonce) { _ in
            state.clearStoredLicense(toastMessage: guardState.keyInvalidationReason)
        }
        .task {
            await state.validateStoredKey()
            LicenseGuard.shared.start()
        }
    }
}

struct UnsupportedOSView: View {
    var body: some View {
        ZStack {
            ProxyBackground()

            ScrollView(showsIndicators: false) {
                VStack(spacing: 18) {
                    Image(systemName: "iphone.slash")
                        .font(.system(size: 52, weight: .semibold))
                        .foregroundStyle(.red)
                        .frame(width: 92, height: 92)
                        .background(Color.red.opacity(0.12), in: Circle())

                    Text("iOS Không Được Hỗ Trợ")
                        .font(.system(size: 28, weight: .bold))
                        .multilineTextAlignment(.center)

                    Text("Thiết bị đang chạy iOS \(AppInfo.osVersion) (\(AppInfo.osBuild)). App cần iOS 15.0 trở lên.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)

                    VStack(alignment: .leading, spacing: 10) {
                        Text("Dải iOS app hỗ trợ")
                            .font(.headline)

                        IOSSupportMatrixView()

                        Label("iPhone & iPad, dùng chung 1 file .ipa", systemImage: "checkmark.circle.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.green)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(18)
                    .proxyCard()
                }
                .padding(20)
            }
        }
        .preferredColorScheme(.dark)
    }
}

struct LicenseGateView: View {
    @ObservedObject var state: ProxyDemoState
    var isChangingKey: Bool = false
    @Environment(\.dismiss) private var dismiss
    @State private var key = ""
    @FocusState private var keyFocused: Bool

    var body: some View {
        ZStack {
            ProxyBackground()

            ScrollViewReader { proxy in
                ScrollView(showsIndicators: false) {
                    VStack(spacing: 16) {
                        if isChangingKey {
                            HStack {
                                Button {
                                    keyFocused = false
                                    dismiss()
                                } label: {
                                    Image(systemName: "chevron.left")
                                        .font(.headline.weight(.semibold))
                                        .frame(width: 42, height: 42)
                                        .background(.white.opacity(0.08), in: Circle())
                                }
                                Spacer()
                            }
                        }

                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 8) {
                                Text(isChangingKey ? "Đổi Key" : "Proxy RezzV")
                                if !isChangingKey {
                                    Image(systemName: "checkmark.seal.fill")
                                        .foregroundStyle(.blue)
                                        .accessibilityLabel("Đã xác minh")
                                }
                            }
                            .font(.system(size: 30, weight: .bold))
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        VStack(alignment: .leading, spacing: 12) {
                            InfoLine(icon: "apple.logo", color: .purple, title: "iOS", value: AppInfo.osVersion)
                            InfoLine(icon: "iphone", color: .cyan, title: "Device", value: AppInfo.hardwareDisplayName)

                            Divider().overlay(Color.white.opacity(0.08))

                            IOSSupportBadge()

                            if ExploitSupportPolicy.effectivePath == .kernelOpa334 {
                                KernelExploitPanel()
                            }

                            IOSSupportMatrixView(isCondensed: true)
                        }
                        .padding(18)
                        .proxyCard()

                        VStack(alignment: .leading, spacing: 12) {
                            Text("Thiết bị này:")
                                .font(.headline)

                            Text(state.deviceID)
                                .font(.footnote.monospaced())
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)

                            Button {
                                state.copyDeviceID()
                            } label: {
                                HStack(spacing: 10) {
                                    Image(systemName: "doc.on.doc")
                                    Text("Sao chép Device ID")
                                    Spacer()
                                }
                            }
                            .buttonStyle(.plain)

                            HStack(spacing: 10) {
                                TextField("Nhập key RezzV-XXXXXXXXXX...", text: $key)
                                    .focused($keyFocused)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled(true)
                                    .keyboardType(.asciiCapable)
                                    .submitLabel(.done)
                                    .onSubmit {
                                        keyFocused = false
                                        Task { await state.activate(key) }
                                    }

                                Button {
                                    key = UIPasteboard.general.string ?? ""
                                    keyFocused = true
                                } label: {
                                    Image(systemName: "doc.on.clipboard")
                                        .font(.title3.weight(.semibold))
                                }
                                .buttonStyle(.plain)
                            }
                            .padding(.horizontal, 16)
                            .padding(.vertical, 15)
                            .background(Color.white.opacity(0.07), in: RoundedRectangle(cornerRadius: 17, style: .continuous))
                            .overlay {
                                RoundedRectangle(cornerRadius: 17, style: .continuous)
                                    .stroke(Color.white.opacity(0.08), lineWidth: 1)
                            }

                            Button {
                                keyFocused = false
                                Task { await state.activate(key) }
                            } label: {
                                HStack(spacing: 9) {
                                    if state.isBusy {
                                        ProgressView().tint(.white)
                                    }
                                    Text(state.isBusy ? "Đang kiểm tra..." : "Kích hoạt")
                                        .font(.headline)
                                }
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 17)
                                .background(
                                    LinearGradient(
                                        colors: [.purple, .cyan],
                                        startPoint: .leading,
                                        endPoint: .trailing
                                    ),
                                    in: RoundedRectangle(cornerRadius: 20, style: .continuous)
                                )
                            }
                            .buttonStyle(.plain)
                            .disabled(state.isBusy)
                        }
                        .padding(18)
                        .proxyCard()
                        .id("license-input")
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 46)
                    .padding(.bottom, keyFocused ? 24 : 42)
                }
                .compatScrollDismissesKeyboard()
                .onChange(of: keyFocused) { focused in
                    if focused {
                        withAnimation(.easeOut(duration: 0.2)) {
                            proxy.scrollTo("license-input", anchor: .bottom)
                        }
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color.black)
        .ignoresSafeArea(.container, edges: [.top, .bottom])
        .preferredColorScheme(.dark)
        .overlay(alignment: .top) {
            if let toast = state.toast {
                ToastPill(text: toast)
                    .padding(.top, 48)
                    .padding(.horizontal, 12)
                    .transition(.move(edge: .top).combined(with: .opacity))
            }
        }
        .onChange(of: state.activatedKey) { newValue in
            if isChangingKey, newValue != nil, state.isActivated {
                keyFocused = false
                dismiss()
            }
        }
    }
}

struct ProxyShopHomeView: View {
    @ObservedObject var state: ProxyDemoState
    @State private var showSettings = false
    @State private var showChangeKey = false
    @State private var countdownTick = Date()

    var body: some View {
        CompatNavigationStack {
            ZStack {
                ProxyBackground()
                ScrollView(showsIndicators: false) {
                    VStack(spacing: 16) {
                        brandHeader
                        deviceInfoCard
                        gameCards
                        noticeCard
                        AntibandHomeCard(state: state)
                        contactIconsRow
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 42)
                    .padding(.bottom, 28)
                }
                .safeAreaInset(edge: .bottom, spacing: 0) {
                    compactKeyBar
                }
            }
            .sheet(isPresented: $showSettings) {
                ProxySettingsView(state: state)
            }
            .fullScreenCover(isPresented: $showChangeKey) {
                LicenseGateView(state: state, isChangingKey: true)
            }
            .preferredColorScheme(.dark)
            .overlay(alignment: .top) {
                if let toast = state.toast {
                    ToastPill(text: toast)
                        .padding(.top, 48)
                        .padding(.horizontal, 12)
                        .transition(.move(edge: .top).combined(with: .opacity))
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .ignoresSafeArea(.all)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .tint(.cyan)
        .onReceive(Timer.publish(every: 30, on: .main, in: .common).autoconnect()) { value in
            countdownTick = value
        }
    }

    private var brandHeader: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 7) {
                    Text("Proxy RezzV")
                        .font(.system(size: 27, weight: .bold, design: .rounded))
                        .foregroundStyle(.white)

                    Image(systemName: "checkmark.seal.fill")
                        .font(.system(size: 20, weight: .semibold))
                        .foregroundStyle(.blue)
                        .accessibilityLabel("Đã xác minh")
                }

            }

            Spacer(minLength: 8)

            Button {
                showSettings = true
            } label: {
                GearButton()
            }
            .buttonStyle(.plain)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 4)
    }

    private var deviceInfoCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            InfoLine(icon: "apple.logo", color: .purple, title: "iOS", value: AppInfo.osVersion)
            InfoLine(icon: "iphone", color: .cyan, title: "Device", value: AppInfo.hardwareDisplayName)

            Divider().overlay(Color.white.opacity(0.08))

            HStack(alignment: .top, spacing: 10) {
                IOSSupportBadge()

                Text("iOS 15+")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(Color.white.opacity(0.07), in: Capsule())
            }

            if ExploitSupportPolicy.effectivePath == .kernelOpa334 {
                KernelExploitPanel()
            }

            IOSSupportMatrixView(isCondensed: true)
        }
        .padding(18)
        .proxyCard()
    }

    private var compactKeyBar: some View {
        HStack(spacing: 11) {
            Image(systemName: "key.fill")
                .font(.system(size: 17, weight: .bold))
                .foregroundStyle(.white)
                .frame(width: 40, height: 40)
                .background(
                    LinearGradient(colors: [.purple, .cyan],
                                   startPoint: .topLeading,
                                   endPoint: .bottomTrailing),
                    in: RoundedRectangle(cornerRadius: 12, style: .continuous)
                )

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Text("KEY \(state.maskedKey)")
                        .font(.caption.weight(.bold))
                        .lineLimit(1)
                        .minimumScaleFactor(0.65)

                    Image(systemName: "checkmark.seal.fill")
                        .font(.caption2)
                        .foregroundStyle(.blue)
                }

                Text(state.remainingText(from: state.licenseExpiryText))
                    .id(countdownTick)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(state.licenseExpiryText == nil ? Color.secondary : Color.green)
            }

            Spacer(minLength: 4)

            Button("Đổi Key") {
                showChangeKey = true
            }
            .font(.caption.weight(.bold))
            .buttonStyle(.borderedProminent)
            .tint(.cyan)
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 10)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(Color.white.opacity(0.12), lineWidth: 1)
        )
        .padding(.horizontal, 12)
        .padding(.bottom, 6)
        .shadow(color: .black.opacity(0.25), radius: 14, y: -4)
    }

    private var gameCards: some View {
        GameLauncherCard(
            title: "Free Fire VN",
            imageName: "FreeFire",
            accent: Color(red: 1.0, green: 0.48, blue: 0.08),
            bundleID: "com.garena.ffvn",
            state: state
        )
    }

    private var noticeCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Text("⚠️ Thông Báo")
                    .font(.headline.weight(.bold))
                    .foregroundStyle(.orange)

                Spacer()

                Text("HƯỚNG DẪN")
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(.orange.opacity(0.95))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(Color.orange.opacity(0.14), in: Capsule())
            }

            Text("Hãy làm theo yêu cầu sau đây..!")
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.white)

            Text("Bước 1: Nếu anh em nào trên iOS 17 thì vui lòng tải các app Potatso hoặc các app có thể chạy được IP và cổng để cho loading cổng nhanh chóng, còn anh em nào iOS 17 trở xuống thì vui lòng nhập = Wi-Fi anh em sử dụng..!")
                .font(.footnote)
                .foregroundStyle(.white.opacity(0.84))
                .lineSpacing(3)
                .fixedSize(horizontal: false, vertical: true)

            HStack(spacing: 10) {
                Button {
                    UIPasteboard.general.string = ServerEndpoint.host
                    state.showToast("✅ Đã sao chép IP: \(ServerEndpoint.host)")
                } label: {
                    HStack(spacing: 6) {
                        Text("IP:")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Text(ServerEndpoint.host)
                            .font(.caption.weight(.bold).monospaced())
                            .foregroundStyle(.cyan)
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                        Spacer(minLength: 0)
                        Image(systemName: "doc.on.doc")
                            .font(.caption2)
                            .foregroundStyle(.white.opacity(0.5))
                    }
                    .padding(.horizontal, 11)
                    .padding(.vertical, 9)
                    .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(Color.cyan.opacity(0.28), lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)

                Button {
                    UIPasteboard.general.string = "9999"
                    state.showToast("✅ Đã sao chép Port: 9999")
                } label: {
                    HStack(spacing: 6) {
                        Text("Port:")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Text("9999")
                            .font(.caption.weight(.bold).monospaced())
                            .foregroundStyle(.green)
                        Image(systemName: "doc.on.doc")
                            .font(.caption2)
                            .foregroundStyle(.white.opacity(0.5))
                    }
                    .padding(.horizontal, 11)
                    .padding(.vertical, 9)
                    .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(Color.green.opacity(0.28), lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
            }

            HStack(spacing: 10) {
                Button {
                    openVPN()
                } label: {
                    HStack(spacing: 7) {
                        Image(systemName: "shield.lefthalf.filled")
                            .font(.system(size: 15, weight: .bold))
                        Text("Mở VPN")
                            .font(.subheadline.weight(.heavy))
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                    .background(
                        LinearGradient(colors: [Color(red: 0.0, green: 0.72, blue: 0.95), Color(red: 0.05, green: 0.42, blue: 0.95)],
                                       startPoint: .topLeading,
                                       endPoint: .bottomTrailing),
                        in: RoundedRectangle(cornerRadius: 14, style: .continuous)
                    )
                    .foregroundStyle(.white)
                }
                .buttonStyle(.plain)

                Button {
                    openVPNStore()
                } label: {
                    HStack(spacing: 7) {
                        Image(systemName: "arrow.down.circle.fill")
                            .font(.system(size: 15, weight: .bold))
                        Text("Tải VPN")
                            .font(.subheadline.weight(.heavy))
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                    .background(Color.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .strokeBorder(Color.white.opacity(0.18), lineWidth: 1)
                    )
                    .foregroundStyle(.white)
                }
                .buttonStyle(.plain)
            }

            Button {
                openVPNStore()
            } label: {
                HStack(spacing: 6) {
                    Text("Chưa tải app?")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.white.opacity(0.62))

                    Text("Ấn vào đây")
                        .font(.footnote.weight(.bold))
                        .foregroundStyle(.cyan)

                    Spacer(minLength: 0)

                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(.white.opacity(0.35))
                }
            }
            .buttonStyle(.plain)

            Text("Bấm “Mở VPN” là app tự nạp sẵn IP + cổng, không phải nhập tay.")
                .font(.caption2)
                .foregroundStyle(.white.opacity(0.5))
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(Color.white.opacity(0.045), in: RoundedRectangle(cornerRadius: 20, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .strokeBorder(Color.orange.opacity(0.38), lineWidth: 1.1)
        )
    }

    private var contactIconsRow: some View {
        HStack(spacing: 18) {
            Spacer()

            Button {
                openExternalURL("https://zalo.me/0378263098")
            } label: {
                ZaloIconBadge()
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Zalo")

            Button {
                openExternalURL("https://t.me/zupzup_mm")
            } label: {
                TelegramIconBadge()
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Telegram")

            Spacer()
        }
        .padding(.vertical, 4)
    }

    /// Mở app VPN (Potatso/Shadowrocket) và nạp sẵn cấu hình IP + cổng.
    /// Không hiện URL thô trên giao diện — bấm là chạy.
    private func openVPN() {
        let config = ServerEndpoint.proxyConfig
        UIPasteboard.general.string = config
        state.showToast("✅ Đã nạp sẵn IP + cổng, chỉ cần dán vào app VPN")

        let encoded = config.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? config
        let deepLinks = [
            "potatso://add?url=\(encoded)",
            "Potatso://add?url=\(encoded)",
            "shadowrocket://add/sub://\(encoded)",
            "quantumult://",
            "potatso://",
        ]

        for link in deepLinks {
            guard let url = URL(string: link), UIApplication.shared.canOpenURL(url) else { continue }
            UIApplication.shared.open(url, options: [:]) { success in
                if !success {
                    UIPasteboard.general.string = config
                }
            }
            return
        }

        // Máy chưa cài app VPN nào: đưa thẳng sang App Store.
        state.showToast("Chưa có app VPN — đang mở App Store")
        openVPNStore()
    }

    private func openVPNStore() {
        openExternalURL("https://apps.apple.com/app/id1239860606")
    }

    private func openExternalURL(_ string: String) {
        guard let url = URL(string: string) else { return }
        UIApplication.shared.open(url)
    }
}

private struct ZaloIconBadge: View {
    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [
                            Color(red: 0.05, green: 0.52, blue: 1.0),
                            Color(red: 0.00, green: 0.36, blue: 0.90)
                        ],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )

            ZStack(alignment: .bottomLeading) {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(.white)
                    .frame(width: 34, height: 28)

                Circle()
                    .fill(.white)
                    .frame(width: 9, height: 9)
                    .offset(x: 2, y: 3)

                Text("Zalo")
                    .font(.system(size: 12, weight: .heavy, design: .rounded))
                    .foregroundStyle(Color(red: 0.00, green: 0.41, blue: 0.96))
                    .frame(width: 34, height: 28)
            }
        }
        .frame(width: 54, height: 54)
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(Color.white.opacity(0.24), lineWidth: 1)
        )
        .shadow(color: Color(red: 0.00, green: 0.48, blue: 1.0).opacity(0.38), radius: 12, y: 4)
    }
}

private struct TelegramIconBadge: View {
    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [
                            Color(red: 0.22, green: 0.72, blue: 0.96),
                            Color(red: 0.11, green: 0.56, blue: 0.85)
                        ],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )

            Image(systemName: "paperplane.fill")
                .font(.system(size: 24, weight: .semibold))
                .foregroundStyle(.white)
                .offset(x: -1, y: 1)
        }
        .frame(width: 54, height: 54)
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(Color.white.opacity(0.24), lineWidth: 1)
        )
        .shadow(color: Color(red: 0.16, green: 0.65, blue: 0.92).opacity(0.38), radius: 12, y: 4)
    }
}

struct AntibandHomeCard: View {
    @ObservedObject var state: ProxyDemoState

    @State private var isOn = false
    @State private var isBusy = false
    @State private var isDownloading = false
    @State private var isFailed = false
    @State private var isSyncing = false
    @State private var cachedLocally = false
    @State private var isOutdated = false
    @State private var serverMeta: RemotePatchMeta?
    @State private var resultSheet: PatchResultInfo?
    @State private var showPasswordAlert = false
    @State private var passwordInput = ""

    private var definition: LocalPatchDefinition? {
        LocalPatchDefinitions.definition(for: .antiband, game: .freeFireVN)
    }

    private var accent: Color {
        Color(red: 0.22, green: 0.86, blue: 0.62)
    }

    private var availableOnServer: Bool {
        serverMeta?.available ?? false
    }

    private var needsUpdate: Bool {
        cachedLocally && availableOnServer && isOutdated
    }

    private var canToggle: Bool {
        !isBusy && !isDownloading && state.isActivated
    }

    private var statusText: String {
        if isDownloading { return "Đang tải từ máy chủ…" }
        if isBusy { return "Đang xử lý…" }
        if isOn { return "Đang bật" }
        if isFailed { return "Không khả dụng" }
        if needsUpdate { return "Có bản mới • Bật để cập nhật" }
        if cachedLocally { return "Chống khoá tài khoản FFVN" }
        if availableOnServer { return "Sẵn sàng • Bật để tự tải & áp dụng" }
        if isSyncing { return "Đang đồng bộ máy chủ…" }
        return "Chống khoá tài khoản FFVN"
    }

    private var statusColor: Color {
        if isDownloading || isBusy { return .cyan }
        if isOn { return .green }
        if isFailed { return .orange }
        if needsUpdate || (!cachedLocally && availableOnServer) { return .cyan }
        return .secondary
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                Image(systemName: isOn ? "checkmark.shield.fill" : "checkmark.shield")
                    .font(.system(size: 19, weight: .bold))
                    .foregroundStyle(isOn ? Color.green : accent)
                    .frame(width: 44, height: 44)
                    .background(
                        (isOn ? Color.green : accent).opacity(0.16),
                        in: RoundedRectangle(cornerRadius: 13, style: .continuous)
                    )

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text("FFVN Antiband")
                            .font(.headline.weight(.bold))
                            .foregroundStyle(.white)
                            .lineLimit(1)

                        Text("ANTIBAND")
                            .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                            .foregroundStyle(isOn ? Color.green : accent)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2.5)
                            .background((isOn ? Color.green : accent).opacity(0.15), in: Capsule())
                    }

                    Text(statusText)
                        .font(.caption2)
                        .foregroundStyle(statusColor)
                        .lineLimit(1)
                }

                Spacer(minLength: 6)

                if isBusy || isDownloading {
                    ProgressView()
                        .progressViewStyle(.circular)
                        .tint(accent)
                        .frame(width: 34, height: 34)
                } else {
                    if isOn {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.title3)
                            .foregroundStyle(.green)
                    } else if isFailed {
                        Image(systemName: "xmark.circle.fill")
                            .font(.title3)
                            .foregroundStyle(.red)
                    } else if !cachedLocally && availableOnServer {
                        Image(systemName: "icloud.and.arrow.down")
                            .font(.subheadline)
                            .foregroundStyle(.cyan.opacity(0.9))
                    }

                    Toggle(
                        "",
                        isOn: Binding(
                            get: { isOn },
                            set: { newValue in
                                handleToggle(newValue)
                            }
                        )
                    )
                    .labelsHidden()
                    .tint(accent)
                    .disabled(!canToggle)
                }
            }

            VStack(alignment: .leading, spacing: 7) {
                HStack(spacing: 6) {
                    Image(systemName: "info.circle.fill")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(accent)
                    Text("Hướng dẫn sử dụng FFVN Antiband")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.white.opacity(0.92))
                }

                Text("Cách sử dụng: Hãy log file aim 40% cho tới sảnh trước và out ra tắt chức năng aim, xong rồi bật chức năng Antiband này lên rồi chơi nhé. Cần hỗ trợ inbox Admin RezzV (Zalo 0378263098 • Tele @zupzup_mm)..!")
                    .font(.footnote)
                    .foregroundStyle(.white.opacity(0.84))
                    .lineSpacing(3)
                    .fixedSize(horizontal: false, vertical: true)

                Button {
                    if let url = URL(string: "https://zalo.me/0378263098") {
                        UIApplication.shared.open(url)
                    }
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "message.fill")
                            .font(.caption2.weight(.bold))
                        Text("Inbox Admin RezzV hỗ trợ cài (0378263098)")
                            .font(.caption.weight(.bold))
                        Spacer(minLength: 0)
                        Image(systemName: "arrow.up.right")
                            .font(.caption2.weight(.bold))
                    }
                    .foregroundStyle(accent)
                    .padding(.top, 2)
                }
                .buttonStyle(.plain)
            }
            .padding(12)
            .background(Color.white.opacity(0.045), in: RoundedRectangle(cornerRadius: 13, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 13, style: .continuous)
                    .strokeBorder(accent.opacity(0.24), lineWidth: 1)
            )
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .background(
            (isOn ? Color.green.opacity(0.08) : Color.white.opacity(0.045)),
            in: RoundedRectangle(cornerRadius: 20, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .strokeBorder(
                    (isOn ? Color.green.opacity(0.55) : accent.opacity(0.38)),
                    lineWidth: 1.15
                )
        )
        .task {
            await syncState()
        }
        .sheet(item: $resultSheet) { info in
            PatchResultSheet(info: info)
        }
        .alert("Nhập mật khẩu", isPresented: $showPasswordAlert) {
            SecureField("Mật khẩu", text: $passwordInput)
            Button("Hủy", role: .cancel) {
                passwordInput = ""
            }
            Button("Áp dụng") {
                let password = passwordInput.trimmingCharacters(in: .whitespacesAndNewlines)
                passwordInput = ""
                guard !password.isEmpty, let definition else {
                    state.showToast("⚠️ Mật khẩu không được để trống")
                    return
                }
                PatchPasswordStore.save(password, for: definition.id)
                performToggle(definition, value: true, password: password)
            }
        } message: {
            Text("Nhập mật khẩu để bật FFVN Antiband.")
        }
    }

    private func handleToggle(_ value: Bool) {
        guard !isBusy, !isDownloading else { return }
        guard state.isActivated else {
            state.showToast("⚠️ Bạn phải nhập Key trước")
            return
        }
        guard let definition else { return }

        if value,
           PatchAssetLoader.exists(for: definition),
           let summary = try? LocalPatchEngine.summary(for: definition),
           summary.isPasswordProtected,
           PatchPasswordStore.load(for: definition.id) == nil {
            passwordInput = ""
            showPasswordAlert = true
            return
        }

        performToggle(definition, value: value, password: PatchPasswordStore.load(for: definition.id))
    }

    private func performToggle(_ definition: LocalPatchDefinition, value: Bool, password: String?) {
        guard !isBusy else { return }
        isBusy = true
        isFailed = false

        Task { @MainActor in
            defer {
                withAnimation(.easeOut(duration: 0.16)) {
                    isDownloading = false
                    isBusy = false
                }
            }

            do {
                if value {
                    let needsFetch = !PatchAssetLoader.exists(for: definition)
                        || (availableOnServer && !RemotePatchStore.isUpToDate(.antiband, expectedSHA256: serverMeta?.sha256))

                    if needsFetch {
                        guard let key = state.currentLicenseKey, !key.isEmpty else {
                            throw RemotePatchError.missingKey
                        }
                        isDownloading = true
                        _ = try await RemotePatchStore.ensureAvailable(
                            definition,
                            key: key,
                            deviceID: state.deviceID,
                            token: state.currentLicenseToken
                        )
                        isDownloading = false
                        cachedLocally = true
                        isOutdated = false
                    }

                    if let summary = try? LocalPatchEngine.summary(for: definition),
                       summary.isPasswordProtected,
                       password == nil {
                        passwordInput = ""
                        showPasswordAlert = true
                        return
                    }

                    _ = try await Self.applyDefinition(definition, password: password)
                    isOn = true
                    isFailed = false
                    resultSheet = PatchResultInfo(
                        isSuccess: true,
                        title: "Áp dụng thành công",
                        subtitle: definition.displayName,
                        lines: []
                    )
                } else {
                    _ = try await Self.restoreDefinition(definition)
                    isOn = false
                    isFailed = false
                    resultSheet = PatchResultInfo(
                        isSuccess: true,
                        title: "Đã tắt thành công",
                        subtitle: definition.displayName,
                        lines: []
                    )
                }
                await syncState(deepContentScan: false)
            } catch let remoteError as RemotePatchError {
                isOn = false
                isFailed = true
                resultSheet = PatchResultInfo(
                    isSuccess: false,
                    title: value ? "Áp dụng thất bại" : "Tắt thất bại",
                    subtitle: definition.displayName,
                    lines: [remoteError.errorDescription ?? "Không tải được dữ liệu từ máy chủ."]
                )
            } catch let patchError as PatchPackageError {
                if patchError == .invalidPasswordOrCorruptedPackage {
                    PatchPasswordStore.delete(for: definition.id)
                }
                isOn = false
                isFailed = true
                resultSheet = PatchResultInfo(
                    isSuccess: false,
                    title: value ? "Áp dụng thất bại" : "Tắt thất bại",
                    subtitle: definition.displayName,
                    lines: [Self.describe(patchError)]
                )
            } catch {
                isOn = false
                isFailed = true
                resultSheet = PatchResultInfo(
                    isSuccess: false,
                    title: value ? "Áp dụng thất bại" : "Tắt thất bại",
                    subtitle: definition.displayName,
                    lines: ["Không thể xử lý chức năng này. Vui lòng thử lại."]
                )
            }
        }
    }

    @MainActor
    private func syncState(deepContentScan: Bool = true) async {
        guard let definition else { return }
        isSyncing = true
        defer { isSyncing = false }

        let local = await Self.inspectLocal(definition, deepContentScan: deepContentScan)
        cachedLocally = local.exists
        isOn = local.applied
        if local.applied {
            isFailed = false
        }

        if let key = state.currentLicenseKey, !key.isEmpty {
            if let manifest = try? await RemotePatchStore.fetchManifest(
                key: key,
                deviceID: state.deviceID,
                token: state.currentLicenseToken
            ) {
                let meta = manifest[definition.storageKey]
                serverMeta = meta
                isOutdated = await Task.detached(priority: .userInitiated) {
                    guard let meta, meta.available else { return false }
                    return !RemotePatchStore.isUpToDate(key: definition.storageKey, expectedSHA256: meta.sha256)
                }.value
            }
        }
    }

    nonisolated private static func inspectLocal(
        _ definition: LocalPatchDefinition,
        deepContentScan: Bool
    ) async -> (exists: Bool, applied: Bool) {
        await Task.detached(priority: .userInitiated) {
            let exists = PatchAssetLoader.exists(for: definition)
            let applied = LocalPatchEngine.isApplied(definition)
                || (deepContentScan && exists && LocalPatchEngine.contentMatchesReplacement(definition))
            return (exists, applied)
        }.value
    }

    nonisolated private static func applyDefinition(
        _ definition: LocalPatchDefinition,
        password: String?
    ) async throws -> PatchApplyReport {
        try await Task.detached(priority: .userInitiated) {
            try LocalPatchEngine.apply(definition, password: password)
        }.value
    }

    nonisolated private static func restoreDefinition(
        _ definition: LocalPatchDefinition
    ) async throws -> [String] {
        try await Task.detached(priority: .userInitiated) {
            try LocalPatchEngine.restore(definition)
        }.value
    }

    private static func describe(_ error: PatchPackageError) -> String {
        switch error {
        case .targetAppUnavailable:
            return "Không tìm thấy game. Kiểm tra Free Fire VN đã cài đặt."
        case .invalidPasswordOrCorruptedPackage:
            return "Mật khẩu không đúng hoặc dữ liệu lỗi."
        case .restoreFailed:
            return "Không thể khôi phục trạng thái trước đó."
        default:
            return "Không thể áp dụng chức năng. Vui lòng thử lại."
        }
    }
}

struct GameLauncherCard: View {
    let title: String
    let imageName: String
    let accent: Color
    let bundleID: String
    @ObservedObject var state: ProxyDemoState
    @State private var showGame = false

    var body: some View {
        Button {
            guard state.isActivated else {
                state.showToast("⚠️ Bạn phải nhập Key trước")
                return
            }
            showGame = true
        } label: {
            VStack(spacing: 0) {
                Image(imageName)
                    .resizable()
                    .scaledToFit()
                    .frame(width: 88, height: 88)
                    .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                    .padding(.top, 22)
                    .padding(.bottom, 18)

                Text(title)
                    .font(.headline.weight(.bold))
                    .foregroundStyle(.white)
                    .padding(.bottom, 18)
            }
            .frame(maxWidth: .infinity)
            .background(accent.opacity(0.16))
            .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 20).stroke(accent.opacity(0.68), lineWidth: 1.2))
        }
        .buttonStyle(.plain)
        .sheet(isPresented: $showGame) {
            GameDemoView(title: title, imageName: imageName, bundleID: bundleID, state: state)
        }
    }
}

// MARK: - Settings

struct ProxySettingsView: View {
    @ObservedObject var state: ProxyDemoState
    @Environment(\.dismiss) private var dismiss
    @AppStorage(AppLanguage.storageKey) private var languageCode = AppLanguage.english.rawValue
    @State private var showInfo = false
    @State private var showUpdate = false

    private var language: AppLanguage {
        AppLanguage(rawValue: languageCode) ?? .english
    }

    var body: some View {
        CompatNavigationStack {
            ZStack {
                ProxyBackground()
                ScrollView(showsIndicators: false) {
                    VStack(spacing: 14) {
                        header
                        languageRow
                        SettingsRow(
                            icon: "arrow.triangle.2.circlepath",
                            color: .blue,
                            title: language == .vietnamese ? "Kiểm Tra Cập Nhật" : "Check for Updates",
                            subtitle: language == .vietnamese ? "So sánh với server" : "Compare with server"
                        ) {
                            Task { await state.checkServer() }
                        }
                        SettingsRow(
                            icon: "trash.fill",
                            color: .orange,
                            title: language == .vietnamese ? "Xóa Bộ Nhớ Đệm" : "Clear Cache",
                            subtitle: language == .vietnamese ? "File tạm + ảnh đã tải" : "Temporary files + downloaded images"
                        ) {
                            state.clearCache()
                        }
                        SettingsRow(
                            icon: "square.and.arrow.up",
                            color: .green,
                            title: language == .vietnamese ? "Chia Sẻ Ứng Dụng" : "Share App",
                            subtitle: language == .vietnamese ? "Gửi link tải cho bạn bè" : "Send download link to friends"
                        ) {
                            state.showToast(language == .vietnamese ? "Đã sẵn sàng chia sẻ" : "Ready to share")
                        }
                        SettingsRow(
                            icon: "info.circle.fill",
                            color: .purple,
                            title: language == .vietnamese ? "Thông Tin Ứng Dụng" : "App Information",
                            subtitle: "Version · Device · ID"
                        ) {
                            showInfo = true
                        }
                    }
                    .padding(16)
                }
            }
            .navigationTitle(language == .vietnamese ? "Cài Đặt" : "Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button { dismiss() } label: { CircleIcon(systemName: "chevron.left") }
                }
            }
            .sheet(isPresented: $showInfo) { AppInfoView(state: state) }
            .alert(language == .vietnamese ? "Kiểm Tra Cập Nhật" : "Check for Updates", isPresented: $showUpdate) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(language == .vietnamese ? "Bạn đang dùng Proxy RezzV V3.3." : "You are using Proxy RezzV V3.3.")
            }
            .preferredColorScheme(.dark)
        }
    }

    private var header: some View {
        HStack(spacing: 14) {
            Image(systemName: "gearshape.fill")
                .font(.system(size: 31))
                .foregroundStyle(.cyan)
                .frame(width: 54, height: 54)
                .background(Color.white.opacity(0.07), in: RoundedRectangle(cornerRadius: 16))
            VStack(alignment: .leading, spacing: 3) {
                Text(language == .vietnamese ? "Cài Đặt" : "Settings")
                    .font(.largeTitle.weight(.bold))
                Text("Proxy RezzV V3.3")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(.horizontal, 6)
    }

    private var languageRow: some View {
        HStack {
            Image(systemName: "globe").foregroundStyle(.cyan)
            Text(language == .vietnamese ? "Ngôn Ngữ" : "Language").font(.headline)
            Spacer()
            Picker("", selection: $languageCode) {
                Text("Tiếng Việt").tag(AppLanguage.vietnamese.rawValue)
                Text("English").tag(AppLanguage.english.rawValue)
            }
            .pickerStyle(.menu)
            .tint(.cyan)
        }
        .padding(16)
        .proxyCard()
    }
}

struct SettingsRow: View {
    let icon: String
    let color: Color
    let title: String
    let subtitle: String
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            HStack(spacing: 14) {
                Image(systemName: icon).font(.system(size: 22, weight: .semibold)).foregroundStyle(.white).frame(width: 54, height: 54).background(LinearGradient(colors: [color.opacity(0.85), color], startPoint: .topLeading, endPoint: .bottomTrailing), in: RoundedRectangle(cornerRadius: 15)).shadow(color: color.opacity(0.35), radius: 10)
                VStack(alignment: .leading, spacing: 4) {
                    Text(title).font(.title3.weight(.semibold)).foregroundStyle(.white)
                    Text(subtitle).font(.subheadline).foregroundStyle(.secondary).lineLimit(2)
                }
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(.secondary)
            }
            .padding(.horizontal, 16).padding(.vertical, 13)
        }
        .buttonStyle(.plain)
        .proxyCard()
    }
}

// MARK: - Game patch screen

private struct PendingPatchUnlock: Identifiable {
    let id = UUID()
    let definition: LocalPatchDefinition
}

struct GameDemoView: View {
    let title: String
    let imageName: String
    let bundleID: String
    @ObservedObject var state: ProxyDemoState
    @Environment(\.dismiss) private var dismiss

    @State private var selectedTab = 0
    @State private var busyPatchID: String?
    @State private var downloadingPatchID: String?
    @State private var enabledIDs = Set<String>()
    @State private var failedIDs = Set<String>()
    @State private var availableIDs = Set<String>()
    @State private var outdatedIDs = Set<String>()
    @State private var serverManifest: [String: RemotePatchMeta] = [:]
    @State private var isSyncing = false
    @State private var isDownloadingAll = false
    @State private var downloadProgressText: String?
    @State private var pendingUnlock: PendingPatchUnlock?
    @State private var passwordInput = ""
    @State private var resultSheet: PatchResultInfo?

    private var localGame: LocalGameVariant? {
        LocalGameVariant(rawValue: bundleID)
    }

    /// Danh sách chức năng tự hợp nhất gói gốc + gói tải mới từ `/patches`.
    private var allDefinitions: [LocalPatchDefinition] {
        guard let localGame else { return [] }
        return LocalPatchDefinitions.mergedDefinitions(for: localGame, manifest: serverManifest)
    }

    /// Tab Proxy: chỉ chứa nhóm Proxy / Aim (`assetindex`).
    private var proxyDefinitions: [LocalPatchDefinition] {
        allDefinitions.filter { $0.effectiveTargetGroup == .assetIndex }
    }

    /// Tab Định vị: chỉ chứa riêng nhóm Định vị súng (`shaders`).
    private var locationDefinitions: [LocalPatchDefinition] {
        allDefinitions.filter { $0.effectiveTargetGroup == .shader }
    }

    /// Tab Mod FFVN: chỉ chứa nhóm Mod nhân vật FFVN (`mod`).
    private var modDefinitions: [LocalPatchDefinition] {
        allDefinitions.filter { $0.effectiveTargetGroup == .mod }
    }

    private var displayedDefinitions: [LocalPatchDefinition] {
        switch selectedTab {
        case 1:
            return locationDefinitions
        case 2:
            return modDefinitions
        default:
            return proxyDefinitions
        }
    }

    private var currentTabEnabledCount: Int {
        displayedDefinitions.filter { enabledIDs.contains($0.id) }.count
    }

    var body: some View {
        CompatNavigationStack {
            mainScrollView
                .toolbar {
                    ToolbarItem(placement: .navigationBarLeading) {
                        Button {
                            dismiss()
                        } label: {
                            CircleIcon(systemName: "chevron.left")
                        }
                    }
                }
                .compatToolbarBackgroundHidden()
                .navigationBarBackButtonHidden(true)
                .preferredColorScheme(.dark)
                .overlay(alignment: .top) {
                    if let toast = state.toast {
                        ToastPill(text: toast)
                            .padding(.top, 56)
                            .padding(.horizontal, 12)
                            .transition(.move(edge: .top).combined(with: .opacity))
                    }
                }
                .task {
                    await syncAllStates()
                }
                .sheet(item: $resultSheet) { info in
                    PatchResultSheet(info: info)
                }
                .alert("Nhập mật khẩu", isPresented: passwordAlertBinding) {
                    SecureField("Mật khẩu", text: $passwordInput)
                    Button("Hủy", role: .cancel) {
                        pendingUnlock = nil
                        passwordInput = ""
                    }
                    Button("Áp dụng") {
                        submitPendingPassword()
                    }
                } message: {
                    Text("Nhập mật khẩu để bật \(pendingUnlock?.definition.displayName ?? "chức năng").")
                }
        }
    }

    private var mainScrollView: some View {
        ZStack {
            ProxyBackground()

            ScrollView(showsIndicators: false) {
                VStack(spacing: 16) {
                    headerSection
                    tabBar
                    summaryBar
                    definitionList(displayedDefinitions)
                }
                .padding(16)
                .padding(.bottom, 28)
            }
            .refreshable {
                await syncAllStates()
            }
        }
    }

    private var headerSection: some View {
        VStack(spacing: 12) {
            Image(imageName)
                .resizable()
                .scaledToFit()
                .frame(width: 108, height: 108)
                .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
                .shadow(color: .black.opacity(0.35), radius: 14, y: 8)

            Text(title)
                .font(.largeTitle.weight(.bold))

            Text(bundleID)
                .font(.subheadline.monospaced())
                .foregroundStyle(.secondary)


        }
    }

    private var missingOrOutdatedCount: Int {
        displayedDefinitions.filter { def in
            guard serverManifest[def.storageKey]?.available == true else { return false }
            return !availableIDs.contains(def.id) || outdatedIDs.contains(def.id)
        }.count
    }

    private var summaryBar: some View {
        HStack(spacing: 10) {
            Image(systemName: "sparkles")
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(.cyan)

            VStack(alignment: .leading, spacing: 2) {
                Text("\(displayedDefinitions.count) chức năng • \(currentTabEnabledCount) đang bật")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white.opacity(0.88))

                if let progress = downloadProgressText {
                    Text(progress)
                        .font(.caption2)
                        .foregroundStyle(.cyan)
                }
            }

            Spacer(minLength: 4)

            Button {
                Task { await downloadDisplayedPatches() }
            } label: {
                HStack(spacing: 5) {
                    if isDownloadingAll {
                        ProgressView()
                            .controlSize(.mini)
                            .tint(.white)
                    } else {
                        Image(systemName: "icloud.and.arrow.down")
                            .font(.system(size: 11, weight: .bold))
                    }
                    Text(isDownloadingAll
                         ? "Đang tải…"
                         : (missingOrOutdatedCount > 0 ? "Tải (\(missingOrOutdatedCount))" : "Đồng bộ"))
                        .font(.system(size: 11, weight: .bold))
                }
                .foregroundStyle(.white)
                .padding(.horizontal, 10)
                .frame(height: 28)
                .background(Color.cyan.opacity(0.22), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            }
            .buttonStyle(.plain)
            .disabled(isDownloadingAll || busyPatchID != nil)
            .accessibilityLabel("Tải dữ liệu từ máy chủ")

            Button {
                Task { await syncAllStates() }
            } label: {
                if isSyncing {
                    ProgressView()
                        .controlSize(.small)
                        .tint(.cyan)
                        .frame(width: 28, height: 28)
                } else {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 12, weight: .bold))
                        .foregroundStyle(.cyan)
                        .frame(width: 28, height: 28)
                        .background(Color.cyan.opacity(0.14), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
            }
            .buttonStyle(.plain)
            .disabled(isSyncing || isDownloadingAll || busyPatchID != nil)
            .accessibilityLabel("Làm mới danh sách")
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 9)
        .background(Color.white.opacity(0.04), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(Color.white.opacity(0.08), lineWidth: 1)
        )
    }

    private var passwordAlertBinding: Binding<Bool> {
        Binding(
            get: { pendingUnlock != nil },
            set: {
                if !$0 {
                    pendingUnlock = nil
                    passwordInput = ""
                }
            }
        )
    }

    private func submitPendingPassword() {
        guard let pending = pendingUnlock else { return }
        let password = passwordInput.trimmingCharacters(in: .whitespacesAndNewlines)
        pendingUnlock = nil
        passwordInput = ""
        guard !password.isEmpty else {
            state.showToast("⚠️ Mật khẩu không được để trống")
            return
        }
        PatchPasswordStore.save(password, for: pending.definition.id)
        performDefinition(pending.definition, value: true, password: password)
    }

    private var tabBar: some View {
        HStack(spacing: 0) {
            GameTab(
                title: "Proxy",
                icon: "bolt.fill",
                active: selectedTab == 0,
                activeColor: .cyan
            ) {
                selectTab(0)
            }

            GameTab(
                title: "Định vị",
                icon: "scope",
                active: selectedTab == 1,
                activeColor: .purple
            ) {
                selectTab(1)
            }

            GameTab(
                title: "Mod FFVN",
                icon: "person.2.fill",
                active: selectedTab == 2,
                activeColor: .green
            ) {
                selectTab(2)
            }
        }
        .padding(4)
        .background(Color.white.opacity(0.035), in: RoundedRectangle(cornerRadius: 18, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .strokeBorder(Color.white.opacity(0.10), lineWidth: 1)
        )
    }

    private func selectTab(_ tab: Int) {
        guard selectedTab != tab else { return }
        withAnimation(.easeOut(duration: 0.18)) {
            selectedTab = tab
        }
    }

    private func definitionList(_ definitions: [LocalPatchDefinition]) -> some View {
        LazyVStack(spacing: 10) {
            ForEach(Array(definitions.enumerated()), id: \.element.id) { index, definition in
                definitionRow(definition, colorIndex: index)
            }

            if definitions.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "tray")
                        .font(.system(size: 26))
                        .foregroundStyle(.secondary)
                    Text("Chưa có chức năng trong mục này")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 30)
                .proxyCard()
            }
        }
        .id(selectedTab)
        .transition(.opacity)
    }

    private func definitionRow(_ definition: LocalPatchDefinition, colorIndex: Int) -> some View {
        let accent = AppTheme.rowColor(colorIndex + selectedTab * 2)
        let isOn = enabledIDs.contains(definition.id)
        let isFailed = failedIDs.contains(definition.id)
        let isDownloading = downloadingPatchID == definition.id
        let isRowBusy = busyPatchID == definition.id || isDownloading
        let cachedLocally = availableIDs.contains(definition.id)
        let serverMeta = serverManifest[definition.storageKey]
        let availableOnServer = serverMeta?.available ?? false
        let needsUpdate = cachedLocally && outdatedIDs.contains(definition.id)
        let canToggle = busyPatchID == nil && !isDownloadingAll && (cachedLocally || availableOnServer || serverManifest.isEmpty || isOn)

        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                Image(systemName: isOn ? "checkmark" : definition.iconName)
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundStyle(isOn ? Color.green : accent)
                    .frame(width: 42, height: 42)
                    .background(
                        (isOn ? Color.green : accent).opacity(0.15),
                        in: RoundedRectangle(cornerRadius: 12, style: .continuous)
                    )

                VStack(alignment: .leading, spacing: 3) {
                    Text(definition.displayName)
                        .font(.subheadline.weight(.bold))
                        .foregroundStyle(.white)
                        .lineLimit(2)
                        .minimumScaleFactor(0.88)

                    Text(
                        statusLine(
                            for: definition,
                            cachedLocally: cachedLocally,
                            availableOnServer: availableOnServer,
                            needsUpdate: needsUpdate,
                            isOn: isOn,
                            isFailed: isFailed,
                            isDownloading: isDownloading,
                            isRowBusy: isRowBusy
                        )
                    )
                    .font(.caption2)
                    .foregroundStyle(
                        statusLineColor(
                            cachedLocally: cachedLocally,
                            availableOnServer: availableOnServer,
                            needsUpdate: needsUpdate,
                            isOn: isOn,
                            isFailed: isFailed,
                            isRowBusy: isRowBusy
                        )
                    )
                    .lineLimit(1)
                }

                Spacer(minLength: 8)

                if isRowBusy {
                    ProgressView()
                        .progressViewStyle(.circular)
                        .tint(accent)
                        .frame(width: 34, height: 34)
                } else {
                    if isOn {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.title3)
                            .foregroundStyle(.green)
                    } else if isFailed {
                        Image(systemName: "xmark.circle.fill")
                            .font(.title3)
                            .foregroundStyle(.red)
                    } else if !cachedLocally && availableOnServer {
                        Image(systemName: "icloud.and.arrow.down")
                            .font(.subheadline)
                            .foregroundStyle(.cyan.opacity(0.85))
                    }

                    Toggle(
                        "",
                        isOn: Binding(
                            get: { enabledIDs.contains(definition.id) },
                            set: { value in
                                handleDefinition(definition, value: value)
                            }
                        )
                    )
                    .labelsHidden()
                    .tint(accent)
                    .disabled(!canToggle)
                }
            }

            if definition.previewImageName != nil || definition.remotePreviewURL != nil {
                FastAssetPreviewImage(
                    assetName: definition.previewImageName,
                    remoteURL: definition.remotePreviewURL
                )
                .frame(maxWidth: .infinity)
                .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .strokeBorder(Color.white.opacity(0.15), lineWidth: 1)
                )
            }
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 11)
        .background(
            (isOn ? Color.green.opacity(0.08) : Color.white.opacity(0.035)),
            in: RoundedRectangle(cornerRadius: 16, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(
                    isOn ? Color.green.opacity(0.45) : Color.white.opacity(0.07),
                    lineWidth: 1
                )
        )
        .contentShape(Rectangle())
    }

    private func statusLine(
        for definition: LocalPatchDefinition,
        cachedLocally: Bool,
        availableOnServer: Bool,
        needsUpdate: Bool,
        isOn: Bool,
        isFailed: Bool,
        isDownloading: Bool,
        isRowBusy: Bool
    ) -> String {
        if isDownloading { return "Đang tải từ máy chủ…" }
        if isRowBusy { return "Đang xử lý…" }
        if isOn { return "Đang bật" }
        if isFailed { return "Không khả dụng" }
        if needsUpdate { return "Có bản mới • Bật để cập nhật" }
        if cachedLocally { return definition.summary }
        if availableOnServer { return "Chưa tải • Bật để tự tải & áp dụng" }
        if isSyncing { return "Đang đồng bộ máy chủ…" }
        return serverManifest.isEmpty ? definition.summary : "Chưa có trên máy chủ"
    }

    private func statusLineColor(
        cachedLocally: Bool,
        availableOnServer: Bool,
        needsUpdate: Bool,
        isOn: Bool,
        isFailed: Bool,
        isRowBusy: Bool
    ) -> Color {
        if isRowBusy { return .cyan }
        if isOn { return .green }
        if isFailed { return .orange }
        if needsUpdate { return .cyan }
        if cachedLocally { return .secondary }
        if availableOnServer { return .cyan.opacity(0.9) }
        return serverManifest.isEmpty ? .secondary : .orange
    }

    private func handleDefinition(_ definition: LocalPatchDefinition, value: Bool) {
        guard busyPatchID == nil, !isDownloadingAll else { return }

        if value,
           PatchAssetLoader.exists(for: definition),
           let summary = try? LocalPatchEngine.summary(for: definition),
           summary.isPasswordProtected,
           PatchPasswordStore.load(for: definition.id) == nil {
            passwordInput = ""
            pendingUnlock = PendingPatchUnlock(definition: definition)
            return
        }

        performDefinition(
            definition,
            value: value,
            password: PatchPasswordStore.load(for: definition.id)
        )
    }

    private func performDefinition(
        _ definition: LocalPatchDefinition,
        value: Bool,
        password: String?
    ) {
        guard busyPatchID == nil else { return }

        busyPatchID = definition.id
        failedIDs.remove(definition.id)

        Task { @MainActor in
            defer {
                withAnimation(.easeOut(duration: 0.16)) {
                    downloadingPatchID = nil
                    busyPatchID = nil
                }
            }

            do {
                if value {
                    let storageKey = definition.storageKey
                    let meta = serverManifest[storageKey]
                    let needsFetch = !PatchAssetLoader.exists(for: definition)
                        || (meta?.available == true && !RemotePatchStore.isUpToDate(key: storageKey, expectedSHA256: meta?.sha256))

                    if needsFetch {
                        guard let key = state.currentLicenseKey, !key.isEmpty else {
                            throw RemotePatchError.missingKey
                        }
                        downloadingPatchID = definition.id
                        _ = try await RemotePatchStore.ensureAvailable(
                            definition,
                            key: key,
                            deviceID: state.deviceID,
                            token: state.currentLicenseToken
                        )
                        downloadingPatchID = nil
                        availableIDs.insert(definition.id)
                        outdatedIDs.remove(definition.id)
                    }

                    if let summary = try? LocalPatchEngine.summary(for: definition),
                       summary.isPasswordProtected,
                       password == nil {
                        passwordInput = ""
                        pendingUnlock = PendingPatchUnlock(definition: definition)
                        return
                    }

                    _ = try await Self.applyDefinition(definition, password: password)
                    enabledIDs.insert(definition.id)
                    failedIDs.remove(definition.id)
                    resultSheet = PatchResultInfo(
                        isSuccess: true,
                        title: "Áp dụng thành công",
                        subtitle: definition.displayName,
                        lines: []
                    )
                } else {
                    _ = try await Self.restoreDefinition(definition)
                    enabledIDs.remove(definition.id)
                    failedIDs.remove(definition.id)
                    resultSheet = PatchResultInfo(
                        isSuccess: true,
                        title: "Đã tắt thành công",
                        subtitle: definition.displayName,
                        lines: []
                    )
                }
                await syncAllStates(deepContentScan: false)
            } catch let remoteError as RemotePatchError {
                enabledIDs.remove(definition.id)
                failedIDs.insert(definition.id)
                resultSheet = PatchResultInfo(
                    isSuccess: false,
                    title: value ? "Áp dụng thất bại" : "Tắt thất bại",
                    subtitle: definition.displayName,
                    lines: [remoteError.errorDescription ?? "Không tải được dữ liệu từ máy chủ."]
                )
            } catch let patchError as PatchPackageError {
                if patchError == .invalidPasswordOrCorruptedPackage {
                    PatchPasswordStore.delete(for: definition.id)
                }
                enabledIDs.remove(definition.id)
                failedIDs.insert(definition.id)
                resultSheet = PatchResultInfo(
                    isSuccess: false,
                    title: value ? "Áp dụng thất bại" : "Tắt thất bại",
                    subtitle: definition.displayName,
                    lines: [Self.describe(patchError)]
                )
            } catch {
                enabledIDs.remove(definition.id)
                failedIDs.insert(definition.id)
                resultSheet = PatchResultInfo(
                    isSuccess: false,
                    title: value ? "Áp dụng thất bại" : "Tắt thất bại",
                    subtitle: definition.displayName,
                    lines: ["Không thể xử lý chức năng này. Vui lòng thử lại."]
                )
            }
        }
    }

    @MainActor
    private func downloadDisplayedPatches() async {
        guard !isDownloadingAll, busyPatchID == nil else { return }
        guard let key = state.currentLicenseKey, !key.isEmpty else {
            state.showToast("⚠️ Vui lòng kích hoạt key trước")
            return
        }

        isDownloadingAll = true
        downloadProgressText = "Đang kết nối máy chủ…"
        defer {
            isDownloadingAll = false
            downloadProgressText = nil
        }

        do {
            let count = try await RemotePatchStore.downloadAll(
                for: displayedDefinitions,
                key: key,
                deviceID: state.deviceID,
                token: state.currentLicenseToken
            ) { current, total in
                downloadProgressText = "Đang tải \(current)/\(total)…"
            }
            await syncAllStates()
            if count > 0 {
                state.showToast("✅ Đã tải xong \(count) gói dữ liệu")
            } else {
                state.showToast("✅ Tất cả đã ở bản mới nhất")
            }
        } catch let remoteError as RemotePatchError {
            state.showToast("⚠️ \(remoteError.errorDescription ?? "Không tải được từ máy chủ")")
        } catch {
            state.showToast("⚠️ Không kết nối được máy chủ")
        }
    }

    nonisolated private static func applyDefinition(
        _ definition: LocalPatchDefinition,
        password: String?
    ) async throws -> PatchApplyReport {
        try await Task.detached(priority: .userInitiated) {
            try LocalPatchEngine.apply(definition, password: password)
        }.value
    }

    nonisolated private static func restoreDefinition(
        _ definition: LocalPatchDefinition
    ) async throws -> [String] {
        try await Task.detached(priority: .userInitiated) {
            try LocalPatchEngine.restore(definition)
        }.value
    }

    private static func describe(_ error: PatchPackageError) -> String {
        switch error {
        case .targetAppUnavailable:
            return "Không tìm thấy game. Kiểm tra Free Fire VN đã cài đặt."
        case .invalidPasswordOrCorruptedPackage:
            return "Mật khẩu không đúng hoặc dữ liệu lỗi."
        case .restoreFailed:
            return "Không thể khôi phục trạng thái trước đó."
        default:
            return "Không thể áp dụng chức năng. Vui lòng thử lại."
        }
    }

    @MainActor
    private func syncAllStates(deepContentScan: Bool = true) async {
        isSyncing = true
        defer { isSyncing = false }

        var latestManifest = serverManifest
        if let key = state.currentLicenseKey, !key.isEmpty {
            if let manifest = try? await RemotePatchStore.fetchManifest(
                key: key,
                deviceID: state.deviceID,
                token: state.currentLicenseToken
            ) {
                latestManifest = manifest
                serverManifest = manifest
            }
        }

        let definitions: [LocalPatchDefinition]
        if let localGame {
            definitions = LocalPatchDefinitions.mergedDefinitions(for: localGame, manifest: latestManifest)
        } else {
            definitions = []
        }

        let snapshot = await Self.inspectDefinitions(
            definitions,
            manifest: latestManifest,
            deepContentScan: deepContentScan
        )
        availableIDs = snapshot.available
        enabledIDs = snapshot.enabled
        outdatedIDs = snapshot.outdated
        for id in snapshot.enabled {
            failedIDs.remove(id)
        }
    }

    nonisolated private static func inspectDefinitions(
        _ definitions: [LocalPatchDefinition],
        manifest: [String: RemotePatchMeta],
        deepContentScan: Bool
    ) async -> (available: Set<String>, enabled: Set<String>, outdated: Set<String>) {
        await Task.detached(priority: .userInitiated) {
            PatchImportStore.scanUserFolders()
            PatchAssetLoader.invalidateCache()

            var available = Set<String>()
            var active = Set<String>()
            var stale = Set<String>()

            for definition in definitions {
                let existsLocally = PatchAssetLoader.exists(for: definition)
                if existsLocally {
                    available.insert(definition.id)
                }
                if LocalPatchEngine.isApplied(definition) {
                    active.insert(definition.id)
                } else if deepContentScan && existsLocally && LocalPatchEngine.contentMatchesReplacement(definition) {
                    active.insert(definition.id)
                }
                if let meta = manifest[definition.storageKey], meta.available,
                   !RemotePatchStore.isUpToDate(key: definition.storageKey, expectedSHA256: meta.sha256) {
                    stale.insert(definition.id)
                }
            }
            return (available, active, stale)
        }.value
    }
}

struct GameTab: View {
    let title: String
    let icon: String
    let active: Bool
    let activeColor: Color
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(spacing: 5) {
                Image(systemName: icon)
                    .font(.subheadline.weight(.semibold))

                Text(title)
                    .font(.footnote.weight(.semibold))
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
            }
            .foregroundStyle(active ? activeColor : Color.secondary)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 11)
            .background(
                active ? activeColor.opacity(0.12) : Color.clear,
                in: RoundedRectangle(cornerRadius: 14, style: .continuous)
            )
            .overlay {
                if active {
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .strokeBorder(activeColor.opacity(0.42), lineWidth: 1)
                }
            }
        }
        .buttonStyle(.plain)
        .contentShape(Rectangle())
    }
}

// MARK: - License UI

struct LicenseKeyView: View {
    @ObservedObject var state: ProxyDemoState
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        LicenseGateView(state: state, isChangingKey: true)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color.black)
            .ignoresSafeArea(.container, edges: [.top, .bottom])
    }
}

// MARK: - Policy / Info



struct PolicyView: View {
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        CompatNavigationStack {
            ZStack {
                ProxyBackground()
                ScrollView(showsIndicators: false) {
                    VStack(spacing: 14) {
                        Image(systemName: "shield.fill").font(.system(size: 42)).foregroundStyle(.cyan).padding(.top, 8)
                        Text("CHÍNH SÁCH & ĐIỀU KHOẢN\nSỬ DỤNG").font(.title2.weight(.bold)).multilineTextAlignment(.center)
                        Text("Vui lòng đọc kỹ trước khi sử dụng dịch vụ").foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 14) {
                            PolicySection(icon: "key.fill", color: .cyan, title: "Quy Định License Key & HWID", text: "Mỗi key có thể được giới hạn số thiết bị theo cấu hình server. Ứng dụng dùng Device ID/IDFV thay cho UDID hệ thống mà app không có quyền đọc.")
                            PolicySection(icon: "exclamationmark.shield.fill", color: .orange, title: "Tuyên Bố Miễn Trừ Trách Nhiệm", text: "Người dùng chịu trách nhiệm tuân thủ điều khoản của nền tảng và dịch vụ liên quan.")
                            PolicySection(icon: "lock.fill", color: .green, title: "Hướng Dẫn An Toàn & Bảo Mật", text: "Không nhúng tài khoản admin hoặc mật khẩu server vào IPA/public repository. Chỉ cấu hình URL API license trong app.")
                        }
                        .padding(16).proxyCard()
                        Button { dismiss() } label: { Text("✓ Tôi Đã Hiểu và Đồng Ý").font(.headline).frame(maxWidth: .infinity).padding(.vertical, 17).background(LinearGradient(colors: [.purple, .cyan], startPoint: .leading, endPoint: .trailing), in: RoundedRectangle(cornerRadius: 20)) }.buttonStyle(.plain)
                    }
                    .padding(18)
                }
            }
            .toolbar { ToolbarItem(placement: .navigationBarLeading) { Button { dismiss() } label: { CircleIcon(systemName: "chevron.left") } } }
            .preferredColorScheme(.dark)
        }
    }
}

struct PolicySection: View {
    let icon: String; let color: Color; let title: String; let text: String
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) { Image(systemName: icon).foregroundStyle(color).frame(width: 40, height: 40).background(color.opacity(0.14), in: RoundedRectangle(cornerRadius: 12)); Text(title).font(.headline) }
            Text(text).font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .padding(.bottom, 8)
    }
}

struct AppInfoView: View {
    @ObservedObject var state: ProxyDemoState
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        CompatNavigationStack {
            ZStack { ProxyBackground(); VStack(spacing: 14) {
                InfoLine(icon: "app.fill", color: .mint, title: "Ứng dụng", value: "Proxy RezzV ✓")
                InfoLine(icon: "number", color: .cyan, title: "Phiên bản", value: "3.3")
                InfoLine(icon: "iphone", color: .cyan, title: "Thiết bị", value: AppInfo.hardwareDisplayName)
                InfoLine(icon: "apple.logo", color: .purple, title: "iOS", value: AppInfo.osVersion)
                InfoLine(icon: "person.crop.circle", color: .green, title: "Device ID", value: state.deviceID)
                Spacer()
            }.padding(18) }
            .toolbar { ToolbarItem(placement: .navigationBarLeading) { Button { dismiss() } label: { CircleIcon(systemName: "chevron.left") } } }
            .preferredColorScheme(.dark)
        }
    }
}

// MARK: - Reusable UI

struct ProxyBackground: View {
    var body: some View {
        ZStack {
            LinearGradient(
                colors: [
                    Color(red: 0.024, green: 0.075, blue: 0.105),
                    Color(red: 0.012, green: 0.032, blue: 0.055),
                    Color(red: 0.006, green: 0.010, blue: 0.018)
                ],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )

            RadialGradient(
                colors: [Color(red: 0.06, green: 0.72, blue: 0.58).opacity(0.20), .clear],
                center: .topTrailing,
                startRadius: 10,
                endRadius: 460
            )

            RadialGradient(
                colors: [Color(red: 0.08, green: 0.48, blue: 0.88).opacity(0.14), .clear],
                center: .bottomLeading,
                startRadius: 10,
                endRadius: 440
            )
        }
        .drawingGroup(opaque: true)
        .ignoresSafeArea()
    }
}

struct InfoLine: View {
    let icon: String; let color: Color; let title: String; let value: String
    var body: some View { HStack(spacing: 12) { Image(systemName: icon).foregroundStyle(color).frame(width: 24); Text(title).foregroundStyle(.secondary); Spacer(minLength: 8); Text(value).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary).lineLimit(1).minimumScaleFactor(0.75) } }
}

struct GearButton: View {
    var body: some View { Image(systemName: "gearshape.fill").font(.system(size: 22, weight: .semibold)).foregroundStyle(.cyan).frame(width: 52, height: 52).background(Color.white.opacity(0.07), in: Circle()).overlay(Circle().stroke(Color.white.opacity(0.18), lineWidth: 1)).shadow(color: .cyan.opacity(0.15), radius: 12) }
}

struct CircleIcon: View {
    let systemName: String
    var body: some View { Image(systemName: systemName).font(.system(size: 20, weight: .semibold)).foregroundStyle(.white).frame(width: 46, height: 46).background(Color.white.opacity(0.06), in: Circle()).overlay(Circle().stroke(Color.white.opacity(0.18), lineWidth: 1)) }
}

struct DemoMessageCard: View {
    let title: String; let text: String; let icon: String
    var body: some View { VStack(spacing: 12) { Image(systemName: icon).font(.system(size: 30)).foregroundStyle(.cyan); Text(title).font(.title3.weight(.bold)); Text(text).multilineTextAlignment(.center).foregroundStyle(.secondary) }.frame(maxWidth: .infinity).padding(28).proxyCard() }
}

struct ToastPill: View {
    let text: String

    private var isWarning: Bool {
        text.contains("⚠️")
            || text.localizedCaseInsensitiveContains("không")
            || text.localizedCaseInsensitiveContains("sai")
            || text.localizedCaseInsensitiveContains("lỗi")
            || text.localizedCaseInsensitiveContains("khoá")
            || text.localizedCaseInsensitiveContains("khóa")
    }

    var body: some View {
        HStack(alignment: .top, spacing: 9) {
            Image(systemName: isWarning ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundStyle(isWarning ? Color.yellow : Color.green)
                .padding(.top, 1)

            Text(text)
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.white)
                .multilineTextAlignment(.leading)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: 520, alignment: .leading)
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 15, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 15, style: .continuous)
                .stroke(Color.white.opacity(0.12), lineWidth: 1)
        )
        .shadow(color: .black.opacity(0.22), radius: 14, y: 5)
    }
}

private struct ProxyCardModifier: ViewModifier {
    func body(content: Content) -> some View {
        content
            .background(Color.white.opacity(0.045), in: RoundedRectangle(cornerRadius: 20, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 20, style: .continuous).stroke(Color.cyan.opacity(0.16), lineWidth: 1))
    }
}

extension View { func proxyCard() -> some View { modifier(ProxyCardModifier()) } }

// MARK: - Kết quả áp dụng

struct PatchResultInfo: Identifiable {
    let id = UUID()
    let isSuccess: Bool
    let title: String
    let subtitle: String
    let lines: [String]
}

struct PatchResultSheet: View {
    let info: PatchResultInfo
    @Environment(\.dismiss) private var dismiss

    private var sheetHeight: CGFloat {
        (!info.isSuccess && !info.lines.isEmpty) ? 310 : 255
    }

    var body: some View {
        ZStack {
            ProxyBackground()

            VStack(spacing: 16) {
                ZStack {
                    Circle()
                        .fill((info.isSuccess ? Color.green : Color.red).opacity(0.16))
                        .frame(width: 72, height: 72)

                    Image(systemName: info.isSuccess ? "checkmark.circle.fill" : "xmark.circle.fill")
                        .font(.system(size: 40, weight: .semibold))
                        .foregroundStyle(info.isSuccess ? Color.green : Color.red)
                }
                .padding(.top, 8)

                VStack(spacing: 6) {
                    Text(info.title)
                        .font(.title3.weight(.bold))
                        .foregroundStyle(.white)
                        .multilineTextAlignment(.center)

                    if !info.subtitle.isEmpty {
                        Text(info.subtitle)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .lineLimit(2)
                    }
                }

                if !info.isSuccess, let reason = info.lines.first, !reason.isEmpty {
                    Text(reason)
                        .font(.footnote)
                        .foregroundStyle(.white.opacity(0.82))
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.horizontal, 12)
                }

                Spacer(minLength: 4)

                Button {
                    dismiss()
                } label: {
                    Text("Đóng")
                        .font(.headline.weight(.bold))
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                        .background(
                            LinearGradient(
                                colors: [.purple, .cyan],
                                startPoint: .leading,
                                endPoint: .trailing
                            ),
                            in: RoundedRectangle(cornerRadius: 16, style: .continuous)
                        )
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 22)
            .padding(.vertical, 18)
        }
        .preferredColorScheme(.dark)
        .compatPresentationDetents([.height(sheetHeight)])
        .compatPresentationDragIndicatorVisible()
    }
}

// MARK: - iOS: trạng thái tương thích

/// Badge trạng thái tương thích của máy đang chạy
/// (xanh = đã xác minh, cam = chưa xác minh, đỏ = không hỗ trợ) + đường khai thác.
struct IOSSupportBadge: View {
    private var capability: IOSCapabilityState { ExploitSupportPolicy.currentCapability }

    private var tint: Color {
        switch capability {
        case .verified(_): return .green
        case .unverified(_): return .orange
        case .unsupported(_): return .red
        }
    }

    private var icon: String {
        switch capability {
        case .verified(_): return "checkmark.shield.fill"
        case .unverified(_): return "exclamationmark.triangle.fill"
        case .unsupported(_): return "xmark.shield.fill"
        }
    }

    var body: some View {
        HStack(alignment: .top, spacing: 11) {
            Image(systemName: icon)
                .font(.system(size: 15, weight: .bold))
                .foregroundStyle(tint)
                .frame(width: 30, height: 30)
                .background(tint.opacity(0.16), in: Circle())

            VStack(alignment: .leading, spacing: 3) {
                Text(capability.badgeText)
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(tint)

                Text(capability.detailText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer(minLength: 0)
        }
    }
}

/// Bảng dải iOS hỗ trợ — đọc thẳng từ `ExploitSupportPolicy.matrix`,
/// nên số trên app và trong file hướng dẫn luôn khớp nhau.
struct IOSSupportMatrixView: View {
    var isCondensed: Bool = false

    private var currentMajor: Int { AppInfo.versionTuple.major }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            ForEach(ExploitSupportPolicy.matrix) { row in
                HStack(alignment: .center, spacing: 8) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: isCondensed ? 11 : 12, weight: .bold))
                        .foregroundStyle(.green)

                    VStack(alignment: .leading, spacing: 1) {
                        Text("\(row.title): \(row.range)")
                            .font(isCondensed ? .caption2.weight(.semibold) : .caption.weight(.semibold))
                            .foregroundStyle(.white)

                        Text(row.path.label)
                            .font(.system(size: isCondensed ? 9 : 10))
                            .foregroundStyle(.secondary)
                    }

                    Spacer(minLength: 4)

                    if "iOS \(currentMajor)" == row.title {
                        Text("Máy này")
                            .font(.system(size: 9, weight: .bold))
                            .foregroundStyle(.green)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.green.opacity(0.14), in: Capsule())
                    }
                }
            }

            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "xmark.circle.fill")
                    .font(.system(size: isCondensed ? 11 : 12, weight: .bold))
                    .foregroundStyle(.red)

                Text("Không hỗ trợ: \(ExploitSupportPolicy.unsupportedRangeLabel)")
                    .font(isCondensed ? .caption2 : .caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Text("iOS 27.0 chỉ nhận 4 build beta: 24A5355q · 24A5370h · 24A5380h · 24A5390f")
                .font(.system(size: isCondensed ? 9 : 10))
                .foregroundStyle(Color.secondary.opacity(0.85))
                .fixedSize(horizontal: false, vertical: true)

            ExperimentalModeToggle()
        }
    }
}

// MARK: - Chế độ thử nghiệm

/// Công tắc cho máy nằm ngoài dải đã xác minh.
/// Bật: app cho bấm patch (best-effort), hỏng thì báo lỗi thật — không giả thành công.
struct ExperimentalModeToggle: View {
    @State private var enabled = ExperimentalMode.isEnabled

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Toggle(isOn: Binding(
                get: { enabled },
                set: { newValue in
                    enabled = newValue
                    ExperimentalMode.set(newValue)
                    log("kexploit: chế độ thử nghiệm \(newValue ? "BẬT" : "TẮT")")
                }
            )) {
                Text("Thử nghiệm trên bản iOS chưa xác minh")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white)
            }
            .tint(.orange)

            Text("Chỉ dành cho máy ngoài dải trên. Bật thì vẫn patch được nhưng là best-effort: chạy được sẽ báo OK, hỏng sẽ báo lỗi thật (không giả thành công).")
                .font(.system(size: 9))
                .foregroundStyle(Color.secondary.opacity(0.85))
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.top, 2)
    }
}

// MARK: - iOS 17–18: chạy kernel exploit

/// Nút chạy kernel exploit cho nhánh iOS 17.0 – 18.7.1.
/// Chỉ hiện khi đường khai thác của máy là `kernelOpa334`; bấm chạy ở luồng nền,
/// báo đúng kết quả thật (không báo "thành công" khi exploit trả lỗi).
struct KernelExploitPanel: View {
    /// Trạng thái exploit dùng CHUNG với AppState (app tự chạy lúc mở). Nhờ vậy
    /// bấm nút trong lúc đang chạy không bị báo "thất bại" oan, và badge luôn
    /// phản ánh đúng quyền ghi thật.
    @EnvironmentObject private var appState: AppState

    @State private var accessActive = false

    /// Đang chạy exploit (do app tự chạy hoặc do bấm nút).
    private var isRunning: Bool { appState.kernelExploitRunning }

    /// Kết quả lần chạy gần nhất, suy ra từ trạng thái chung.
    private var resultText: String? {
        switch appState.exploitStatus {
        case .notStarted:
            return nil
        case .running:
            return "Đang chạy exploit… (10–30 giây, máy có thể khựng)"
        case .success(_):
            return "OK — đã có quyền ghi ngoài app. Bật patch bình thường."
        case .failed(_, _):
            return "Không thành công — chưa có quyền ghi ngoài app."
        case .unsupported(let message):
            return "Máy không hỗ trợ: \(message)"
        }
    }

    private var didSucceed: Bool { appState.exploitStatus.isSuccess }

    private var lastError: String? {
        guard case .failed(_, let code) = appState.exploitStatus else { return nil }
        return "Chi tiết: " + KernelExploit.errorDescription(code: Int32(truncatingIfNeeded: code))
    }

    private var isExperimental: Bool { ExploitSupportPolicy.isExperimentalActive }
    private var version: OperatingSystemVersion { ProcessInfo.processInfo.operatingSystemVersion }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Image(systemName: "cpu.fill")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundStyle(.purple)

                Text("Kernel R/W · iOS 17 – 18.7.1")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.white)

                Spacer(minLength: 0)

                Text(accessActive ? "Đã bật" : "Chưa bật")
                    .font(.system(size: 9, weight: .bold))
                    .foregroundStyle(accessActive ? Color.green : Color.orange)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background((accessActive ? Color.green : Color.orange).opacity(0.14), in: Capsule())
            }

            Text("Bản iOS này cần kernel R/W (kexploit_opa334) trước khi ghi patch. Chạy 1 lần sau mỗi lần mở app; máy có thể khựng 10–30 giây.")
                .font(.system(size: 10))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if isExperimental {
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 10, weight: .bold))
                        .foregroundStyle(.orange)
                    Text("Chế độ thử nghiệm: iOS \(version.majorVersion).\(version.minorVersion).\(version.patchVersion) nằm ngoài dải đã xác minh — chạy được sẽ báo OK, hỏng sẽ báo lỗi thật.")
                        .font(.system(size: 9, weight: .medium))
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            Button(action: runExploit) {
                HStack(spacing: 8) {
                    if isRunning {
                        ProgressView().tint(.white)
                    }
                    Text(isRunning ? "Đang chạy exploit…" : (accessActive ? "Chạy lại kernel exploit" : "Chạy kernel exploit"))
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.white)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 9)
                .background(
                    LinearGradient(colors: [.purple, .blue], startPoint: .leading, endPoint: .trailing),
                    in: RoundedRectangle(cornerRadius: 11, style: .continuous)
                )
            }
            .buttonStyle(.plain)
            .disabled(isRunning)

            if let resultText {
                VStack(alignment: .leading, spacing: 3) {
                    Text(resultText)
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(didSucceed ? Color.green : Color.orange)
                        .fixedSize(horizontal: false, vertical: true)

                    if let lastError {
                        Text(lastError)
                            .font(.system(size: 9))
                            .foregroundStyle(Color.secondary.opacity(0.9))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
        .padding(12)
        .background(Color.white.opacity(0.04), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .stroke(Color.purple.opacity(0.28), lineWidth: 1)
        )
        .onAppear { refreshState() }
        .onChange(of: appState.exploitStatus) { _ in
            refreshState()
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.didBecomeActiveNotification)) { _ in
            refreshState()
        }
    }

    private func refreshState() {
        accessActive = KernelExploit.isActive
    }

    private func runExploit() {
        guard !isRunning else { return }
        // Đi qua AppState để mọi nơi trong app thấy cùng một trạng thái thật.
        appState.runKernelExploit()
    }
}
