//
//  LicenseGuard.swift
//  Proxy RezzV
//
//  Bản 2.0 — lớp bảo vệ bản quyền (anti-crack).
//
//  Nhiệm vụ:
//   1. Poll `/api/system/status` để nhận kill switch: chủ shop tắt server/key
//      là app hiện ngay màn hình khoá kèm thông báo của admin.
//   2. Heartbeat `/api/keys/heartbeat` mỗi phút: key còn sống / hết hạn / bị
//      khoá / bị bind sang máy khác thì app khoá luôn phần proxy (IP + cổng).
//   3. Xác minh **token ký HMAC** do server cấp (chống sửa response bằng proxy
//      giả hoặc fake server) — token sai nghĩa là đã bị can thiệp.
//   4. Lưu key trong Keychain (không để UserDefaults cho dễ sửa bằng file).
//   5. Phát hiện dấu hiệu can thiệp (debugger, dylib lạ, DYLD injection) và
//      báo về server để admin xử lý. Không tự khoá người dùng thật.
//

import Foundation
import SwiftUI
import UIKit
import CryptoKit
import Security
import Darwin
import MachO

// MARK: - Keychain

/// Lưu key/token trong Keychain: sửa file UserDefaults cũng không đổi được key,
/// và khi cài lại máy khác thì key không đi theo.
enum SecureStore {
    private static let service = "com.shopdhp.proxy.license.v2"

    static func set(_ value: String, account: String) {
        guard !value.isEmpty else {
            remove(account: account)
            return
        }
        guard let data = value.data(using: .utf8) else { return }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]

        SecItemDelete(query as CFDictionary)

        var insert = query
        insert[kSecValueData as String] = data
        insert[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(insert as CFDictionary, nil)
    }

    static func get(_ account: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let text = String(data: data, encoding: .utf8),
              !text.isEmpty else {
            return nil
        }
        return text
    }

    static func remove(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
    }
}

// MARK: - Token ký HMAC

/// Token server cấp sau khi key được duyệt. Công thức y hệt `server.py`:
///   secret = SHA256 lặp 20.000 lần của SHA256("DHP-LICENSE-V2|" + KEY)
///   token  = b64url(payload_json) + "." + b64url(HMAC-SHA256(secret, body))
/// Nhờ vậy client kiểm tra được token thật/giả mà không cần nhúng secret vào IPA.
enum LicenseToken {
    static let salt = "DHP-LICENSE-V2"
    static let hashRounds = 20_000

    static func digest(_ value: String) -> String {
        let cleaned = value.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let hashed = SHA256.hash(data: Data(cleaned.utf8))
        let hex = hashed.map { String(format: "%02x", $0) }.joined()
        return String(hex.prefix(16))
    }

    static func secret(_ key: String) -> SymmetricKey {
        let cleaned = key.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        var bytes = Data(SHA256.hash(data: Data((salt + "|" + cleaned).utf8)))
        for _ in 0..<hashRounds {
            bytes = Data(SHA256.hash(data: bytes))
        }
        return SymmetricKey(data: bytes)
    }

    static func b64url(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .trimmingCharacters(in: CharacterSet(charactersIn: "="))
    }

    static func b64urlDecode(_ text: String) -> Data? {
        var value = text
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        value += String(repeating: "=", count: (4 - value.count % 4) % 4)
        return Data(base64Encoded: value)
    }

    static func verify(_ token: String, key: String, udid: String) -> (ok: Bool, reason: String) {
        guard !token.isEmpty, token.contains(".") else {
            return (false, "missing_token")
        }

        let parts = token.split(separator: ".", maxSplits: 1, omittingEmptySubsequences: false)
        guard parts.count == 2 else { return (false, "missing_token") }

        let body = String(parts[0])
        let signature = String(parts[1])

        let mac = HMAC<SHA256>.authenticationCode(for: Data(body.utf8), using: secret(key))
        guard constantTimeEquals(b64url(Data(mac)), signature) else {
            return (false, "bad_signature")
        }

        guard let payloadData = b64urlDecode(body),
              let payload = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any] else {
            return (false, "bad_payload")
        }

        if (payload["k"] as? String) != digest(key) {
            return (false, "key_mismatch")
        }
        if !udid.isEmpty, (payload["u"] as? String) != digest(udid) {
            return (false, "device_mismatch")
        }

        let expiry = (payload["e"] as? NSNumber)?.doubleValue ?? 0
        if expiry > 0, expiry < Date().timeIntervalSince1970 {
            return (false, "token_expired")
        }

        return (true, "")
    }

    /// So sánh kiểu không lộ thời gian (chống dò từng byte).
    static func constantTimeEquals(_ lhs: String, _ rhs: String) -> Bool {
        let a = Array(lhs.utf8)
        let b = Array(rhs.utf8)
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for index in 0..<a.count {
            diff |= a[index] ^ b[index]
        }
        return diff == 0
    }
}

// MARK: - Phát hiện can thiệp

enum AntiTamper {
    /// Có debugger bám vào tiến trình (Xcode / LLDB / Frida attach).
    static func debuggerAttached() -> Bool {
        var info = kinfo_proc()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var size = MemoryLayout<kinfo_proc>.stride
        let result = sysctl(&mib, u_int(mib.count), &info, &size, nil, 0)
        guard result == 0 else { return false }
        return (info.kp_proc.p_flag & P_TRACED) != 0
    }

    /// Dylib lạ đã inject (Frida, substrate, cycript, hook engine...).
    static func injectedDylibs() -> [String] {
        let banned = [
            "frida", "cycript", "substrate", "substitute", "libhooker",
            "ellekit", "tweakinject", "satella", "flexloader",
            "hackyouriphone", "iapcracker", "locallapstore", "cracktool",
        ]

        var found: [String] = []
        let count = _dyld_image_count()
        var index: UInt32 = 0
        while index < count {
            if let pointer = _dyld_get_image_name(index) {
                let name = String(cString: pointer).lowercased()
                if banned.contains(where: { name.contains($0) }) {
                    found.append(name)
                }
            }
            index += 1
        }
        return found
    }

    /// Bị nhét dylib qua biến môi trường (cách inject phổ biến khi repack IPA).
    static func dyldInjection() -> Bool {
        guard let raw = getenv("DYLD_INSERT_LIBRARIES") else { return false }
        return !String(cString: raw).isEmpty
    }

    /// Gói mô tả ngắn gọn để gửi server.
    static func reportPayload() -> [String: Any] {
        var issues: [String] = []
        if debuggerAttached() { issues.append("debugger") }
        let libs = injectedDylibs()
        if !libs.isEmpty { issues.append("dylib:" + libs.prefix(3).joined(separator: ",")) }
        if dyldInjection() { issues.append("dyld_insert") }
        if !issues.isEmpty { issues.append("v2.0") }

        return ["issues": issues.joined(separator: " | ")]
    }
}

// MARK: - Kết quả API

enum GuardLockKind: Equatable {
    case systemKill
    case uidBanned
}

struct GuardStatusResult: Decodable {
    let ok: Bool?
    let shutdown: Bool?
    let message: String?
    let version: String?
    let uidBanned: Bool?
    let uidBanMessage: String?

    enum CodingKeys: String, CodingKey {
        case ok, shutdown, message, version
        case uidBanned = "uid_banned"
        case uidBanMessage = "uid_ban_message"
    }
}

struct GuardHeartbeatResult: Decodable {
    let ok: Bool?
    let status: String?
    let error: String?
    let message: String?
    let shutdown: Bool?
    let uidBanned: Bool?
    let uidBanMessage: String?
    let expiresAt: String?
    let token: String?
    let tokenOk: Bool?
    let tokenError: String?

    enum CodingKeys: String, CodingKey {
        case ok, status, error, message, shutdown, token
        case uidBanned = "uid_banned"
        case uidBanMessage = "uid_ban_message"
        case expiresAt = "expires_at"
        case tokenOk = "token_ok"
        case tokenError = "token_error"
    }
}

// MARK: - Guard

/// Giám sát trạng thái hệ thống (Kill Switch + Ban UID thiết bị) và heartbeat key.
///
/// Bản 2.4:
/// - **Không bao giờ** khoá kẹt người dùng bằng màn hình đỏ khi key hết hạn, bị xoá,
///   không tồn tại hay bị reset — thay vào đó tự xoá key cũ (Keychain + UserDefaults)
///   và chuyển thẳng về màn hình nhập key mới để dùng tiếp bình thường.
/// - Chỉ hiện màn hình khoá toàn app khi:
///   1) **UID thiết bị bị Admin ban** → hiện đúng thông báo
///      `"UID của bạn đã bị Admin ban, vui lòng liên hệ để được hỗ trợ nhé!"` kèm UID + nút liên hệ Admin.
///   2) **Chủ shop bật Kill Switch** đóng toàn hệ thống → vẫn có nút **Nhập key mới** và **Kiểm tra lại**.
@MainActor
final class LicenseGuard: ObservableObject {
    static let shared = LicenseGuard()

    static let defaultKillMessage = "Hệ thống đang tạm bảo trì. Vui lòng thử lại sau."
    static let defaultUIDBanMessage = "UID của bạn đã bị Admin ban, vui lòng liên hệ để được hỗ trợ nhé!"

    @Published private(set) var blockMessage: String?
    @Published private(set) var lockKind: GuardLockKind?
    @Published private(set) var lastCheck: Date?
    @Published private(set) var serverMessage: String?
    @Published private(set) var tokenValid: Bool = true
    @Published private(set) var didReachServer = false

    /// Phát tín hiệu cho ContentView xoá phiên key cũ và quay về màn hình nhập key mới.
    @Published private(set) var keyInvalidationNonce = UUID()
    @Published private(set) var keyInvalidationReason: String?

    private var statusTask: Task<Void, Never>?
    private var heartbeatTask: Task<Void, Never>?
    private var started = false

    private let baseURL: URL = {
        if let value = Bundle.main.object(forInfoDictionaryKey: "LicenseServerURL") as? String,
           !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           let url = URL(string: value) {
            return url
        }
        return ServerEndpoint.licenseURL
    }()

    private init() {}

    // MARK: Vòng đời

    func start() {
        guard !started else { return }
        started = true

        statusTask?.cancel()
        statusTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.pollStatus()
                if Task.isCancelled { break }
                try? await Task.sleep(nanoseconds: 12_000_000_000)
            }
        }

        heartbeatTask?.cancel()
        heartbeatTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.heartbeat()
                if Task.isCancelled { break }
                try? await Task.sleep(nanoseconds: 60_000_000_000)
            }
        }

        reportTamperIfNeeded()
    }

    func stop() {
        started = false
        statusTask?.cancel()
        heartbeatTask?.cancel()
        statusTask = nil
        heartbeatTask = nil
    }

    func refreshNow() async {
        await pollStatus()
        if lockKind != .uidBanned {
            await heartbeat()
        }
    }

    /// Gọi từ màn hình kích hoạt/xác minh khi server báo UID bị ban.
    func applyUIDBan(_ message: String? = nil) {
        let trimmed = (message ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        lock(trimmed.isEmpty ? Self.defaultUIDBanMessage : trimmed, kind: .uidBanned)
    }

    /// Cho phép thoát màn hình khoá để nhập key mới (trừ khi chính UID bị Admin ban).
    func dismissForNewKey() {
        guard lockKind != .uidBanned else { return }
        clearStoredCredentials()
        unlock()
    }

    // MARK: Key hiện tại

    private var currentKey: String? {
        if let stored = SecureStore.get("license.key"), !stored.isEmpty {
            return stored
        }
        if let legacy = UserDefaults.standard.string(forKey: "proxy.demo.activatedKey"),
           !legacy.isEmpty {
            SecureStore.set(legacy.uppercased(), account: "license.key")
            return legacy.uppercased()
        }
        return nil
    }

    private var currentToken: String? {
        SecureStore.get("license.token")
    }

    var currentDeviceID: String {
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

    // MARK: Khoá / mở

    private func lock(_ message: String, kind: GuardLockKind) {
        let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
        let fallback = (kind == .uidBanned) ? Self.defaultUIDBanMessage : Self.defaultKillMessage
        let final = trimmed.isEmpty ? fallback : trimmed
        if blockMessage != final || lockKind != kind {
            blockMessage = final
            lockKind = kind
        }
        SecureStore.remove(account: "license.token")
    }

    private func unlock() {
        if blockMessage != nil { blockMessage = nil }
        if lockKind != nil { lockKind = nil }
    }

    private func clearStoredCredentials() {
        SecureStore.remove(account: "license.key")
        SecureStore.remove(account: "license.token")
        UserDefaults.standard.removeObject(forKey: "proxy.demo.activatedKey")
        UserDefaults.standard.removeObject(forKey: "proxy.demo.expiryText")
        UserDefaults.standard.removeObject(forKey: "proxy.demo.remainingText")
    }

    private func invalidateKeyAndReturnToGate(_ reason: String?) {
        clearStoredCredentials()
        if lockKind != .uidBanned {
            unlock()
        }
        keyInvalidationReason = reason
        keyInvalidationNonce = UUID()
    }

    // MARK: Gọi server

    private func endpoint(_ path: String) -> URL {
        baseURL.appendingPathComponent(path)
    }

    private func pollStatus() async {
        var components = URLComponents(url: endpoint("api/system/status"), resolvingAgainstBaseURL: false)
        components?.queryItems = [URLQueryItem(name: "udid", value: currentDeviceID)]
        let url = components?.url ?? endpoint("api/system/status")

        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = 8
        request.cachePolicy = .reloadIgnoringLocalCacheData

        do {
            let (data, response) = try await URLSession.shared.data(for: request)
            guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode),
                  let result = try? JSONDecoder().decode(GuardStatusResult.self, from: data) else {
                return
            }

            didReachServer = true
            lastCheck = Date()

            if result.uidBanned == true {
                lock(result.uidBanMessage ?? Self.defaultUIDBanMessage, kind: .uidBanned)
                return
            }

            if result.shutdown == true {
                lock(result.message ?? Self.defaultKillMessage, kind: .systemKill)
                return
            }

            // Không bị ban UID và hệ thống đang mở -> luôn mở khoá sạch.
            unlock()
        } catch {
            // Mất mạng tạm thời: giữ nguyên trạng thái, không tự khoá người dùng thật.
        }
    }

    private func heartbeat() async {
        guard let key = currentKey, !key.isEmpty else { return }

        let token = currentToken ?? ""
        let udid = currentDeviceID

        var request = URLRequest(url: endpoint("api/keys/heartbeat"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.timeoutInterval = 10
        request.httpBody = try? JSONSerialization.data(withJSONObject: [
            "key": key,
            "udid": udid,
            "device_name": UIDevice.current.name,
            "token": token,
        ])

        do {
            let (data, response) = try await URLSession.shared.data(for: request)
            guard let http = response as? HTTPURLResponse else { return }

            didReachServer = true
            lastCheck = Date()

            let decoded = try? JSONDecoder().decode(GuardHeartbeatResult.self, from: data)

            // 1) Ưu tiên cao nhất: UID bị Admin ban -> hiện thông báo ban UID.
            if decoded?.uidBanned == true || decoded?.status == "uid_banned" {
                let msg = decoded?.uidBanMessage ?? decoded?.message ?? decoded?.error ?? Self.defaultUIDBanMessage
                lock(msg, kind: .uidBanned)
                return
            }

            // 2) Kill switch toàn hệ thống.
            if http.statusCode == 423 || decoded?.shutdown == true {
                lock(decoded?.message ?? decoded?.error ?? Self.defaultKillMessage, kind: .systemKill)
                return
            }

            // 3) Key hết hạn / bị xoá / bị khoá / bị reset thiết bị:
            //    KHÔNG hiện màn hình khoá đỏ kẹt app — tự xoá key cũ để người dùng nhập key mới ngay.
            if http.statusCode == 403 || http.statusCode == 404 {
                let reason = decoded?.error ?? decoded?.message
                invalidateKeyAndReturnToGate(reason)
                return
            }

            guard (200...299).contains(http.statusCode), let result = decoded else {
                return
            }

            if result.ok == false || (result.status != nil && result.status != "active") {
                let reason = result.error ?? result.message
                invalidateKeyAndReturnToGate(reason)
                return
            }

            if result.ok == true {
                unlock()
            }

            // Làm mới token HMAC từ server.
            if let newToken = result.token, !newToken.isEmpty {
                let check = LicenseToken.verify(newToken, key: key, udid: udid)
                tokenValid = check.ok
                SecureStore.set(newToken, account: "license.token")
                if !check.ok {
                    report(tokenProblem: check.reason)
                }
            } else if result.tokenOk == false, let reason = result.tokenError, reason != "missing_token" {
                tokenValid = false
                report(tokenProblem: reason)
            }
        } catch {
            // Im lặng khi mất mạng tạm thời.
        }
    }

    // MARK: Báo cáo

    private func reportTamperIfNeeded() {
        let payload = AntiTamper.reportPayload()
        let issues = (payload["issues"] as? String) ?? ""
        guard !issues.isEmpty else { return }
        report(issues: issues)
    }

    private func report(issues: String) {
        guard let key = currentKey else { return }
        var request = URLRequest(url: endpoint("api/security/report"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.timeoutInterval = 8
        request.httpBody = try? JSONSerialization.data(withJSONObject: [
            "key": key,
            "udid": currentDeviceID,
            "issue": issues,
        ])
        Task.detached { _ = try? await URLSession.shared.data(for: request) }
    }

    private func report(tokenProblem: String) {
        report(issues: "token:" + tokenProblem)
    }
}

// MARK: - Màn hình khoá (chỉ dùng cho Ban UID / Kill Switch)

struct ShutdownLockView: View {
    let message: String
    let lockKind: GuardLockKind
    let deviceUID: String
    var retry: () async -> Void
    var onEnterNewKey: (() -> Void)? = nil

    @State private var pulse = false
    @State private var isChecking = false
    @State private var copiedUID = false

    private var subtitleText: String {
        switch lockKind {
        case .uidBanned:
            return "Thiết bị của bạn đã bị quản trị viên chặn quyền truy cập. Sao chép UID bên dưới và liên hệ Admin RezzV (Zalo 0378263098 • Tele @zupzup_mm) để được hỗ trợ mở khoá."
        case .systemKill:
            return "Hệ thống đang tạm dừng hoặc cần kích hoạt lại. Bạn có thể bấm Nhập key mới hoặc liên hệ Admin để được hỗ trợ."
        }
    }

    var body: some View {
        ZStack {
            LinearGradient(
                colors: [Color(red: 0.12, green: 0.0, blue: 0.02),
                         Color.black,
                         Color(red: 0.06, green: 0.0, blue: 0.0)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
            .ignoresSafeArea()

            VStack(spacing: 20) {
                ZStack {
                    Circle()
                        .fill(Color.red.opacity(0.16))
                        .frame(width: 126, height: 126)
                        .scaleEffect(pulse ? 1.07 : 0.94)
                        .animation(.easeInOut(duration: 1.5).repeatForever(autoreverses: true), value: pulse)

                    Image(systemName: lockKind == .uidBanned ? "hand.raised.slash.fill" : "lock.shield.fill")
                        .font(.system(size: 50, weight: .bold))
                        .foregroundStyle(Color.red)
                }

                Text(message)
                    .font(.system(size: 22, weight: .heavy, design: .rounded))
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.white)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 24)

                Text(subtitleText)
                    .font(.footnote.weight(.medium))
                    .foregroundStyle(.white.opacity(0.68))
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 28)
                    .fixedSize(horizontal: false, vertical: true)

                if lockKind == .uidBanned, !deviceUID.isEmpty {
                    Button {
                        UIPasteboard.general.string = deviceUID
                        copiedUID = true
                        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
                            copiedUID = false
                        }
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: copiedUID ? "checkmark.circle.fill" : "doc.on.doc")
                                .font(.caption.weight(.bold))
                                .foregroundStyle(copiedUID ? Color.green : Color.cyan)
                            Text(copiedUID ? "Đã sao chép UID" : "UID: \(deviceUID)")
                                .font(.caption.weight(.semibold).monospaced())
                                .foregroundStyle(.white.opacity(0.9))
                                .lineLimit(1)
                                .minimumScaleFactor(0.7)
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                        .background(Color.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .strokeBorder(Color.white.opacity(0.16), lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                    .padding(.horizontal, 24)
                }

                VStack(spacing: 11) {
                    if lockKind != .uidBanned, let onEnterNewKey {
                        Button {
                            onEnterNewKey()
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: "key.fill")
                                Text("Nhập key mới")
                                    .font(.subheadline.weight(.bold))
                            }
                            .frame(maxWidth: 250)
                            .padding(.vertical, 13)
                            .background(
                                LinearGradient(
                                    colors: [.purple, .cyan],
                                    startPoint: .leading,
                                    endPoint: .trailing
                                ),
                                in: Capsule()
                            )
                            .foregroundStyle(.white)
                        }
                        .buttonStyle(.plain)
                    }

                    Button {
                        if let url = URL(string: "https://zalo.me/0378263098") {
                            UIApplication.shared.open(url)
                        }
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "message.fill")
                            Text("Liên hệ Admin hỗ trợ")
                                .font(.subheadline.weight(.bold))
                        }
                        .frame(maxWidth: 250)
                        .padding(.vertical, 13)
                        .background(
                            lockKind == .uidBanned
                                ? Color.blue.opacity(0.85)
                                : Color.white.opacity(0.10),
                            in: Capsule()
                        )
                        .overlay(Capsule().strokeBorder(Color.white.opacity(0.18), lineWidth: 1))
                        .foregroundStyle(.white)
                    }
                    .buttonStyle(.plain)

                    Button {
                        guard !isChecking else { return }
                        isChecking = true
                        Task {
                            await retry()
                            isChecking = false
                        }
                    } label: {
                        HStack(spacing: 8) {
                            if isChecking {
                                ProgressView()
                                    .tint(.white)
                            } else {
                                Image(systemName: "arrow.clockwise")
                            }
                            Text(isChecking ? "Đang kiểm tra..." : "Kiểm tra lại")
                                .font(.subheadline.weight(.bold))
                        }
                        .frame(maxWidth: 250)
                        .padding(.vertical, 13)
                        .background(Color.white.opacity(0.08), in: Capsule())
                        .overlay(Capsule().strokeBorder(Color.white.opacity(0.16), lineWidth: 1))
                        .foregroundStyle(.white)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.top, 4)
            }
            .padding(.vertical, 36)
        }
        .onAppear { pulse = true }
        .preferredColorScheme(.dark)
    }
}
