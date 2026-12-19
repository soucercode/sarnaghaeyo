//
//  LicenseGuard.swift
//  Proxy SaRangHaeyo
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

struct GuardStatusResult: Decodable {
    let ok: Bool?
    let shutdown: Bool?
    let message: String?
    let version: String?
}

struct GuardHeartbeatResult: Decodable {
    let ok: Bool?
    let status: String?
    let error: String?
    let message: String?
    let shutdown: Bool?
    let expiresAt: String?
    let token: String?
    let tokenOk: Bool?
    let tokenError: String?

    enum CodingKeys: String, CodingKey {
        case ok, status, error, message, shutdown, token
        case expiresAt = "expires_at"
        case tokenOk = "token_ok"
        case tokenError = "token_error"
    }
}

// MARK: - Guard

/// Trạng thái khoá toàn app. Khi `blockMessage != nil` thì UI hiện màn hình khoá
/// và mọi phần proxy (IP + cổng, patch) không dùng được.
@MainActor
final class LicenseGuard: ObservableObject {
    static let shared = LicenseGuard()

    static let defaultKillMessage = "Đòi crack à thằng óc cứt..!"

    @Published private(set) var blockMessage: String?
    @Published private(set) var lastCheck: Date?
    @Published private(set) var serverMessage: String?
    @Published private(set) var tokenValid: Bool = true

    /// Cho UI biết app đã liên lạc được server ít nhất một lần.
    @Published private(set) var didReachServer = false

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
        await heartbeat()
    }

    // MARK: Key hiện tại

    private var currentKey: String? {
        if let stored = SecureStore.get("license.key"), !stored.isEmpty {
            return stored
        }
        // Di trú key cũ đang nằm trong UserDefaults sang Keychain.
        if let legacy = UserDefaults.standard.string(forKey: "proxy.demo.activatedKey"),
           !legacy.isEmpty {
            SecureStore.set(legacy.uppercased(), account: "license.key")
            UserDefaults.standard.removeObject(forKey: "proxy.demo.activatedKey")
            return legacy.uppercased()
        }
        return nil
    }

    private var currentToken: String? {
        SecureStore.get("license.token")
    }

    private var deviceID: String {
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

    private func lock(_ message: String) {
        let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
        let final = trimmed.isEmpty ? Self.defaultKillMessage : trimmed
        guard blockMessage != final else { return }
        blockMessage = final
        // Khoá thì xoá token cũ, buộc lần sau phải xin cấp lại.
        SecureStore.remove(account: "license.token")
    }

    private func unlock() {
        guard blockMessage != nil else { return }
        blockMessage = nil
    }

    // MARK: Gọi server

    private func endpoint(_ path: String) -> URL {
        baseURL.appendingPathComponent(path)
    }

    private func pollStatus() async {
        var request = URLRequest(url: endpoint("api/system/status"))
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

            if result.shutdown == true {
                lock(result.message ?? Self.defaultKillMessage)
            } else {
                // Server sống và không khoá: chỉ mở khoá nếu khoá hiện tại là khoá hệ thống.
                if let current = blockMessage, current == Self.defaultKillMessage || current == result.message {
                    unlock()
                } else if blockMessage == nil {
                    // Không làm gì.
                }
            }
        } catch {
            // Mất mạng / server tắt: giữ nguyên trạng thái, không tự khoá người dùng thật.
        }
    }

    private func heartbeat() async {
        guard let key = currentKey, !key.isEmpty else { return }

        let token = currentToken ?? ""

        var request = URLRequest(url: endpoint("api/keys/heartbeat"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.timeoutInterval = 10
        request.httpBody = try? JSONSerialization.data(withJSONObject: [
            "key": key,
            "udid": deviceID,
            "device_name": UIDevice.current.name,
            "token": token,
        ])

        do {
            let (data, response) = try await URLSession.shared.data(for: request)
            guard let http = response as? HTTPURLResponse else { return }

            didReachServer = true
            lastCheck = Date()

            guard (200...299).contains(http.statusCode),
                  let result = try? JSONDecoder().decode(GuardHeartbeatResult.self, from: data) else {
                // 403/404: key bị xoá hoặc bị khoá hẳn.
                if http.statusCode == 403 || http.statusCode == 404 {
                    if let body = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                       let message = body["message"] as? String, !message.isEmpty {
                        lock(message)
                    } else {
                        lock("Key đã bị khoá hoặc không còn tồn tại")
                    }
                }
                return
            }

            if result.shutdown == true {
                lock(result.message ?? Self.defaultKillMessage)
                return
            }

            if let status = result.status, status != "active" {
                lock(result.message ?? result.error ?? "Key đã hết hạn hoặc bị khoá")
                return
            }

            if result.ok == true {
                unlock()
            }

            // Token: server trả token mới mỗi lần. Lưu lại và xác minh chữ ký.
            if let newToken = result.token, !newToken.isEmpty {
                let check = LicenseToken.verify(newToken, key: key, udid: deviceID)
                tokenValid = check.ok
                SecureStore.set(newToken, account: "license.token")
                if !check.ok {
                    report(tokenProblem: check.reason)
                }
            } else if result.tokenOk == false, let reason = result.tokenError, reason != "missing_token" {
                // Lần đầu sau khi cài lại: chưa có token, server cấp lại ngay nên không tính lỗi.
                tokenValid = false
                report(tokenProblem: reason)
            }
        } catch {
            // Im lặng: mất mạng tạm thời không khoá app.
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
            "udid": deviceID,
            "issue": issues,
        ])
        Task.detached { _ = try? await URLSession.shared.data(for: request) }
    }

    private func report(tokenProblem: String) {
        report(issues: "token:" + tokenProblem)
    }
}

// MARK: - Màn hình khoá

/// Hiện khi chủ shop đóng server / khoá key. Không có nút tắt — chỉ có nút thử lại.
struct ShutdownLockView: View {
    let message: String
    var retry: () async -> Void

    @State private var pulse = false
    @State private var isChecking = false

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

            VStack(spacing: 22) {
                ZStack {
                    Circle()
                        .fill(Color.red.opacity(0.16))
                        .frame(width: 132, height: 132)
                        .scaleEffect(pulse ? 1.08 : 0.94)
                        .animation(.easeInOut(duration: 1.5).repeatForever(autoreverses: true), value: pulse)

                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 54, weight: .bold))
                        .foregroundStyle(Color.red)
                }

                Text(message)
                    .font(.system(size: 24, weight: .heavy, design: .rounded))
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.white)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 24)

                Text("Ứng dụng đã bị khoá từ hệ thống. Liên hệ shop để được cấp lại key.")
                    .font(.footnote.weight(.medium))
                    .foregroundStyle(.white.opacity(0.62))
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 32)
                    .fixedSize(horizontal: false, vertical: true)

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
                    .frame(maxWidth: 220)
                    .padding(.vertical, 13)
                    .background(Color.white.opacity(0.10), in: Capsule())
                    .overlay(Capsule().strokeBorder(Color.white.opacity(0.18), lineWidth: 1))
                    .foregroundStyle(.white)
                }
                .buttonStyle(.plain)
                .padding(.top, 4)
            }
            .padding(.vertical, 40)
        }
        .onAppear { pulse = true }
        .preferredColorScheme(.dark)
    }
}
