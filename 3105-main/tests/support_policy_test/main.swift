import Foundation

var fail = 0
var pass = 0

func check(_ ok: Bool, _ label: String, _ extra: @autoclosure () -> String = "") {
    if ok { pass += 1 } else { fail += 1; print("FAIL: \(label) \(extra())") }
}

func path(_ ma: Int, _ mi: Int, _ pa: Int, _ b: String = "Unknown") -> ExploitPath {
    return ExploitSupportPolicy.exploitPath(major: ma, minor: mi, patch: pa, build: b)
}

// 1. iOS 15
for minor in 0...8 { check(path(15, minor, 0) == .userlandLegacy, "iOS 15.\(minor) phải legacy") }
check(path(15, 9, 0) == .none, "iOS 15.9 phải ngoài dải")

// 2. iOS 16
for minor in 0...7 { check(path(16, minor, 3) == .userlandLegacy, "iOS 16.\(minor) phải legacy") }
check(path(16, 8, 0) == .none, "iOS 16.8 phải ngoài dải")

// 3. iOS 17
for minor in 0...7 { check(path(17, minor, 0) == .kernelOpa334, "iOS 17.\(minor) phải kernel") }
check(path(17, 8, 0) == .none, "iOS 17.8 phải ngoài dải")

// 4. iOS 18: tối đa 18.7.1
for minor in 0...6 { check(path(18, minor, 9) == .kernelOpa334, "iOS 18.\(minor).9 phải kernel") }
check(path(18, 7, 0) == .kernelOpa334, "iOS 18.7.0 phải kernel")
check(path(18, 7, 1) == .kernelOpa334, "iOS 18.7.1 phải kernel")
check(path(18, 7, 2) == .none, "iOS 18.7.2 phải ngoài dải")
check(path(18, 8, 0) == .none, "iOS 18.8 phải ngoài dải")

// 5. iOS 26: tối đa 26.6.2, dùng userland MCM
for minor in 0...5 { check(path(26, minor, 0) == .userlandMCM, "iOS 26.\(minor) phải MCM") }
check(path(26, 6, 1) == .userlandMCM, "iOS 26.6.1 phải MCM")
check(path(26, 6, 3) == .none, "iOS 26.6.3 phải ngoài dải")
check(path(26, 6, 2) == .userlandMCM, "iOS 26.6.2 phải MCM (máy thật đã test)")
check(path(26, 7, 0) == .none, "iOS 26.7 phải ngoài dải")

// 6. iOS 27: chỉ đúng 4 build beta
let builds = ["24A5355q", "24A5370h", "24A5380h", "24A5390f"]
for b in builds {
    check(path(27, 0, 0, b) == .userlandMCM, "iOS 27.0 build \(b) phải MCM")
    check(path(27, 0, 0, b.uppercased()) == .userlandMCM, "iOS 27.0 build \(b.uppercased()) phải nhận (không phân biệt hoa thường)")
}
check(path(27, 0, 0, "24A5400a") == .none, "iOS 27.0 build lạ phải ngoài dải")
check(path(27, 0, 1, "24A5355q") == .none, "iOS 27.0.1 phải ngoài dải")
check(path(27, 1, 0, "24A5355q") == .none, "iOS 27.1 phải ngoài dải")

// 7. iOS 28+
check(path(28, 0, 0) == .none, "iOS 28 phải ngoài dải")

// 8. Số build beta
check(ExploitSupportPolicy.iOS27BetaNumber(for: "24A5355q") == 1, "beta 1")
check(ExploitSupportPolicy.iOS27BetaNumber(for: "24A5370h") == 2, "beta 2")
check(ExploitSupportPolicy.iOS27BetaNumber(for: "24A5380h") == 3, "beta 3")
check(ExploitSupportPolicy.iOS27BetaNumber(for: "24a5390f") == 4, "beta 4 (chữ thường)")
check(ExploitSupportPolicy.iOS27PublicBetaNumber(for: "24A5380h") == 1, "public beta 1")
check(ExploitSupportPolicy.iOS27PublicBetaNumber(for: "24A5390f") == 2, "public beta 2")
check(ExploitSupportPolicy.iOS27PublicBetaNumber(for: "24A5355q") == nil, "beta 1 không có public beta")

// 9. Sandbox escape chỉ từ iOS 26
check(ExploitSupportPolicy.requiresSandboxEscape(major: 26) == true, "iOS 26 cần escape")
check(ExploitSupportPolicy.requiresSandboxEscape(major: 27) == true, "iOS 27 cần escape")
check(ExploitSupportPolicy.requiresSandboxEscape(major: 18) == false, "iOS 18 không cần escape")
check(ExploitSupportPolicy.requiresSandboxEscape(major: 17) == false, "iOS 17 không cần escape")

// 10. supportsKernelExploit
check(ExploitSupportPolicy.supportsKernelExploit(major: 17, minor: 7, patch: 0) == true, "kernel 17.7")
check(ExploitSupportPolicy.supportsKernelExploit(major: 18, minor: 7, patch: 1) == true, "kernel 18.7.1")
check(ExploitSupportPolicy.supportsKernelExploit(major: 18, minor: 7, patch: 2) == false, "kernel 18.7.2")
check(ExploitSupportPolicy.supportsKernelExploit(major: 26, minor: 0, patch: 0) == false, "kernel không dùng cho 26")

// 11. Trạng thái máy
func state(_ ma: Int, _ mi: Int, _ pa: Int, _ b: String = "Unknown") -> IOSCapabilityState {
    return ExploitSupportPolicy.capability(major: ma, minor: mi, patch: pa, build: b)
}
check(state(18, 7, 1).isVerified == true, "18.7.1 đã xác minh")
check(state(18, 7, 1).path == .kernelOpa334, "18.7.1 dùng kernel")
check(state(18, 7, 2).isVerified == false, "18.7.2 chưa xác minh")
check(state(18, 7, 2).isUnsupported == false, "18.7.2 vẫn mở được app")
check(state(14, 8, 0).isUnsupported == true, "iOS 14.8 không hỗ trợ app")
check(state(27, 0, 0, "24A5370h").isVerified == true, "27 beta 2 đã xác minh")
check(state(27, 0, 0, "24A9999x").isVerified == false, "27 build lạ chưa xác minh")
check(ExploitSupportPolicy.isSupported(major: 28, minor: 0, patch: 0, build: "x") == true, "iOS 28 vẫn cài được app")
check(ExploitSupportPolicy.isVerified(major: 28, minor: 0, patch: 0, build: "x") == false, "iOS 28 chưa xác minh")

// 12. Lý do chưa xác minh phải nêu đúng mốc chặn
if let r = ExploitSupportPolicy.unverifiedReason(major: 18, minor: 7, patch: 2, build: "x") {
    check(r.contains("18.7.1"), "lý do 18.7.2 phải nhắc 18.7.1", r)
} else { check(false, "18.7.2 phải có lý do") }
if let r = ExploitSupportPolicy.unverifiedReason(major: 26, minor: 7, patch: 0, build: "x") {
    check(r.contains("26.6.2"), "lý do 26.7 phải nhắc 26.6.2", r)
} else { check(false, "26.7 phải có lý do") }
check(ExploitSupportPolicy.unverifiedReason(major: 18, minor: 7, patch: 1, build: "x") == nil, "18.7.1 không có lý do chặn")

// 13. Máy hiện tại — đổi AppInfo rồi đọc lại
AppInfo.versionTuple = (18, 7, 1)
AppInfo.osBuild = "22H31"
check(ExploitSupportPolicy.isCurrentOSSupported == true, "current 18.7.1 supported")
check(ExploitSupportPolicy.isCurrentOSVerified == true, "current 18.7.1 verified")
check(ExploitSupportPolicy.currentExploitPath == .kernelOpa334, "current 18.7.1 kernel")
check(ExploitSupportPolicy.currentCapability.isVerified, "capability verified")

AppInfo.versionTuple = (26, 6, 1)
AppInfo.osBuild = "23F79"
check(ExploitSupportPolicy.currentExploitPath == .userlandMCM, "current 26.6.1 MCM")
check(ExploitSupportPolicy.currentCapability.isVerified, "26.6.1 verified")

AppInfo.versionTuple = (27, 0, 0)
AppInfo.osBuild = "24A5380h"
check(ExploitSupportPolicy.currentCapability.isVerified, "27 beta 3 verified")
check(ExploitSupportPolicy.currentSupportLabel.contains("beta 3"), "nhãn máy 27 beta 3", ExploitSupportPolicy.currentSupportLabel)

AppInfo.versionTuple = (18, 7, 5)
AppInfo.osBuild = "22H90"
check(ExploitSupportPolicy.isCurrentOSSupported == true, "18.7.5 vẫn cài được")
check(ExploitSupportPolicy.isCurrentOSVerified == false, "18.7.5 chưa xác minh")
check(ExploitSupportPolicy.currentCapability.isUnsupported == false, "18.7.5 không bị chặn app")

AppInfo.versionTuple = (14, 8, 0)
AppInfo.osBuild = "18H17"
check(ExploitSupportPolicy.isCurrentOSSupported == false, "14.8 bị chặn")
check(ExploitSupportPolicy.currentCapability.isUnsupported, "14.8 unsupported state")

// 14. Bảng matrix
check(ExploitSupportPolicy.matrix.count == 6, "matrix phải có 6 dòng")
check(ExploitSupportPolicy.matrix.allSatisfy { $0.isSupported }, "mọi dòng matrix đều hỗ trợ")
check(ExploitSupportPolicy.matrix.map { $0.path } == [.userlandLegacy, .userlandLegacy, .kernelOpa334, .kernelOpa334, .userlandMCM, .userlandMCM], "đường khai thác từng dòng")
check(ExploitSupportPolicy.supportRangeLabel.contains("18.7.1"), "nhãn dải phải ghi 18.7.1")
check(ExploitSupportPolicy.unsupportedRangeLabel.contains("26.6.3"), "nhãn chặn phải ghi 26.6.3")
check(ExploitSupportPolicy.supportRangeLabel.contains("26.6.2"), "nhãn dải phải ghi 26.6.2")

print("PASS: \(pass) · FAIL: \(fail)")
exit(fail == 0 ? 0 : 1)
