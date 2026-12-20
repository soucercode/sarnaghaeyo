import Foundation

// Stub thay cho helpers/Utils.swift (bản Linux không có sysctlbyname).
enum AppInfo {
    static var versionTuple: (major: Int, minor: Int, patch: Int) = (0, 0, 0)
    static var osBuild: String = "Unknown"
    static var osVersion: String {
        return "\(versionTuple.major).\(versionTuple.minor).\(versionTuple.patch)"
    }
}
