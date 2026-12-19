#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""In ra ma trận tương thích iOS của bản 3.0 (không cần iPhone, không cần Xcode).

    python3 tools/kiem-tra-tuong-thich.py

Bảng dưới đây là bản sao 1:1 của helpers/SupportPolicy.swift — dùng để đọc nhanh khi cần
đối chiếu với máy thật. Nguồn duy nhất vẫn là SupportPolicy.swift.
"""

MIN_IOS = 15
KERNEL_MAX = (18, 7, 1)          # iOS 17.0 - 18.7.1  -> kexploit_opa334
MCM_MAX = (26, 6, 2)             # iOS 26.3 - 26.6.2  -> userland MCM
MCM_MIN = 26
IOS27_BUILDS = {"24A5355Q", "24A5370H", "24A5380H", "24A5390F"}


def path(major, minor=0, patch=0, build=None):
    """Trả về đường khai thác mà app sẽ chọn cho máy này."""
    if major < MIN_IOS:
        return "none"
    if major == 27:
        return "userlandMCM" if (minor, patch) == (0, 0) and (build or "").upper() in IOS27_BUILDS else "none"
    if major == 26:
        return "userlandMCM" if (minor, patch) <= MCM_MAX[1:] else "none"
    if major in (17, 18):
        if major == 18 and (minor, patch) > KERNEL_MAX[1:]:
            return "none"
        return "kernelOpa334"
    return "userlandMCM"   # 15.x / 16.x


def label(p):
    return {
        "kernelOpa334": "Kernel kexploit_opa334 (+sandbox escape)",
        "userlandMCM": "Userland MCM / bad_query (MHA-C2)",
        "none": "NGOÀI DẢI — chỉ mở app, không bật khai thác",
    }[p]


def main():
    rows = [("15.0", path(15, 0, 0)), ("15.8.5", path(15, 8, 5)),
            ("16.7.10", path(16, 7, 10)),
            ("17.0", path(17, 0, 0)), ("17.7.2", path(17, 7, 2)),
            ("18.0", path(18, 0, 0)), ("18.7.1", path(18, 7, 1)), ("18.7.2", path(18, 7, 2)),
            ("26.0", path(26, 0, 0)), ("26.6.1", path(26, 6, 1)), ("26.6.2", path(26, 6, 2)),
            ("26.6.3", path(26, 6, 3)),
            ("27.0 (24A5355q)", path(27, 0, 0, "24A5355q")),
            ("27.0 (24A5370h)", path(27, 0, 0, "24A5370h")),
            ("27.0 (build lạ)", path(27, 0, 0, "24A5400a")),
            ("27.0.1", path(27, 0, 1, "24A5355q")),
            ("27.1", path(27, 1, 0))]
    w = max(len(r[0]) for r in rows)
    print("Ban 3.0 — ma tran tuong thich iOS\n" + "-" * 72)
    for ver, p in rows:
        print(f"{ver.ljust(w)}  ->  {label(p)}")
    print("-" * 72)
    print("Dai da xac minh : 15.0-15.8.x | 16.0-16.7.x | 17.0-17.7.x | 18.0-18.7.1")
    print("                  | 26.0-26.6.2 | 27.0 beta 1-4 (4 build o tren)")
    print("Ngoai dai       : <15.0 | 18.7.2+ | 26.6.3+ | 27.0 build khac | 27.1+")
    print("\nTren iOS 17-18: bat Kernel R/W xong moi patch duoc (moi lan mo app phai bat lai).")
    print("Tren iOS 26   : khong can kernel R/W, patch qua userland MCM.")


if __name__ == "__main__":
    main()
