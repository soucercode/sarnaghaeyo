#!/usr/bin/env python3
"""Xác thực gói patch .3105 / .3106 trước khi build.

Script này mô phỏng đúng phần đọc gói của app (PatchPackageCodec):
  magic "3105PATCH\\0"  ->  bplist envelope  ->  AES-GCM payload
  AAD = "3105PATCH/v<schema>/payload/<packageID>"  (schema 1, 3 hoặc 9)

Dùng:
    pip install cryptography
    python3 tools/verify_patch_packages.py "ThreeOneOSFive/Patches"/*.3105

Exit code 0 = tất cả gói đọc được; khác 0 = có gói hỏng (CI sẽ dừng).
"""

from __future__ import annotations

import hashlib
import plistlib
import sys
import uuid
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # pragma: no cover
    print("❌ Thiếu thư viện 'cryptography'. Chạy: pip install cryptography")
    raise SystemExit(2)

MAGIC = b"3105PATCH\x00"
SUPPORTED_SCHEMAS = (1, 3, 9)


def _payload_aads(package_id: str, schema_version: int) -> list[bytes]:
    """Thử AAD của chính schema, rồi tới các bản cũ (giống app)."""
    ids = [package_id, package_id.upper(), package_id.lower()]
    versions = [schema_version, 9, 3, 1]
    seen: list[bytes] = []
    for version in versions:
        for identifier in ids:
            aad = f"3105PATCH/v{version}/payload/{identifier}".encode()
            if aad not in seen:
                seen.append(aad)
    return seen


def _decrypt(env: dict) -> bytes:
    """Giải mã payload, trả về plist thô."""
    ciphertext: bytes = env["encryptedPayload"]
    package_id = env["packageID"]
    if not isinstance(package_id, str):
        package_id = str(uuid.UUID(bytes=package_id))

    nonce, body = ciphertext[:12], ciphertext[12:]
    cipher = AESGCM(env["publicContentKey"])

    if env.get("isPasswordProtected"):
        raise ValueError(
            "gói có mật khẩu — script không giữ mật khẩu, hãy kiểm tra thủ công trên máy"
        )

    last_error: Exception | None = None
    for aad in _payload_aads(package_id, int(env.get("schemaVersion", 3))):
        try:
            return cipher.decrypt(nonce, body, aad)
        except Exception as error:  # noqa: BLE001 - thử nhiều AAD
            last_error = error
    raise ValueError(f"không giải mã được payload ({last_error})")


def verify(path: Path) -> dict:
    data = path.read_bytes()

    if len(data) <= len(MAGIC) or not data.startswith(MAGIC):
        raise ValueError("sai magic 3105PATCH")

    env = plistlib.loads(data[len(MAGIC):])

    schema_version = int(env.get("schemaVersion", 0))
    if schema_version not in SUPPORTED_SCHEMAS:
        raise ValueError(f"schemaVersion {schema_version} không được hỗ trợ")

    fingerprint = hashlib.sha256(env["publicContentKey"]).digest()
    if fingerprint != env["keyFingerprint"]:
        raise ValueError("keyFingerprint không khớp publicContentKey")

    payload = plistlib.loads(_decrypt(env))
    project = payload["project"]
    rules = project.get("rules") or []

    if not rules:
        raise ValueError("gói không có rule nào")

    digests = payload.get("replacementDigests") or {}
    for rule in rules:
        rule_id = rule["id"]
        actual = hashlib.sha256(rule["replacementData"]).digest()
        if digests.get(rule_id) != actual:
            raise ValueError(f"digest sai ở rule {rule_id}")

    first = rules[0]
    return {
        "file": path.name,
        "schema": schema_version,
        "name": project.get("name", "?"),
        "bundle": first.get("bundleID", "?"),
        "path": first.get("relativePath", "?"),
        "bytes": len(first.get("replacementData") or b""),
        "rules": len(rules),
    }


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2

    failures = 0
    for raw in argv[1:]:
        path = Path(raw)
        if not path.is_file():
            print(f"❌ {raw}: không tìm thấy file")
            failures += 1
            continue
        try:
            info = verify(path)
        except Exception as error:  # noqa: BLE001 - báo lỗi cho người dùng
            print(f"❌ {path.name}: {error}")
            failures += 1
            continue

        print(
            "✅ {file} — schema v{schema} — {bytes} bytes — {rules} rule\n"
            "   name  : {name}\n"
            "   bundle: {bundle}\n"
            "   path  : {path}".format(**info)
        )

    print()
    if failures:
        print(f"❌ {failures} gói patch KHÔNG hợp lệ.")
        return 1

    print(f"✅ Tất cả {len(argv) - 1} gói patch đọc được bình thường.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
