#!/usr/bin/env bash
# Chạy test ma trận tương thích iOS bằng swiftc thật (Linux hoặc macOS đều được).
set -e
cd "$(dirname "$0")"
swiftc -o /tmp/support_policy_test AppInfoStub.swift SupportPolicy.swift main.swift
/tmp/support_policy_test
