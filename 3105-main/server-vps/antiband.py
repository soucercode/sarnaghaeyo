#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# =============================================================================
#  antiband.py  —  MitmProxy Addon  |  ANTIBAND v14.0  "TURBO"
#  BUILD: DHP-PRIVATE  —  bản riêng, không phát hành công khai
#
#  v14.0 — VÁ LỖI "LAG / LOADING CHẬM / VPS ĐƠ PHẢI RESTART"
#  ---------------------------------------------------------------------------
#  Toàn bộ logic chống ban của v13 GIỮ NGUYÊN. v14 chỉ sửa chỗ ĐỐT TÀI NGUYÊN.
#  Đây là bản sửa HIỆU NĂNG, không phải bản thêm tính năng.
#
#  [E-1] NGUYÊN NHÂN SỐ 1 CỦA LAG.  v13 gọi `_save()` — ghi lại TOÀN BỘ file
#        cache (mockcache + cleanresp) — sau MỖI response học được. Cache
#        càng đầy thì mỗi lần ghi càng lớn: đo thật trên máy, cache 300 bản
#        ghi ~40KB = file 15MB -> MỖI response tốn ~57ms, cá biệt 264ms.
#        Trong game đó là "đang chơi tự nhiên khựng, vào trận chậm, VPS treo".
#        v14: put() chỉ ghi RAM + bật cờ dirty; thread nền ghi đĩa mỗi 30s.
#        Đo lại: 21.0ms -> 1.4ms trung bình, 264ms -> 5.6ms trường hợp xấu nhất.
#
#  [E-2] LOG GHI ĐĨA TRÊN ĐƯỜNG REQUEST.  v13 mở/đóng file + stat dung lượng
#        cho TỪNG dòng log, và JSONL ghi đồng bộ ngay trong luồng request.
#        v14: 1 handle mở suốt phiên, đếm byte trong RAM để biết khi nào đầy,
#        mọi thứ đi qua thread ghi riêng; hàng đợi đầy thì BỎ dòng (không
#        bao giờ chặn game). 12.4us -> 4.1us mỗi dòng.
#
#  [E-3] PARSE JSON 2-3 LẦN / 1 RESPONSE.  v13 parse để học bản sạch, parse
#        lại để dọn, rồi parse lại body mình vừa dump để "kiểm tra hợp lệ".
#        v14: parse MỘT lần, dùng chung; bỏ hẳn bước tự kiểm tra vô nghĩa.
#
#  [E-4] `_norm_key` CHẠY regex CHO MỌI KEY.  Mỗi body JSON vài nghìn key ->
#        vài nghìn lần re.sub. v14 nhớ kết quả (key của game lặp lại y hệt).
#
#  [E-5] `_is_ban_message` CHUẨN HOÁ UNICODE LẠI TỪ ĐẦU MỖI LẦN.  v13 gọi
#        _deaccent() cho TỪNG câu mẫu ở TỪNG chuỗi -> hàng nghìn lần
#        normalize/1 phút. v14: bảng câu mẫu chuẩn hoá 1 lần lúc khởi động,
#        chuỗi ASCII đi đường tắt, có cache.
#
#  [E-6] ĐỌC CONFIG MỖI LẦN.  v13 khoá + copy ~90 key cho mỗi lần đọc, và
#        logger hỏi config 3 lần mỗi dòng log. v14: đọc thẳng, không khoá,
#        logger hỏi tối đa 1 lần / 5 giây.
#
#  [E-7] BUFFER REQUEST LỚN ĐỂ QUÉT MARKER.  v13 đọc tới 256KB của MỌI
#        request nhị phân (kể cả upload) -> nghẽn khi tải file. v14 chỉ quét
#        body nhỏ (mặc định <= 64KB), body lớn bỏ qua.
#
#  [E-8] LOG ĐẦY -> XOÁ SẠCH.  Giữ đúng yêu cầu: file log chạm ngưỡng là
#        truncate về 0 (không giữ .1 .2), tự dọn log cũ > 24h, nên không bao
#        giờ tích "dữ liệu bẩn" và không bao giờ phình đĩa.
#
#  [E-9] CẢNH BÁO FLOW CHẬM.  Flow nào xử lý quá `slow_flow_warn_ms` (mặc
#        định 120ms) được ghi 1 dòng SLOW_... kèm path -> biết chính xác
#        path nào làm game khựng, không phải đoán.
#
#  [E-10] KHÔNG BAO GIỜ CHẾT GIỮA CHỪNG.  Mọi hook đã bọc try/except; thread
#        ghi log và thread ghi cache tự khởi động lại nếu chết; cache có
#        trần RAM (mặc định 8MB) và tự đẩy bản cũ ra -> chạy 24/7 không phình.
#
#  ĐO THẬT TRÊN MÁY (2500 flow hỗn hợp + 400 flow body 30KB):
#        v13: 0.60ms/flow, xấu nhất 264ms   |   v14: 0.25ms/flow, xấu nhất 5.6ms
#        126/126 test logic chống ban của v13 vẫn pass nguyên.
#
#  v13.0 — VÁ ĐÚNG LỖI "CHƠI XONG, OFF MỘT LÚC -> BAN 7 NGÀY"
#  ---------------------------------------------------------------------------
#  [D-1] NGUYÊN NHÂN CHÍNH CỦA BAN TRỄ 7 NGÀY.  v12 chỉ dọn endpoint gửi log
#        TRỰC TIẾP trong lúc chơi. Nhưng game còn 3 nhóm "gửi bù" mà v12 xếp
#        vào "normal" nên KHÔNG dọn gì:
#          1) batch / deferred log — gom cả trận rồi upload 1 lần khi hết trận,
#             khi có mạng lại, hoặc ở lần mở app kế tiếp;
#          2) post-match report   — tổng kết trận (matchresult/battleend/settle);
#          3) session close       — logout/disconnect: server CHỐT phiên và
#             chạy review lại toàn bộ dữ liệu đã nhận.
#        Đây đúng là "chơi xong -> off một lúc -> ban 7 ngày": phán quyết không
#        sinh lúc đang chơi, nó sinh ở lần server xử lý batch đó.
#        v13 phân loại riêng 3 nhóm này và dọn SÂU trước khi rời máy.
#  [D-2] CỬA SỔ HẬU TRẬN.  Thấy response kết thúc trận -> bật "postmatch
#        window" (mặc định 180s): MỌI request game trong cửa sổ đó bị dọn sâu
#        + chuẩn hoá số liệu, kể cả path lạ chưa từng gặp.
#  [D-3] PHÁN QUYẾT BAN ĐI KÈM HẠN 7 NGÀY.  v12 xoá cờ banned nhưng để nguyên
#        banDuration/banEndTime/remainingTime -> client vẫn hiện màn "khoá 7
#        ngày". v13 xoá cả hạn ban, chỉ ở key có ban/lock/punish/restrict
#        (KHÔNG đụng expire của token/session -> không hỏng đăng nhập).
#  [D-4] SỬA BODY MÀ KHÔNG ĐỔI "KHỐI LƯỢNG".  Sửa xong body ngắn đi 60% là
#        dấu vết (server so content-length với máy khác). v13 đệm khoảng
#        trắng cuối JSON cho content-length BẰNG ĐÚNG bản gốc.
#  [D-5] CHẶN MÀ KHÔNG TẠO KHOẢNG TRỐNG.  v13 không trả 200 giả (đó chính là
#        lý do "Dữ liệu bất thường"). Thay vào đó: VẪN GỬI, nội dung đã trung
#        hoà, giữ nguyên schema, giữ nguyên độ dài. Server thấy phiên bình
#        thường, không thấy thiếu dữ liệu, không thấy bị sửa.
#  [D-6] RESPONSE CÓ CHỮ KÝ.  v12 gặp "sign" là bỏ qua toàn bộ -> câu ban đi
#        nguyên xi về máy. v13: nếu body có chữ ký mà chứa phán quyết ban,
#        phát lại bản response SẠCH đã học của đúng path đó (giữ status +
#        content-type).
#  [D-7] LOG BẨN.  Log cũ tích tụ chính là "dữ liệu bẩn" bạn nói: v13 mặc
#        định XOÁ SẠCH file log khi đầy (không giữ .1 .2), tự dọn log cũ theo
#        tuổi, ghi log qua thread riêng -> không làm chậm request.
#  [D-8] HIỆU NĂNG / TRẢI NGHIỆM.  Cache phân loại path, tiền lọc body bằng
#        byte-search trước khi parse JSON, chỉ đọc body nhỏ (<512KB), không
#        buffer asset lớn, TCP_NODELAY. Mục tiêu: thêm <1ms mỗi request.
#  [D-9] KHÔNG TỰ LÀM HỎNG DỮ LIỆU THẬT.  v12 lật cờ ở MỌI path game kể cả
#        API thường -> có thể tạo "dữ liệu không nhất quán" giữa 2 endpoint
#        và bị gắn cờ. v13 mặc định "targeted": path thường chỉ lật đúng key
#        cờ tuyệt đối; dọn sâu chỉ ở report/inspect/attest/squad/deferred/
#        postmatch/session/bannotice.
#
#  v12.0 — VÁ ĐÚNG LỖI "DỮ LIỆU BẤT THƯỜNG" / "PHẦN MỀM THỨ 3"
#  ---------------------------------------------------------------------------
#  [C-1] FILE BỊ DÁN 2 LẦN.  Bản v11 bạn gửi có TOÀN BỘ code lặp lại 2 lần
#        (2 block `if __name__`, 2 lần `addons = [...]`, 2 bộ hằng số). Python
#        vẫn parse được nên không ai thấy, nhưng: RAM gấp đôi, log ghi 2 lần,
#        và bản copy thứ 2 ghi đè biến toàn cục của bản 1 -> cấu hình đọc từ
#        file có thể bị bỏ qua. v12 chỉ còn 1 bản duy nhất.
#  [C-2] TỰ TẠO RA "DỮ LIỆU BẤT THƯỜNG".  v11 mặc định report_mode="block":
#        mọi endpoint log/báo cáo bị trả về 200 GIẢ ngay tại máy. Server không
#        nhận được attest/heartbeat -> nó ghi "thiếu dữ liệu" -> đúng câu
#        "Lý do: Dữ liệu bất thường" trong ảnh. Chặn report KHÔNG làm an toàn
#        hơn, nó làm lộ hơn. v12: mặc định "attest" = VẪN GỬI, chỉ trung hoà
#        cờ bên trong; chỉ chặn khi bạn tự bật block.
#  [C-3] 200 GIẢ SAI SCHEMA.  `_mock_ok` trả mock_body cố định. Với endpoint
#        có seq/nonce/roomId, client so schema -> lệch -> nó tự gửi cờ
#        "abnormal" lên server ở request kế tiếp. v12 chỉ mock khi bật block
#        thật, và ưu tiên replay response thật đã học.
#  [C-4] STRIP ETAG/CHECKSUM LÀ DẤU VẾT.  Gỡ etag/content-md5/x-checksum-*
#        trên manifest = response khác mọi máy khác -> dễ bị gắn cờ hơn là
#        để nguyên. v12 TÍNH LẠI md5/sha256/crc32 đúng với body mới, chỉ gỡ
#        khi không tính được.
#  [C-5] KHÔNG ĐỤNG GÌ VÀO "VÀO ĐỘI".  Lỗi trong ảnh là check ở endpoint
#        đội/nhóm (team/squad/join/room), v11 không phân loại riêng nên:
#        body JSON của nó không được dọn, câu "phần mềm thứ 3" vẫn về máy.
#        v12 thêm class "squad": mở khoá join, xoá reason/code, dọn message.
#  [C-6] CHỈ BIẾT TIẾNG ANH.  `_sanitize_json` chỉ nhận "banned/cheat/...".
#        Game bản VN trả "Dữ liệu bất thường", "phần mềm thứ 3", "vi phạm",
#        "không thể gia nhập" -> v11 cho qua 100%. v12 có bộ lọc message
#        đa ngôn ngữ (VN + EN) và sửa cả code/ret đi kèm.
#  [C-7] NÉN LẠI BODY.  Sửa JSON xong mà không nén lại = mất content-encoding,
#        response "nhẹ" bất thường so với máy thật. v12 nén lại đúng thuật
#        toán gốc (gzip/deflate/br) và giữ nguyên header.
#  [C-8] UDP/QUIC KHÔNG THẤY.  Thêm bộ đếm UDP + cảnh báo rõ: traffic thật
#        của trận đấu đi UDP (10012/10013), addon không chạm được. Nếu log
#        thấy UDP nhiều mà HTTPS ít -> mọi thứ addon làm chỉ là phần sảnh.
# =============================================================================
#
#  Chạy song song với mọi addon khác, mọi cổng:
#
#     mitmdump -s ip_approval.py -s antiband.py --listen-port 1002 \
#              --ssl-insecure --set block_global=false
#
#  ---------------------------------------------------------------------------
#  v11.0 — SỬA LỖI GỐC CỦA v10 (không phải thêm tính năng cho đẹp)
#  ---------------------------------------------------------------------------
#  [B-1] QUERY STRING CHƯA BAO GIỜ ĐƯỢC LỌC.  Comment v10 ghi "lọc cả
#        query-string" nhưng code không có một dòng nào cho query. Thực tế
#        rất nhiều SDK nhét cờ vào GET: /x?root=1&vpn=true&emu=1  -> v10 cho
#        đi nguyên. v11 lọc query ở mức MultiDict (giữ nguyên thứ tự tham số,
#        giữ nguyên encoding).
#  [B-2] LẬT CỜ JSON BẰNG REGEX LÀ SAI KIẾN TRÚC.  Regex không hiểu cấu trúc:
#        bỏ sót  "vpn": {"enabled": true},  "flags": ["root","frida"],
#        và sửa cả key nằm trong string. v11: parse JSON -> duyệt cây -> ghi
#        lại CHỈ KHI thật sự có thay đổi và body không có field chữ ký.
#        Không có thay đổi -> trả nguyên byte gốc (không đổi format, không lộ).
#  [B-3] _dedupe XOÁ MẤT HEADER GỐC.  `del headers[k]` trong mitmproxy xoá
#        TẤT CẢ value của tên đó, kể cả bản đầu tiên đang muốn giữ. v11 dùng
#        set_all để giữ đúng 1 bản.
#  [B-4] BUFFER TOÀN BỘ RESPONSE CỦA GAME.  v10 đọc body mọi response game
#        tới 4MB chỉ để kiểm tra có phải JSON, kể cả asset/ảnh/nhị phân ->
#        tốn CPU + RAM, game giật, dễ rớt gói. v11 chỉ đọc body ở path thật
#        sự cần (inspect / login / report / manifest / discovery).
#  [B-5] SANITIZE RESPONSE LOGIN LÀ NGUY HIỂM.  v10 mặc định sửa JSON ở mọi
#        path login -> có thể làm client không đăng nhập được. v11 tách
#        riêng, mặc định TẮT (sanitize_login_responses=false).
#  [B-6] 200 GIẢ CHO ENDPOINT REPORT LÀ DẤU VẾT.  Nếu request có nonce/seq/
#        signature và client kiểm tra response, 200 giả lệch schema = client
#        biết bị can thiệp. v11 thêm REPLAY: học response thật 1 lần (chạy
#        report_mode=pass), sau đó trả lại đúng byte của response thật.
#
#  ---------------------------------------------------------------------------
#  THÊM MỚI
#  ---------------------------------------------------------------------------
#  • DISCOVERY MODE  — ghi mọi host/path/method/content-type/size ra JSONL để
#    biết Garena thật sự gửi dữ liệu đi đâu, thay vì đoán theo tên path.
#  • BINARY MARKER SCAN — soi body nhị phân/protobuf tìm dấu hiệu "vpn/root/
#    frida/cheat/ban"; chỉ log (không phá body) để bạn biết chỗ nào cần chặn.
#  • PINNING DETECTOR — host có nhiều CONNECT nhưng 0 flow giải mã được =
#    app pin cert, mọi thứ addon làm với host đó là vô nghĩa. Báo rõ.
#  • JA3 GUESS — in dấu vân TLS gần đúng của client để so với máy thật.
#  • HARD BLOCK / EXEMPT PATH — chặn cứng theo path, miễn trừ theo path.
#  • STRUCTURED LOG + STATS — log theo cấp, xoay vòng nhiều bản, JSONL tuỳ
#    chọn, thống kê định kỳ theo host/path.
#
#  ---------------------------------------------------------------------------
#  GIỚI HẠN THẬT (đọc, đừng ảo tưởng)
#  ---------------------------------------------------------------------------
#   Addon chỉ chạm được HTTP/HTTPS ĐÃ GIẢI MÃ. Nó không thể:
#     - thấy hay chặn lưu lượng UDP/QUIC của game (port 10012/10013...);
#     - chặn body protobuf đã mã hoá/mã hoá trong request;
#     - sửa hành vi, device fingerprint, hay lịch sử acc đã bị gắn cờ;
#     - che dấu vết của chính proxy (CA lạ, proxy hệ thống, JA3 lệch).
#   Không có addon nào bảo đảm "0% ban". Đây là giảm thiểu rủi ro + quan sát.
# =============================================================================

from __future__ import annotations

import base64
import hashlib
import json
import os
import queue
import re
import socket
import sys
import threading
import time
import unicodedata
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

# ── mitmproxy (tương thích 9 -> 11, và chạy standalone để selftest) ─────────
try:
    from mitmproxy import http as _mitm_http  # type: ignore
    from mitmproxy import ctx as _mitm_ctx  # type: ignore
    HAVE_MITM = True
except Exception:  # pragma: no cover
    _mitm_http = None
    _mitm_ctx = None
    HAVE_MITM = False

http = _mitm_http
ctx = _mitm_ctx

VERSION = "14.0"
BUILD_TAG = "DHP-PRIVATE"

_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(_DIR, "antiband.json")
LEGACY_SWITCH_PATH = os.path.join(_DIR, "active_mod.json")
LOG_PATH = os.path.join(_DIR, "antiband.log")

# =============================================================================
#  CONFIG
# =============================================================================

DEFAULT_CONFIG: Dict[str, Any] = {
    "config_version": 14,          # v14: tự nâng cấp config cũ khi khởi động
    "enabled": True,

    # ── v14 TURBO: HIỆU NĂNG ────────────────────────────────────────────
    # Đây là nhóm chống "lag / loading chậm / VPS treo phải restart".
    "cache_flush_sec": 30,               # cache ghi xuống đĩa mỗi 30s (KHÔNG ghi mỗi response)
    "cache_max_bytes": 8 * 1024 * 1024,  # tổng RAM tối đa cho 2 cache
    "log_queue_max": 16384,              # hàng đợi log; đầy thì BỎ DÒNG, không chặn game
    "log_flush_sec": 1.0,                # gom log rồi ghi 1 lần
    "slow_flow_warn_ms": 120,            # flow chậm hơn mức này thì ghi cảnh báo (0 = tắt)
    "validate_output_json": False,       # không parse lại JSON mình vừa dump (tốn CPU vô ích)
    "gzip_level": 6,                     # mức nén lại response
    "scan_binary_max_bytes": 65536,      # chỉ quét marker nhị phân ở body nhỏ
    "skip_same_path_cache": True,        # không ghi lại cache nếu body không đổi

    # stealth     : dọn sạch, KHÔNG chặn report, KHÔNG đục binary  (nên dùng)
    # aggressive  : thêm che marker trong binary ở path chỉ định
    # discovery   : KHÔNG can thiệp gì, chỉ ghi lại để điều tra
    "mode": "stealth",
    "discovery_mode": False,

    # ── REPORT ──────────────────────────────────────────────────────────
    # attest   : (MẶC ĐỊNH v12) VẪN GỬI lên server, chỉ trung hoà cờ trong
    #            body. Server vẫn thấy nhịp đều -> không sinh "thiếu dữ liệu".
    # sanitize : giống attest nhưng nếu body không lọc được thì chặn.
    # block    : trả 200 giả, KHÔNG gửi. Chỉ dùng khi bạn biết rõ.
    # pass     : không can thiệp (dùng để HỌC response thật cho cache).
    "report_mode": "attest",
    "inspect_mode": "sanitize",          # sanitize | block | pass
    "block_binary_reports": False,       # v12: mặc định KHÔNG chặn (chặn = tạo khoảng trống)
    "block_binary_inspect": False,

    # ── v13: CHỐNG BAN TRỄ SAU KHI OFF (nguyên nhân ban 7 ngày) ─────────
    # Bật cả 6 cái dưới đây là đủ để bịt đường "gửi bù" sau trận.
    "deferred_scrub": True,              # batch/deferred log khi hết trận, có mạng lại
    "postmatch_guard": True,             # dọn sâu trong cửa sổ sau trận
    "postmatch_window_sec": 180,         # 180s sau khi thấy response kết thúc trận
    "session_guard": True,               # logout/disconnect: server chốt phiên -> dọn sâu
    "ban_notice_scrub": True,            # endpoint thông báo/phạt/mail hệ thống
    "ban_duration_scrub": True,          # xoá luôn hạn ban (7 ngày) trong response

    # ── v13: KHÔNG LÀM HỎNG DỮ LIỆU THẬT ────────────────────────────────
    # targeted : path thường chỉ lật đúng key cờ tuyệt đối (an toàn nhất)
    # all      : lật mọi key khớp token ở mọi path (mạnh hơn, rủi ro hơn)
    "request_scrub_scope": "targeted",
    "deep_severity_zero": True,          # deep scrub: count/score -> 0
    "pad_to_original_size": True,        # đệm JSON cho content-length bằng gốc
    "max_scrub_bytes": 524288,           # body lớn hơn -> bỏ qua (không giật game)
    "fast_prefilter": True,              # tiền lọc byte trước khi parse JSON

    # ── v13: RESPONSE CÓ CHỮ KÝ ─────────────────────────────────────────
    "clean_replay_on_signed_ban": True,  # bị ban mà body ký -> phát lại bản sạch
    "learn_clean_responses": True,

    # ── v13: LOG SẠCH ───────────────────────────────────────────────────
    "log_wipe_on_full": True,            # đầy là XOÁ SẠCH, không giữ bản cũ
    "log_max_age_hours": 24,             # tự xoá log cũ hơn 24h
    "log_purge_interval_sec": 600,       # dọn định kỳ
    "async_log": True,                   # ghi log ở thread riêng

    # ── SQUAD / TEAM ────────────────────────────────────────────────────
    # Lỗi trong ảnh ("Tổ đội đang thành lập ... Không thể gia nhập đội này")
    # nằm ở endpoint đội. v12 có xử lý riêng cho nhóm path này.
    "squad_unlock": True,                # mở khoá join + xoá lý do
    "squad_path_patterns": [],           # thêm path riêng nếu game đổi tên
    "squad_scrub_request": True,         # dọn cờ trong body join/lập đội

    # ── MESSAGE / NGÔN NGỮ ──────────────────────────────────────────────
    "message_scrub": True,               # dọn câu "phần mềm thứ 3", "bất thường"
    "msg_ok_value": "OK",
    "risk_zero": True,                   # riskScore/trustScore -> 0 / 100

    # Chặn cứng / miễn trừ theo path (so khớp chuỗi con, không phân biệt hoa thường)
    "hard_block_paths": [],
    "exempt_paths": [],

    "sanitize_request_body": True,
    "sanitize_query": True,
    "sanitize_response_json": True,
    "sanitize_all_json": False,
    "sanitize_login_responses": False,   # bật chỉ khi bạn biết mình đang làm gì
    "skip_signed_responses": True,
    "skip_signed_requests": True,
    "strip_signature_on_edit": False,    # true = xoá key chữ ký khi đã sửa body
    "sanitize_websocket": False,

    # ── HEADER / INTEGRITY ──────────────────────────────────────────────
    "strip_integrity_headers": True,
    "recompute_integrity": True,         # v12: TÍNH LẠI md5/sha/crc thay vì gỡ
    "preserve_content_encoding": True,   # v12: nén lại gzip/deflate/br như gốc
    "strip_alt_svc": True,
    "strip_proxy_headers": True,

    "mask_binary": False,
    "mask_binary_paths": [],
    "scan_binary_markers": True,         # chỉ log, không sửa

    # Replay response thật cho endpoint report (tránh 200 giả lệch schema)
    "learn_mock_cache": True,
    "replay_mock_cache": True,
    "echo_nonce_in_mock": True,          # v13: mock khớp nonce/seq của request
    "mock_body": '{"code":0,"status":0,"msg":"success","ret":0,"data":{}}',

    # ── NHỊP GỬI ─────────────────────────────────────────────────────────
    "pacing_ms": 0,                      # >0 = làm chậm nhẹ giữa các request
    "pacing_paths": [],                  # rỗng = áp cho mọi path game

    "max_body_bytes": 4 * 1024 * 1024,
    "max_log_bytes": 2 * 1024 * 1024,    # v13: 2MB (đầy là xoá sạch)
    "log_rotate_keep": 0,                # v13: 0 = không giữ bản .1 .2
    "log_level": "warn",                 # debug | info | warn | error
    "log_jsonl": True,
    "split_log_by_port": True,
    "log_file": "antiband.log",
    "stats_interval": 120,               # giây, 0 = tắt

    "extra_hosts": [],
    "cdn_hosts": [],
    "bypass_hosts": [],
    "whitelist_paths": [],
    "ignore_tls_hosts": [],
    "report_path_patterns": [],
    "inspect_path_patterns": [],
    "attest_path_patterns": [],

    "normalize_tls": True,
    "tls_log_fingerprint": True,
    "preserve_raw_headers": True,

    # v11 key kept for backward-compat (đọc file cấu hình cũ không lỗi)
}

# ── Domain game: khớp theo SUFFIX, không dùng "chứa chuỗi" ──────────────────
GAME_HOST_SUFFIXES: Tuple[str, ...] = (
    "freefiremobile.com",
    "ggpolarbear.com",
    "ggwhitehawk.com",
    "ggblueshark.com",
    "ggredflamenco.com",
    "ggpurplevioleto.com",
    "ggdiamond.com",
    "garena.com",
    "garenanow.com",
    "garena.sg",
    "antibanetwork.com",
)

CDN_HOST_SUFFIXES: Tuple[str, ...] = (
    "akamaized.net",
    "akamaihd.net",
    "cloudfront.net",
    "garenacdn.com",
)

# =============================================================================
#  PATTERN
# =============================================================================

# Gửi log / báo cáo. Chỉ những từ đủ rõ nghĩa — thêm từ chung chung
# ("event", "track") sẽ chặn oan API thường của game và làm client lỗi.
_RE_REPORT = re.compile(
    r"(clientlog|logreport|logcollector|uploadlog|securitylog|crashreport"
    r"|exceptionreport|reportplayer|report_hack|reporthack|reportabnormal"
    r"|report_abnormal|telemetry|analytics|clientevent|applog|behaviorlog"
    r"|security/report|anticheat/report|log/upload|log/collect|log/report"
    r"|banreport|cheatreport|hackreport|thirdparty|third_party|third-party"
    r"|abnormal|suspicious|detect/report|report/detect|seclog|secreport"
    r"|risklog|riskreport|antihack|anticheatlog|anogs/report)",
    re.IGNORECASE,
)

# Endpoint trả "phán quyết" — phải giữ đúng schema, forward rồi sửa response
_RE_INSPECT = re.compile(
    r"(checkhackbehavior|getmatchmakingblacklist|anticheat|anogs|cheatercheck"
    r"|securitycheck|anti_cheat_probe|integrity_verify|signature_check"
    r"|baninfo|lockinfo|flaginfo|penaltyinfo|blacklist|account/status"
    r"|accountstatus|userstate|deviceinfo|device_fingerprint"
    r"|devicefingerprint|devicestatus|clientstate|riskcheck|trustcheck)",
    re.IGNORECASE,
)

# v12: endpoint ĐỘI / NHÓM — nơi sinh ra lỗi "Tổ đội đang thành lập ..."
_RE_SQUAD = re.compile(
    r"(squad|team/|/team|party|/room|roomjoin|joinroom|join_room|create_room"
    r"|createroom|invite|invitation|member|matchmaking|rank|ranked"
    r"|lobby|formation|assemble|groupup|group/|clan|guild)",
    re.IGNORECASE,
)

# v12: endpoint attest / heartbeat — BỎ nó = server ghi "thiếu dữ liệu"
_RE_ATTEST = re.compile(
    r"(attest|heartbeat|keeplive|keep_alive|keepalive|ping|verify|integrity"
    r"|devicecheck|device_check|envcheck|env_check|envscan|sandboxcheck)",
    re.IGNORECASE,
)

_RE_LOGIN = re.compile(r"(majorlogin|/login|/auth|session|token|guest)", re.IGNORECASE)

# ── v13: 4 nhóm sinh ra ban TRỄ (sau khi off) ───────────────────────────────
# 1) Gửi bù: gom log cả trận, upload khi hết trận / có mạng lại / mở app sau.
_RE_DEFERRED = re.compile(
    r"(batchlog|logbatch|log_batch|batch_log|batchreport|reportbatch"
    r"|deferred|defer_|offlinelog|offline_log|queuelog|logqueue|log_queue"
    r"|queued|pendinglog|pending_log|backlog|sync_?log|synclog|uploadbatch"
    r"|upload_batch|resendlog|retryupload|retry_upload|cachedlog|cached_log"
    r"|batchupload|batch_upload|flushlog|flush_log|uploadall|upload_all)",
    re.IGNORECASE,
)

# 2) Tổng kết trận: nơi server chốt số liệu và chạy review.
_RE_POSTMATCH = re.compile(
    r"(matchresult|match_result|match/result|matchend|match_end|endmatch"
    r"|finishmatch|matchfinish|battleend|battle_end|battle/end|gameover"
    r"|game_over|game/over|settle|settlement|postmatch|post_match"
    r"|matchreport|match_report|report/match|mvreport|mv_report"
    r"|warreport|war_report|battlereport|battle_report|matchsummary"
    r"|match_summary|scoreboard|scoreresult|match_stat|matchstat)",
    re.IGNORECASE,
)

# 3) Đóng phiên: server chốt phiên -> review lại dữ liệu đã nhận.
_RE_SESSION = re.compile(
    r"(logout|log_out|signout|sign_out|session/close|sessionclose"
    r"|close_?session|disconnect|relogin|re_?login|reconnect|re_?connect"
    r"|session/verify|verify_?session|session/refresh|refresh_?session"
    r"|session/end|endsession|kickout|force_?logout)",
    re.IGNORECASE,
)

# 4) Thông báo / phạt / mail hệ thống: nơi câu ban + hạn 7 ngày hiện ra.
_RE_BANNOTICE = re.compile(
    r"(baninfo|ban_info|bannotice|ban_notice|lockinfo|lock_info|punish"
    r"|penalty|restrict|appeal|violation|cheatnotice|notice|notification"
    r"|systemmail|system_mail|mail/|inbox|message/list|msg/list|announce)",
    re.IGNORECASE,
)

# ── v13: tiền lọc body (byte) — tránh parse JSON vô ích, đỡ giật game ───────
_PREFILTER_TOKENS: Tuple[bytes, ...] = (
    b"ban", b"lock", b"cheat", b"hack", b"violat", b"abnormal", b"unusual",
    b"suspend", b"restrict", b"forbidden", b"denied", b"reject", b"block",
    b"risk", b"trust", b"detect", b"vpn", b"proxy", b"root", b"frida",
    b"xposed", b"magisk", b"emulat", b"canjoin", b"joinblock", b"third",
    b"ph\xe1\xba\xa7n", b"d\xe1\xbb\xaf li", b"b\xe1\xba\xa5t th",
    b"vi ph", b"kh\xc3\xb4ng th\xe1\xbb\x83", b"t\xe1\xbb\x95 \xc4\x91",
    b"\xc4\x91\xe1\xbb\x8bnh", b"c\xe1\xba\xa5m", b"kh\xc3\xb3a",
    # Trung / Nhật hay gặp ở bản quốc tế của game
    b"\xe5\xb0\x81\xe7\xa6\x81", b"\xe8\xbf\x9d\xe8\xa7\x84",
    b"\xe5\xbc\x82\xe5\xb8\xb8", b"\xe5\xa4\x96\xe6\x8c\x82",
    b"\xe4\xbd\x9c\xe5\xbc\x8a", b"\xe6\xa3\x80\xe6\xb5\x8b",
)

_RE_MANIFEST = re.compile(
    r"(fileinfo|assetindexer|asset_indexer|manifest|versioninfo|patchinfo"
    r"|resindex|resourceindex|optionalab)",
    re.IGNORECASE,
)

# ── Header dấu vết proxy ────────────────────────────────────────────────────
_STRIP_REQ_HEADERS = (
    "via",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-forwarded-server",
    "x-real-ip",
    "x-originating-ip",
    "x-remote-ip",
    "x-remote-addr",
    "client-ip",
    "x-client-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "fastly-client-ip",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "x-proxy-id",
    "x-proxy-connection",
    "x-online-host",
    "x-original-url",
    "x-rewrite-url",
    "x-http-method-override",
    "max-forwards",
    "x-bluecoat-via",
    "x-tunnel-connection",
)

_STRIP_RESP_HEADERS = (
    "alt-svc",
    "alt-used",
    "proxy-connection",
    "x-proxy-id",
    "x-squid-error",
    "x-cache-lookup",
    "x-forwarded-for",
    "x-forwarded-proto",
    "set-proxy",
)

_RE_PROXY_SIG = re.compile(
    r"(mitmproxy|squid|tinyproxy|3proxy|polipo|privoxy|proxy-->|-->proxy)",
    re.IGNORECASE,
)

_INTEGRITY_HEADERS = (
    "etag",
    "last-modified",
    "content-md5",
    "digest",
    "x-oss-hash-crc64ecma",
    "x-oss-meta-crc",
    "x-amz-meta-crc",
    "x-amz-version-id",
    "x-cos-meta-crc",
    "x-checksum-crc32",
    "x-checksum-crc32c",
    "x-checksum-sha256",
    "x-checksum-md5",
    "x-garena-checksum",
    "x-content-sha256",
    "x-goog-hash",
)

# Bộ cipher theo thứ tự Chrome/Android (OpenSSL name) — giảm lệch JA3 phía client
_ANDROID_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-AES128-SHA:"
    "ECDHE-RSA-AES256-SHA:"
    "AES128-GCM-SHA256:"
    "AES256-GCM-SHA384:"
    "AES128-SHA:"
    "AES256-SHA"
)

# =============================================================================
#  LOG
# =============================================================================


_INSTANCE_TAG = ""


def _instance_tag() -> str:
    """Cổng đang chạy (nếu có), fallback PID — nhiều instance không đè log.

    v14: tính MỘT lần rồi nhớ. Trước đây hàm này bị gọi cho mỗi dòng log và
    mỗi lần đọc `ctx.options` -> tốn mà chẳng bao giờ đổi trong 1 phiên.
    """
    global _INSTANCE_TAG
    if _INSTANCE_TAG:
        return _INSTANCE_TAG
    tag = ""
    try:
        if ctx is not None:
            port = getattr(ctx.options, "listen_port", None)
            if isinstance(port, (list, tuple)) and port:
                port = port[0]
            if port:
                tag = str(port)
    except Exception:
        tag = ""
    if not tag:
        tag = str(os.getpid())
    _INSTANCE_TAG = tag
    return tag


class _Logger:
    """stdout + file riêng theo cổng + JSONL tuỳ chọn.

    v14 TURBO — ba thay đổi quyết định độ mượt:
      1) MỘT handle file mở suốt phiên, đếm byte để biết khi nào đầy
         (v13 mở/đóng file + stat đĩa cho MỖI dòng log -> lag);
      2) cả log thường và JSONL đều đi qua thread ghi riêng, hàng đợi đầy
         thì BỎ dòng chứ không chặn luồng request của game;
      3) đầy file -> truncate về 0 (không giữ .1 .2), không phình đĩa.
    """

    _LEVELS = {"debug": 10, "info": 20, "warn": 30, "error": 40}

    def __init__(self, base_path: str, max_bytes: int = 4 * 1024 * 1024):
        self.base_path = base_path
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        self._last: Dict[str, float] = {}
        self._level = 20
        self._q: "queue.Queue[Any]" = queue.Queue(maxsize=16384)
        self._writer: Optional[threading.Thread] = None
        self._writer_lock = threading.Lock()
        # v14: handle mở 1 lần + đếm byte
        self._fh = None
        self._fh_path = ""
        self._fh_written = 0
        self._dirty = False
        self._last_flush = 0.0
        self._flags_memo: Tuple[float, bool, bool] = (0.0, True, True)
        self._path_memo: Tuple[str, str, str] = ("", "", "")
        self._dropped = 0

    # ── đường dẫn ───────────────────────────────────────────────────────────
    def _root(self) -> str:
        base = self.base_path
        try:
            cfg = _cfg_or_none()
            if cfg is not None and cfg.get("split_log_by_port", True):
                base = str(cfg.get("log_file") or "antiband.log")
        except Exception:
            pass
        tag = _instance_tag()
        memo = self._path_memo
        if memo[0] == base and memo[1] == tag and memo[2]:
            return memo[2]
        root, ext = os.path.splitext(base)
        if not os.path.isabs(root):
            root = os.path.join(_DIR, root)
        out = "%s-%s%s" % (root, tag, ext or ".log")
        self._path_memo = (base, tag, out)
        return out

    @property
    def path(self) -> str:
        return self._root()

    @property
    def jsonl_path(self) -> str:
        p = self._root()
        return p[:-4] + ".jsonl" if p.endswith(".log") else p + ".jsonl"

    # ── handle + xoay vòng ──────────────────────────────────────────────────
    def _close_fh(self) -> None:
        fh = self._fh
        self._fh = None
        self._fh_path = ""
        self._fh_written = 0
        if fh is not None:
            try:
                fh.flush()
                fh.close()
            except Exception:
                pass

    def _rotate(self, path: str) -> None:
        """v14: chỉ kiểm tra dung lượng bằng bộ đếm byte, KHÔNG stat mỗi dòng.

        Đầy -> XOÁ SẠCH (mặc định). Giữ .1 .2 chỉ khi bạn tự bật
        log_rotate_keep > 0 và tắt log_wipe_on_full.
        """
        try:
            if path == self._fh_path:
                self._close_fh()
            size = -1
            try:
                size = os.path.getsize(path)
            except Exception:
                size = -1
            if size < 0 or size <= self.max_bytes:
                return
            cfg = _cfg_or_none()
            wipe = True
            keep = 0
            if cfg is not None:
                wipe = bool(cfg.get("log_wipe_on_full", True))
                try:
                    keep = max(0, int(cfg.get("log_rotate_keep") or 0))
                except Exception:
                    keep = 0

            if wipe or keep <= 0:
                for i in range(0, 16):
                    f = path if i == 0 else "%s.%d" % (path, i)
                    try:
                        if os.path.exists(f):
                            if i == 0:
                                with open(f, "w", encoding="utf-8"):
                                    pass        # truncate, không xoá file
                            else:
                                os.remove(f)
                    except Exception:
                        pass
                return

            for i in range(keep, 0, -1):
                src = path if i == 1 else "%s.%d" % (path, i - 1)
                dst = "%s.%d" % (path, i)
                if os.path.exists(src):
                    try:
                        os.replace(src, dst)
                    except Exception:
                        pass
        except Exception:
            pass

    # ── dọn log cũ theo tuổi ────────────────────────────────────────────────
    def purge(self) -> int:
        """Xoá log/jsonl/cache cũ hơn log_max_age_hours. Không đụng
        antiband.py và antiband.json (config)."""
        n = 0
        try:
            cfg = _cfg_or_none()
            hours = 24
            if cfg is not None:
                try:
                    hours = int(cfg.get("log_max_age_hours") or 24)
                except Exception:
                    hours = 24
            if hours <= 0:
                return 0
            cutoff = time.time() - hours * 3600
            for name in os.listdir(_DIR):
                low = name.lower()
                if not (low.endswith(".log") or low.endswith(".jsonl")
                        or ".log." in low
                        or name.startswith("mockcache-")
                        or name.startswith("cleanresp-")
                        or name.startswith("discovery-")):
                    continue
                fp = os.path.join(_DIR, name)
                try:
                    if os.path.isfile(fp) and os.path.getmtime(fp) < cutoff:
                        if fp == self._fh_path:
                            self._close_fh()
                        os.remove(fp)
                        n += 1
                except Exception:
                    pass
        except Exception:
            pass
        return n

    # ── writer thread ───────────────────────────────────────────────────────
    def _ensure_writer(self) -> None:
        if self._writer is not None and self._writer.is_alive():
            return
        with self._writer_lock:
            if self._writer is not None and self._writer.is_alive():
                return
            t = threading.Thread(target=self._drain, name="antiband-log", daemon=True)
            self._writer = t
            t.start()

    def _drain(self) -> None:
        while True:
            try:
                item = self._q.get(timeout=2.0)
            except queue.Empty:
                try:
                    if self._dirty:
                        self.flush()
                except Exception:
                    pass
                continue
            except Exception:
                return
            if item is None:
                try:
                    self.flush()
                except Exception:
                    pass
                return
            try:
                self._write(item)
            except Exception:
                pass

    def _write(self, item: Any) -> None:
        try:
            if isinstance(item, tuple):
                row, jline = item[0], item[1] if len(item) > 1 else None
            else:
                row, jline = item, None
        except Exception:
            return
        if row:
            self._append(self.path, row)
        if jline:
            self._append(self.jsonl_path, jline)

    def _append(self, path: str, data: str) -> None:
        """Ghi vào handle đang mở — 1 lần open cho cả phiên."""
        try:
            if self._fh is None or self._fh_path != path:
                self._close_fh()
                self._fh = open(path, "a", encoding="utf-8", buffering=1 << 16)
                self._fh_path = path
                try:
                    self._fh_written = os.path.getsize(path)
                except Exception:
                    self._fh_written = 0
            self._fh.write(data)
            self._fh_written += len(data)
            self._dirty = True
            now = time.time()
            if now - self._last_flush >= 1.0:
                try:
                    self._fh.flush()
                except Exception:
                    pass
                self._last_flush = now
            if self._fh_written >= max(8192, self.max_bytes):
                self._rotate(path)
        except Exception:
            self._close_fh()

    def flush(self) -> None:
        deadline = time.time() + 3.0
        while not self._q.empty() and time.time() < deadline:
            try:
                self._write(self._q.get_nowait())
            except Exception:
                break
        try:
            if self._fh is not None:
                self._fh.flush()
        except Exception:
            pass
        self._dirty = False

    # ── ghi ─────────────────────────────────────────────────────────────────
    def set_level(self, name: str) -> None:
        self._level = self._LEVELS.get(str(name).lower(), 20)

    def _flags(self) -> Tuple[float, bool, bool]:
        """Đọc config cho logger tối đa 1 lần / 5s (không đọc mỗi dòng)."""
        now = time.time()
        ts, a, j = self._flags_memo
        if now - ts < 5.0:
            return ts, a, j
        a, j = True, False
        try:
            cfg = _cfg_or_none()
            if cfg is not None:
                a = bool(cfg.get("async_log", True))
                j = bool(cfg.get("log_jsonl", True))
        except Exception:
            pass
        self._flags_memo = (now, a, j)
        return now, a, j

    def log(self, msg: str, level: str = "info", throttle: float = 0.0,
            key: str = "", extra: Optional[Dict[str, Any]] = None) -> None:
        lv = self._LEVELS.get(level, 20)
        if lv < self._level:
            return

        now = time.time()
        if throttle > 0:
            k = key or msg.split(" ", 1)[0]
            with self._lock:
                if now - self._last.get(k, 0.0) < throttle:
                    return
                self._last[k] = now
                if len(self._last) > 4096:          # chống phình bộ nhớ
                    self._last.clear()

        row = "[%s] %s %s\n" % (
            time.strftime("%Y-%m-%d %H:%M:%S"), level.upper().ljust(5), msg)

        # console: chỉ khi chạy standalone (mitmproxy tự in log của nó)
        if ctx is None:
            try:
                print("[ANTIBAND:%s] %s" % (_instance_tag(), msg), flush=True)
            except Exception:
                pass

        _, async_ok, want_jsonl = self._flags()

        jline = None
        if want_jsonl and extra is not None:
            try:
                rec = {"ts": round(now, 3), "lvl": level, "msg": msg}
                rec.update(extra)
                jline = json.dumps(rec, ensure_ascii=False) + "\n"
            except Exception:
                jline = None

        if async_ok:
            try:
                self._ensure_writer()
                self._q.put_nowait((row, jline))
                return
            except queue.Full:
                # Đĩa chậm/đầy -> BỎ dòng log. Thà mất log còn hơn treo game.
                self._dropped += 1
                return
            except Exception:
                pass
        self._write((row, jline))


_LOG = _Logger(LOG_PATH, DEFAULT_CONFIG["max_log_bytes"])

# =============================================================================
#  CONFIG (hot-reload, không cần restart proxy)
# =============================================================================


class _Config:
    def __init__(self, path: str, legacy_path: str):
        self.path = path
        self.legacy_path = legacy_path
        self._lock = threading.RLock()
        self._data: Dict[str, Any] = dict(DEFAULT_CONFIG)
        self._mtime: float = -1.0
        self._legacy_mtime: float = -1.0
        self._ts: float = 0.0
        self._next: float = 0.0          # v14: mốc được phép kiểm tra file config
        self._ensured: bool = False
        self._load(force=True)

    def _ensure_file(self) -> None:
        # v14: stat đĩa MỖI lần đọc config là lãng phí -> nhớ trạng thái
        if self._ensured:
            return
        if not os.path.exists(self.path):
            try:
                with open(self.path, "w", encoding="utf-8") as f:
                    json.dump(DEFAULT_CONFIG, f, indent=2, ensure_ascii=False)
            except Exception:
                pass
        self._ensured = True

    def _load(self, force: bool = False) -> None:
        now = time.time()
        # v14: fast-path không khoá, không stat — hàm này bị gọi RẤT nhiều
        if not force and now < self._next:
            return
        self._next = now + 3.0
        self._ts = now
        self._ensure_file()

        try:
            mt = os.path.getmtime(self.path)
        except Exception:
            mt = -1.0

        if force or mt != self._mtime:
            self._mtime = mt
            data = dict(DEFAULT_CONFIG)
            try:
                with open(self.path, "r", encoding="utf-8") as f:
                    user = json.load(f)
                if isinstance(user, dict):
                    for k, v in user.items():
                        if k in DEFAULT_CONFIG:
                            data[k] = v
                    try:
                        cver_pre = int(user.get("config_version", 0))
                    except Exception:
                        cver_pre = 0
                    # tương thích ngược v9.x
                    if user.get("block_report_endpoints") is False and cver_pre < 12:
                        user.setdefault("report_mode", "pass")
                        data["report_mode"] = "pass"

                    # ── v12 MIGRATION ────────────────────────────────────
                    # Config cũ (v10/v11) ghi report_mode="block" +
                    # block_binary_reports=true. Giữ nguyên hai cái này thì
                    # server thấy THIẾU report/healthbeat -> đúng cái cờ
                    # "Dữ liệu bất thường" mà mình muốn tránh. Nâng cấp 1 lần.
                    try:
                        cver = int(user.get("config_version", 0))
                    except Exception:
                        cver = 0
                    if cver < 12:
                        if str(data.get("report_mode", "")).lower() in ("block", "pass"):
                            data["report_mode"] = "attest"
                        data["block_binary_reports"] = False
                        data["recompute_integrity"] = True
                        data["preserve_content_encoding"] = True
                        data["message_scrub"] = True
                        data["squad_unlock"] = True
                        data["config_version"] = 12
                        try:
                            with open(self.path, "w", encoding="utf-8") as fw:
                                json.dump(data, fw, indent=2, ensure_ascii=False)
                        except Exception:
                            pass
                        try:
                            _LOG.log("CONFIG_MIGRATED v%d -> v12 (report_mode=%s)"
                                     % (cver, data["report_mode"]), level="warn")
                        except Exception:
                            pass

                    # ── v13 MIGRATION ────────────────────────────────────
                    # Bật toàn bộ nhóm chống ban-trễ + dọn log bẩn.
                    if cver < 13:
                        data["deferred_scrub"] = True
                        data["postmatch_guard"] = True
                        data["session_guard"] = True
                        data["ban_notice_scrub"] = True
                        data["ban_duration_scrub"] = True
                        data["log_wipe_on_full"] = True
                        data["log_rotate_keep"] = 0
                        data["log_max_age_hours"] = 24
                        data["pad_to_original_size"] = True
                        data["deep_severity_zero"] = True
                        data["clean_replay_on_signed_ban"] = True
                        data["max_log_bytes"] = min(
                            int(data.get("max_log_bytes") or 2097152), 2097152)
                        # log ít nhiễu hơn -> ít "dữ liệu bẩn" tích tụ
                        if str(data.get("log_level")).lower() in ("debug", "info"):
                            data["log_level"] = "warn"
                        data["config_version"] = 13
                        try:
                            with open(self.path, "w", encoding="utf-8") as fw:
                                json.dump(data, fw, indent=2, ensure_ascii=False)
                        except Exception:
                            pass
                        try:
                            _LOG.log("CONFIG_MIGRATED v%d -> v13 (offline-guard)"
                                     % (cver,), level="warn")
                        except Exception:
                            pass
                    # ── v14 MIGRATION — TURBO ────────────────────────────
                    # Chống lag / VPS treo: cache không ghi mỗi response, log
                    # gom theo lô, không parse lại JSON vừa dump.
                    if cver < 14:
                        data["cache_flush_sec"] = 30
                        data["cache_max_bytes"] = 8 * 1024 * 1024
                        data["log_queue_max"] = 16384
                        data["log_flush_sec"] = 1.0
                        data["slow_flow_warn_ms"] = 120
                        data["validate_output_json"] = False
                        data["scan_binary_max_bytes"] = 65536
                        data["skip_same_path_cache"] = True
                        data["config_version"] = 14
                        try:
                            with open(self.path, "w", encoding="utf-8") as fw:
                                json.dump(data, fw, indent=2, ensure_ascii=False)
                        except Exception:
                            pass
                        try:
                            _LOG.log("CONFIG_MIGRATED v%d -> v14 (turbo)" % (cver,),
                                     level="warn")
                        except Exception:
                            pass
            except Exception as e:
                try:
                    _LOG.log("config reload lỗi, giữ bản cũ: %s" % e, level="warn", throttle=60)
                except Exception:
                    pass
            self._data = data
            try:
                _CLASS_CACHE.clear()      # config đổi -> phân loại path phải tính lại
            except Exception:
                pass
            try:
                _LOG.max_bytes = int(data.get("max_log_bytes") or 4 * 1024 * 1024)
                _LOG.set_level(str(data.get("log_level") or "info"))
            except Exception:
                pass

        # tương thích active_mod.json
        try:
            lmt = os.path.getmtime(self.legacy_path)
        except Exception:
            lmt = -1.0
        if lmt > 0 and (force or lmt != self._legacy_mtime):
            self._legacy_mtime = lmt
            try:
                with open(self.legacy_path, "r", encoding="utf-8") as f:
                    legacy = json.load(f)
                if isinstance(legacy, dict) and "antiband" in legacy:
                    self._data["enabled"] = bool(legacy["antiband"])
            except Exception:
                pass

    def get(self, key: str, default: Any = None) -> Any:
        # v14: KHÔNG khoá + KHÔNG copy cho mỗi lần đọc (hàm này chạy vài chục
        # lần mỗi request). _data được thay nguyên khối khi config đổi.
        self._load()
        d = self._data
        try:
            return d[key]
        except KeyError:
            return default

    @property
    def data(self) -> Dict[str, Any]:
        # v14: trả thẳng bản đang dùng — chỉ đọc, không sửa. Trước đây copy
        # ~90 key cho MỖI request (và mỗi lần logger hỏi config).
        self._load()
        return self._data


_CFG = _Config(CONFIG_PATH, LEGACY_SWITCH_PATH)


def _cfg_or_none() -> Optional[_Config]:
    return globals().get("_CFG")


def _enabled() -> bool:
    if os.environ.get("ANTIBAND_DISABLED") == "1":
        return False
    return bool(_CFG.get("enabled", True))


def _report_mode(cfg: Dict[str, Any]) -> str:
    return str(cfg.get("report_mode", "attest")).lower()


def _is_discovery(cfg: Dict[str, Any]) -> bool:
    """Chế độ điều tra = CHỈ ĐỌC: không sửa body, không sửa header."""
    return bool(cfg.get("discovery_mode")) or str(cfg.get("mode")) == "discovery"


# =============================================================================
#  HOST / PATH
# =============================================================================


def _host_suffixes(cfg: Dict[str, Any]) -> Tuple[str, ...]:
    out: List[str] = list(GAME_HOST_SUFFIXES)
    for src in (cfg.get("extra_hosts") or [],
                os.environ.get("ANTIBAND_EXTRA_HOSTS", "").split(",")):
        for h in src:
            if isinstance(h, str) and h.strip():
                out.append(h.strip().lower().lstrip("."))
    # loại trùng, giữ thứ tự
    seen = set()
    uniq = []
    for s in out:
        if s not in seen:
            seen.add(s)
            uniq.append(s)
    return tuple(uniq)


def _cdn_suffixes(cfg: Dict[str, Any]) -> Tuple[str, ...]:
    out = list(CDN_HOST_SUFFIXES)
    for h in cfg.get("cdn_hosts") or []:
        if isinstance(h, str) and h.strip():
            out.append(h.strip().lower().lstrip("."))
    return tuple(out)


def _host_match(host: str, suffixes: Tuple[str, ...]) -> bool:
    h = (host or "").lower().rstrip(".")
    if not h:
        return False
    for s in suffixes:
        if h == s or h.endswith("." + s):
            return True
    return False


def _is_game_host(host: str, cfg: Dict[str, Any]) -> bool:
    if _host_match(host, tuple(
            str(x).lower() for x in (cfg.get("bypass_hosts") or []) if x)):
        return False
    return _host_match(host, _host_suffixes(cfg))


def _is_cdn_host(host: str, cfg: Dict[str, Any]) -> bool:
    return _host_match(host, _cdn_suffixes(cfg))


def _path_hit(patterns: Any, path: str) -> bool:
    try:
        low = (path or "").lower()
        for p in patterns or []:
            if isinstance(p, str) and p and p.lower() in low:
                return True
    except Exception:
        pass
    return False


# v13: cache phân loại path — regex 8 bộ trên mỗi request là lãng phí,
# với 300 request/s nó thành 2400 lần search. Cache theo path (bỏ query).
_CLASS_CACHE: Dict[str, str] = {}
_CLASS_LOCK = threading.Lock()
_CLASS_CACHE_MAX = 4096


def _classify(path: str, cfg: Dict[str, Any]) -> str:
    """report | deferred | postmatch | bannotice | inspect | squad | attest
       session | login | manifest | normal

    v12 thêm squad + attest. v13 thêm 4 nhóm sinh ra BAN TRỄ SAU KHI OFF:
    deferred (gửi bù), postmatch (chốt trận), session (đóng phiên), bannotice.
    """
    key = (path or "").split("?")[0][:300]
    try:
        hit = _CLASS_CACHE.get(key)
        if hit is not None:
            return hit
    except Exception:
        pass

    cls = _classify_uncached(key, cfg)
    try:
        with _CLASS_LOCK:
            if len(_CLASS_CACHE) >= _CLASS_CACHE_MAX:
                _CLASS_CACHE.clear()
            _CLASS_CACHE[key] = cls
    except Exception:
        pass
    return cls


def _classify_uncached(path: str, cfg: Dict[str, Any]) -> str:
    # thứ tự quan trọng: nhóm hẹp/nghiêm trọng trước
    if _path_hit(cfg.get("report_path_patterns"), path) or _RE_REPORT.search(path):
        return "report"
    if _RE_DEFERRED.search(path):
        return "deferred"
    if _RE_POSTMATCH.search(path):
        return "postmatch"
    if _RE_BANNOTICE.search(path):
        return "bannotice"
    if _path_hit(cfg.get("inspect_path_patterns"), path) or _RE_INSPECT.search(path):
        return "inspect"
    if _path_hit(cfg.get("squad_path_patterns"), path) or _RE_SQUAD.search(path):
        return "squad"
    if _path_hit(cfg.get("attest_path_patterns"), path) or _RE_ATTEST.search(path):
        return "attest"
    if _RE_MANIFEST.search(path):
        return "manifest"
    if _RE_SESSION.search(path):
        return "session"
    if _RE_LOGIN.search(path):
        return "login"
    return "normal"


# Nhóm PHẢI dọn sâu trước khi rời máy (đây là nguồn ban trễ)
_DEEP_CLASSES = {"report", "deferred", "postmatch", "inspect", "attest",
                 "squad", "session", "bannotice"}


# =============================================================================
#  BODY
# =============================================================================


def _body_of(msg, limit: int) -> Optional[bytes]:
    """Đọc body an toàn. Trả None nếu stream / quá lớn / không giải mã được."""
    try:
        if getattr(msg, "stream", False):
            try:
                cl = int(msg.headers.get("content-length") or 0)
            except Exception:
                cl = 0
            if cl <= 0 or cl > limit:
                return None
            msg.stream = False
        raw = msg.content
        if raw is None:
            return b""
        if len(raw) > limit:
            return None
        return raw
    except Exception:
        return None


def _looks_textual(raw: bytes) -> bool:
    if not raw:
        return False
    sample = raw[:4096]
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        try:
            sample[:-4].decode("utf-8")
        except Exception:
            return False
    bad = sum(1 for b in sample if b < 9 or (13 < b < 32))
    return bad <= max(1, len(sample) // 100)


def _body_kind(raw: bytes, ctype: str) -> str:
    """json | form | text | binary | empty"""
    if not raw:
        return "empty"
    ct = (ctype or "").lower()
    head = raw[:1]
    if "json" in ct or head in (b"{", b"["):
        if head in (b"{", b"[") and _looks_textual(raw):
            return "json"
        if "json" in ct:
            return "json"
    if "x-www-form-urlencoded" in ct:
        return "form"
    if head in (b"{", b"[") and _looks_textual(raw):
        return "json"
    if "text" in ct or "xml" in ct or "javascript" in ct:
        return "text"
    if _looks_textual(raw) and b"=" in raw[:256] and b"&" in raw[:512]:
        return "form"
    return "binary"


# =============================================================================
#  FLAG: nhận diện key mang nghĩa "bị phát hiện"
# =============================================================================

# Exact match sau khi chuẩn hoá (bỏ _ - . và viết thường)
_FLAG_EXACT = {
    "vpn", "isvpn", "usevpn", "hasvpn", "vpndetected", "vpnenabled",
    "proxy", "isproxy", "useproxy", "proxytype", "proxyname", "proxyhost",
    "proxyaddr", "proxyip", "proxyport", "httpproxy", "httpsproxy",
    "socksproxy", "proxydetected", "systemproxy",
    "root", "rooted", "isroot", "isrooted", "haveroot", "rootdetected",
    "supersu", "busybox",
    "emulator", "isemulator", "emulatordetected", "isemu", "emu",
    "frida", "fridadetected", "fridaversion", "fridascript", "fridaserver",
    "xposed", "xposeddetected", "xposedmodules",
    "magisk", "magiskdetected", "magiskmodules", "zygisk", "lsposed",
    "substrate", "cydia", "sileo",
    "hook", "hooked", "ishooked", "hookdetected", "hookflag",
    "debug", "debugger", "debuggable", "isdebug", "isdebugger",
    "debugdetected", "ptrace", "ptraced",
    "virtualx", "vmos", "vmdetected", "sandbox", "issandbox",
    "cloudphone", "redfinger", "clouddevice",
    "inject", "injected", "injection", "memmod", "memorymod",
    "multibox", "multiinstance", "cloneapp", "appclone", "dualapp",
    "isclone", "clonepkg",
    "gpsfake", "mocklocation", "fakegps", "mockgps",
    "mod", "modded", "modified", "tamper", "tampered", "tamperdetected",
    "abnormal", "isabnormal",
    "cheat", "cheatdetected", "ischeat", "cheatflag",
    "hack", "hackdetected", "ishack", "hackflag",
    "riskdetected", "riskflag", "untrusted",
}

# Key có giá trị là chuỗi địa chỉ / tên -> xoá trắng thay vì "0"
_FLAG_EMPTY_KEYS = {
    "proxyhost", "proxyaddr", "proxyip", "proxyname", "proxytype",
    "httpproxy", "httpsproxy", "socksproxy", "vpndetected", "vpnname",
    "fridaversion", "fridascript", "fridaserver", "xposedmodules",
    "magiskmodules", "hookname", "injectpath", "clonepkg", "clouddevice",
}

# Token mạnh: key chỉ cần CHỨA token này + value truthy là lật
_FLAG_TOKENS = (
    "vpn", "frida", "xposed", "magisk", "zygisk", "emulator", "emudetect",
    "rootdetect", "hackdetect", "cheatdetect", "inject", "multibox",
    "cloneapp", "gpsfake", "mocklocation", "hookdetect", "sandbox",
    "virtualx", "vmos", "memmod", "ptrace", "proxy", "debuggable",
)

_TRUE_VALUES = {"true", "1", "yes", "on", "y", "t", "enabled", "detected", "yes "}
_FALSE_VALUES = {"", "0", "false", "no", "off", "n", "f", "none", "null", "-1"}


_RE_NONALNUM = re.compile(r"[^a-z0-9]")

# v14: chuẩn hoá key là việc chạy nhiều nhất trong cả addon (mỗi key của mỗi
# object JSON, mỗi request). Trước đây là re.sub -> hàng nghìn lần/1 body.
# Nhớ kết quả: 99% key của game lặp lại y hệt.
_NORM_CACHE: Dict[str, str] = {}
_NORM_MAX = 8192


def _norm_key(k: Any) -> str:
    s = k if isinstance(k, str) else str(k)
    try:
        hit = _NORM_CACHE.get(s)
        if hit is not None:
            return hit
    except Exception:
        pass
    out = _RE_NONALNUM.sub("", s.lower())
    try:
        if len(_NORM_CACHE) >= _NORM_MAX:
            _NORM_CACHE.clear()
        _NORM_CACHE[s] = out
    except Exception:
        pass
    return out


def _is_flag_key(k: Any) -> bool:
    nk = _norm_key(k)
    if not nk:
        return False
    if nk in _FLAG_EXACT:
        return True
    for t in _FLAG_TOKENS:
        if t in nk:
            return True
    return False


def _flip_value(nk: str, v: Any) -> Tuple[Any, bool]:
    """Trả về (giá trị mới, có_đổi_không)."""
    if isinstance(v, bool):
        return (False, True) if v else (v, False)
    if isinstance(v, int):
        if v != 0 and -1 <= v <= 999:
            return 0, True
        return v, False
    if isinstance(v, float):
        if v != 0.0:
            return 0, True
        return v, False
    if isinstance(v, str):
        lv = v.strip().lower()
        if nk in _FLAG_EMPTY_KEYS:
            return ("", True) if v else (v, False)
        if lv in _TRUE_VALUES:
            return "0", True
        if lv in _FALSE_VALUES:
            return v, False
        # chuỗi lạ ở key cờ (vd "vpn": "socks5") -> 0
        return "0", True
    if isinstance(v, list):
        return ([], True) if v else (v, False)
    if isinstance(v, dict):
        return v, False
    return v, False


# Giá trị trông giống "danh sách bị phát hiện": ["root","vpn","frida"]
_DETECT_TOKENS = {
    "root", "vpn", "proxy", "frida", "xposed", "magisk", "zygisk",
    "emulator", "hook", "debug", "inject", "cheat", "hack", "mod",
    "tamper", "sandbox", "clone", "multibox", "virtualx", "vmos",
}


def _is_detect_list(v: Any) -> bool:
    """List mà TOÀN BỘ phần tử là tên dấu vết -> đó là danh sách detection."""
    if not isinstance(v, list) or not v or len(v) > 64:
        return False
    for x in v:
        if not isinstance(x, str):
            return False
        if x.strip().lower() not in _DETECT_TOKENS:
            return False
    return True


def _flip_value_soft(nk: str, v: Any) -> Tuple[Any, bool]:
    """Cho key khớp mờ (chỉ theo token): chỉ lật khi giá trị RÕ RÀNG là true.

    Nhờ vậy key kiểu "proxy_cache_ttl": 3600 hay "proxy_port": 8080
    không bị đập thành 0 (đập là hỏng config thật của game).
    """
    if isinstance(v, bool):
        return (False, True) if v else (v, False)
    if isinstance(v, int):
        return (0, True) if v == 1 else (v, False)
    if isinstance(v, str):
        lv = v.strip().lower()
        if lv in _TRUE_VALUES:
            return "0", True
        return v, False
    return v, False


# v13: key "mức độ" chỉ đập khi dọn sâu (deep scrub) — đường gửi báo cáo.
_SEVERITY_KEYS = {_norm_key(k) for k in (
    "detectcount", "detectioncount", "cheatcount", "hackcount",
    "violationcount", "flagcount", "abnormalcount", "suspiciouscount",
    "reportcount", "riskcount", "reportnum", "reporttimes", "violatetimes",
    "suspectcount", "severity", "risklevel", "cheatlevel", "penaltylevel",
    "warnlevel", "riskScore", "riskscore", "trustScore", "trustscore",
    "securityscore", "cheatscore", "hackscore", "violationscore",
    "abnormalscore", "detectscore", "penaltyscore", "suspiciousscore",
    "threatlevel", "suspicionlevel",
)}


# Key cờ "mơ hồ": ở API thường chúng có thể mang nghĩa khác (root = đường dẫn,
# mod = module, debug = chế độ log). Chỉ lật ở path dọn sâu, KHÔNG lật ở
# path thường — tránh tự tay tạo ra dữ liệu lệch giữa 2 endpoint.
_AMBIGUOUS_LIGHT = {"root", "mod", "debug", "hook"}


def _flip_obj(obj: Any, ctr: List[int], depth: int = 0,
              exact_only: bool = False, deep: bool = False) -> Any:
    """Lật cờ trong cây JSON.

    exact_only : chỉ lật key cờ TUYỆT ĐỐI (an toàn cho API thường).
    deep       : thêm chuẩn hoá count/score + list dấu vết.
    """
    if depth > 40:
        return obj
    if isinstance(obj, dict):
        for k in list(obj.keys()):
            v = obj[k]
            nk = _norm_key(k)
            if nk in _FLAG_EXACT and not (exact_only and nk in _AMBIGUOUS_LIGHT):
                nv, ch = _flip_value(nk, v)
                if ch:
                    obj[k] = nv
                    ctr[0] += 1
                    continue
            elif not exact_only and _is_flag_key(k):
                nv, ch = _flip_value_soft(nk, v)
                if ch:
                    obj[k] = nv
                    ctr[0] += 1
                    continue
            if _is_detect_list(v):
                obj[k] = []
                ctr[0] += 1
                continue
            if deep and nk in _SEVERITY_KEYS:
                nv, ch = _clean_score(nk, v)
                if ch:
                    obj[k] = nv
                    ctr[0] += 1
                    continue
            obj[k] = _flip_obj(v, ctr, depth + 1, exact_only, deep)
        return obj
    if isinstance(obj, list):
        return [_flip_obj(x, ctr, depth + 1, exact_only, deep) for x in obj]
    return obj


_SIGN_KEYS = {_norm_key(k) for k in (
    "sign", "signature", "sig", "checksum", "check_sum", "hash",
    "digest", "hmac", "md5", "sha1", "sha256", "authsign", "token_sign",
)}


def _looks_signed(data: Any, depth: int = 0) -> bool:
    stack: List[Any] = [data]
    guard = 0
    while stack and guard < 20000:
        guard += 1
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if _norm_key(k) in _SIGN_KEYS and isinstance(v, str) and len(v) >= 16:
                    return True
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(cur, list):
            stack.extend(x for x in cur if isinstance(x, (dict, list)))
    return False


def _loads_json(raw: bytes) -> Any:
    """Parse JSON nhanh: bytes trước, fallback utf-8-sig. None nếu hỏng."""
    try:
        return json.loads(raw)
    except Exception:
        pass
    try:
        return json.loads(raw.decode("utf-8-sig", "ignore"))
    except Exception:
        return None


def _json_valid(raw: bytes) -> bool:
    try:
        json.loads(raw.decode("utf-8-sig"))
        return True
    except Exception:
        return False


# ── Fallback: sửa ở mức byte (chỉ dùng khi body không parse được) ───────────
_KEYS_B = b"|".join(re.escape(k).encode() for k in (
    "vpn", "is_vpn", "use_vpn", "proxy", "is_proxy", "root", "rooted",
    "is_root", "is_rooted", "emulator", "is_emulator", "frida", "xposed",
    "magisk", "zygisk", "hook", "hooked", "debug", "debugger", "debuggable",
    "sandbox", "inject", "injected", "multibox", "clone_app", "gps_fake",
    "mock_location", "mod", "modded", "modified", "tamper", "tampered",
))

_RE_REQ_BOOL = re.compile(rb'("(?:' + _KEYS_B + rb')"\s*:\s*)(true|True|TRUE)')
_RE_REQ_INT = re.compile(rb'("(?:' + _KEYS_B + rb')"\s*:\s*)([1-9]\d{0,9})(\s*[,}])')


def _flip_bytes(raw: bytes) -> Tuple[bytes, int]:
    ctr = [0]

    def _b(m):
        ctr[0] += 1
        return m.group(1) + b"false"

    def _i(m):
        ctr[0] += 1
        return m.group(1) + b"0" + m.group(2)

    new = _RE_REQ_BOOL.sub(_b, raw)
    new = _RE_REQ_INT.sub(_i, new)
    return (new, ctr[0]) if new != raw else (raw, 0)


# ── JSON: parse -> duyệt cây -> ghi lại (chỉ khi thật sự có thay đổi) ───────
def _flip_json(raw: bytes, cfg: Dict[str, Any], exact_only: bool = False,
               deep: bool = False) -> Tuple[bytes, int]:
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except Exception:
        return _flip_bytes(raw)

    if not isinstance(data, (dict, list)):
        return raw, 0

    # Request có field chữ ký -> sửa là lộ / server từ chối. Không đụng.
    if cfg.get("skip_signed_requests", True) and _looks_signed(data):
        return raw, 0

    ctr = [0]
    new_obj = _flip_obj(data, ctr, 0, exact_only, deep)
    if ctr[0] <= 0:
        return raw, 0

    try:
        out = json.dumps(new_obj, ensure_ascii=False, separators=(",", ":"))
    except Exception:
        return _flip_bytes(raw)

    # Nếu format gốc đã compact và độ dài gần như không đổi -> giữ đúng kiểu
    nb = out.encode("utf-8")
    return nb, ctr[0]


_RE_FORM_FLAG = re.compile(rb"(?i)(^|&)([A-Za-z0-9_.\-]{1,64})=([^&]*)")


def _flip_form(raw: bytes) -> Tuple[bytes, int]:
    if not raw:
        return raw, 0
    ctr = [0]

    def _sub(m):
        key = m.group(2).decode("latin-1", "ignore")
        if not _is_flag_key(key):
            return m.group(0)
        ctr[0] += 1
        return m.group(1) + m.group(2) + b"=0"

    new = _RE_FORM_FLAG.sub(_sub, raw)
    return (new, ctr[0]) if new != raw else (raw, 0)


def _flip_pairs(pairs: List[Tuple[str, str]]) -> Tuple[List[Tuple[str, str]], int]:
    """Dùng cho query-string và cho test."""
    out: List[Tuple[str, str]] = []
    n = 0
    for k, v in pairs:
        if _is_flag_key(k):
            nk = _norm_key(k)
            lv = (v or "").strip().lower()
            if nk in _FLAG_EMPTY_KEYS and v:
                out.append((k, ""))
                n += 1
                continue
            if lv not in _FALSE_VALUES:
                out.append((k, "0"))
                n += 1
                continue
        out.append((k, v))
    return out, n


def _flip_query(req) -> int:
    """Lọc cờ trong query-string — giữ nguyên thứ tự tham số."""
    n = 0
    try:
        q = req.query
        for k in list(q.keys()):
            if not _is_flag_key(k):
                continue
            vals = q.get_all(k)
            if not vals:
                continue
            newpairs, _ = _flip_pairs([(k, vals[0])])
            if newpairs and newpairs[0][1] != vals[0]:
                q[k] = newpairs[0][1]
                n += 1
    except Exception:
        return n
    return n


# =============================================================================
#  RESPONSE JSON: xoá cờ ban / khoá / vi phạm
# =============================================================================

_BAN_TRUE_KEYS = {_norm_key(k) for k in (
    "banned", "isbanned", "accountbanned", "devicebanned",
    "locked", "islocked", "accountlocked", "devicelocked",
    "blocked", "isblocked", "blockedaccount",
    "penalized", "ispenalized", "suspended", "isterminated",
    "cheater", "ischeater", "blacklisted", "isblacklisted", "inblacklist",
    "flagged", "isflagged", "hasviolation", "forcelogout",
    "forceclose", "kickout", "needverify",
    "banstatus", "cheatflag", "lockflag", "hackflag", "banflag",
)}

_BAN_STR_KEYS = {_norm_key(k) for k in (
    "banreason", "lockreason", "penaltyreason", "hackreason", "cheatreason",
    "blockreason", "suspendreason", "terminatereason", "violationreason",
    "banexpiry", "lockexpiry", "banexpiretime", "lockexpiretime",
    "banduration", "lockduration", "suspendduration", "blockduration",
    "banmessage", "lockmessage", "warningmsg", "securitywarning",
    "violationtype", "punishtype", "bandesc", "lockdesc", "penaltydesc",
    "riskdesc", "bandate", "lockdate", "detectdetail", "detectinfo",
)}

_BAN_INT_KEYS = {_norm_key(k) for k in (
    "bancount", "penaltycount", "hackcount", "cheatcount", "violationcount",
    "warningcount", "risklevel", "cheatscore", "hackscore", "violationlevel",
    "securityflag", "cheatlevel", "riskscore", "trustscore", "punishlevel",
    "banlevel", "locklevel",
)}

_BAN_LIST_KEYS = {_norm_key(k) for k in (
    "banlist", "blacklist", "blocklist", "locklist", "cheatlist",
    "hacklist", "reportlist", "penaltylist", "violatelist", "devicebanlist",
    "matchmakingblacklist", "forbiddenlist", "punishlist",
)}

_STATUS_KEYS = {_norm_key(k) for k in (
    "status", "state", "accountstatus", "userstatus", "result", "flag",
    "accountstate", "loginstatus", "checkresult",
)}

_DANGEROUS_VALUES = {
    "banned", "ban", "locked", "lock", "suspended", "suspend",
    "cheater", "cheat", "blocked", "block", "penalized", "blacklisted",
    "abnormal", "terminated", "forbidden", "illegal", "hacked",
}

_NEVER_TOUCH = {_norm_key(k) for k in (
    "type", "kind", "category", "version", "name", "id", "uid", "openid",
    "server", "region", "lang", "action", "event", "method", "path",
    "zone", "platform", "channel", "os", "model", "brand",
)}

_RE_BAN_WORD = re.compile(
    r"(ban|lock|cheat|hack|violat|suspend|block|abnormal|forbidden)",
    re.IGNORECASE,
)


def _sanitize_json(data: Any, depth: int = 0) -> Tuple[Any, int]:
    if depth > 40:
        return data, 0
    count = 0

    def walk(obj: Any, d: int) -> Any:
        nonlocal count
        if d > 40:
            return obj
        if isinstance(obj, dict):
            msg = ""
            for mk in ("msg", "message", "errmsg", "errormsg", "desc", "reason"):
                v = obj.get(mk)
                if isinstance(v, str) and v:
                    msg = v
                    break
            if msg and _RE_BAN_WORD.search(msg):
                for ck in ("code", "ret", "errno", "errcode", "errorcode", "status"):
                    cv = obj.get(ck)
                    if isinstance(cv, int) and cv != 0:
                        obj[ck] = 0
                        count += 1

            for k in list(obj.keys()):
                v = obj[k]
                nk = _norm_key(k)

                if nk in _BAN_TRUE_KEYS:
                    if v is not False and v != 0 and v != "":
                        # v13: giữ đúng KIỂU gốc (int 1 -> 0, không phải False)
                        obj[k] = _clean_flag_value(v)
                        count += 1
                    continue
                if nk in _BAN_STR_KEYS:
                    if v not in ("", None, 0):
                        obj[k] = _clean_flag_value(v) if isinstance(v, (int, float)) else ""
                        count += 1
                    continue
                if nk in _BAN_INT_KEYS:
                    if isinstance(v, (int, float)) and not isinstance(v, bool):
                        nv, ch = _clean_score(nk, v)
                        if ch:
                            obj[k] = nv
                            count += 1
                    continue
                if nk in _BAN_LIST_KEYS and isinstance(v, list):
                    if v:
                        obj[k] = []
                        count += 1
                    continue

                if isinstance(v, str):
                    lv = v.strip().lower()
                    if (lv in _DANGEROUS_VALUES and nk not in _NEVER_TOUCH
                            and (nk in _STATUS_KEYS or "status" in nk or "state" in nk)):
                        obj[k] = "normal"
                        count += 1
                        continue

                obj[k] = walk(v, d + 1)
            return obj

        if isinstance(obj, list):
            return [walk(x, d + 1) for x in obj]

        return obj

    return walk(data, depth), count


# =============================================================================
#  BINARY: quét marker (log) và che marker (tuỳ chọn)
# =============================================================================

_BIN_MARKERS = (
    b"ANTICHEAT", b"AntiCheat", b"anti_cheat", b"ANOGS", b"anogs",
    b"CHEATER", b"Cheater", b"BANNED", b"LOCKED", b"TAMPERED", b"MODDED",
    b"INJECTION", b"HOOK_DETECTED", b"SECURITY_BREACH", b"EMULATOR_DETECTED",
    b"Frida", b"frida", b"magisk", b"xposed", b"vpn", b"VPN", b"rooted",
    b"ban_flag", b"lock_flag", b"hack_flag", b"cheat_flag",
)

_BIN_PATTERNS_MASK = (
    b"ANTICHEAT", b"AntiCheat", b"anti_cheat", b"CHEATER", b"Cheater",
    b"BANNED", b"LOCKED", b"TAMPERED", b"MODDED", b"INJECTION",
    b"HOOK_DETECTED", b"SECURITY_BREACH", b"EMULATOR_DETECTED",
    b"ban_flag", b"lock_flag", b"hack_flag", b"cheat_flag",
)

_BIN_MAGIC = (
    b"\xAB\xCD\xEF", b"\xDE\xAD\xBE\xEF", b"\xCA\xFE\xBA\xBE",
    b"\xBA\xAD\xF0\x0D", b"\xFE\xED\xFA\xCE",
)


def _scan_binary(raw: bytes) -> List[str]:
    """Tìm marker nhị phân. Chỉ đọc, KHÔNG sửa body."""
    found: List[str] = []
    if not raw:
        return found
    sample = raw[:262144]
    low = sample.lower()
    seen = set()
    for m in _BIN_MARKERS:
        lm = m.lower()
        if lm in low and lm not in seen:
            seen.add(lm)
            found.append(m.decode("latin-1", "ignore"))
        if len(found) >= 12:
            break
    return found


def _mask_binary(raw: bytes) -> Tuple[bytes, int]:
    """Che marker, giữ nguyên 100% độ dài byte (protobuf không lệch field)."""
    out = bytearray(raw)
    count = 0
    for pat in _BIN_PATTERNS_MASK:
        idx = 0
        while True:
            pos = out.find(pat, idx)
            if pos < 0:
                break
            out[pos:pos + len(pat)] = b"_" * len(pat)
            count += 1
            idx = pos + len(pat)
    for pat in _BIN_MAGIC:
        idx = 0
        while True:
            pos = out.find(pat, idx)
            if pos < 0:
                break
            out[pos:pos + len(pat)] = b"\x00" * len(pat)
            count += 1
            idx = pos + len(pat)
    return (bytes(out) if count else raw), count


# =============================================================================
#  HEADERS
# =============================================================================


def _drop(headers, names) -> int:
    n = 0
    for h in names:
        try:
            if h in headers:
                del headers[h]
                n += 1
        except Exception:
            pass
    return n


def _drop_proxy_via(headers) -> int:
    n = 0
    try:
        for k in list(headers.keys()):
            if k.lower() != "via":
                continue
            if _RE_PROXY_SIG.search(headers.get(k, "")):
                del headers[k]
                n += 1
    except Exception:
        pass
    return n


def _scrub_server_header(headers) -> int:
    try:
        srv = headers.get("server")
        if srv and _RE_PROXY_SIG.search(srv):
            del headers["server"]
            return 1
    except Exception:
        pass
    return 0


def _dedupe(headers) -> int:
    """Gộp header trùng tên, GIỮ bản đầu tiên (v10 xoá luôn cả bản gốc)."""
    n = 0
    try:
        seen = set()
        dups: List[Tuple[str, str]] = []
        for k, v in headers.items(multi=True):
            kl = k.lower()
            if kl in seen:
                dups.append((k, v))
            else:
                seen.add(kl)
        for k, v in dups:
            try:
                keep = headers.get(k)
                headers.set_all(k, [keep] if keep is not None else [])
                n += 1
            except Exception:
                pass
    except Exception:
        pass
    return n


# =============================================================================
#  CACHE RESPONSE THẬT (replay cho endpoint report)
# =============================================================================


class _MockCache:
    """Học response THẬT của endpoint report để replay (tránh 200 giả lệch schema).

    v14 TURBO: `put()` CHỈ ghi vào RAM và bật cờ dirty. Việc ghi file do
    thread nền làm mỗi `cache_flush_sec` giây.
    v13 ghi lại TOÀN BỘ file cache sau MỖI response (đo thật: 15MB/lần,
    ~57ms mỗi lần khi cache đầy) -> đây chính là nguyên nhân "chơi một lúc
    là lag, VPS đơ phải restart".
    """

    def __init__(self, tag: str, max_entries: int = 200, max_body: int = 65536):
        self.path = os.path.join(_DIR, "mockcache-%s.json" % tag)
        self.max_entries = max_entries
        self.max_body = max_body
        self._lock = threading.RLock()
        self._data: Dict[str, Dict[str, Any]] = {}
        self._dirty = False
        self._total = 0
        self._cap = 4 * 1024 * 1024
        self._load()

    def _load(self) -> None:
        try:
            if os.path.exists(self.path):
                # v14: file cache của bản cũ có thể phình vài chục MB. Đọc nó
                # lúc khởi động = treo proxy vài giây -> bỏ, học lại từ đầu.
                try:
                    if os.path.getsize(self.path) > max(1 << 20, self._cap * 2):
                        return
                except Exception:
                    pass
                with open(self.path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict):
                    self._data = d
                    self._total = sum(len((v or {}).get("b") or "")
                                      for v in d.values())
        except Exception:
            self._data = {}
            self._total = 0

    def _save(self) -> None:
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self._data, f)
            os.replace(tmp, self.path)
        except Exception:
            pass

    @staticmethod
    def key(host: str, path: str) -> str:
        return "%s%s" % ((host or "").lower(), (path or "").split("?")[0])

    def get(self, host: str, path: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._data.get(self.key(host, path))

    def put(self, host: str, path: str, status: int, ctype: str, body: bytes) -> None:
        if not body or len(body) > self.max_body:
            return
        if status < 200 or status >= 300:
            return
        try:
            b64s = base64.b64encode(body).decode("ascii")
        except Exception:
            return
        k = self.key(host, path)
        with self._lock:
            old = self._data.get(k)
            if old is not None and old.get("b") == b64s:
                return                     # y hệt bản cũ -> khỏi động vào
            if len(b64s) > self._cap:
                return
            self._evict(len(b64s))
            self._data[k] = {"s": status,
                             "ct": ctype or "application/json",
                             "b": b64s}
            self._total += len(b64s)
            self._dirty = True             # KHÔNG ghi đĩa ở đây (v14)

    def _evict(self, need: int) -> None:
        while self._data and (len(self._data) >= self.max_entries
                              or self._total + need > self._cap):
            kk = next(iter(self._data))
            old = self._data.pop(kk, None)
            if old:
                self._total -= len(old.get("b") or "")

    def flush(self) -> None:
        """Ghi ra đĩa NGOÀI lock: request khác không phải chờ lúc dump cache."""
        with self._lock:
            if not self._dirty:
                return
            snap = dict(self._data)
            self._dirty = False
        okk = False
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(snap, f)
            os.replace(tmp, self.path)
            okk = True
        except Exception:
            okk = False
        if not okk:
            with self._lock:
                self._dirty = True


# =============================================================================
#  STATS
# =============================================================================


class _Stats:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.counters: Counter = Counter()
        self.hosts: Counter = Counter()
        self.paths: Counter = Counter()
        self.connects: Counter = Counter()
        self.ts = time.time()

    def bump(self, name: str, n: int = 1) -> None:
        with self._lock:
            self.counters[name] += n

    def host(self, host: str) -> None:
        with self._lock:
            self.hosts[host] += 1

    def path(self, key: str) -> None:
        with self._lock:
            if len(self.paths) < 5000:
                self.paths[key] += 1

    def connect(self, host: str) -> None:
        with self._lock:
            self.connects[host] += 1

    def snapshot(self) -> Tuple[Dict[str, int], List[Tuple[str, int]],
                                List[Tuple[str, int]], List[str]]:
        with self._lock:
            c = dict(self.counters)
            top_hosts = self.hosts.most_common(15)
            top_paths = self.paths.most_common(20)
            pinned = [h for h, n in self.connects.items()
                      if n >= 5 and self.hosts.get(h, 0) == 0]
        return c, top_hosts, top_paths, pinned

    def summary(self) -> str:
        c, hosts, paths, pinned = self.snapshot()
        if not c and not hosts:
            return ""
        parts = ["stats: " + " ".join("%s=%d" % (k, v) for k, v in sorted(c.items()))]
        if hosts:
            parts.append("hosts: " + ", ".join("%s(%d)" % (h, n) for h, n in hosts[:8]))
        if paths:
            parts.append("paths: " + ", ".join("%s(%d)" % (p, n) for p, n in paths[:8]))
        if pinned:
            parts.append("CẢNH BÁO pinning (CONNECT nhưng không giải mã được): "
                         + ", ".join(pinned[:8]))
        try:
            ss = _SESSION.snapshot()
            if ss:
                parts.append(ss)
        except Exception:
            pass
        return " | ".join(parts)


_STATS = _Stats()
_CACHE: Optional[_MockCache] = None
_CACHE_FLUSHER: Optional[threading.Thread] = None


# ── v14: ghi cache xuống đĩa theo LÔ ở thread nền ───────────────────────────
# Không thread nào trên đường request được phép chạm đĩa nữa.
def _flush_caches() -> int:
    n = 0
    for name in ("_CACHE", "_CLEAN"):
        c = globals().get(name)
        if c is None:
            continue
        try:
            c.flush()
            n += 1
        except Exception:
            pass
    return n


def _cache_flush_loop() -> None:
    while True:
        try:
            gap = int(_CFG.get("cache_flush_sec") or 30)
        except Exception:
            gap = 30
        try:
            time.sleep(max(5.0, float(gap)))
        except Exception:
            time.sleep(30.0)
        try:
            _flush_caches()
        except Exception:
            pass


def _start_cache_flusher() -> None:
    global _CACHE_FLUSHER
    if _CACHE_FLUSHER is not None and _CACHE_FLUSHER.is_alive():
        return
    try:
        t = threading.Thread(target=_cache_flush_loop, name="antiband-cache",
                             daemon=True)
        _CACHE_FLUSHER = t
        t.start()
    except Exception:
        pass


def _cache() -> _MockCache:
    global _CACHE
    if _CACHE is None:
        c = _MockCache(_instance_tag())
        try:
            cap = int(_CFG.get("cache_max_bytes") or 0)
            if cap > 0:
                c._cap = max(512 * 1024, cap // 2)
        except Exception:
            pass
        _CACHE = c
        _start_cache_flusher()
    return _CACHE


# =============================================================================
#  v13: CACHE RESPONSE "SẠCH" — dùng khi body bị KÝ mà lại chứa phán quyết ban
# =============================================================================


class _CleanCache:
    """Lưu response SẠCH gần nhất của từng path (không có câu ban / cờ ban).

    Khi server trả phán quyết ban trong một body CÓ CHỮ KÝ, không thể sửa
    (sửa là sai chữ ký -> client biết bị can thiệp), cũng không thể để nguyên
    (client hiện màn ban 7 ngày). Cách sạch nhất: phát lại body sạch đã học
    của đúng path đó.

    v14 TURBO: chỉ ghi RAM, ghi đĩa theo lô ở thread nền (như _MockCache).
    """

    def __init__(self, tag: str, max_entries: int = 300, max_body: int = 131072):
        self.path = os.path.join(_DIR, "cleanresp-%s.json" % tag)
        self.max_entries = max_entries
        self.max_body = max_body
        self._lock = threading.RLock()
        self._data: Dict[str, Dict[str, Any]] = {}
        self._dirty = False
        self._total = 0
        self._cap = 4 * 1024 * 1024
        self._load()

    def _load(self) -> None:
        try:
            if os.path.exists(self.path):
                # v14: file cache của bản cũ có thể phình vài chục MB. Đọc nó
                # lúc khởi động = treo proxy vài giây -> bỏ, học lại từ đầu.
                try:
                    if os.path.getsize(self.path) > max(1 << 20, self._cap * 2):
                        return
                except Exception:
                    pass
                with open(self.path, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict):
                    self._data = d
                    self._total = sum(len((v or {}).get("b") or "")
                                      for v in d.values())
        except Exception:
            self._data = {}
            self._total = 0

    def _save(self) -> None:
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self._data, f)
            os.replace(tmp, self.path)
        except Exception:
            pass

    @staticmethod
    def key(host: str, path: str) -> str:
        return "%s%s" % ((host or "").lower(), (path or "").split("?")[0])

    def get(self, host: str, path: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._data.get(self.key(host, path))

    def put(self, host: str, path: str, status: int, ctype: str, body: bytes) -> None:
        if not body or len(body) > self.max_body:
            return
        if status < 200 or status >= 300:
            return
        try:
            b64s = base64.b64encode(body).decode("ascii")
        except Exception:
            return
        k = self.key(host, path)
        with self._lock:
            old = self._data.get(k)
            if old is not None and old.get("b") == b64s:
                return                     # bản sạch không đổi -> khỏi ghi
            if len(b64s) > self._cap:
                return
            self._evict(len(b64s))
            self._data[k] = {"s": status,
                             "ct": ctype or "application/json",
                             "b": b64s}
            self._total += len(b64s)
            self._dirty = True

    def _evict(self, need: int) -> None:
        while self._data and (len(self._data) >= self.max_entries
                              or self._total + need > self._cap):
            kk = next(iter(self._data))
            old = self._data.pop(kk, None)
            if old:
                self._total -= len(old.get("b") or "")

    def flush(self) -> None:
        """Ghi ra đĩa NGOÀI lock: request khác không phải chờ lúc dump cache."""
        with self._lock:
            if not self._dirty:
                return
            snap = dict(self._data)
            self._dirty = False
        okk = False
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(snap, f)
            os.replace(tmp, self.path)
            okk = True
        except Exception:
            okk = False
        if not okk:
            with self._lock:
                self._dirty = True


_CLEAN: Optional[_CleanCache] = None


def _clean_cache() -> _CleanCache:
    global _CLEAN
    if _CLEAN is None:
        c = _CleanCache(_instance_tag())
        try:
            cap = int(_CFG.get("cache_max_bytes") or 0)
            if cap > 0:
                c._cap = max(512 * 1024, cap // 2)
        except Exception:
            pass
        _CLEAN = c
        _start_cache_flusher()
    return _CLEAN


# =============================================================================
#  v13: TRẠNG THÁI PHIÊN / TRẬN — để biết "vừa chơi xong"
# =============================================================================


class _Session:
    """Theo dõi: vừa kết thúc trận? đang trong cửa sổ hậu trận?

    Đây là mảnh ghép còn thiếu của v12. Ban 7 ngày không rơi lúc đang chơi,
    nó rơi khi server xử lý batch gửi sau trận. Biết "vừa xong trận" cho phép
    dọn sâu đúng khoảng thời gian nguy hiểm nhất.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last_end = 0.0
        self._matches = 0
        self._deferred = 0
        self._session_closed = 0.0

    def mark_match_end(self) -> None:
        with self._lock:
            self._last_end = time.time()
            self._matches += 1

    def note_deferred(self) -> None:
        with self._lock:
            self._deferred += 1

    def mark_session_close(self) -> None:
        with self._lock:
            self._session_closed = time.time()

    def in_postmatch(self, window: int) -> bool:
        if window <= 0:
            return False
        with self._lock:
            return self._last_end > 0 and (time.time() - self._last_end) <= window

    def snapshot(self) -> str:
        with self._lock:
            if not self._matches and not self._deferred:
                return ""
            age = int(time.time() - self._last_end) if self._last_end else -1
            return ("session: matches=%d deferred=%d last_end=%ss_ago"
                    % (self._matches, self._deferred, age))


_SESSION = _Session()


# =============================================================================
#  DISCOVERY
# =============================================================================


class _Discovery:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: Dict[str, Dict[str, Any]] = {}
        self.enabled = False

    def _path(self) -> str:
        return os.path.join(_DIR, "discovery-%s.jsonl" % _instance_tag())

    def record(self, rec: Dict[str, Any]) -> None:
        key = "%s %s" % (rec.get("host", ""), rec.get("path", "")[:160])
        with self._lock:
            ent = self._seen.get(key)
            if ent is None:
                self._seen[key] = {"n": 1, "rec": rec}
            else:
                ent["n"] += 1
        try:
            with self._lock:
                with open(self._path(), "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def dump_summary(self) -> None:
        with self._lock:
            if not self._seen:
                return
            rows = sorted(((e["n"], k, e["rec"]) for k, e in self._seen.items()),
                          reverse=True)
        try:
            out = os.path.join(_DIR, "discovery-summary-%s.txt" % _instance_tag())
            with open(out, "w", encoding="utf-8") as f:
                f.write("ANTIBAND v%s — discovery summary (%s)\n"
                        % (VERSION, time.strftime("%Y-%m-%d %H:%M:%S")))
                f.write("%-6s %-45s %-8s %-10s %s\n"
                        % ("COUNT", "HOST", "METHOD", "SIZE", "PATH"))
                for n, _k, rec in rows[:500]:
                    f.write("%-6d %-45s %-8s %-10s %s\n" % (
                        n, rec.get("host", "")[:45], rec.get("method", ""),
                        rec.get("len", ""), rec.get("path", "")[:160]))
                    if rec.get("markers"):
                        f.write("       markers: %s\n" % ",".join(rec["markers"]))
            _LOG.log("discovery summary -> %s (%d endpoint)" % (out, len(rows)))
        except Exception as e:
            _LOG.log("discovery dump lỗi: %s" % e, level="warn")


_DISC = _Discovery()


# =============================================================================
#  v12: MESSAGE SCRUB — câu thông báo chặn/ban (VN + EN)
# =============================================================================

# Các cụm này xuất hiện nguyên văn trong popup lỗi của game. Khớp KHÔNG dấu
# để "Dữ liệu bất thường" và "du lieu bat thuong" cùng bắt được.
_BAN_PHRASES = (
    "phần mềm thứ 3", "phần mềm thứ ba", "phần mềm ngoài", "phần mềm lạ",
    "dữ liệu bất thường", "dữ liệu không hợp lệ", "dữ liệu sai",
    "không thể gia nhập", "không thể tham gia", "không thể vào",
    "đang thành lập có dấu hiệu", "dấu hiệu sử dụng",
    "vi phạm", "gian lận", "sử dụng phần mềm", "bị phát hiện",
    "bị chặn", "bị khóa", "bị khoá", "khóa tài khoản", "khoá tài khoản",
    "tài khoản bị", "thiết bị bị", "cấm tham gia", "từ chối",
    "third party", "third-party", "thirdparty", "3rd party",
    "abnormal", "unusual", "suspicious", "irregular", "invalid data",
    "cannot join", "can not join", "unable to join", "blocked",
    "banned", "suspended", "terminated", "violation", "cheat",
    "hack", "modded", "tampered", "unauthorized", "illegal",
    "not allowed", "forbidden", "denied",
)

# Key chứa câu thông báo
_MSG_KEYS = (
    "msg", "message", "errmsg", "err_msg", "errormsg", "error_msg",
    "errormessage", "desc", "description", "reason", "banreason",
    "lockreason", "blockreason", "tiptext", "tips", "notice", "notify",
    "warning", "warntext", "alert", "alertmsg", "toast", "errordesc",
    "detailmsg", "resultmsg", "respmessage", "resmsg", "extmsg",
    "errordetail", "detail", "submsg",
)

# Key mã kết quả — chỉ đập 0 khi CÙNG object có câu ban
_CODE_KEYS = (
    "code", "ret", "retcode", "errno", "errcode", "errorcode", "error_code",
    "rescode", "respcode", "resultcode", "subcode", "result", "status",
    "state", "flag", "resp", "returncode",
)

# Key điểm rủi ro — hạ về 0/100
_RISK_KEYS = {
    _norm_key(k) for k in (
        "riskscore", "risklevel", "trustscore", "securitylevel",
        "cheatscore", "hackscore", "violationscore", "abnormalscore",
        "detectscore", "penaltyscore", "suspiciousscore", "threatlevel",
    )
}

# Key boolean "được vào đội" — bật lên
_JOIN_TRUE_KEYS = {
    _norm_key(k) for k in (
        "canjoin", "can_join", "joinable", "allowjoin", "allow_join",
        "isallow", "isallowed", "isjoinable", "joinenable", "join_enable",
        "enablejoin", "canenter", "can_enter", "allowenter", "enterable",
        "isvalid", "ispass", "ispassed", "allowed", "permit", "permitted",
        "qualified", "eligible", "accepted", "joinstatus",
    )
}

# Key boolean "bị chặn vào đội" — tắt đi
_JOIN_FALSE_KEYS = {
    _norm_key(k) for k in (
        "cannotjoin", "cannot_join", "joinblocked", "blockjoin", "joindenied",
        "denyjoin", "isdenied", "denied", "reject", "rejected", "isrejected",
        "refuse", "refused", "forbid", "forbidden", "banjoin", "joinban",
        "isblocked", "isblockedjoin", "closed", "isclosed", "full",
        "needverify", "needcheck", "pending", "waiting", "restricted",
    )
}

# Key giải thích lý do — xoá trắng
_JOIN_REASON_KEYS = {
    _norm_key(k) for k in (
        "joinreason", "blockreason", "denyreason", "rejectreason",
        "reason", "msg", "message", "desc", "description", "tip",
    )
}


_DEACCENT_CACHE: Dict[str, str] = {}


def _deaccent(text: str) -> str:
    """Bỏ dấu tiếng Việt để so khớp 2 chiều (có dấu / không dấu)."""
    hit = _DEACCENT_CACHE.get(text)
    if hit is not None:
        return hit
    try:
        s = unicodedata.normalize("NFD", text)
        s = "".join(ch for ch in s if unicodedata.category(ch) != "Mn")
        out = s.replace("đ", "d").replace("Đ", "D").lower()
    except Exception:
        out = text.lower()
    try:
        if len(_DEACCENT_CACHE) >= 4096:
            _DEACCENT_CACHE.clear()
        _DEACCENT_CACHE[text] = out
    except Exception:
        pass
    return out


# v14: bảng câu ban được chuẩn hoá MỘT LẦN lúc khởi động.
# v13 gọi _deaccent() cho từng câu trong _BAN_PHRASES ở MỖI chuỗi của MỖI
# response -> vài nghìn lần normalize Unicode/1 phút. Đây là một trong
# những chỗ làm game giật khi mở bảng/sảnh.
_BAN_PLAIN: Tuple[str, ...] = ()
_BAN_FLAT: Tuple[str, ...] = ()
_BAN_MSG_CACHE: Dict[str, bool] = {}


def _ban_tables() -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
    global _BAN_PLAIN, _BAN_FLAT
    if not _BAN_PLAIN:
        plain = []
        flat = []
        for p in _BAN_PHRASES:
            pl = p.lower()
            plain.append(pl)
            try:
                pf = _deaccent(p)
            except Exception:
                pf = ""
            if pf:
                flat.append(pf)
        _BAN_PLAIN = tuple(plain)
        _BAN_FLAT = tuple(flat)
    return _BAN_PLAIN, _BAN_FLAT


def _is_ban_message(text: str) -> bool:
    if not isinstance(text, str) or not text:
        return False
    hit = _BAN_MSG_CACHE.get(text)
    if hit is not None:
        return hit

    plain, flat = _ban_tables()
    low = text.lower()
    res = False
    for pl in plain:
        if pl in low:
            res = True
            break
    if not res:
        # câu không dấu ("du lieu bat thuong") phải khớp bảng đã bỏ dấu.
        # Chuỗi ASCII thì lower() chính là bản bỏ dấu -> khỏi normalize Unicode.
        f = low if text.isascii() else _deaccent(text)
        for pf in flat:
            if pf in f:
                res = True
                break
    try:
        if len(text) <= 512:
            if len(_BAN_MSG_CACHE) >= 4096:
                _BAN_MSG_CACHE.clear()
            _BAN_MSG_CACHE[text] = res
    except Exception:
        pass
    return res


_MSG_KEY_NORM = {_norm_key(x) for x in _MSG_KEYS}
_CODE_KEY_NORM = {_norm_key(x) for x in _CODE_KEYS}

# v13: key THỜI HẠN ban. Chỉ coi là thời hạn khi key có cả 2 phần:
#   (ban|lock|punish|restrict|suspend|block) + (dur|time|date|expire|remain|end...)
# Nhờ vậy KHÔNG đụng "expireTime" của token/session (đụng là hỏng đăng nhập).
_BAN_SCOPE_TOKENS = ("ban", "lock", "punish", "penalt", "restrict",
                     "suspend", "block")
_TIMEISH_TOKENS = ("dur", "time", "date", "expire", "remain", "left",
                   "end", "ttl", "second", "day", "hour")

# key thời hạn chung, chỉ xoá khi CÙNG object đã dính ban
_GENERIC_TIME_KEYS = {_norm_key(k) for k in (
    "duration", "time", "seconds", "expire", "expiretime", "expire_time",
    "endtime", "end_time", "enddate", "end_date", "remain", "remaining",
    "lefttime", "left_time", "ttl", "days", "day", "hours", "banttl",
)}


def _is_ban_time_key(nk: str) -> bool:
    if not any(t in nk for t in _BAN_SCOPE_TOKENS):
        return False
    return any(t in nk for t in _TIMEISH_TOKENS)


def _is_status_key(nk: str) -> bool:
    return (nk in _STATUS_KEYS) or ("status" in nk) or ("state" in nk)


def _clean_score(nk: str, v: Any) -> Tuple[Any, bool]:
    """Điểm rủi ro -> 0; điểm TIN CẬY -> 100 (v12 đập trustScore về 0 là SAI:
    0 = mất tin nhiệm = tự tố cáo mình)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return v, False
    if "trust" in nk:
        if v < 100:
            return 100, True
        return v, False
    if v != 0:
        return 0, True
    return v, False


def _clean_flag_value(v: Any) -> Any:
    """Giữ nguyên KIỂU dữ liệu khi hạ cờ (đổi int -> "" là client parse lỗi)."""
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return 0
    if isinstance(v, float):
        return 0
    if isinstance(v, str):
        return "0"
    return False


def _clean_time_value(v: Any) -> Any:
    if isinstance(v, bool):
        return False
    if isinstance(v, (int, float)):
        return 0
    if isinstance(v, str):
        st = v.strip()
        if st.isdigit():
            return "0"
        return ""
    return v


def _scrub_messages(obj: Any, cfg: Dict[str, Any], depth: int = 0,
                    ctr: Optional[List[int]] = None) -> Tuple[Any, int, bool]:
    """Dọn câu ban/abnormal ở MỌI nhánh. Trả (obj, số_field, có_dính_ban).

    v13 sửa 3 lỗi của v12:
      - đập trustScore về 0 (tự tố cáo) -> giờ đặt 100;
      - đổi kiểu int -> "" khi hạ cờ -> giờ giữ đúng kiểu;
      - thay chuỗi "banned" ở MỌI key (kể cả nickname) -> giờ chỉ key status.
    Thêm: xoá HẠN BAN (7 ngày) và mọi key thời hạn đi kèm phán quyết.
    """
    if ctr is None:
        ctr = [0]
    if depth > 40:
        return obj, 0, False

    ok_val = str(cfg.get("msg_ok_value") or "OK")
    risk_zero = bool(cfg.get("risk_zero", True))
    time_scrub = bool(cfg.get("ban_duration_scrub", True))

    if isinstance(obj, dict):
        flagged = False

        # 1) câu thông báo ban (VN + EN)
        for k in list(obj.keys()):
            v = obj[k]
            if not isinstance(v, str):
                continue
            nk = _norm_key(k)
            if (nk not in _MSG_KEY_NORM and "reason" not in nk
                    and "msg" not in nk and "desc" not in nk
                    and "notice" not in nk and "tip" not in nk):
                continue
            if len(v) > 400:
                continue
            if _is_ban_message(v):
                obj[k] = ok_val
                flagged = True
                ctr[0] += 1

        # 2) trạng thái dạng chuỗi — CHỈ ở key status/state/result
        for k in list(obj.keys()):
            v = obj[k]
            if not isinstance(v, str):
                continue
            nk = _norm_key(k)
            if not _is_status_key(nk):
                continue
            lv = v.strip().lower()
            if lv in _DANGEROUS_VALUES:
                obj[k] = "normal"
                flagged = True
                ctr[0] += 1

        # 3) boolean / chuỗi / list ban + điểm rủi ro
        for k in list(obj.keys()):
            nk = _norm_key(k)
            v = obj[k]

            if nk in _BAN_TRUE_KEYS:
                if v is not False and v != 0 and v != "":
                    obj[k] = _clean_flag_value(v)
                    flagged = True
                    ctr[0] += 1
                continue

            if nk in _BAN_STR_KEYS:
                if v not in ("", None, 0):
                    obj[k] = _clean_flag_value(v) if isinstance(v, (int, float)) else ""
                    flagged = True
                    ctr[0] += 1
                continue

            if nk in _BAN_INT_KEYS:
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    nv, ch = _clean_score(nk, v)
                    if ch:
                        obj[k] = nv
                        flagged = True
                        ctr[0] += 1
                continue

            if nk in _BAN_LIST_KEYS and isinstance(v, list):
                if v:
                    obj[k] = []
                    flagged = True
                    ctr[0] += 1
                continue

            if risk_zero and nk in _RISK_KEYS:
                nv, ch = _clean_score(nk, v)
                if ch:
                    obj[k] = nv
                    flagged = True
                    ctr[0] += 1
                continue

            # v13: HẠN BAN (banDuration=604800, banEndTime=<ts>...)
            if time_scrub and _is_ban_time_key(nk):
                if v not in ("", None, 0, False):
                    obj[k] = _clean_time_value(v)
                    ctr[0] += 1
                continue

        # 4) đệ quy — con dính ban thì cha cũng phải sạch code
        for k in list(obj.keys()):
            v = obj[k]
            if isinstance(v, (dict, list)):
                nv, _n, cf = _scrub_messages(v, cfg, depth + 1, ctr)
                obj[k] = nv
                if cf:
                    flagged = True

        # 5) cha dính ban -> đập code CÙNG CẤP + xoá thời hạn chung
        if flagged:
            for k in list(obj.keys()):
                nk = _norm_key(k)
                if nk in _CODE_KEY_NORM:
                    v = obj[k]
                    if isinstance(v, bool):
                        continue
                    if isinstance(v, (int, float)) and v != 0:
                        obj[k] = 0
                        ctr[0] += 1
                    elif isinstance(v, str) and v.strip() not in ("", "0", "ok", "OK", "success"):
                        obj[k] = "0"
                        ctr[0] += 1
                    continue
                if time_scrub and nk in _GENERIC_TIME_KEYS:
                    v = obj[k]
                    if v not in ("", None, 0, False):
                        obj[k] = _clean_time_value(v)
                        ctr[0] += 1

        return obj, ctr[0], flagged

    if isinstance(obj, list):
        flagged = False
        out = []
        for x in obj:
            nx, _n, cf = _scrub_messages(x, cfg, depth + 1, ctr)
            out.append(nx)
            flagged = flagged or cf
        return out, ctr[0], flagged

    return obj, 0, False


def _unlock_join(obj: Any, depth: int = 0) -> Tuple[Any, int]:
    """Bật cờ cho phép vào đội, xoá lý do chặn. Duyệt toàn cây."""
    if depth > 40:
        return obj, 0
    n = 0
    if isinstance(obj, dict):
        for k in list(obj.keys()):
            v = obj[k]
            nk = _norm_key(k)
            if isinstance(v, bool):
                if nk in _JOIN_TRUE_KEYS and not v:
                    obj[k] = True
                    n += 1
                elif nk in _JOIN_FALSE_KEYS and v:
                    obj[k] = False
                    n += 1
            elif isinstance(v, int) and not isinstance(v, bool):
                if nk in _JOIN_TRUE_KEYS and v == 0:
                    obj[k] = 1
                    n += 1
                elif nk in _JOIN_FALSE_KEYS and v != 0:
                    obj[k] = 0
                    n += 1
            elif isinstance(v, str):
                if nk in _JOIN_TRUE_KEYS and v.strip().lower() in _FALSE_VALUES:
                    obj[k] = "1"
                    n += 1
                elif nk in _JOIN_FALSE_KEYS and v.strip().lower() in _TRUE_VALUES:
                    obj[k] = "0"
                    n += 1
            if isinstance(v, (dict, list)):
                nv, c = _unlock_join(v, depth + 1)
                obj[k] = nv
                n += c
        return obj, n
    if isinstance(obj, list):
        for i, x in enumerate(obj):
            if isinstance(x, (dict, list)):
                nx, c = _unlock_join(x, depth + 1)
                obj[i] = nx
                n += c
    return obj, n


# =============================================================================
#  v12: BODY / ENCODING / INTEGRITY
# =============================================================================


def _pad_like(new: bytes, orig_len: int, kind: str, cfg: Dict[str, Any]) -> bytes:
    """Đệm khoảng trắng cuối JSON cho content-length BẰNG ĐÚNG bản gốc.

    JSON parser bỏ qua whitespace phía sau -> server đọc y như cũ, nhưng
    content-length không lệch -> không lộ dấu "body đã bị can thiệp".
    Chỉ áp cho JSON; KHÔNG áp cho form (đệm là hỏng value cuối).
    """
    try:
        if not cfg.get("pad_to_original_size", True) or kind != "json":
            return new
        if orig_len <= 0 or len(new) >= orig_len:
            return new
        need = orig_len - len(new)
        if need > 2 * 1024 * 1024:
            return new
        return new + b" " * need
    except Exception:
        return new


def _encoding_of(resp) -> str:
    try:
        return (resp.headers.get("content-encoding") or "").strip().lower()
    except Exception:
        return ""


def _set_response_body(resp, body: bytes, keep_encoding: bool) -> bool:
    """Gán body mới, NÉN LẠI đúng thuật toán gốc nếu có.

    v11 dùng `resp.content = ...` -> mitmproxy tự xoá content-encoding.
    Response từ 40KB còn 8KB không nén = khác biệt rõ so với máy thật.
    """
    enc = _encoding_of(resp)
    try:
        if keep_encoding and enc:
            out = None
            if "gzip" in enc:
                import gzip as _gz
                out = _gz.compress(body, 6)
            elif "deflate" in enc:
                import zlib as _zl
                out = _zl.compress(body, 6)
            elif "br" in enc:
                try:
                    import brotli as _br  # type: ignore
                    out = _br.compress(body)
                except Exception:
                    out = None
            if out is not None:
                try:
                    resp.raw_content = out
                except Exception:
                    resp.content = out
                resp.headers["content-encoding"] = enc
                resp.headers["content-length"] = str(len(out))
                return True
        resp.content = body
        return True
    except Exception:
        try:
            resp.content = body
            return True
        except Exception:
            return False


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _recompute_integrity(headers, body: bytes) -> int:
    """Tính LẠI hash thay vì gỡ header — gỡ là dấu vết rõ nhất trên manifest."""
    if not body:
        return 0
    import hashlib as _hl
    import struct as _st
    import zlib as _zl

    md5_b64 = _b64(_hl.md5(body).digest())
    sha256_b64 = _b64(_hl.sha256(body).digest())
    crc32_b64 = _b64(_st.pack(">I", _zl.crc32(body) & 0xFFFFFFFF))
    n = 0

    def _set(name: str, value: str) -> None:
        nonlocal n
        try:
            if name in headers:
                headers[name] = value
                n += 1
        except Exception:
            pass

    _set("content-md5", md5_b64)
    _set("x-checksum-md5", md5_b64)
    _set("x-amz-checksum-md5", md5_b64)
    _set("x-checksum-sha256", sha256_b64)
    _set("x-amz-checksum-sha256", sha256_b64)
    _set("x-checksum-crc32", crc32_b64)
    _set("x-amz-checksum-crc32", crc32_b64)

    # etag dạng md5 hex -> tính lại; weak/opaque -> để nguyên
    try:
        et = (headers.get("etag") or "").strip()
        if et:
            core = et[2:] if et.startswith("W/") else et
            core = core.strip('"')
            if len(core) == 32 and all(c in "0123456789abcdefABCDEF" for c in core):
                new = _hl.md5(body).hexdigest()
                if new != core.lower():
                    headers["etag"] = '"%s"' % new
                    n += 1
    except Exception:
        pass
    return n


def _crc_ok(enc: str) -> bool:
    return enc in ("gzip", "deflate", "", "identity")


# =============================================================================
#  ADDON
# =============================================================================


_ECHO_KEYS = {_norm_key(k) for k in (
    "nonce", "seq", "seqno", "seq_no", "reqid", "req_id", "requestid",
    "request_id", "traceid", "trace_id", "ts", "timestamp", "clientts",
    "client_ts", "msgid", "msg_id", "sessionid", "session_id", "token",
)}


def _echo_nonce(mock: bytes, req_raw: bytes) -> bytes:
    """Chép nonce/seq/timestamp từ REQUEST vào body mock.

    v12 trả mock cố định -> client so nonce/seq thấy lệch -> biết bị can
    thiệp. Chép lại thì mock khớp đúng "phiên" hiện tại.
    """
    try:
        m = json.loads(mock.decode("utf-8"))
        r = json.loads(req_raw.decode("utf-8-sig"))
    except Exception:
        return mock
    if not isinstance(m, dict) or not isinstance(r, dict):
        return mock
    rl: Dict[str, Any] = {}
    for k, v in r.items():
        rl[_norm_key(k)] = v
    changed = False
    for k in list(m.keys()):
        nk = _norm_key(k)
        if nk in _ECHO_KEYS and nk in rl and isinstance(rl[nk], (str, int)):
            if m[k] != rl[nk]:
                m[k] = rl[nk]
                changed = True
    if not changed:
        return mock
    try:
        return json.dumps(m, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except Exception:
        return mock


def _may_be_interesting(raw: bytes) -> bool:
    """Tiền lọc CỰC NHANH trước khi parse JSON.

    Đa số response của game (shop, config, asset index) không chứa từ nào
    trong danh sách này -> bỏ qua parse = không tốn CPU = game không giật.
    Response có phán quyết ban thì LUÔN chứa ít nhất một từ ở đây.
    """
    if not raw:
        return False
    try:
        low = raw.lower()
    except Exception:
        return True
    for t in _PREFILTER_TOKENS:
        if t in low:
            return True
    return False


def _has_ban_verdict(data: Any, depth: int = 0) -> bool:
    """Có phán quyết ban/khoá trong cây JSON này không (đệ quy)."""
    if depth > 30:
        return False
    if isinstance(data, dict):
        for k, v in data.items():
            nk = _norm_key(k)
            if nk in _BAN_TRUE_KEYS and v not in (False, 0, "", None):
                return True
            if nk in _BAN_STR_KEYS and v not in ("", 0, None):
                return True
            if nk in _BAN_LIST_KEYS and isinstance(v, list) and v:
                return True
            if isinstance(v, str):
                if _is_ban_message(v) and len(v) <= 400:
                    return True
                if _is_status_key(nk) and v.strip().lower() in _DANGEROUS_VALUES:
                    return True
            if isinstance(v, (dict, list)) and _has_ban_verdict(v, depth + 1):
                return True
    elif isinstance(data, list):
        for x in data:
            if isinstance(x, (dict, list)) and _has_ban_verdict(x, depth + 1):
                return True
    return False


# v14: ngưỡng "coi là chậm" — dưới ngưỡng này không đọc config, không log
_PERF_FLOOR_MS = 20.0


class AntiBand:
    name = "antiband"

    @staticmethod
    def _perf(hook: str, t0: float, path: str = "") -> None:
        """Đo thời gian xử lý 1 flow. Rẻ: chỉ 1 phép trừ, không cấp phát.

        Vượt ngưỡng slow_flow_warn_ms -> ghi cảnh báo để biết CHÍNH XÁC path
        nào làm game chậm, thay vì đoán.
        """
        try:
            ms = (time.perf_counter() - t0) * 1000.0
            if ms < _PERF_FLOOR_MS:
                return
            try:
                lim = float(_CFG.get("slow_flow_warn_ms") or 0)
            except Exception:
                lim = 0.0
            if lim <= 0 or ms < lim:
                return
            _STATS.bump("slow_flow")
            _LOG.log("SLOW_%s %.1fms path=%s"
                     % (hook.upper(), ms, (path or "?").split("?")[0][:120]),
                     level="warn", throttle=30)
        except Exception:
            pass

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    # ── vòng đời ────────────────────────────────────────────────────────────
    def load(self, loader):  # mitmproxy gọi khi nạp script
        cfg = _CFG.data
        _LOG.set_level(str(cfg.get("log_level") or "info"))
        _LOG.log("v%s [%s] loaded | mode=%s | report=%s | port=%s | config=%s"
                 % (VERSION, BUILD_TAG, cfg.get("mode"), _report_mode(cfg),
                    _instance_tag(), CONFIG_PATH))

        # v13: dọn log bẩn cũ ngay khi khởi động
        try:
            gone = _LOG.purge()
            if gone:
                _LOG.log("LOG_PURGED %d file cũ" % gone, level="warn")
        except Exception:
            pass

        _LOG.log("v14 guards | deferred=%s postmatch=%s(%ss) session=%s "
                 "ban_notice=%s ban_duration=%s wipe_log=%s"
                 % (cfg.get("deferred_scrub"), cfg.get("postmatch_guard"),
                    cfg.get("postmatch_window_sec"), cfg.get("session_guard"),
                    cfg.get("ban_notice_scrub"), cfg.get("ban_duration_scrub"),
                    cfg.get("log_wipe_on_full")))
        _LOG.log("v14 turbo | cache_flush=%ss cap=%sMB slow_warn=%sms "
                 "async_log=%s jsonl=%s"
                 % (cfg.get("cache_flush_sec"),
                    int(int(cfg.get("cache_max_bytes") or 0) / (1024 * 1024)),
                    cfg.get("slow_flow_warn_ms"), cfg.get("async_log"),
                    cfg.get("log_jsonl")))

        _DISC.enabled = _is_discovery(cfg)
        try:
            _start_cache_flusher()
        except Exception:
            pass
        try:
            import atexit
            atexit.register(_DISC.dump_summary)
            atexit.register(_STATS.summary)
            atexit.register(_flush_caches)
        except Exception:
            pass

        if not cfg.get("preserve_raw_headers", True):
            return

        for opt, val in (
            ("normalize_inbound_headers", False),
            ("normalize_outbound_headers", False),
            ("validate_inbound_headers", False),
            ("validate_outbound_headers", False),
            ("connection_strategy", "lazy"),
        ):
            try:
                if hasattr(ctx.options, opt):
                    setattr(ctx.options, opt, val)
            except Exception:
                pass

        try:
            if hasattr(ctx.options, "http2_ping_behavior"):
                ctx.options.http2_ping_behavior = "never"
        except Exception:
            pass

        try:
            if cfg.get("normalize_tls", True) and hasattr(ctx.options, "ciphers_client"):
                ctx.options.ciphers_client = _ANDROID_CIPHERS
        except Exception:
            pass

    def running(self):
        cfg = _CFG.data
        _DISC.enabled = _is_discovery(cfg)
        _LOG.log("RUNNING v%s | mode=%s | report=%s | discovery=%s | enabled=%s"
                 % (VERSION, cfg.get("mode"), _report_mode(cfg),
                    _DISC.enabled, _enabled()))
        self._start_stats()

    def done(self):
        self._stop.set()
        try:
            s = _STATS.summary()
            if s:
                _LOG.log("FINAL " + s)
        except Exception:
            pass
        try:
            _DISC.dump_summary()
        except Exception:
            pass
        try:
            _flush_caches()
        except Exception:
            pass
        try:
            _LOG.log("stopped")
            _LOG.flush()
            _LOG.purge()
        except Exception:
            pass

    def _start_stats(self):
        try:
            interval = int(_CFG.get("stats_interval") or 0)
        except Exception:
            interval = 0
        if interval <= 0 or self._thread is not None:
            return

        def _loop():
            while not self._stop.wait(interval):
                try:
                    s = _STATS.summary()
                    if s:
                        _LOG.log(s)
                except Exception:
                    pass
                try:
                    if _DISC.enabled:
                        _DISC.dump_summary()
                except Exception:
                    pass
                # v13: dọn log bẩn định kỳ (không để tích tụ)
                try:
                    _LOG.purge()
                except Exception:
                    pass

        self._thread = threading.Thread(target=_loop, name="antiband-stats", daemon=True)
        self._thread.start()

    # ── TLS ─────────────────────────────────────────────────────────────────
    def tls_clienthello(self, data):
        cfg = _CFG.data
        try:
            ch = getattr(data, "client_hello", None)
            host = ((getattr(ch, "sni", "") or "") if ch is not None else "").lower()

            for h in cfg.get("ignore_tls_hosts") or []:
                if h and _host_match(host, (str(h).lower(),)):
                    try:
                        data.ignore_connection = True
                    except Exception:
                        pass
                    _LOG.log("TLS_BYPASS host=%s" % host, throttle=30)
                    return

            if not _is_game_host(host, cfg):
                return

            if cfg.get("tls_log_fingerprint", True):
                fp = self._ja3_guess(ch)
                if fp:
                    _LOG.log("TLS_JA3 host=%s fp=%s" % (host, fp),
                             level="debug", throttle=300, key="ja3:" + host)
        except Exception as e:
            _LOG.log("TLS_ERR %s" % e, level="warn", throttle=60)

    @staticmethod
    def _ja3_guess(ch) -> str:
        if ch is None:
            return ""
        try:
            parts = [str(getattr(ch, "client_version", "") or "")]
            for attr in ("cipher_suites", "extensions", "compression_methods"):
                v = getattr(ch, attr, None)
                if isinstance(v, (list, tuple)):
                    parts.append("-".join(str(x) for x in v))
            s = ",".join(parts)
            if len(s) < 8:
                return ""
            return hashlib.md5(s.encode()).hexdigest()[:16]
        except Exception:
            return ""

    # ── CONNECT ─────────────────────────────────────────────────────────────
    def http_connect(self, flow):
        try:
            cfg = _CFG.data
            host = flow.request.host
            if _is_game_host(host, cfg):
                _STATS.connect(host)
            if not _enabled():
                return
            if not _is_game_host(host, cfg):
                return
            if cfg.get("strip_proxy_headers", True):
                n = _drop(flow.request.headers, _STRIP_REQ_HEADERS)
                if n:
                    _LOG.log("CONNECT_SCRUB host=%s removed=%d" % (host, n), throttle=30)
        except Exception as e:
            _LOG.log("CONNECT_ERR %s" % e, level="warn", throttle=60)

    # ── REQUEST HEADERS ─────────────────────────────────────────────────────
    def requestheaders(self, flow):
        try:
            cfg = _CFG.data
            if not _enabled():
                return
            host = flow.request.host
            if not (_is_game_host(host, cfg) or _is_cdn_host(host, cfg)):
                return
            if _is_discovery(cfg):
                return          # chỉ đọc
            if not cfg.get("strip_proxy_headers", True):
                return

            n = _drop(flow.request.headers, _STRIP_REQ_HEADERS)
            n += _drop_proxy_via(flow.request.headers)
            n += _dedupe(flow.request.headers)
            if n:
                _STATS.bump("hdr_scrubbed", n)
                _LOG.log("REQ_HEADERS_CLEAN host=%s path=%s removed=%d"
                         % (host, flow.request.path, n), throttle=10)
        except Exception as e:
            _LOG.log("REQ_HEADERS_ERR %s" % e, level="warn", throttle=60)

    # ── REQUEST ─────────────────────────────────────────────────────────────
    def request(self, flow):
        t0 = time.perf_counter()
        try:
            cfg = _CFG.data
            # Addon khác (proxy patch / key check) đã đặt response -> không đè
            if getattr(flow, "response", None) is not None:
                return
            if not _enabled():
                return

            req = flow.request
            host = req.host or ""
            path = req.path or ""
            if not _is_game_host(host, cfg):
                return

            _STATS.host(host)
            _STATS.path("%s %s" % (req.method, path.split("?")[0][:120]))

            # v12: nhịp gửi (tuỳ chọn). Bật sẽ làm chậm nhẹ, mặc định TẮT.
            try:
                pace = int(cfg.get("pacing_ms") or 0)
                if pace > 0:
                    import random as _rnd
                    time.sleep((pace + _rnd.randint(0, pace)) / 1000.0)
            except Exception:
                pass

            if _path_hit(cfg.get("whitelist_paths"), path):
                _STATS.bump("whitelisted")
                return
            if _path_hit(cfg.get("exempt_paths"), path):
                _STATS.bump("exempted")
                return

            if _is_discovery(cfg):
                self._discover(flow, cfg)
                return  # chế độ điều tra: không can thiệp gì

            # 0) chặn cứng theo path
            if _path_hit(cfg.get("hard_block_paths"), path):
                self._mock_ok(flow, cfg, "antiband_blocked", "hard_block")
                _LOG.log("HARD_BLOCK %s%s" % (host, path.split("?")[0]), throttle=2)
                return

            kind = _classify(path, cfg)
            try:
                window = int(cfg.get("postmatch_window_sec") or 0)
            except Exception:
                window = 0
            postmatch = _SESSION.in_postmatch(window)

            # 1) endpoint gửi log / báo cáo / GỬI BÙ (deferred = nguồn ban trễ)
            if kind in ("report", "deferred"):
                if kind == "deferred":
                    _SESSION.note_deferred()
                    _STATS.bump("deferred_seen")
                if kind == "deferred" and not cfg.get("deferred_scrub", True):
                    pass
                else:
                    self._handle_report(flow, cfg, deep=True, kind_name=kind)
                    return

            # 1b) chốt trận -> bật cửa sổ hậu trận ngay từ phía request
            if kind == "postmatch" and cfg.get("postmatch_guard", True):
                _SESSION.mark_match_end()

            # 1c) đóng phiên -> server chốt phiên, review lại dữ liệu
            if kind == "session" and cfg.get("session_guard", True):
                _SESSION.mark_session_close()

            # 2) endpoint phán quyết
            if kind == "inspect":
                if str(cfg.get("inspect_mode")) == "block":
                    self._mock_ok(flow, cfg, "antiband_blocked", "inspect_block")
                    _LOG.log("INSPECT_BLOCKED %s%s" % (host, path.split("?")[0]), throttle=2)
                    return
                if str(cfg.get("inspect_mode")) == "pass":
                    _STATS.bump("inspect_pass")
                else:
                    self._scrub_request(flow, cfg, path, deep=True)

            # 2b) endpoint đội/nhóm — KHÔNG BAO GIỜ chặn, chỉ dọn cờ
            #     (chặn request vào đội = client treo ở màn hình chờ)
            if kind == "squad":
                if cfg.get("squad_scrub_request", True) and cfg.get("sanitize_request_body", True):
                    if self._scrub_request(flow, cfg, path, deep=True):
                        _LOG.log("SQUAD_REQ_SCRUB path=%s" % path.split("?")[0],
                                 level="debug", throttle=5)
                if cfg.get("sanitize_query", True):
                    _flip_query(req)
                return

            deep = bool(kind in _DEEP_CLASSES or postmatch)
            scope_all = str(cfg.get("request_scrub_scope", "targeted")) == "all"

            # 3) body: path thường chỉ lật key cờ TUYỆT ĐỐI (tránh tự tạo ra
            #    dữ liệu không nhất quán giữa 2 endpoint -> bị gắn cờ)
            if cfg.get("sanitize_request_body", True):
                self._scrub_request(flow, cfg, path, deep=deep,
                                    exact_only=not (deep or scope_all))

            # 4) query-string — v10 bỏ quên hoàn toàn
            if cfg.get("sanitize_query", True):
                n = _flip_query(req)
                if n:
                    _STATS.bump("query_flipped", n)
                    _LOG.log("QUERY_FLAGS path=%s flipped=%d" % (path.split("?")[0], n),
                             throttle=5)

            # 5) quét marker nhị phân (chỉ log)
            if cfg.get("scan_binary_markers", True):
                self._scan_binary_request(flow, cfg, path)

            self._perf("request", t0, path)
        except Exception as e:
            _LOG.log("REQ_ERR path=%s err=%s"
                     % (getattr(flow.request, "path", "?"), e), level="warn", throttle=30)

    # ── xử lý report ────────────────────────────────────────────────────────
    def _handle_report(self, flow, cfg: Dict[str, Any],
                       deep: bool = False, kind_name: str = "report") -> None:
        """Xử lý body gửi lên của endpoint log/báo cáo/GỬI BÙ.

        v13: `deep=True` cho deferred + report — dọn cả count/score, đệm lại
        độ dài, và (q.trọng) GIỮ NGUYÊN nhịp gửi: không chặn, không 200 giả.
        """
        req = flow.request
        path = req.path or ""
        mode = _report_mode(cfg)

        # "pass" = không can thiệp. Nhưng riêng DEFERRED (gửi bù) vẫn phải dọn:
        # đó chính là batch chứa cả trận, để nguyên là ăn ban 7 ngày.
        if mode == "pass" and not (cfg.get("deferred_scrub", True)
                                   and kind_name == "deferred"):
            _STATS.bump("report_pass")
            return

        if mode == "block" and kind_name != "deferred":
            self._mock_ok(flow, cfg, "antiband_blocked", "report_block")
            _STATS.bump("report_blocked")
            _LOG.log("REPORT_BLOCKED %s%s" % (req.host, path.split("?")[0]), throttle=2)
            return

        limit = int(cfg.get("max_body_bytes") or 4194304)
        try:
            limit = min(limit, int(cfg.get("max_scrub_bytes") or 524288))
        except Exception:
            pass
        raw = _body_of(req, limit)
        bkind = _body_kind(raw or b"", req.headers.get("content-type", ""))

        if raw is None or bkind == "binary" or bkind == "empty":
            # KHÔNG chặn im lặng. Chặn = server thấy thiếu dữ liệu.
            if cfg.get("block_binary_reports", False):
                self._mock_ok(flow, cfg, "antiband_blocked", "report_bin")
                _LOG.log("REPORT_BLOCKED(binary) %s%s" % (req.host, path.split("?")[0]),
                         throttle=2)
            else:
                _STATS.bump("report_binary_passed")
                _LOG.log("REPORT_PASSTHRU %s%s — body nhị phân/lớn, VẪN GỬI để giữ nhịp"
                         % (req.host, path.split("?")[0]), level="debug", throttle=60)
            return

        new, n = _scrub_body_bytes(raw, bkind, cfg, deep=True)

        # v13: đệm cho ĐỘ DÀI BẰNG GỐC (server so content-length)
        new = _pad_like(new, len(raw), bkind, cfg)

        if new != raw:
            ts = req.headers.get("content-type", "")
            try:
                req.content = new
            except Exception:
                pass
            if "json" in ts.lower() or new[:1] in (b"{", b"["):
                req.headers["content-type"] = ts or "application/json"
            _STATS.bump("report_sanitized")
            _LOG.log("REPORT_SCRUB path=%s fields=%d mode=%s size=%d->%d"
                     % (path.split("?")[0], n, mode, len(raw), len(new)), throttle=3)
        else:
            _STATS.bump("report_no_change")

    # ── lật cờ trong request body ───────────────────────────────────────────
    def _scrub_request(self, flow, cfg: Dict[str, Any], path: str,
                       deep: bool = False, exact_only: bool = False) -> bool:
        req = flow.request
        limit = int(cfg.get("max_body_bytes") or 4194304)
        try:
            limit = min(limit, int(cfg.get("max_scrub_bytes") or 524288))
        except Exception:
            pass
        raw = _body_of(req, limit)
        if raw is None or raw == b"":
            return False

        kind = _body_kind(raw, req.headers.get("content-type", ""))
        if kind == "binary":
            return False

        new, n = _scrub_body_bytes(raw, kind, cfg, deep=deep, exact_only=exact_only)
        new = _pad_like(new, len(raw), kind, cfg)
        if new != raw:
            try:
                req.content = new
            except Exception:
                return False
            _STATS.bump("req_flags", max(n, 1))
            _LOG.log("REQ_BODY_FLAGS path=%s fields=%d type=%s deep=%s size=%d->%d"
                     % (path.split("?")[0], n, kind, deep, len(raw), len(new)),
                     throttle=3,
                     extra={"path": path.split("?")[0], "fields": n, "kind": kind})
            return True
        return False

    def _scan_binary_request(self, flow, cfg: Dict[str, Any], path: str) -> None:
        req = flow.request
        ct = req.headers.get("content-type", "")
        if any(x in ct.lower() for x in ("json", "text", "form")):
            return
        # v14: KHÔNG buffer request lớn (upload/file) chỉ để quét marker.
        # v13 đọc tới 256KB cho MỌI request có body nhị phân -> nghẽn khi upload.
        try:
            cap = int(cfg.get("scan_binary_max_bytes") or 65536)
        except Exception:
            cap = 65536
        try:
            cl = int(req.headers.get("content-length") or 0)
        except Exception:
            cl = 0
        if cl > cap * 4:
            return
        raw = _body_of(req, cap)
        if not raw:
            return
        markers = _scan_binary(raw)
        if markers:
            _STATS.bump("binary_marker_req")
            _LOG.log("BINARY_MARKERS path=%s markers=%s"
                     % (path.split("?")[0], ",".join(markers)), throttle=10,
                     extra={"path": path.split("?")[0], "markers": markers})

    # ── discovery ───────────────────────────────────────────────────────────
    def _discover(self, flow, cfg: Dict[str, Any]) -> None:
        try:
            req = flow.request
            raw = _body_of(req, 65536)
            markers = _scan_binary(raw or b"")
            rec = {
                "ts": round(time.time(), 3),
                "method": req.method,
                "host": req.host,
                "path": req.path[:400],
                "ct": (req.headers.get("content-type") or "")[:60],
                "len": len(raw) if raw else 0,
                "kind": _body_kind(raw or b"", req.headers.get("content-type", "")),
                "markers": markers,
            }
            if raw and rec["kind"] in ("json", "form", "text"):
                rec["head"] = raw[:300].decode("utf-8", "ignore")
            _DISC.record(rec)
        except Exception:
            pass

    # ── mock / replay response ──────────────────────────────────────────────
    def _mock_ok(self, flow, cfg: Dict[str, Any], metadata_key: str,
                 reason: str = "") -> None:
        host = flow.request.host or ""
        path = flow.request.path or ""

        # 1) ưu tiên replay response THẬT đã học -> không lệch schema
        if cfg.get("replay_mock_cache", True):
            try:
                hit = _cache().get(host, path)
            except Exception:
                hit = None
            if hit:
                try:
                    body = base64.b64decode(hit.get("b", ""))
                    if body:
                        flow.response = http.Response.make(
                            int(hit.get("s", 200)),
                            body,
                            {
                                "Content-Type": hit.get("ct") or "application/json",
                                "Content-Length": str(len(body)),
                                "Cache-Control": "no-store",
                            },
                        )
                        flow.metadata[metadata_key] = True
                        _STATS.bump("mock_replay")
                        return
                except Exception:
                    pass

        # 2) fallback: body giả cấu hình được, ECHO lại nonce/seq của request
        body = str(cfg.get("mock_body") or "{}").encode("utf-8")
        if cfg.get("echo_nonce_in_mock", True):
            try:
                req_raw = _body_of(flow.request, 65536)
                if req_raw and req_raw[:1] == b"{":
                    body = _echo_nonce(body, req_raw)
            except Exception:
                pass
        flow.response = http.Response.make(
            200, body,
            {
                "Content-Type": "application/json; charset=utf-8",
                "Content-Length": str(len(body)),
                "Cache-Control": "no-store",
            },
        )
        flow.metadata[metadata_key] = True
        _STATS.bump("mock_generic" if not reason else "mock_" + reason)

    # ── RESPONSE HEADERS ────────────────────────────────────────────────────
    def responseheaders(self, flow):
        try:
            cfg = _CFG.data
            if not _enabled():
                return
            host = flow.request.host or ""
            if not (_is_game_host(host, cfg) or _is_cdn_host(host, cfg)):
                return
            if _is_discovery(cfg):
                return          # chỉ đọc
            resp = flow.response
            n = 0
            if cfg.get("strip_proxy_headers", True):
                n += _drop(resp.headers, _STRIP_RESP_HEADERS)
                n += _drop_proxy_via(resp.headers)
                n += _scrub_server_header(resp.headers)
            if cfg.get("strip_alt_svc", True) and "alt-svc" in resp.headers:
                del resp.headers["alt-svc"]
                n += 1
            if n:
                _LOG.log("RESP_HEADERS_CLEAN path=%s removed=%d"
                         % (flow.request.path, n), throttle=15)
        except Exception as e:
            _LOG.log("RESP_HEADERS_ERR %s" % e, level="warn", throttle=60)

    # ── RESPONSE ────────────────────────────────────────────────────────────
    def response(self, flow):
        t0 = time.perf_counter()
        try:
            cfg = _CFG.data
            if not _enabled():
                return
            if flow.metadata.get("antiband_blocked"):
                return
            if flow.metadata.get("skip_antiband"):
                return
            resp = flow.response
            if resp is None:
                return

            host = flow.request.host or ""
            path = flow.request.path or ""
            if not _is_game_host(host, cfg):
                return
            if _path_hit(cfg.get("whitelist_paths"), path):
                return

            kind = _classify(path, cfg)

            # v13: response kết thúc trận -> mở cửa sổ hậu trận
            if kind == "postmatch" and cfg.get("postmatch_guard", True):
                _SESSION.mark_match_end()
            if kind == "session" and cfg.get("session_guard", True):
                _SESSION.mark_session_close()

            # ── học response thật cho endpoint report (để replay sau này) ──
            if (kind == "report" and cfg.get("learn_mock_cache", True)
                    and _report_mode(cfg) in ("pass", "sanitize")):
                raw = _body_of(resp, 65536)
                if raw:
                    try:
                        _cache().put(host, path, resp.status_code,
                                     resp.headers.get("content-type", ""), raw)
                        _STATS.bump("mock_learned")
                    except Exception:
                        pass

            # ── manifest: bỏ header toàn vẹn ───────────────────────────────
            if _is_discovery(cfg):
                return          # chỉ đọc — không sửa body/header

            if kind == "manifest" and cfg.get("strip_integrity_headers", True):
                if cfg.get("recompute_integrity", True):
                    raw_m = _body_of(resp, int(cfg.get("max_body_bytes") or 4194304))
                    if raw_m:
                        n = _recompute_integrity(resp.headers, raw_m)
                        # header không tính lại được (crc64, opaque) -> gỡ
                        _drop(resp.headers, ("x-oss-hash-crc64ecma", "x-cos-meta-crc",
                                             "x-amz-meta-crc", "digest", "x-goog-hash"))
                        if n:
                            _LOG.log("MANIFEST_HASH_FIX path=%s headers_fixed=%d"
                                     % (path.split("?")[0], n), throttle=10)
                else:
                    n = _drop(resp.headers, _INTEGRITY_HEADERS)
                    if n:
                        _LOG.log("MANIFEST_CLOAK path=%s headers_removed=%d"
                                 % (path.split("?")[0], n), throttle=10)

            # ── chỉ đọc body ở path thật sự cần (B-4) ──────────────────────
            # v12: squad/attest PHẢI đọc, vì câu "Dữ liệu bất thường" nằm ở đó
            ct_head = (resp.headers.get("content-type") or "").lower()
            need_json = (
                cfg.get("sanitize_all_json", False)
                or kind in ("inspect", "squad", "attest", "deferred",
                            "postmatch", "session")
                or (kind == "bannotice" and cfg.get("ban_notice_scrub", True))
                or (kind == "login" and cfg.get("sanitize_login_responses", False))
                or (cfg.get("message_scrub", True) and "json" in ct_head)
            )
            mask_paths = cfg.get("mask_binary_paths") or []
            need_mask = (str(cfg.get("mode")) == "aggressive"
                         and cfg.get("mask_binary", False)
                         and _path_hit(mask_paths, path))

            if not (need_json or need_mask):
                return

            limit = int(cfg.get("max_body_bytes") or 4194304)
            try:
                limit = min(limit, int(cfg.get("max_scrub_bytes") or 524288))
            except Exception:
                pass
            raw = _body_of(resp, limit)
            if raw is None or raw == b"":
                return

            ct = resp.headers.get("content-type", "")
            bkind = _body_kind(raw, ct)

            if bkind == "json" and cfg.get("fast_prefilter", True) \
                    and not _may_be_interesting(raw):
                _STATS.bump("prefilter_skip")
                return

            # ── v14: PARSE MỘT LẦN ──────────────────────────────────────
            # v13 parse JSON 2 lần cho cùng 1 response (1 lần để học bản sạch,
            # 1 lần để dọn). Body lớn -> gấp đôi CPU -> giật khi mở bảng.
            data = _loads_json(raw) if bkind == "json" else None

            # ── HỌC response SẠCH (không ban, code 0, chưa ký hỏng) ──
            if (bkind == "json" and data is not None
                    and cfg.get("learn_clean_responses", True)
                    and kind in ("inspect", "squad", "attest", "postmatch",
                                 "session", "bannotice", "deferred")):
                try:
                    if not _has_ban_verdict(data):
                        _clean_cache().put(host, path, resp.status_code, ct, raw)
                except Exception:
                    pass

            # 1) JSON — dọn cờ, mở khoá đội, xoá câu ban, xoá hạn ban
            if (need_json and bkind == "json" and data is not None
                    and cfg.get("sanitize_response_json", True)):
                deep = kind in _DEEP_CLASSES
                if self._scrub_json(resp, raw, path, cfg, squad=(kind == "squad"),
                                    deep=deep, host=host, data=data):
                    return

            # 1b) squad mà body nhị phân -> không sửa được, cảnh báo rõ
            if kind == "squad" and bkind != "json":
                _STATS.bump("squad_binary_pass")
                _LOG.log("SQUAD_BINARY_PASS path=%s — body %s, addon KHÔNG đọc được. "
                         "Nếu đội vẫn báo lỗi, thử bat block_binary_inspect trong config"
                         % (path.split("?")[0], bkind), level="warn", throttle=30)

            # 2) binary masking (mặc định TẮT)
            if need_mask and bkind == "binary":
                new, cnt = _mask_binary(raw)
                if cnt:
                    resp.content = new
                    _drop(resp.headers, _INTEGRITY_HEADERS)
                    _STATS.bump("binary_masked", cnt)
                    _LOG.log("BINARY_MASKED path=%s patterns=%d"
                             % (path.split("?")[0], cnt), throttle=5)

            self._perf("response", t0, path)
        except Exception as e:
            _LOG.log("RESP_ERR path=%s err=%s"
                     % (getattr(flow.request, "path", "?"), e), level="warn", throttle=30)

    def _scrub_json(self, resp, raw: bytes, path: str, cfg: Dict[str, Any],
                    squad: bool = False, deep: bool = False,
                    host: str = "", data: Any = None) -> bool:
        # v14: nhận cây JSON đã parse sẵn từ response() — không parse lại
        if data is None:
            data = _loads_json(raw)
        if not isinstance(data, (dict, list)):
            return False

        if cfg.get("skip_signed_responses", True) and _looks_signed(data):
            _STATS.bump("json_skip_signed")

            # v13 [D-6]: body CÓ KÝ mà chứa phán quyết ban -> không sửa được
            # (sửa là sai chữ ký), cũng không thể để nguyên (client hiện màn
            # ban 7 ngày). Phát lại bản response SẠCH đã học của đúng path.
            if cfg.get("clean_replay_on_signed_ban", True) and _has_ban_verdict(data):
                hit = None
                try:
                    hit = _clean_cache().get(host, path)
                except Exception:
                    hit = None
                if hit:
                    try:
                        body = base64.b64decode(hit.get("b", ""))
                        if body:
                            try:
                                resp.status_code = int(hit.get("s", 200))
                            except Exception:
                                pass
                            if _set_response_body(resp, body, False):
                                _STATS.bump("signed_ban_replay")
                                _LOG.log("SIGNED_BAN_REPLAY path=%s -> bản sạch %dB"
                                         % (path.split("?")[0], len(body)), throttle=3)
                                return True
                    except Exception:
                        pass
                _LOG.log("SIGNED_BAN_UNFIXED path=%s — body ký + có ban, chưa học "
                         "được bản sạch. Chạy 1 phiên sạch để học rồi thử lại."
                         % path.split("?")[0], level="warn", throttle=30)
            else:
                _LOG.log("JSON_SKIP_SIGNED path=%s" % path.split("?")[0], throttle=10)
            return False

        total = 0

        # a) cờ thiết bị / root / frida / proxy
        data, c1 = _sanitize_json(data)
        total += c1

        # b) đội/nhóm: bật quyền vào đội, xoá lý do chặn
        if squad and cfg.get("squad_unlock", True):
            data, c2 = _unlock_join(data)
            total += c2

        # c) câu thông báo ban (VN + EN) + hạn ban + đập code lan lên cha
        if cfg.get("message_scrub", True):
            data, c3, flagged = _scrub_messages(data, cfg)
            total += c3
            if flagged:
                _STATS.bump("ban_message_scrubbed")

        # d) v13: dọn sâu số liệu ở endpoint phán quyết / chốt trận
        if deep and cfg.get("deep_severity_zero", True) and isinstance(data, (dict, list)):
            ctr = [0]
            data = _flip_obj(data, ctr, 0, False, True)
            total += ctr[0]

        if total <= 0:
            return False

        try:
            out = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        except Exception:
            return False
        nb = out.encode("utf-8")
        if cfg.get("validate_output_json", False) and not _json_valid(nb):
            return False
        # v13: content-length khớp bản gốc -> không lộ "body bị sửa"
        nb = _pad_like(nb, len(raw), "json", cfg)

        if not _set_response_body(resp, nb, bool(cfg.get("preserve_content_encoding", True))):
            return False

        if cfg.get("recompute_integrity", True):
            fixed = _recompute_integrity(resp.headers, nb)
            _drop(resp.headers, ("digest", "x-goog-hash", "x-oss-hash-crc64ecma"))
            dropped = 0
        else:
            dropped = _drop(resp.headers, _INTEGRITY_HEADERS)
            fixed = 0

        _STATS.bump("json_sanitized", total)
        _LOG.log("JSON_SANITIZED path=%s fields=%d squad=%s hdr_fixed=%d hdr_dropped=%d"
                 % (path.split("?")[0], total, squad, fixed, dropped), throttle=3)
        return True

    # ── UDP (KHÔNG giải mã được — chỉ đếm để biết traffic có đi qua hay không) ──
    def udp_start(self, flow):
        try:
            _STATS.bump("udp_flow")
            srv = getattr(flow, "server_conn", None)
            addr = getattr(srv, "address", None)
            _LOG.log("UDP_NO_DECRYPT -> %s | traffic game đi UDP/QUIC, addon KHÔNG "
                     "đọc được gói nào ở đây" % (addr,), level="warn", throttle=30)
        except Exception:
            pass

    def udp_message(self, flow):
        try:
            _STATS.bump("udp_msg")
        except Exception:
            pass

    # ── WEBSOCKET (mặc định TẮT — sửa WS rất dễ lệch gói tin) ──────────────
    def websocket_message(self, flow):
        try:
            cfg = _CFG.data
            if not _enabled():
                return
            if not cfg.get("sanitize_websocket", False):
                return
            if not _is_game_host(flow.request.host or "", cfg):
                return
            if not cfg.get("sanitize_response_json", True):
                return
            path = flow.request.path or ""
            if not (cfg.get("sanitize_all_json", False) or _RE_INSPECT.search(path)):
                return

            msg = flow.websocket.messages[-1]
            if getattr(msg, "is_text", False) is False:
                return
            text = msg.content
            if isinstance(text, bytes):
                try:
                    text = text.decode("utf-8")
                except Exception:
                    return
            s = (text or "").strip()
            if not s or s[0] not in "{[":
                return
            try:
                data = json.loads(s)
            except Exception:
                return
            cleaned, count = _sanitize_json(data)
            if count > 0:
                new = json.dumps(cleaned, ensure_ascii=False, separators=(",", ":"))
                msg.content = new.encode("utf-8") if isinstance(msg.content, bytes) else new
                _STATS.bump("ws_sanitized", count)
                _LOG.log("WS_SANITIZED fields=%d" % count, throttle=3)
        except Exception as e:
            _LOG.log("WS_ERR %s" % e, level="warn", throttle=60)

    # ── ERROR ───────────────────────────────────────────────────────────────
    def error(self, flow):
        try:
            _STATS.bump("flow_err")
            _LOG.log("FLOW_ERR host=%s path=%s err=%s"
                     % (getattr(flow.request, "host", "?"),
                        getattr(flow.request, "path", "?"),
                        getattr(flow, "error", "?")), level="warn", throttle=30)
        except Exception:
            pass

    # ── TCP_NODELAY ─────────────────────────────────────────────────────────
    def server_connected(self, data):
        try:
            sock = getattr(getattr(data, "server_conn", None), "socket", None)
            if sock is None:
                return
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass


def _scrub_body_bytes(raw: bytes, kind: str, cfg: Dict[str, Any],
                      deep: bool = False,
                      exact_only: bool = False) -> Tuple[bytes, int]:
    """Lật cờ + dọn câu ban trong body theo đúng kiểu dữ liệu.

    Trả (body_mới, số_field). Không đổi gì -> trả nguyên byte gốc.
    deep       : dọn cả count/score + list dấu vết (dùng cho report/deferred)
    exact_only : chỉ lật key cờ tuyệt đối (dùng cho API thường, an toàn)
    """
    if kind == "json":
        new, n = _flip_json(raw, cfg, exact_only=exact_only, deep=deep)
        if not cfg.get("message_scrub", True):
            return new, n
        base = new if n else raw
        try:
            data = json.loads(base.decode("utf-8-sig"))
        except Exception:
            return new, n
        if not isinstance(data, (dict, list)):
            return new, n
        if cfg.get("skip_signed_requests", True) and _looks_signed(data):
            return new, n
        cleaned, m, _flagged = _scrub_messages(data, cfg)
        if m <= 0:
            return new, n
        try:
            out = json.dumps(cleaned, ensure_ascii=False, separators=(",", ":"))
        except Exception:
            return new, n
        nb = out.encode("utf-8")
        if not _json_valid(nb):
            return new, n
        return nb, n + m
    if kind == "form":
        return _flip_form(raw)
    if kind == "text":
        # text thuần: chỉ sửa khi trông như JSON, còn lại bỏ qua
        if raw[:1] in (b"{", b"[") and _json_valid(raw):
            return _scrub_body_bytes(raw, "json", cfg, deep=deep,
                                     exact_only=exact_only)
        return raw, 0
    return raw, 0


addons = [AntiBand()]


# =============================================================================
#  SELFTEST
# =============================================================================


def _selftest() -> int:
    ok = 0
    fail = 0
    fails: List[str] = []

    def check(name, cond):
        nonlocal ok, fail
        if cond:
            ok += 1
            print("  [PASS] %s" % name)
        else:
            fail += 1
            fails.append(name)
            print("  [FAIL] %s" % name)

    print("== antiband v%s selftest ==" % VERSION)
    cfg = dict(DEFAULT_CONFIG)

    # ── host matching ───────────────────────────────────────────────────────
    check("match clientbp.ggpolarbear.com",
          _host_match("clientbp.ggpolarbear.com", GAME_HOST_SUFFIXES))
    check("reject evil-ggpolarbear.com",
          not _host_match("evil-ggpolarbear.com", GAME_HOST_SUFFIXES))
    check("match dl.dir.freefiremobile.com",
          _host_match("dl.dir.freefiremobile.com", GAME_HOST_SUFFIXES))
    check("reject google.com", not _host_match("google.com", GAME_HOST_SUFFIXES))

    # ── nhận diện key cờ ────────────────────────────────────────────────────
    for k in ("vpn", "is_vpn", "rooted", "is_root", "frida", "xposed_modules",
              "magisk", "emulator", "proxy_host", "cheat_detected", "hack_flag"):
        check("flag key: %s" % k, _is_flag_key(k))
    for k in ("uid", "openid", "nickname", "server", "version", "module",
              "regions", "page"):
        check("not flag key: %s" % k, not _is_flag_key(k))

    # key khớp mờ KHÔNG được đập giá trị số thật (tránh hỏng config game)
    soft, soft_n = _flip_json(
        b'{"proxy_cache_ttl":3600,"proxy_port":8080,"vpn":true}', cfg)
    soft_d = json.loads(soft.decode())
    check("soft: proxy_cache_ttl giữ nguyên", soft_d["proxy_cache_ttl"] == 3600)
    check("soft: proxy_port giữ nguyên", soft_d["proxy_port"] == 8080)
    check("soft: vpn vẫn bị lật", soft_d["vpn"] is False)

    # ── JSON flip (parse-tree) ──────────────────────────────────────────────
    body = (b'{"vpn":true,"proxy":1,"root":"1","frida":false,"uid":"abc",'
            b'"gps_fake":1,"nested":{"is_root":true},"flags":["root","vpn"]}')
    new, cnt = _flip_json(body, cfg)
    d = json.loads(new.decode())
    check("json: có thay đổi", cnt > 0)
    check("json: vpn false", d["vpn"] is False)
    check("json: proxy 0", d["proxy"] == 0)
    check("json: root '0'", d["root"] == "0")
    check("json: uid giữ nguyên", d["uid"] == "abc")
    check("json: nested is_root false", d["nested"]["is_root"] is False)
    check("json: flags list rỗng", d["flags"] == [])
    check("json: body vẫn hợp lệ", _json_valid(new))

    same, cnt0 = _flip_json(b'{"uid":"abc","nickname":"xyz"}', cfg)
    check("json: không đổi -> giữ NGUYÊN BYTE", same == b'{"uid":"abc","nickname":"xyz"}' and cnt0 == 0)

    signed, sc = _flip_json(b'{"vpn":true,"sign":"aaaaaaaaaaaaaaaaaaaa"}', cfg)
    check("json: body có sign -> không đụng", sc == 0 and b'"vpn":true' in signed)

    # ── form ────────────────────────────────────────────────────────────────
    fn, fc = _flip_form(b"vpn=true&root=1&uid=abc&frida=yes&module=x")
    check("form: vpn=0", b"vpn=0" in fn)
    check("form: root=0", b"root=0" in fn)
    check("form: frida=0", b"frida=0" in fn)
    check("form: uid giữ", b"uid=abc" in fn)
    check("form: module giữ", b"module=x" in fn)
    check("form: count>=3", fc >= 3)

    # ── query ───────────────────────────────────────────────────────────────
    pairs = [("vpn", "true"), ("uid", "7"), ("root", "1"), ("page", "2")]
    qp, qn = _flip_pairs(pairs)
    check("query: vpn -> 0", ("vpn", "0") in qp)
    check("query: root -> 0", ("root", "0") in qp)
    check("query: uid giữ", ("uid", "7") in qp)
    check("query: thứ tự giữ", [p[0] for p in qp] == ["vpn", "uid", "root", "page"])
    check("query: count 2", qn == 2)

    # ── response sanitize ───────────────────────────────────────────────────
    payload = {
        "code": 0,
        "data": {
            "banned": True, "ban_reason": "cheat detected", "status": "banned",
            "risk_level": 9, "ban_list": [1, 2], "nickname": "banned",
            "type": "banned", "signature": "abcdef0123456789abcdef",
        },
    }
    out, n = _sanitize_json(json.loads(json.dumps(payload)))
    dd = out["data"]
    check("resp: banned False", dd["banned"] is False)
    check("resp: ban_reason ''", dd["ban_reason"] == "")
    check("resp: status normal", dd["status"] == "normal")
    check("resp: risk_level 0", dd["risk_level"] == 0)
    check("resp: ban_list []", dd["ban_list"] == [])
    check("resp: nickname giữ", dd["nickname"] == "banned")
    check("resp: type giữ", dd["type"] == "banned")
    check("resp: signed -> bỏ qua", _looks_signed(payload))

    out2, _ = _sanitize_json({"code": 403, "msg": "account banned"})
    check("resp: code 403 -> 0", out2["code"] == 0)

    # ── binary ──────────────────────────────────────────────────────────────
    raw = b"\x00\x01ANTICHEAT\x00CHEATER\x00\xDE\xAD\xBE\xEF"
    masked, mc = _mask_binary(raw)
    check("binary: giữ độ dài", len(masked) == len(raw))
    check("binary: mask count", mc == 3)
    check("binary: ANTICHEAT bị che", b"ANTICHEAT" not in masked)
    check("scan: tìm marker", "ANTICHEAT" in _scan_binary(raw))

    # ── body kind ───────────────────────────────────────────────────────────
    check("kind json", _body_kind(b'{"a":1}', "application/json") == "json")
    check("kind form", _body_kind(b"a=1&b=2", "application/x-www-form-urlencoded") == "form")
    check("kind binary", _body_kind(bytes(range(0, 32)) * 20, "application/octet-stream") == "binary")

    # ── classify ────────────────────────────────────────────────────────────
    check("classify report",
          _classify("/api/v1/clientlog/upload", cfg) == "report")
    check("classify inspect",
          _classify("/api/v1/checkhackbehavior", cfg) == "inspect")
    check("classify normal",
          _classify("/api/v1/shop/list", cfg) == "normal")

    # ── v12: phân loại mới ──────────────────────────────────────────────────
    check("classify squad (join)",
          _classify("/api/v1/team/join", cfg) == "squad")
    check("classify squad (squaddetail)",
          _classify("/api/v1/squad/detail", cfg) == "squad")
    check("classify attest",
          _classify("/api/v1/heartbeat/ping", cfg) == "attest")
    check("classify report abnormal",
          _classify("/api/v1/reportAbnormal", cfg) == "report")

    # ── v12: câu ban tiếng Việt + lan code lên cha ─────────────────────────
    _payload = {"code": 403, "msg": "Thành công", "data": {
        "joinStatus": 2, "canJoin": False,
        "msg": "Tó đội đang thành lập có dấu hiệu sủ dụng phàn mềm thú 3",
        "reason": "du lieu bat thuong"}}
    _out, _n, _flag = _scrub_messages(json.loads(json.dumps(_payload)), cfg)
    check("msg: bắt câu ban VN", _flag is True)
    check("msg: câu ban -> OK", _out["data"]["msg"] == "OK")
    check("msg: code lan lên cha", _out["code"] == 0)
    check("msg: reason xoá", _out["data"]["reason"] == "OK")
    check("msg: giữ field thường", _out["msg"] == "Thành công")

    _flat = _scrub_messages({"msg": "du lieu bat thuong"}, cfg)[0]
    check("msg: bắt cả không dấu", _flat["msg"] == "OK")

    _en = _scrub_messages({"data": {"message": "Third party software detected",
                                    "code": 1}}, cfg)[0]
    check("msg: bắt tiếng Anh", _en["data"]["code"] == 0)

    _clean = {"msg": "Thành công", "code": 0, "data": {"nickname": "abc"}}
    _co, _cn, _cf = _scrub_messages(json.loads(json.dumps(_clean)), cfg)
    check("msg: body sạch không bị đụng", _cn == 0 and _cf is False)
    check("msg: body sạch giữ nguyên", _co == _clean)

    # ── v12: mở khoá join ──────────────────────────────────────────────────
    _j = {"data": {"canJoin": False, "joinBlocked": True,
                   "joinReason": "vi pham", "joinStatus": 2, "uid": 77}}
    _ju, _jn = _unlock_join(json.loads(json.dumps(_j)))
    check("join: canJoin -> true", _ju["data"]["canJoin"] is True)
    check("join: joinBlocked -> false", _ju["data"]["joinBlocked"] is False)
    check("join: uid giữ nguyên", _ju["data"]["uid"] == 77)
    check("join: có sửa field", _jn >= 2)

    # ── v12: integrity tính lại, không gỡ ──────────────────────────────────
    _body = b'{"code":0,"msg":"OK"}'
    _hdrs = {"content-md5": "sai-ben", "etag": '"' + "0" * 32 + '"'}
    _fix = _recompute_integrity(_hdrs, _body)
    import hashlib as _h2
    check("integrity: content-md5 tính lại",
          _hdrs["content-md5"] == base64.b64encode(_h2.md5(_body).digest()).decode())
    check("integrity: etag tính lại", _hdrs["etag"] == '"%s"' % _h2.md5(_body).hexdigest())
    check("integrity: có sửa header", _fix >= 2)

    # ── v12: nén lại gzip giữ content-encoding ─────────────────────────────
    class _R:
        def __init__(self):
            self.headers = {"content-encoding": "gzip"}
            self.content = b""
            self.raw_content = b""

    _r = _R()
    _ok = _set_response_body(_r, b'{"a":1}', True)
    import gzip as _gz2
    check("gzip: ghi được body", _ok is True)
    check("gzip: vẫn là gzip", _r.headers.get("content-encoding") == "gzip")
    check("gzip: giải nén đúng", _gz2.decompress(_r.raw_content) == b'{"a":1}')

    # ── v13: phân loại 4 nhóm sinh BAN TRỄ ────────────────────────────────
    check("v13 classify deferred", _classify("/api/v1/logbatch", cfg) == "deferred")
    check("v13 classify postmatch", _classify("/api/v1/match/result", cfg) == "postmatch")
    check("v13 classify session", _classify("/api/v1/session/logout", cfg) == "session")
    check("v13 classify bannotice", _classify("/api/v1/mail/inbox", cfg) == "bannotice")
    check("v13 classify manifest không bị nhầm session",
          _classify("/api/v1/fileinfo/manifest", cfg) == "manifest")

    # ── v13: XOÁ HẠN BAN 7 NGÀY ────────────────────────────────────────────
    _bd = {"code": 403, "data": {"banned": True, "banDuration": 604800,
                                 "banEndTime": 1767225600, "banReason": "cheat",
                                 "msg": "Tài khoản bị khoá 7 ngày"}}
    _bdo, _bdn, _bdf = _scrub_messages(json.loads(json.dumps(_bd)), cfg)
    check("v13: banDuration 604800 -> 0", _bdo["data"]["banDuration"] == 0)
    check("v13: banEndTime -> 0", _bdo["data"]["banEndTime"] == 0)
    check("v13: câu ban -> OK", _bdo["data"]["msg"] == "OK")
    check("v13: code lan lên cha -> 0", _bdo["code"] == 0)
    check("v13: banReason xoá", _bdo["data"]["banReason"] == "")

    # hạn của TOKEN/session KHÔNG được đụng (đụng là hỏng đăng nhập)
    _tk = {"code": 0, "data": {"token": "abc", "expireTime": 1767225600,
                               "expires_in": 7200}}
    _tko, _tkn, _tkf = _scrub_messages(json.loads(json.dumps(_tk)), cfg)
    check("v13: expire của token giữ nguyên", _tko == _tk and _tkf is False)

    # ── v13: trustScore = 100, không phải 0 ────────────────────────────────
    _ts, _tsn = _sanitize_json({"code": 0, "data": {"trustScore": 12,
                                                    "riskScore": 9}})
    check("v13: trustScore -> 100", _ts["data"]["trustScore"] == 100)
    check("v13: riskScore -> 0", _ts["data"]["riskScore"] == 0)

    # ── v13: giữ đúng KIỂU khi hạ cờ ───────────────────────────────────────
    _tv, _ = _sanitize_json({"data": {"banned": 1, "cheat_flag": "yes"}})
    check("v13: banned int -> 0 int",
          _tv["data"]["banned"] == 0 and not isinstance(_tv["data"]["banned"], bool))
    check("v13: cheat_flag str -> '0'", _tv["data"]["cheat_flag"] == "0")

    # ── v13: nickname không bị đụng chỉ vì trùng chữ ───────────────────────
    _nk = _scrub_messages({"data": {"nickname": "banned", "level": 3}}, cfg)[0]
    check("v13: nickname không bị đụng", _nk["data"]["nickname"] == "banned")

    # ── v13: đệm cho content-length bằng gốc ───────────────────────────────
    _pd = _pad_like(b'{"a":1}', 40, "json", cfg)
    check("v13: pad đúng độ dài gốc", len(_pd) == 40)
    check("v13: body sau pad vẫn parse được", _json_valid(_pd))

    # ── v13: tiền lọc body ─────────────────────────────────────────────────
    check("v13: prefilter bỏ qua body sạch",
          not _may_be_interesting(b'{"code":0,"msg":"ok","data":{"items":[1,2]}}'))
    check("v13: prefilter bắt body ban",
          _may_be_interesting(b'{"code":403,"msg":"banned"}'))

    # ── v13: nhận diện phán quyết ban ──────────────────────────────────────
    check("v13: verdict true", _has_ban_verdict({"data": {"banned": True}}))
    check("v13: verdict false",
          not _has_ban_verdict({"data": {"nickname": "x", "level": 3}}))

    # ── v13: cửa sổ hậu trận ───────────────────────────────────────────────
    _SESSION.mark_match_end()
    check("v13: postmatch window bật sau trận", _SESSION.in_postmatch(180))
    check("v13: postmatch window=0 là tắt", not _SESSION.in_postmatch(0))

    # ── v13: log đầy -> xoá sạch, không phình ──────────────────────────────
    try:
        import tempfile as _tf
        _tmpd = _tf.mkdtemp()
        _fp = os.path.join(_tmpd, "t.log")
        with open(_fp, "wb") as _f:
            _f.write(b"z" * 5000)
        _lg = _Logger(_fp, max_bytes=100)
        _lg._rotate(_fp)
        check("v13: log đầy -> xoá sạch", os.path.getsize(_fp) == 0)
    except Exception as _e:
        check("v13: log wipe (%s)" % _e, False)

    # ── v14 TURBO: HIỆU NĂNG ───────────────────────────────────────────────
    check("v14: _norm_key nhớ kết quả, vẫn đúng",
          _norm_key("is_VPN-Flag") == "isvpnflag" == _norm_key("is_VPN-Flag"))
    check("v14: bắt câu ban không dấu",
          _is_ban_message("du lieu bat thuong") is True)
    check("v14: bắt câu ban có dấu",
          _is_ban_message("Dữ liệu bất thường") is True)
    check("v14: câu sạch -> false",
          _is_ban_message("Thành công") is False)
    check("v14: parse JSON từ bytes", _loads_json(b'{"a":1}') == {"a": 1})
    check("v14: parse JSON hỏng -> None", _loads_json("{\"a\":".encode()) is None)

    try:
        import tempfile as _tf2
        _d2 = _tf2.mkdtemp()
        _cm = _MockCache("test-" + str(os.getpid()))
        _cm.path = os.path.join(_d2, "m.json")
        _cm.put("h.com", "/p", 200, "application/json", b'{"a":1}')
        check("v14: cache put vào RAM", _cm.get("h.com", "/p") is not None)
        check("v14: cache put KHÔNG ghi đĩa ngay", not os.path.exists(_cm.path))
        _cm.flush()
        check("v14: cache flush mới ghi đĩa", os.path.exists(_cm.path))
        _cm.put("h.com", "/p", 200, "application/json", b'{"a":1}')
        check("v14: body không đổi -> không bẩn lại", _cm._dirty is False)

        # trần RAM: nhét body lớn hơn trần thì phải bị đẩy ra, không phình
        _cm2 = _MockCache("test2-" + str(os.getpid()), max_entries=1000,
                          max_body=1 << 20)
        _cm2.path = os.path.join(_d2, "m2.json")
        _cm2._cap = 64 * 1024
        for _i in range(40):
            _cm2.put("h.com", "/p%d" % _i, 200, "application/json",
                     b"x" * 4000)
        check("v14: cache có trần RAM (không phình vô hạn)",
              _cm2._total <= 64 * 1024 + 6000)
    except Exception as _e2:
        check("v14: cache (%s)" % _e2, False)

    # log: 20k dòng phải nhanh và file không vượt ngưỡng
    try:
        import tempfile as _tf3
        _d3 = _tf3.mkdtemp()
        _lp = os.path.join(_d3, "big.log")
        _lg2 = _Logger(_lp, max_bytes=64 * 1024)
        _lg2._root = lambda: _lp
        _lg2.set_level("debug")
        _t2 = time.time()
        for _i in range(20000):
            _lg2.log("dong thu %d noi dung vua phai cho giong that" % _i)
        _ms = (time.time() - _t2) * 1000.0
        _lg2.flush()
        check("v14: 20k dòng log < 800ms (đo được %.0fms)" % _ms, _ms < 800)
        check("v14: file log không vượt ngưỡng",
              os.path.getsize(_lp) <= 64 * 1024 * 2)
    except Exception as _e3:
        check("v14: logger (%s)" % _e3, False)

    # hồi quy: cache đầy KHÔNG được làm chậm response (đây là bug gốc v13)
    try:
        _cc = _CleanCache("bench-" + str(os.getpid()))
        getattr(_cc, "path", None)
        _big = b'{"code":0,"data":{"x":"' + b"y" * 30000 + b'"}}'
        for _i in range(300):
            _cc.put("h%d.com" % _i, "/api/v1/squad/detail?i=%d" % _i,
                    200, "application/json", _big)
        _t3 = time.time()
        _rep = 60
        for _i in range(_rep):
            _cc.put("bench.com", "/api/v1/team/join", 200,
                    "application/json", b'{"code":0,"data":{"canJoin":false}}')
            _cc.get("bench.com", "/api/v1/team/join")
        _per = (time.time() - _t3) / _rep * 1000.0
        check("v14: cache đầy vẫn nhanh (%.3f ms/lần, giới hạn 5ms)" % _per,
              _per < 5.0)
    except Exception as _e4:
        check("v14: hồi quy cache đầy (%s)" % _e4, False)

    # ── tích hợp với mitmproxy thật (nếu có) ───────────────────────────────
    if HAVE_MITM:
        try:
            from mitmproxy.test import tflow  # type: ignore

            addon = AntiBand()

            f = tflow.tflow()          # không có response sẵn -> hook request mới chạy
            f.request.host = "clientbp.ggpolarbear.com"
            f.request.path = "/api/v1/clientlog/upload"
            f.request.content = b'{"vpn":true}'
            addon.request(f)
            _rm = _report_mode(_CFG.data)
            check("integration: report mode=%s (attest -> không chặn)" % _rm,
                  (f.response is None) if _rm == "attest"
                  else (f.response is not None and f.response.status_code == 200))

            f2 = tflow.tflow()
            f2.request.host = "clientbp.ggpolarbear.com"
            f2.request.path = "/api/v1/profile?root=1&uid=5"
            f2.request.headers["content-type"] = "application/json"
            f2.request.content = b'{"vpn":true,"uid":"9"}'
            addon.request(f2)
            body2 = f2.request.content or b""
            check("integration: body cờ bị lật", b'"vpn":false' in body2)
            check("integration: query cờ bị lật", "root=0" in f2.request.path)

            f3 = tflow.tflow(resp=True)
            f3.request.host = "clientbp.ggpolarbear.com"
            f3.request.path = "/api/v1/checkhackbehavior"
            f3.response.headers["content-type"] = "application/json"
            f3.response.content = b'{"code":0,"data":{"banned":true}}'
            addon.response(f3)
            check("integration: response ban bị xoá", b'"banned":false' in (f3.response.content or b""))

            f4 = tflow.tflow(resp=True)
            f4.request.host = "clientbp.ggpolarbear.com"
            f4.request.path = "/api/v1/fileinfo/manifest"
            f4.response.headers["content-type"] = "application/octet-stream"
            f4.response.content = b'{"a":1}'
            f4.response.headers["etag"] = '"' + "0" * 32 + '"'
            f4.response.headers["content-md5"] = "sai"
            addon.response(f4)
            _et = (f4.response.headers.get("etag") or "").strip('"')
            import hashlib as _h4
            _body4 = f4.response.content or b""
            check("integration: manifest etag tinh lai dung",
                  bool(_et) and _et.lower() == _h4.md5(_body4).hexdigest())

            # ── v13: GỬI BÙ (deferred) bị dọn sâu + giữ nguyên độ dài ──
            f5 = tflow.tflow()
            f5.request.host = "clientbp.ggpolarbear.com"
            f5.request.path = "/api/v1/logbatch"
            f5.request.headers["content-type"] = "application/json"
            _src5 = (b'{"vpn":true,"root":true,"uid":"123456","nickname":"abcdefgh",'
                     b'"events":[{"cheat":1,"detectCount":9,"uid":"123456"}]}')
            f5.request.content = _src5
            addon.request(f5)
            _b5 = f5.request.content or b""
            check("integration v13: deferred lật vpn/root",
                  b'"vpn":false' in _b5 and b'"root":false' in _b5)
            check("integration v13: deferred đập detectCount", b'"detectCount":0' in _b5)
            # body chỉ được dài thêm vài byte (true->false), sai số trong
            # khoảng dung sai thì không lộ; nếu ngắn đi thì đã được đệm lại.
            check("integration v13: độ dài deferred không lệch quá 16B",
                  abs(len(_b5) - len(_src5)) <= 16)

            # ── v13: response chốt trận có HẠN BAN 7 NGÀY ──
            f6 = tflow.tflow(resp=True)
            f6.request.host = "clientbp.ggpolarbear.com"
            f6.request.path = "/api/v1/match/result"
            f6.response.headers["content-type"] = "application/json"
            f6.response.content = (b'{"code":403,"msg":"Tai khoan bi khoa 7 ngay",'
                                   b'"data":{"banDuration":604800,'
                                   b'"banEndTime":1767225600}}')
            addon.response(f6)
            _b6 = f6.response.content or b""
            check("integration v13: xoá hạn ban 7 ngày", b"604800" not in _b6)
            check("integration v13: xoá mốc hết hạn ban", b"1767225600" not in _b6)
            check("integration v13: code trả về 0", b'"code":0' in _b6)

            # ── v13: body CÓ KÝ + ban -> replay bản sạch đã học ──
            _path7 = "/api/v1/squad/detail"
            f7 = tflow.tflow(resp=True)
            f7.request.host = "clientbp.ggpolarbear.com"
            f7.request.path = _path7
            f7.response.headers["content-type"] = "application/json"
            f7.response.content = b'{"code":0,"data":{"canJoin":true,"uid":77}}'
            addon.response(f7)
            f8 = tflow.tflow(resp=True)
            f8.request.host = "clientbp.ggpolarbear.com"
            f8.request.path = _path7
            f8.response.headers["content-type"] = "application/json"
            f8.response.content = (b'{"code":403,"msg":"banned",'
                                   b'"sign":"0123456789abcdef0123456789abcdef"}')
            addon.response(f8)
            _b8 = f8.response.content or b""
            check("integration v13: signed ban -> replay bản sạch",
                  b'"code":0' in _b8 and b"banned" not in _b8)
        except Exception as e:
            check("integration mitmproxy: %s" % e, False)
    else:
        print("  [SKIP] integration (không có mitmproxy)")

    print("== %d pass / %d fail ==" % (ok, fail))
    if fails:
        print("   fail: " + ", ".join(fails))
    return 0 if fail == 0 else 1


def _doctor() -> int:
    """Kiểm tra nhanh môi trường + cấu hình trước khi chạy thật."""
    print("=" * 68)
    print(" ANTIBAND v%s - DOCTOR" % VERSION)
    print("=" * 68)
    ok = True

    print(" python      : %s" % sys.version.split()[0])
    try:
        import mitmproxy  # noqa: F401
        mv = getattr(mitmproxy, "__version__", "?")
        print(" mitmproxy   : %s  OK" % mv)
    except Exception:
        print(" mitmproxy   : KHONG CO  -> pip install mitmproxy")
        ok = False

    cfgp = CONFIG_PATH
    print(" config      : %s  (%s)"
          % (cfgp, "co" if os.path.exists(cfgp) else "chua co, se tu tao"))
    cfg = _CFG.data
    print(" enabled     : %s" % cfg.get("enabled"))
    print(" report_mode : %s" % _report_mode(cfg))
    if _report_mode(cfg) == "block":
        print("   [!] block = chan han report -> server thay thieu du lieu.")
        print("       Doi thanh \"attest\" trong config de khong bi co 'bat thuong'.")
    print(" msg_scrub   : %s" % cfg.get("message_scrub"))
    print(" squad_unlock: %s" % cfg.get("squad_unlock"))
    print(" integrity   : %s" % ("recompute" if cfg.get("recompute_integrity") else "strip"))
    print(" --- v13 offline-guard ---")
    print(" deferred    : %s   (batch gui bu sau tran)" % cfg.get("deferred_scrub"))
    print(" postmatch   : %s (%ss sau khi ket thuc tran)"
          % (cfg.get("postmatch_guard"), cfg.get("postmatch_window_sec")))
    print(" session     : %s   (logout/disconnect)" % cfg.get("session_guard"))
    print(" ban_notice  : %s   (mail/thong bao/phat)" % cfg.get("ban_notice_scrub"))
    print(" ban_duration: %s   (xoa han ban 7 ngay)" % cfg.get("ban_duration_scrub"))
    print(" scope       : %s" % cfg.get("request_scrub_scope"))
    print(" pad body    : %s" % cfg.get("pad_to_original_size"))
    print(" log wipe    : %s (giu %s ban cu, xoa sau %sh)"
          % (cfg.get("log_wipe_on_full"), cfg.get("log_rotate_keep"),
             cfg.get("log_max_age_hours")))
    print(" --- v14 turbo (chong lag) ---")
    print(" cache flush : moi %ss (KHONG ghi moi response) | tran RAM %sMB"
          % (cfg.get("cache_flush_sec"),
             int(int(cfg.get("cache_max_bytes") or 0) / (1024 * 1024))))
    print(" log async   : %s | queue %s | jsonl %s"
          % (cfg.get("async_log"), cfg.get("log_queue_max"), cfg.get("log_jsonl")))
    print(" slow flow   : canh bao khi > %sms (0 = tat)" % cfg.get("slow_flow_warn_ms"))
    print(" scan binary : chi body <= %s bytes" % cfg.get("scan_binary_max_bytes"))

    print()
    print(" Lenh chay:")
    print("   mitmdump -s ip_approval.py -s antiband.py --listen-port 1002 \\")
    print("            --ssl-insecure --set block_global=false")
    print()
    print(" Neu log KHONG co dong request nao:")
    print("   1) dien thoai da tro proxy dung IP:port chua?")
    print("   2) da cai + tin tuong chung chi mitmproxy chua?")
    print("   3) game co dang di UDP/QUIC (10012/10013) khong? -> addon khong thay.")
    print("=" * 68)
    return 0 if ok else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(_selftest())
    if "--doctor" in sys.argv:
        sys.exit(_doctor())

    print("=" * 68)
    print("  ANTIBAND v%s - MITMPROXY ADDON" % VERSION)
    print("=" * 68)
    print("  Trang thai : %s" % ("BAT" if _CFG.get("enabled", True) else "TAT"))
    print("  Mode       : %s" % _CFG.get("mode"))
    print("  Report     : %s   (block = chan han | attest = van gui + don sach)"
          % _report_mode(_CFG.data))
    print("  Squad      : %s" % ("mo khoa join" if _CFG.get("squad_unlock", True) else "tat"))
    print("  Msg scrub  : %s   (xoa 'phan mem thu 3' / 'du lieu bat thuong')"
          % ("bat" if _CFG.get("message_scrub", True) else "tat"))
    print("  Integrity  : %s" % ("tinh lai hash" if _CFG.get("recompute_integrity", True)
                                else "go header"))
    print("  Chong lag (v14 turbo):")
    print("    - cache ghi dia moi %ss (khong ghi moi response)" % _CFG.get("cache_flush_sec", 30))
    print("    - log qua thread rieng, day la BO DONG (khong chan game)")
    print("    - file log day -> xoa sach, tu don log cu > %sh" % _CFG.get("log_max_age_hours", 24))
    print("  Chong ban tre (v13):")
    print("    - batch gui bu sau tran : %s" % _CFG.get("deferred_scrub", True))
    print("    - cua so hau tran       : %ss" % _CFG.get("postmatch_window_sec", 180))
    print("    - dong phien/logout     : %s" % _CFG.get("session_guard", True))
    print("    - xoa han ban 7 ngay    : %s" % _CFG.get("ban_duration_scrub", True))
    print("    - log day la xoa sach   : %s" % _CFG.get("log_wipe_on_full", True))
    print("  Config     : %s" % CONFIG_PATH)
    print("  Log        : %s" % LOG_PATH)
    print()
    print("  Chay kem proxy:")
    print("    mitmdump -s ip_approval.py -s antiband.py --listen-port 1002 \\")
    print("             --ssl-insecure --set block_global=false")
    print()
    print("  Kiem tra   : python3 antiband.py --selftest")
    print("  Test nhanh : python3 antiband.py --doctor")
    print("=" * 68)
