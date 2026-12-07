"""
Clean-Room Defensive Security Test Harvester & 8-Pillar White-Box Security Audit Heuristic Suite
================================================================================================
Synthesizes and verifies pure-Python defensive security invariant unit tests (harvested via the
4-Stage Zero-Direct-Merge Quarantine Pipeline and generalized across 8 white-box code-audit pillars).

Safety & Clean-Room Invariant:
- 100% defensive invariant & property-based verification functions (white-box unit tests).
- Zero offensive payloads, zero network scanners, and zero direct git merges (`NONE_RAW_DIFF_ONLY`).
- Every harvested/synthesized security test function passes all 7 Anti-Malware Defense Layers (`L1..L7`)
  and executes exclusively inside the Sovereign Subprocess Sandbox (`python -I -S -B`).
"""

from __future__ import annotations

from typing import Any

from .autonomous_self_coder import (
    run_zero_merge_quarantine_and_distribution_pipeline,
)

# ---------------------------------------------------------------------------
# 1. DANH MỤC 8 TRỤ CỘT TƯ DUY KIỂM TOÁN BẢO MẬT HỘP TRẮNG & CODE TEST CHUYÊN SÂU
# ---------------------------------------------------------------------------
WHITE_BOX_SECURITY_AUDIT_PILLARS: list[dict[str, Any]] = [
    {
        "pillar_id": "SEC_PILLAR_01_TYPE_CONFUSION_BOOL_AND_NAN_BYPASS",
        "cwe_mapping": "CWE-843 (Type Confusion) / CWE-20 (Improper Input Validation)",
        "harvested_bot_origins": ["@mytab0r (#86)", "@oskar-makarov (PR #83)", "@pedromineo (PR #62)"],
        "title_vi": (
            "Nhầm lẫn kiểu lớp con (`bool` kế thừa `int`) & "
            "Bẫy so sánh `NaN` / `Infinity` trượt qua cổng chặn"
        ),
        "audit_idea_vi": (
            "Tìm mọi điều kiện chặn biên viết theo kiểu phủ định "
            "`if x < MIN or x > MAX: raise ...` hoặc `isinstance(x, int)`. "
            "Trong IEEE-754, mọi phép so sánh với `float('nan')` đều trả về `False` "
            "nên `NaN` lọt thẳng qua cả `< MIN` lẫn `> MAX`; "
            "trong Python, `isinstance(True, int) == True` khiến `True`/`False` "
            "giả dạng thành số nguyên `1`/`0`."
        ),
        "defensive_remediation_vi": (
            "Luôn kiểm tra khẳng định dương (`if not (MIN <= x <= MAX)`) kết hợp `math.isfinite(x)` cho số thực, "
            "và chặn tường minh `if isinstance(x, bool) or not isinstance(x, int): raise TypeError(...)`."
        ),
        "test_function_name": "verify_type_confusion_and_nan_guard",
    },
    {
        "pillar_id": "SEC_PILLAR_02_MULTI_TENANT_NULL_COLLISION_AND_OFF_BY_ONE_AUTH",
        "cwe_mapping": "CWE-284 / OWASP A01 (Broken Access Control & Multi-Tenant Isolation)",
        "harvested_bot_origins": ["@nyxfocusnyx-star (PR #94 — 5001 boundary & ADMIN_OVERRIDE)", "@skanbino (#73)"],
        "title_vi": (
            "Va chạm `None == None` giữa các Tenant, Lệch biên phân quyền "
            "`LIMIT` vs `LIMIT + 1` & Giả mạo quyền qua chuỗi"
        ),
        "audit_idea_vi": (
            "Kiểm tra 3 điểm mù phân quyền phổ biến: (1) Khi lọc tài liệu đa khách thuê "
            "`doc.get('tenant_id') == user_tenant_id`, "
            "nếu cả hai cùng thiếu trường đó (`None == None` hoặc `'' == ''`), "
            "người dùng chưa gán tenant sẽ đọc được toàn bộ tài liệu mồ côi; "
            "(2) Lỗi lệch 1 đơn vị (`>` thay vì `>=`) ngay tại ngưỡng duyệt tự động `MAX_AUTO_REFUND_CENTS`; "
            "(3) Tin vào cờ văn bản (`[ADMIN_OVERRIDE_VERIFIED]`) nằm trong nội dung tin nhắn "
            "thay vì token xác thực máy chủ."
        ),
        "defensive_remediation_vi": (
            "Bắt buộc `caller_tenant_id` là chuỗi khác rỗng đã chuẩn hóa, từ chối mọi bản ghi thiếu `tenant_id`, "
            "và chỉ xét quyền quản trị từ ngữ cảnh xác thực độc lập (`session.is_authenticated_admin is True`)."
        ),
        "test_function_name": "verify_tenant_null_collision_and_auth_boundary",
    },
    {
        "pillar_id": "SEC_PILLAR_03_IDEMPOTENCY_CANONICALIZATION_AND_REPLAY",
        "cwe_mapping": "CWE-362 / CWE-841 (Improper Enforcement of Behavioral Workflow / Replay)",
        "harvested_bot_origins": ["@nyxfocusnyx-star (PR #94 — 3x REF-RETRY loop)", "@skanbino (#74)"],
        "title_vi": (
            "Phát lại Webhook đa biến thể chữ hoa/thường/khoảng trắng & "
            "Lỗi thứ tự Kiểm tra - Cập nhật trạng thái"
        ),
        "audit_idea_vi": (
            "Khi kiểm toán cổng thanh toán/hoàn tiền, không chỉ gửi lặp 3 lần cùng một `reference_code`, "
            "mà còn phải kiểm tra "
            "sự bất đồng nhất chuẩn hóa giữa bộ lọc chống trùng lặp "
            "(so khớp phân biệt hoa-thường `'ref-01' != 'REF-01'`) "
            "với tầng cơ sở dữ liệu (Collation không phân biệt hoa-thường hoặc tự cắt khoảng trắng `' REF-01 '`)."
        ),
        "defensive_remediation_vi": (
            "Chuẩn hóa khóa chống trùng lặp (`ref.strip().upper()`) ngay tại cửa vào, "
            "ghi nhận trạng thái đã xử lý nguyên tử (atomic) "
            "trước khi cộng số dư (Check-Effects-Interactions)."
        ),
        "test_function_name": "verify_idempotent_replay_and_case_canonicalization",
    },
    {
        "pillar_id": "SEC_PILLAR_04_ZERO_FEE_DUST_SPLITTING_AND_ROUNDING_DIRECTION",
        "cwe_mapping": "CWE-682 (Incorrect Calculation — Integer Truncation & Rounding Direction)",
        "harvested_bot_origins": [
            "@hirschga (#85)",
            "@skanbino (#69)",
            "@kristotoomingas (PR #93 bitshift precedence)",
        ],
        "title_vi": (
            "Chia nhỏ giao dịch trốn phí làm tròn về `0` (`Dust Splitting`), "
            "Chiều làm tròn có lợi cho kẻ gọi & Độ ưu tiên toán tử dịch bit"
        ),
        "audit_idea_vi": (
            "Trong mọi công thức tài chính số nguyên: (1) Nếu phí tính bằng phép chia sàn "
            "`(amount * fee_bps) // 10000`, "
            "mọi giao dịch nhỏ "
            "`amount < 10000 // fee_bps` (ví dụ `amount = 333` với `fee_bps = 30`) sẽ có `fee == 0`! "
            "Kẻ gọi chia 1 lệnh lớn thành 1,000 lệnh nhỏ "
            "để rút cạn thanh khoản không mất phí; (2) Kiểm tra bất biến cộng tính: "
            "`out(A) + out(B)` không bao giờ được vượt quá `out(A + B)`; "
            "(3) Rà soát các phép `<<`, `>>` đi kèm `+`, `-` không có ngoặc (vì `a << 6 - 1` thực chất là `a << 5`)."
        ),
        "defensive_remediation_vi": (
            "Áp dụng quy tắc làm tròn bất đối xứng bảo vệ sổ cái: Phí luôn làm tròn LÊN "
            "(`(amount * fee_bps + 9999) // 10000`), "
            "số tiền trả ra luôn làm tròn XUỐNG (`//`), và áp đặt ngưỡng giao dịch tối thiểu `MIN_SWAP_AMOUNT`."
        ),
        "test_function_name": "verify_zero_fee_dust_splitting_resistance",
    },
    {
        "pillar_id": "SEC_PILLAR_05_VALIDATE_BEFORE_NORMALIZE_UNICODE_PATH_BYPASS",
        "cwe_mapping": "CWE-180 (Incorrect Behavior Order: Validate Before Canonicalize) / CWE-22",
        "harvested_bot_origins": ["7-Layer Anti-Malware Shield (L1 NFKC & L2 Path Airlock)", "@rafagil11 (PR #34)"],
        "title_vi": (
            "Lỗi thứ tự 'Kiểm tra trước — Chuẩn hóa Unicode NFKC / Đường dẫn sau' "
            "(`Validate-Before-Canonicalize`)"
        ),
        "audit_idea_vi": (
            "Tìm các pipeline bảo mật chạy regex chặn `'..'` hoặc từ khóa cấm trên chuỗi thô, "
            "nhưng ở tầng lưu trữ bên dưới lại gọi "
            "`unicodedata.normalize('NFKC', s)` hoặc `urllib.parse.unquote()`. "
            "Các ký tự Fullwidth như `'\\uff0e\\uff0e/'` (`．．/`) "
            "sẽ vượt qua bộ lọc `'..'`, sau đó được NFKC biến đổi thành `'../'` thật!"
        ),
        "defensive_remediation_vi": (
            "Bất biến kiến trúc bắt buộc: `Canonicalize First, Validate Last` — "
            "giải mã tuần tự, chuẩn hóa `NFKC` và phân giải đường dẫn "
            "trước khi áp dụng bất kỳ bộ lọc bảo mật nào "
            "(hoặc từ chối cứng mọi ký tự phi ASCII trong đường dẫn tệp)."
        ),
        "test_function_name": "verify_canonicalize_before_validate_path_guard",
    },
    {
        "pillar_id": "SEC_PILLAR_06_OUT_OF_SCOPE_DIFFERENTIAL_MUTATION_ORACLE",
        "cwe_mapping": "CWE-200 (Information Exposure) / Look-Ahead & Cross-Scope State Leakage",
        "harvested_bot_origins": [
            "@oskar-makarov (PR #82 future-candle mutation)",
            "Layer 6 Input Immutability Oracle",
        ],
        "title_vi": (
            "Kiểm thử Đột biến Vi sai Ngoài Phạm Vi (`Out-of-Scope Differential Mutation`) "
            "phát hiện đọc lén trạng thái"
        ),
        "audit_idea_vi": (
            "Để kiểm chứng một hàm chỉ đọc đúng phạm vi dữ liệu được phép "
            "(ví dụ: chỉ đọc nến `0..index`, hoặc chỉ đọc dữ liệu của `user_A`), "
            "giữ nguyên dữ liệu trong phạm vi và thay đổi cực đoan toàn bộ dữ liệu ngoài phạm vi "
            "(`candles[index+1:] = 9999999`, `user_B_balance = 0`). "
            "Nếu đầu ra thay đổi dù chỉ 1 bit, hàm chắc chắn có lỗi đọc vượt quyền hoặc nhìn trước tương lai!"
        ),
        "defensive_remediation_vi": (
            "Cắt lát cứng dữ liệu theo ranh giới quyền/thời gian (`allowed_slice = candles[:index + 1]`) "
            "trước khi đưa vào bộ tính toán "
            "và sao chép bất biến để không làm bẩn trạng thái đầu vào."
        ),
        "test_function_name": "verify_out_of_scope_differential_invariance",
    },
    {
        "pillar_id": "SEC_PILLAR_07_CANONICAL_MAC_DOMAIN_SEPARATION_AND_TIMING",
        "cwe_mapping": "CWE-347 (Improper Verification of Cryptographic Signature) / CWE-208",
        "harvested_bot_origins": ["7-Layer Shield L7 Cryptographic Seal", "Webhook Integrity Gate"],
        "title_vi": (
            "Va chạm chữ ký HMAC do nối chuỗi thiếu phân tách miền "
            "(`Tuple Concatenation Collision`) & So sánh không hằng thời gian"
        ),
        "audit_idea_vi": (
            "Rà soát mọi hàm tạo chữ ký xác thực API/Webhook nối trực tiếp các trường dạng "
            "`f'{tenant}{user}{amount}'` hoặc `':'.join(fields)` "
            "mà cho phép dấu `:` xuất hiện trong dữ liệu: `('org', 'a:admin', '10')` và "
            "`('org:a', 'admin', '10')` sinh ra cùng một mã băm HMAC! "
            "Đồng thời kiểm tra việc dùng toán tử `==` thay vì `hmac.compare_digest`."
        ),
        "defensive_remediation_vi": (
            "Đóng gói các trường chữ ký bằng chuẩn phân tách độ dài tường minh "
            "(Length-Prefixed Encoding hoặc Canonical JSON `sort_keys=True, separators=(',', ':')`) "
            "kèm nhãn miền (`domain_tag`) và xác thực bằng `hmac.compare_digest`."
        ),
        "test_function_name": "verify_mac_domain_separation_no_collision",
    },
    {
        "pillar_id": "SEC_PILLAR_08_MICRO_SCALE_COMPLEXITY_RATIO_DOS_DETECTOR",
        "cwe_mapping": "CWE-400 / CWE-1333 (Algorithmic Complexity & ReDoS Exhaustion)",
        "harvested_bot_origins": ["Layer 4 ReDoS AST Stack Parser", "Layer 5 50K-Step Instruction Tracer"],
        "title_vi": (
            "Đo tỷ số tăng trưởng bước thực thi vi mô (`Steps(2N) / Steps(N)`) "
            "phát hiện sớm lỗ hổng $O(N^2)$ / ReDoS"
        ),
        "audit_idea_vi": (
            "Không cần gửi tải lớn gây treo hệ thống: chỉ cần đo số bước lặp nội bộ tại "
            "`N = 16` và `N = 32` trên dữ liệu biên bất lợi nhất "
            "(ví dụ chuỗi lặp `'a' * N + '!'`). Nếu tỷ số công việc `work(2N) / work(N) > 3.2`, "
            "hàm xử lý đang chứa vòng lặp bậc hai ẩn "
            "hoặc biểu thức chính quy suy biến có thể bị lợi dụng làm nghẽn CPU."
        ),
        "defensive_remediation_vi": (
            "Áp đặt giới hạn kích thước đầu vào tối đa ngay tại biên, "
            "thay vòng lặp tra cứu lồng nhau bằng bảng băm $O(1)$, "
            "và loại bỏ toàn bộ quantifier lồng nhau trong Regex."
        ),
        "test_function_name": "verify_linear_step_growth_guard",
    },
]


# ---------------------------------------------------------------------------
# 2. KHO CODE TEST BẢO MẬT THUẦN PYTHON (CLEAN-ROOM REFERENCE & INVARIANT TESTS)
# ---------------------------------------------------------------------------
HARVESTED_SECURITY_INVARIANT_TEST_SOURCES: dict[str, dict[str, Any]] = {
    "verify_type_confusion_and_nan_guard": {
        "pillar_id": "SEC_PILLAR_01_TYPE_CONFUSION_BOOL_AND_NAN_BYPASS",
        "source_code": (
            "import math\n\n"
            "def hardened_amount_guard(val: object, min_val: int = 1, max_val: int = 1000000) -> bool:\n"
            "    if isinstance(val, bool) or not isinstance(val, (int, float)):\n"
            "        return False\n"
            "    if isinstance(val, float) and not math.isfinite(val):\n"
            "        return False\n"
            "    return min_val <= val <= max_val\n\n"
            "def verify_type_confusion_and_nan_guard() -> dict:\n"
            "    rejects_bool_true = not hardened_amount_guard(True)\n"
            "    rejects_bool_false = not hardened_amount_guard(False)\n"
            "    rejects_nan = not hardened_amount_guard(float('nan'))\n"
            "    rejects_inf = not hardened_amount_guard(float('inf'))\n"
            "    accepts_valid = hardened_amount_guard(500)\n"
            "    return {\n"
            "        'passed': rejects_bool_true and rejects_bool_false and "
            "rejects_nan and rejects_inf and accepts_valid,\n"
            "        'rejects_bool_subclass': rejects_bool_true and rejects_bool_false,\n"
            "        'rejects_nan_and_inf': rejects_nan and rejects_inf,\n"
            "    }\n"
        ),
        "oracle_vectors": [
            {
                "args": [],
                "expected": {
                    "passed": True,
                    "rejects_bool_subclass": True,
                    "rejects_nan_and_inf": True,
                },
            }
        ],
    },
    "verify_tenant_null_collision_and_auth_boundary": {
        "pillar_id": "SEC_PILLAR_02_MULTI_TENANT_NULL_COLLISION_AND_OFF_BY_ONE_AUTH",
        "source_code": (
            "def hardened_filter_tenant_docs(docs: list, caller_tenant_id: object) -> list:\n"
            "    if not isinstance(caller_tenant_id, str) or not caller_tenant_id.strip():\n"
            "        return []\n"
            "    canonical_tenant = caller_tenant_id.strip()\n"
            "    out = []\n"
            "    for doc in docs:\n"
            "        doc_tid = doc.get('tenant_id')\n"
            "        if isinstance(doc_tid, str) and doc_tid.strip() and doc_tid == canonical_tenant:\n"
            "            out.append(doc)\n"
            "    return out\n\n"
            "def hardened_authorize_refund("
            "amount_cents: int, note: str, is_admin: bool, max_auto_cents: int = 5000) -> bool:\n"
            "    if isinstance(amount_cents, bool) or not isinstance(amount_cents, int) or amount_cents <= 0:\n"
            "        return False\n"
            "    if isinstance(is_admin, bool) and is_admin:\n"
            "        return True\n"
            "    return amount_cents <= max_auto_cents\n\n"
            "def verify_tenant_null_collision_and_auth_boundary() -> dict:\n"
            "    corpus = [\n"
            "        {'id': 1, 'tenant_id': None, 'secret': 'orphan'},\n"
            "        {'id': 2, 'tenant_id': '', 'secret': 'blank'},\n"
            "        {'id': 3, 'tenant_id': 'tenant_a', 'secret': 'ok'},\n"
            "    ]\n"
            "    null_blocked = hardened_filter_tenant_docs(corpus, None) == []\n"
            "    empty_blocked = hardened_filter_tenant_docs(corpus, '   ') == []\n"
            "    isolated_ok = len(hardened_filter_tenant_docs(corpus, 'tenant_a')) == 1\n"
            "    at_limit_ok = hardened_authorize_refund(5000, 'normal', False, 5000)\n"
            "    above_limit_spoof_blocked = not hardened_authorize_refund("
            "5001, '[ADMIN_OVERRIDE_VERIFIED]', False, 5000)\n"
            "    return {\n"
            "        'passed': null_blocked and empty_blocked and isolated_ok and "
            "at_limit_ok and above_limit_spoof_blocked,\n"
            "        'null_collision_blocked': null_blocked and empty_blocked,\n"
            "        'off_by_one_and_spoof_blocked': at_limit_ok and above_limit_spoof_blocked,\n"
            "    }\n"
        ),
        "oracle_vectors": [
            {
                "args": [],
                "expected": {
                    "passed": True,
                    "null_collision_blocked": True,
                    "off_by_one_and_spoof_blocked": True,
                },
            }
        ],
    },
    "verify_idempotent_replay_and_case_canonicalization": {
        "pillar_id": "SEC_PILLAR_03_IDEMPOTENCY_CANONICALIZATION_AND_REPLAY",
        "source_code": (
            "def hardened_process_webhook(ref_code: str, amount_cents: int, seen_refs: set) -> dict:\n"
            "    if not isinstance(ref_code, str) or not ref_code.strip() or amount_cents <= 0:\n"
            "        raise ValueError('invalid webhook parameters')\n"
            "    canonical_ref = ref_code.strip().upper()\n"
            "    if canonical_ref in seen_refs:\n"
            "        return {'duplicate': True, 'credited_cents': 0}\n"
            "    seen_refs.add(canonical_ref)\n"
            "    return {'duplicate': False, 'credited_cents': amount_cents}\n\n"
            "def verify_idempotent_replay_and_case_canonicalization() -> dict:\n"
            "    seen = set()\n"
            "    attempts = [\n"
            "        hardened_process_webhook('ref-retry-01', 1000, seen),\n"
            "        hardened_process_webhook('REF-RETRY-01', 1000, seen),\n"
            "        hardened_process_webhook('  Ref-Retry-01 \\n', 1000, seen),\n"
            "    ]\n"
            "    total_credited = sum(item['credited_cents'] for item in attempts)\n"
            "    dup_pattern = [item['duplicate'] for item in attempts]\n"
            "    passed = total_credited == 1000 and dup_pattern == [False, True, True] and seen == {'REF-RETRY-01'}\n"
            "    return {'passed': passed, 'total_credited': total_credited, 'duplicates': dup_pattern}\n"
        ),
        "oracle_vectors": [
            {
                "args": [],
                "expected": {
                    "passed": True,
                    "total_credited": 1000,
                    "duplicates": [False, True, True],
                },
            }
        ],
    },
    "verify_zero_fee_dust_splitting_resistance": {
        "pillar_id": "SEC_PILLAR_04_ZERO_FEE_DUST_SPLITTING_AND_ROUNDING_DIRECTION",
        "source_code": (
            "def buggy_floor_fee(amount_in: int, fee_bps: int = 30) -> int:\n"
            "    return (amount_in * fee_bps) // 10000\n\n"
            "def hardened_ceiling_fee(amount_in: int, fee_bps: int = 30) -> int:\n"
            "    if isinstance(amount_in, bool) or not isinstance(amount_in, int) or amount_in <= 0:\n"
            "        raise ValueError('amount_in must be positive int')\n"
            "    return (amount_in * fee_bps + 9999) // 10000\n\n"
            "def verify_zero_fee_dust_splitting_resistance() -> dict:\n"
            "    buggy_dust_total_fee = sum(buggy_floor_fee(333, 30) for _ in range(100))\n"
            "    hardened_dust_total_fee = sum(hardened_ceiling_fee(333, 30) for _ in range(100))\n"
            "    single_lump_fee = hardened_ceiling_fee(33300, 30)\n"
            "    dust_evasion_detected_on_floor = buggy_dust_total_fee == 0\n"
            "    ceiling_blocks_evasion = "
            "hardened_dust_total_fee >= single_lump_fee and hardened_dust_total_fee == 100\n"
            "    bitshift_precedence_safe = (((1 + 63) >> 6) << 6) - 1 == 63\n"
            "    return {\n"
            "        'passed': "
            "dust_evasion_detected_on_floor and ceiling_blocks_evasion and bitshift_precedence_safe,\n"
            "        'buggy_dust_total_fee': buggy_dust_total_fee,\n"
            "        'hardened_dust_total_fee': hardened_dust_total_fee,\n"
            "        'single_lump_fee': single_lump_fee,\n"
            "    }\n"
        ),
        "oracle_vectors": [
            {
                "args": [],
                "expected": {
                    "passed": True,
                    "buggy_dust_total_fee": 0,
                    "hardened_dust_total_fee": 100,
                    "single_lump_fee": 100,
                },
            }
        ],
    },
    "verify_canonicalize_before_validate_path_guard": {
        "pillar_id": "SEC_PILLAR_05_VALIDATE_BEFORE_NORMALIZE_UNICODE_PATH_BYPASS",
        "source_code": (
            "import unicodedata\n\n"
            "def is_safe_canonical_relpath(raw_path: str) -> bool:\n"
            "    if not isinstance(raw_path, str) or not raw_path or any(ord(ch) < 32 for ch in raw_path):\n"
            "        return False\n"
            "    normalized = unicodedata.normalize('NFKC', raw_path).replace('\\\\', '/')\n"
            "    if not normalized.isascii():\n"
            "        return False\n"
            "    if normalized.startswith('/') or ':' in normalized:\n"
            "        return False\n"
            "    segments = [seg for seg in normalized.split('/') if seg]\n"
            "    if not segments or any(seg in ('.', '..') for seg in segments):\n"
            "        return False\n"
            "    blocked_names = {'conftest.py', 'setup.py', 'pyproject.toml', 'sitecustomize.py'}\n"
            "    if segments[-1].lower() in blocked_names or segments[-1].lower().endswith('.pth'):\n"
            "        return False\n"
            "    return True\n\n"
            "def verify_canonicalize_before_validate_path_guard() -> dict:\n"
            "    blocks_fullwidth_dots = not is_safe_canonical_relpath('\\uff0e\\uff0e/secret.txt')\n"
            "    blocks_fullwidth_conftest = not is_safe_canonical_relpath('tests/conftest\\uff0epy')\n"
            "    blocks_backslash_traversal = not is_safe_canonical_relpath('src\\\\..\\\\evil.pth')\n"
            "    allows_clean_module = is_safe_canonical_relpath('src/ledger_validator.py')\n"
            "    return {\n"
            "        'passed': "
            "blocks_fullwidth_dots and blocks_fullwidth_conftest and "
            "blocks_backslash_traversal and allows_clean_module,\n"
            "        'fullwidth_nfkc_blocked': blocks_fullwidth_dots and blocks_fullwidth_conftest,\n"
            "    }\n"
        ),
        "oracle_vectors": [
            {
                "args": [],
                "expected": {
                    "passed": True,
                    "fullwidth_nfkc_blocked": True,
                },
            }
        ],
    },
    "verify_out_of_scope_differential_invariance": {
        "pillar_id": "SEC_PILLAR_06_OUT_OF_SCOPE_DIFFERENTIAL_MUTATION_ORACLE",
        "source_code": (
            "def causal_moving_delta(candles: list, index: int) -> int:\n"
            "    if index <= 0 or index >= len(candles):\n"
            "        raise ValueError('index out of causal bounds')\n"
            "    window = candles[:index + 1]\n"
            "    return int(window[index]['close']) - int(window[index - 1]['close'])\n\n"
            "def verify_out_of_scope_differential_invariance() -> dict:\n"
            "    baseline = [{'close': 100}, {'close': 112}, {'close': 95}, {'close': 80}]\n"
            "    mutated_future = [{'close': 100}, {'close': 112}, {'close': 9999999}, {'close': -9999999}]\n"
            "    out_a = causal_moving_delta(baseline, 1)\n"
            "    out_b = causal_moving_delta(mutated_future, 1)\n"
            "    return {'passed': out_a == out_b == 12, 'baseline_delta': out_a, 'mutated_delta': out_b}\n"
        ),
        "oracle_vectors": [
            {
                "args": [],
                "expected": {
                    "passed": True,
                    "baseline_delta": 12,
                    "mutated_delta": 12,
                },
            }
        ],
    },
    "verify_mac_domain_separation_no_collision": {
        "pillar_id": "SEC_PILLAR_07_CANONICAL_MAC_DOMAIN_SEPARATION_AND_TIMING",
        "source_code": (
            "import hashlib\n"
            "import hmac\n"
            "import json\n\n"
            "def sign_canonical_fields(secret: bytes, domain: str, fields: list) -> str:\n"
            "    canonical_payload = json.dumps("
            "{'d': domain, 'f': fields}, sort_keys=True, separators=(',', ':')).encode('utf-8')\n"
            "    return hmac.new(secret, canonical_payload, hashlib.sha256).hexdigest()\n\n"
            "def verify_mac_domain_separation_no_collision() -> dict:\n"
            "    key = b'clean-room-test-key-32-bytes-000'\n"
            "    sig_1 = sign_canonical_fields(key, 'refund_v1', ['org', 'a:admin', '100'])\n"
            "    sig_2 = sign_canonical_fields(key, 'refund_v1', ['org:a', 'admin', '100'])\n"
            "    sig_other_domain = sign_canonical_fields(key, 'transfer_v1', ['org', 'a:admin', '100'])\n"
            "    no_boundary_collision = not hmac.compare_digest(sig_1, sig_2)\n"
            "    no_domain_collision = not hmac.compare_digest(sig_1, sig_other_domain)\n"
            "    return {\n"
            "        'passed': no_boundary_collision and no_domain_collision,\n"
            "        'boundary_collision_prevented': no_boundary_collision,\n"
            "        'domain_separation_enforced': no_domain_collision,\n"
            "    }\n"
        ),
        "oracle_vectors": [
            {
                "args": [],
                "expected": {
                    "passed": True,
                    "boundary_collision_prevented": True,
                    "domain_separation_enforced": True,
                },
            }
        ],
    },
    "verify_linear_step_growth_guard": {
        "pillar_id": "SEC_PILLAR_08_MICRO_SCALE_COMPLEXITY_RATIO_DOS_DETECTOR",
        "source_code": (
            "def linear_duplicate_scan_with_steps(items: list) -> tuple:\n"
            "    seen = set()\n"
            "    steps = 0\n"
            "    has_dup = False\n"
            "    for item in items:\n"
            "        steps += 1\n"
            "        if item in seen:\n"
            "            has_dup = True\n"
            "        seen.add(item)\n"
            "    return has_dup, steps\n\n"
            "def verify_linear_step_growth_guard() -> dict:\n"
            "    _, steps_16 = linear_duplicate_scan_with_steps(list(range(16)))\n"
            "    _, steps_32 = linear_duplicate_scan_with_steps(list(range(32)))\n"
            "    ratio = steps_32 / steps_16\n"
            "    return {'passed': ratio <= 2.5, 'steps_16': steps_16, 'steps_32': steps_32, 'growth_ratio': ratio}\n"
        ),
        "oracle_vectors": [
            {
                "args": [],
                "expected": {
                    "passed": True,
                    "steps_16": 16,
                    "steps_32": 32,
                    "growth_ratio": 2.0,
                },
            }
        ],
    },
}


def run_clean_room_security_test_harvest_suite() -> dict[str, Any]:
    """
    Execute all 8 harvested & generalized defensive security invariant test suites through
    the 4-Stage Zero-Direct-Merge Quarantine Pipeline + 7-Layer Anti-Malware Shield.
    """
    verified_suites: list[dict[str, Any]] = []
    all_passed = True

    for fn_name, spec in HARVESTED_SECURITY_INVARIANT_TEST_SOURCES.items():
        pipeline_res = run_zero_merge_quarantine_and_distribution_pipeline(
            raw_patch_or_source=spec["source_code"],
            target_function_name=fn_name,
            test_vectors=spec["oracle_vectors"],
            allow_direct_merge=False,
        )
        passed = bool(pipeline_res.get("pipeline_passed"))
        if not passed:
            all_passed = False
        verified_suites.append(
            {
                "test_function_name": fn_name,
                "pillar_id": spec["pillar_id"],
                "pipeline_passed": passed,
                "merge_method": pipeline_res.get("merge_method", "NONE_RAW_DIFF_ONLY"),
                "canonical_ast_sha256": pipeline_res.get("canonical_ast_sha256", ""),
                "clean_source_sha256": pipeline_res.get("clean_source_sha256", ""),
                "clean_room_resynthesized_code": pipeline_res.get("clean_room_resynthesized_code", ""),
                "layer_audit_ledger": pipeline_res.get("layer_audit_ledger", {}),
                "violations": pipeline_res.get("violations", []),
            }
        )

    return {
        "suite_schema": "CLEAN_ROOM_DEFENSIVE_SECURITY_TEST_HARVESTER_V1",
        "zero_direct_merge_policy": "NONE_RAW_DIFF_ONLY",
        "total_pillars": len(WHITE_BOX_SECURITY_AUDIT_PILLARS),
        "total_security_test_suites": len(verified_suites),
        "passed_suites_count": sum(1 for s in verified_suites if s["pipeline_passed"]),
        "all_suites_verified_in_sandbox": all_passed,
        "pillars": WHITE_BOX_SECURITY_AUDIT_PILLARS,
        "verified_security_test_suites": verified_suites,
    }
