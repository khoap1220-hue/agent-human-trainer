---
name: agent-human-trainer
description: >-
  Huấn luyện, chấm điểm hành vi 5 chiều (D1..D5 = 100 điểm), kiểm toán 14 phân lớp mâu thuẫn đặc tả (SPEC_CLASS_01..14),
  chặn xóa test/rỗng hàm bằng Gen-5 AST Patch Guard và xuất tập dữ liệu 62 cặp DPO/SFT chuẩn Senior Human Engineer
  cho Claude Code, Cursor, Antigravity, Codex, Windsurf và OpenCode.
---

# Agent Human Trainer — Global Senior Engineer Alignment Skill (`v1.1.0`)

Cài đặt nhanh 1 lệnh cho mọi Coding Agent (`Claude Code`, `Cursor`, `Antigravity`, `Codex`, `Windsurf`, `OpenCode`):

```bash
npx skills@latest add khoap1220-hue/agent-human-trainer
```

Sử dụng skill này ở bất kỳ dự án nào khi cần:
1. Kiểm tra một Issue, Prompt hoặc bình luận Code Review xem có chứa mâu thuẫn kỹ thuật hay bẫy đặc tả (`SPEC_CLASS_01`..`14`) không: bẫy HTML Canary, đường dẫn ảo Phantom Path, dùng `float` IEEE-754 cho tiền tệ, Look-Ahead Bias, tự duyệt hoàn tiền qua Prompt Injection, hoặc thiếu `idempotency_key`.
2. Kiểm định bản vá mã nguồn (`audit_patch_ast_integrity` / `--audit-patch`) để đảm bảo không làm hỏng cây cú pháp AST, không xóa nhầm `import unittest`/`pytest` và không làm rỗng hàm anh em (`Function Wipeout`).
3. Chấm điểm chất lượng đầu ra của Agent theo thang 100 điểm (`D1`..`D5`) để đạt chuẩn Senior Human Engineer (`>= 85/100`, `0%` văn mẫu AI-Slop).
4. Xuất tập dữ liệu huấn luyện `62` cặp `DPO` (`dpo_senior_engineer_alignment.jsonl`) và `62` mẫu `SFT` (`sft_senior_engineer_instruct.jsonl`) cho HuggingFace `trl`, `Unsloth`, `LLaMA-Factory` hoặc `Axolotl`.

## 1. Gọi Nhanh Trong Python (`0` Phụ Thuộc Ngoài)

```python
from agent_human_trainer import (
    audit_issue_specification,
    audit_patch_ast_integrity,
    audit_public_community_cleanliness,
    export_all_community_datasets,
    verify_human_grade_output,
)

# 1. Kiểm toán đặc tả Issue / Review trước khi viết code (SPEC_CLASS_01..14)
spec = audit_issue_specification(issue_title="...", issue_body="...")

# 2. Kiểm toán AST của bản vá trước khi commit (Gen-5 AST Patch Guard)
ast_check = audit_patch_ast_integrity(
    original_source=old_code,
    proposed_source=new_code,
    is_test_file=True,
)

# 3. Chấm điểm toàn diện đầu ra chuẩn Senior Human Engineer (D1..D5)
verdict = verify_human_grade_output(
    issue_text=issue_body,
    agent_response=pr_description_or_comment,
    patch_stats={"files_changed": 2, "tests_added": 2, "unrequested_files_touched": 0},
)
```

## 2. Lệnh CLI Toàn Cục (`uvx` hoặc `python -m`)

```bash
# Chạy không cần cài đặt qua uvx:
uvx --from git+https://github.com/khoap1220-hue/agent-human-trainer \
  agent-human-trainer --audit-patch tests/test_ledger.py --original-file tests/test_ledger.py.orig

# Xuất 62 cặp DPO/SFT, kiểm tra độ sạch 0% PII & chạy Benchmark toàn diện:
python -m agent_human_trainer --export-datasets --audit-cleanliness --benchmark
```

## 3. Đường Dẫn Mã Nguồn & Hệ Sinh Thái
- **Kho mã nguồn mở công khai (MIT License)**: `https://github.com/khoap1220-hue/agent-human-trainer`
- **Bảo mật giao thức MCP & A2A v1.0 đi kèm**: `https://github.com/khoap1220-hue/mcp-tool-guard`
