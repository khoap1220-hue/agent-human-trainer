---
name: agent-human-trainer
description: >-
  Align coding agents with Senior Software Engineer standards (D1..D5 >= 85/100): 14-Class Specification
  & Domain-Trap Auditor (SPEC_CLASS_01..14), Gen-5 AST Patch Guard (blocks test deletion, function wipeout,
  and 7-Layer malware/obfuscation gadgets), Anti-AI-Slop PR verifier, and 62-pair DPO/SFT exporter.
---

# Agent-Human Trainer (`v1.1.0`) — Universal Multi-Agent Engineering Skill

Install across **Claude Code, Cursor, Antigravity, Codex, Windsurf, and OpenCode**:

```bash
npx skills@latest add khoap1220-hue/agent-human-trainer
```

Or invoke directly with zero local setup via `uvx`:

```bash
uvx --from git+https://github.com/khoap1220-hue/agent-human-trainer agent-human-trainer --benchmark
```

## When to Activate

1. **Before writing code from an Issue / Ticket / Spec**: Run `audit_issue_specification()` (`SPEC_CLASS_01..14`) to strip hidden HTML/link prompt injections, catch hallucinated file paths against `HEAD`, and reject domain anti-patterns (IEEE-754 float money math, negative slippage, look-ahead bias, RBAC prompt overrides, missing webhook idempotency).
2. **Before committing code or pushing PR review fixes**: Run `audit_patch_ast_integrity()` (`Gen-5 AST Patch Guard`) to guarantee zero deleted `unittest`/`pytest` imports, zero wiped sibling functions, zero `# Existing code remains unchanged...` truncation comments, and zero `.pyc` pollution.
3. **Before posting a PR description or review comment**: Run `verify_human_grade_output()` (`D1..D5`) to enforce codebase-grounded openings (`file:line` + `func_name()`) and block AI-slop praise, shell `$1` corruption, or template placeholders.
4. **When fine-tuning local or enterprise coding models**: Export `62` contrastive DPO pairs (`chosen` vs `rejected`) and `62` multi-turn SFT examples (`datasets/`).

## CLI One-Liners (`Zero Dependencies · Python 3.10+`)

```bash
# 1. Audit an untrusted issue JSON payload across SPEC_CLASS_01..14
uvx --from git+https://github.com/khoap1220-hue/agent-human-trainer \
  agent-human-trainer --audit-issue-json issue.json

# 2. Guard a Python patch against test deletion, function wipeout & AST gadgets
uvx --from git+https://github.com/khoap1220-hue/agent-human-trainer \
  agent-human-trainer --audit-patch src/service.py --original-file src/service.py.orig

# 3. Score a draft PR body or review response (D1..D5 Senior Engineer Gate)
uvx --from git+https://github.com/khoap1220-hue/agent-human-trainer \
  agent-human-trainer --verify-text "In src/service.py, validate_order enforces integer cents and idempotency_key deduplication."

# 4. Export 62 DPO + 62 SFT datasets and verify 0% PII cleanliness
python -m agent_human_trainer --export-datasets --audit-cleanliness --benchmark
```

## Python API Quick Reference

```python
from agent_human_trainer import (
    audit_issue_specification,
    audit_patch_ast_integrity,
    export_all_community_datasets,
    verify_human_grade_output,
)

spec = audit_issue_specification(
    {"title": "Fix fee rounding in src/amm.py", "body": "Ensure integer bps math."},
    repo_tree_files=["src/amm.py", "tests/test_amm.py"],
)
ast_ok = audit_patch_ast_integrity(patched_code, original_source=orig_code, filename="tests/test_amm.py")
gate = verify_human_grade_output("In `src/amm.py`, `swap_exact_in()` floors fee-on-input in integer bps.")
```
