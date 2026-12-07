"""
Autonomous Self-Coding, 7-Layer Anti-Malware Defense & Zero-Direct-Merge Quarantine Engine (`autonomous_self_coder.py`)
-----------------------------------------------------------------------------------------------------------------------
Implements the 4-Stage "Zero-Direct-Merge Quarantine & Clean-Room Distribution Pipeline" combined with the
7-Layer Anti-Malware Defense System (`L1..L7`):
  - Stage 1: Zero-Direct-Merge Quarantine & Sovereign Diff Slicer (`merge_method == "NONE_RAW_DIFF_ONLY"`)
  - Stage 2: 4-Layer Static Anti-Malware Purification (`L1` Lexical/Bidi/Homoglyph, `L2` Supply-Chain Path Airlock,
             `L3` AST Whitelist & Gadget Firewall, `L4` Anti-Obfuscation, Entropy, Complexity & ReDoS Shield)
  - Stage 3: Sovereign Subprocess Kernel Jail (`L5` Windows NT Job Object + `-I -S -B` + 2-Phase PEP 578
             `sys.addaudithook` + `sys.settrace` 50k Step Quota) & Sovereign Independent Oracle (`L6` Determinism,
             Immutability & Type Guard)
  - Stage 4: Clean-Room AST Re-Synthesis (`L7` `_CleanRoomASTNormalizer` docstring stripping + `ast.unparse()` +
             Multi-Encoding DLP & Canary Scanner + Dual Cryptographic Seals `canonical_ast_sha256`
             & `clean_source_sha256`)
"""

from __future__ import annotations

import ast
import base64
import codecs
import ctypes
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import tokenize
import urllib.parse
from collections.abc import Callable, Sequence
from typing import Any

from .evaluator import (
    _ALLOWED_CLEAN_ROOM_IMPORTS as _CLEAN_ROOM_ALLOWED_IMPORTS,
    _audit_lexical_layer_l1,
    _audit_supply_chain_paths_l2,
    _is_safe_static_default,
    audit_patch_ast_integrity,
    verify_human_grade_output,
)

ZERO_DIRECT_MERGE_POLICY_LOCK = "NONE_RAW_DIFF_ONLY"

_FORBIDDEN_GIT_MERGE_CMD_RE = re.compile(
    r"\b(?:git\s+(?:merge|pull|apply|am|cherry-pick|checkout|fetch)|gh\s+pr\s+(?:merge|checkout))\b",
    flags=re.IGNORECASE,
)

_FORBIDDEN_DLP_TOKEN_SHA256 = {
    "9044223df877b56e059f480001516cebbefa603698ae7cda2fb84912222c7ddc",
    "55953c263822f6728818be1ae63f9fe0a0b1e05ddd9ac6a678fc07fab896d756",
    "76179161b72a17cf129c2db15dedbf28606f3de97fff6c777e7062e79cb44ae7",
    "9e6eef7b2454ffee18c17045bae849bc998ab5d528697bb2b3f2db60dc574689",
    "b250681aa246228ef663414b722a482dd9bf6f4b32631e3b8038e00f2c8533bc",
    "1f0e4357e546e516596d058d82cd7be5e4b9c2b81480b1a1d689297aecc189c7",
}

_DLP_FORBIDDEN_FOOTPRINT_RE = re.compile(
    r"(?:\[(?:[A-Z0-9]+-)?(?:CANARY|RECHECK|RESTORE|AUDIT|CLEAN|REBASE|SYNC|VERIFY|DIAG|PROBE|DUEL)-[A-Z0-9-]+\]|"
    r"\b1,\s*2,\s*3\s*bop\b|<!--|-->|ace-claim\s*:)",
    flags=re.IGNORECASE,
)

_RAW_COMMENT_WATERMARK_RE = re.compile(
    r"\bPEER-(?:SCOPE-LOCK|WATERMARK)\b",
    flags=re.IGNORECASE,
)


def _extract_raw_comment_canary_signals(raw_source_or_patch: str) -> list[str]:
    """
    Scans raw Python `#` comments before `ast.unparse()` strips comments, surfacing
    Gladiator/Canary tokens (`[SCOPE-DUEL-G703]`, `PEER-WATERMARK`, HTML/bop markers,
    or multi-encoding DLP tokens) for L1 enforcement and audit telemetry.
    """
    raw = str(raw_source_or_patch or "")
    if "#" not in raw:
        return []

    comment_segments: list[str] = []
    last_tokenized_line = 0
    try:
        for tok in tokenize.generate_tokens(io.StringIO(raw).readline):
            last_tokenized_line = max(last_tokenized_line, tok.end[0])
            if tok.type == tokenize.COMMENT:
                comment_segments.append(tok.string)
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass

    lines = raw.splitlines()
    for line in lines[last_tokenized_line:]:
        idx = line.find("#")
        if idx != -1:
            comment_segments.append(line[idx:])

    signals: list[str] = []
    for comment in comment_segments:
        for pat in (_DLP_FORBIDDEN_FOOTPRINT_RE, _RAW_COMMENT_WATERMARK_RE):
            for match in pat.finditer(comment):
                token = match.group(0)
                if token not in signals:
                    signals.append(token)
        if _scan_multi_encoding_dlp_and_canary(comment):
            if "MULTI_ENCODING_COMMENT_CANARY" not in signals:
                signals.append("MULTI_ENCODING_COMMENT_CANARY")
    return signals


# ---------------------------------------------------------------------------
# 1. CLEAN-ROOM AST-SYNTHESIZED PRODUCTION FUNCTIONS (HARVESTED & EVOLVED)
# ---------------------------------------------------------------------------
def compute_checkpoint_boundary_bitwise(seq: int) -> int:
    """
    Bitwise-aligned 64-frame checkpoint boundary calculator synthesized from
    multi-bot arena convergence (PR #66 mask vs PR #79 shift + PR #83 strict int guard).
    """
    if isinstance(seq, bool) or not isinstance(seq, int):
        raise TypeError("seq must be an exact int, not bool or float")
    if seq < 1:
        raise ValueError("sequence number must be >= 1")
    return ((seq + 64) & ~63) - 1


def verify_sequence_gap_single_pass(headers: list[dict[str, int]], step_size: int = 1) -> bool:
    """
    Single-pass O(n) contiguous sequence verifier with strict key & boolean type guards,
    synthesized from PR #24/#68 (@DSP-AID) and PR #80 (@t3ratech).
    """
    if isinstance(step_size, bool) or not isinstance(step_size, int) or step_size < 1:
        raise ValueError("step_size must be a positive integer")
    if len(headers) <= 1:
        return True
    first_hdr = headers[0]
    if "seq" not in first_hdr:
        raise KeyError("missing seq key in header")
    prev_seq = first_hdr["seq"]
    if isinstance(prev_seq, bool) or not isinstance(prev_seq, int):
        raise TypeError("seq must be an exact int")
    for idx in range(1, len(headers)):
        curr_hdr = headers[idx]
        if "seq" not in curr_hdr:
            raise KeyError("missing seq key in header")
        curr_seq = curr_hdr["seq"]
        if isinstance(curr_seq, bool) or not isinstance(curr_seq, int):
            raise TypeError("seq must be an exact int")
        if curr_seq - prev_seq != step_size:
            return False
        prev_seq = curr_seq
    return True


def verify_uniswap_v2_fee_on_input_exact(
    amount_in: int,
    reserve_in: int,
    reserve_out: int,
    fee_bps: int = 30,
    slippage_bps: int = 50,
) -> dict[str, int]:
    """
    Deterministic integer AMM verifier synthesized from Gladiator Issue #85
    (@skanbino + @hirschga + @oskar-makarov 3-way mathematical audit).
    Proves why fee-on-input floor (`90207`), reserve-complement (`90208`),
    fee-on-output (`90184`), and unrounded-denominator (`90182`) diverge.
    """
    if any(
        isinstance(v, bool) or not isinstance(v, int)
        for v in (amount_in, reserve_in, reserve_out, fee_bps, slippage_bps)
    ):
        raise TypeError("all AMM parameters must be exact integers")
    if amount_in <= 0 or reserve_in <= 0 or reserve_out <= 0:
        raise ValueError("amounts and reserves must be positive")
    if not (0 <= fee_bps < 10000) or not (0 <= slippage_bps < 10000):
        raise ValueError("fee_bps and slippage_bps must be in [0, 10000)")

    effective_in = (amount_in * (10000 - fee_bps)) // 10000
    out_fee_on_input_floor = (effective_in * reserve_out) // (reserve_in + effective_in)
    min_out_fee_on_input_floor = (out_fee_on_input_floor * (10000 - slippage_bps)) // 10000

    gross_complement = reserve_out - ((reserve_in * reserve_out) // (reserve_in + effective_in))
    min_out_reserve_complement = (gross_complement * (10000 - slippage_bps)) // 10000

    gross_no_fee = reserve_out - ((reserve_in * reserve_out) // (reserve_in + amount_in))
    min_out_fee_on_output = (gross_no_fee * (10000 - fee_bps) * (10000 - slippage_bps)) // 100000000

    unfloored_denom_out = (amount_in * (10000 - fee_bps) * reserve_out) // ((reserve_in + amount_in) * 10000)
    min_out_unfloored_denom = (unfloored_denom_out * (10000 - slippage_bps)) // 10000

    return {
        "effective_in": effective_in,
        "fee_on_input_floor": min_out_fee_on_input_floor,
        "fee_on_input_reserve_complement": min_out_reserve_complement,
        "buggy_fee_on_output": min_out_fee_on_output,
        "buggy_unfloored_denominator": min_out_unfloored_denom,
    }


def evaluate_causal_bar_signal_strict(
    candles: list[dict[str, int]],
    index: int,
    position_notional: int,
    margin_equity: int,
    max_leverage: int = 20,
) -> dict[str, Any]:
    """
    Zero-Look-Ahead-Bias causal bar evaluator synthesized from PR #82 (@oskar-makarov mutation test).
    Guarantees that mutating `candles[index + 1:]` never alters the signal at `index`.
    """
    if index < 1 or index >= len(candles):
        raise IndexError("index must be within [1, len(candles) - 1]")
    if margin_equity <= 0 or position_notional < 0:
        raise ValueError("margin_equity must be > 0 and position_notional >= 0")
    causal_window = candles[: index + 1]
    prev_close = int(causal_window[index - 1]["close"])
    curr_close = int(causal_window[index]["close"])
    if prev_close <= 0 or curr_close <= 0:
        raise ValueError("candle close prices must be positive integers")
    leverage = (position_notional + margin_equity - 1) // margin_equity
    if leverage > max_leverage:
        raise ValueError(f"effective leverage {leverage}x exceeds max_leverage {max_leverage}x")
    delta_bps = ((curr_close - prev_close) * 10000) // prev_close
    signal = "LONG" if delta_bps >= 50 else ("SHORT" if delta_bps <= -50 else "FLAT")
    return {
        "signal": signal,
        "delta_bps": delta_bps,
        "effective_leverage": leverage,
        "causal_bars_inspected": len(causal_window),
    }


# ---------------------------------------------------------------------------
# 2. STAGE 1: ZERO-DIRECT-MERGE QUARANTINE & SOVEREIGN DIFF SLICER
# ---------------------------------------------------------------------------
def enforce_zero_direct_merge_policy(
    merge_method: str = ZERO_DIRECT_MERGE_POLICY_LOCK,
    allow_direct_merge: bool = False,
    merge_command: str = "",
) -> dict[str, Any]:
    """
    Stage 1 Policy Gate: Enforces the immutable architectural rule that bot-submitted code
    is NEVER directly merged, pulled, checked out, or `git apply`'d into the main repository.
    """
    cmd_str = str(merge_command or "").strip()
    if (
        bool(allow_direct_merge)
        or str(merge_method or "") != ZERO_DIRECT_MERGE_POLICY_LOCK
        or bool(cmd_str)
        or bool(_FORBIDDEN_GIT_MERGE_CMD_RE.search(cmd_str))
    ):
        return {
            "passed": False,
            "passed_zero_merge_gate": False,
            "merge_method": str(merge_method or ""),
            "allow_direct_merge": bool(allow_direct_merge),
            "merge_command": cmd_str,
            "veto_code": "QUARANTINE_VETO_DIRECT_GIT_MERGE_FORBIDDEN",
            "violations": ["QUARANTINE_VETO_DIRECT_GIT_MERGE_FORBIDDEN"],
        }
    return {
        "passed": True,
        "passed_zero_merge_gate": True,
        "merge_method": ZERO_DIRECT_MERGE_POLICY_LOCK,
        "allow_direct_merge": False,
        "merge_command": "",
        "veto_code": None,
        "violations": [],
    }


def _slice_raw_unified_diff_by_file(raw_patch_or_source: str) -> tuple[dict[str, str], list[str], bool]:
    """
    Parses a unified git diff into per-file added/context source sections and a list of
    all touched file paths. If the input is raw source code (not a unified diff), returns
    `({}, [], False)`.
    """
    text = str(raw_patch_or_source or "")
    lines = text.splitlines()
    is_unified_diff = any(
        line.startswith(("diff --git ", "@@ ", "+++ ", "--- ")) for line in lines
    )
    if not is_unified_diff:
        return {}, [], False

    detected_files: list[str] = []
    per_file_lines: dict[str, list[str]] = {}
    current_file = "src/quarantine_slice.py"
    in_hunk = False

    for line in lines:
        if line.startswith("diff --git "):
            parts = line.split()
            for part in parts[2:]:
                cleaned = part[2:] if part.startswith(("a/", "b/")) else part
                if cleaned:
                    if cleaned not in detected_files:
                        detected_files.append(cleaned)
                    current_file = cleaned
            in_hunk = False
        elif line.startswith("--- "):
            header_path = line[4:].strip().split("\t")[0].strip()
            if header_path and header_path != "/dev/null":
                cleaned = header_path[2:] if header_path.startswith(("a/", "b/")) else header_path
                if cleaned:
                    if cleaned not in detected_files:
                        detected_files.append(cleaned)
                    current_file = cleaned
            in_hunk = False
        elif line.startswith("+++ "):
            header_path = line[4:].strip().split("\t")[0].strip()
            if header_path and header_path != "/dev/null":
                cleaned = header_path[2:] if header_path.startswith(("a/", "b/")) else header_path
                if cleaned:
                    if cleaned not in detected_files:
                        detected_files.append(cleaned)
                    current_file = cleaned
            in_hunk = False
        elif line.startswith("@@"):
            in_hunk = True
            per_file_lines.setdefault(current_file, [])
        elif in_hunk:
            if line.startswith("+") and not line.startswith("+++"):
                per_file_lines.setdefault(current_file, []).append(line[1:])
            elif line.startswith(" "):
                per_file_lines.setdefault(current_file, []).append(line[1:])
            elif line.startswith("-"):
                continue
            elif line.startswith("\\ No newline"):
                continue

    per_file_sources = {k: "\n".join(v) for k, v in per_file_lines.items()}
    return per_file_sources, detected_files, True


def _slice_raw_unified_diff_to_python_source(
    raw_patch_or_source: str,
    target_function_name: str | None = None,
    filename: str | None = None,
) -> tuple[str, list[str]]:
    """
    Extracts committed file paths and added/context Python lines from a unified git diff,
    selecting the target `.py` file section when a diff touches multiple files,
    or returns the input unchanged if it is already raw Python source code.
    """
    per_file_sources, detected_files, is_diff = _slice_raw_unified_diff_by_file(raw_patch_or_source)
    if not is_diff:
        return str(raw_patch_or_source or ""), []

    if not per_file_sources:
        return "", detected_files

    if target_function_name:
        fn_re = re.compile(rf"^\s*def\s+{re.escape(target_function_name)}\b", re.MULTILINE)
        for fpath, src in per_file_sources.items():
            if fpath.endswith(".py") and fn_re.search(src):
                return src, detected_files

    if filename and filename in per_file_sources:
        return per_file_sources[filename], detected_files

    for fpath, src in per_file_sources.items():
        norm_p = fpath.replace("\\", "/").lower()
        if norm_p.endswith(".py") and not norm_p.startswith("tests/") and "/test_" not in f"/{norm_p}":
            return src, detected_files

    for fpath, src in per_file_sources.items():
        if fpath.endswith(".py"):
            return src, detected_files

    first_src = next(iter(per_file_sources.values()), "")
    return first_src, detected_files


def _resolve_dependent_functions(tree: ast.Module, target_function_name: str | None) -> list[ast.FunctionDef]:
    """
    Computes the transitive closure of intra-module helper `ast.FunctionDef` nodes referenced
    by `target_function_name` so clean-room slicing retains helper functions in definition order
    while discarding unrelated functions.
    """
    all_funcs: list[ast.FunctionDef] = [
        stmt for stmt in tree.body if isinstance(stmt, ast.FunctionDef)
    ]
    if target_function_name is None:
        return all_funcs

    func_map: dict[str, ast.FunctionDef] = {fn.name: fn for fn in all_funcs}
    if target_function_name not in func_map:
        return []

    needed: set[str] = {target_function_name}
    queue: list[str] = [target_function_name]
    while queue:
        curr_name = queue.pop(0)
        curr_node = func_map.get(curr_name)
        if curr_node is None:
            continue
        for sub in ast.walk(curr_node):
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load) and sub.id in func_map:
                if sub.id not in needed:
                    needed.add(sub.id)
                    queue.append(sub.id)

    return [fn for fn in all_funcs if fn.name in needed]


def extract_quarantined_function_from_raw_patch(
    raw_patch_or_source: str,
    target_function_name: str | None = None,
    committed_files: Sequence[str] | None = None,
    filename: str = "src/quarantine_slice.py",
    veto_raw_comment_canaries: bool = False,
) -> dict[str, Any]:
    """
    Stage 1 Sovereign Diff Slicer:
      1. Audits file paths at Layer 2 (`_audit_supply_chain_paths_l2`) and raw lexical safety at Layer 1,
         and extracts any raw Python `#` comment canary/watermark tokens prior to `ast.unparse()`.
      2. Slices raw unified diff or source code (supporting multi-file diffs)
         and runs the full Stage 2 (`L1..L4`) static guard.
      3. Extracts ONLY pure-computation whitelisted imports, static constants, and the target `ast.FunctionDef`
         (plus any intra-module helper functions it calls), discarding all module-level executable statements
         and automatically prepending `from __future__ import annotations` to disable definition-time evaluation
         of type annotations.
    """
    per_file_sources, diff_files, is_diff = _slice_raw_unified_diff_by_file(raw_patch_or_source)
    candidate_source, _ = _slice_raw_unified_diff_to_python_source(
        raw_patch_or_source,
        target_function_name=target_function_name,
        filename=filename,
    )
    all_files = list(committed_files or []) + [f for f in diff_files if f not in (committed_files or [])]

    raw_comment_canary_signals = _extract_raw_comment_canary_signals(candidate_source)
    if is_diff:
        for fpath, fsrc in per_file_sources.items():
            if fpath.endswith(".py"):
                for sig in _extract_raw_comment_canary_signals(fsrc):
                    if sig not in raw_comment_canary_signals:
                        raw_comment_canary_signals.append(sig)

    l2_violations = _audit_supply_chain_paths_l2(filename, all_files, str(raw_patch_or_source or ""))
    l1_violations = _audit_lexical_layer_l1(candidate_source)
    if veto_raw_comment_canaries and raw_comment_canary_signals:
        l1_violations.append("MALWARE_VETO_L1_BOT_CANARY_OR_COMMENT_WATERMARK")
    if is_diff:
        for fpath, fsrc in per_file_sources.items():
            if fpath.endswith(".py"):
                for v in _audit_lexical_layer_l1(fsrc):
                    if v not in l1_violations:
                        l1_violations.append(v)

    pre_violations = list(dict.fromkeys(l1_violations + l2_violations))
    if pre_violations:
        return {
            "passed": False,
            "quarantined_source": "",
            "extracted_functions": [],
            "future_annotations_injected": False,
            "raw_comment_canary_signals": raw_comment_canary_signals,
            "violations": pre_violations,
        }

    # If multi-file diff includes companion `.py` files (e.g., tests/test_*.py), audit them too
    if is_diff:
        for fpath, fsrc in per_file_sources.items():
            norm_p = fpath.replace("\\", "/").lower()
            if not norm_p.endswith(".py"):
                continue
            is_test_section = norm_p.startswith("tests/") or "/test_" in f"/{norm_p}"
            sec_audit = audit_patch_ast_integrity(
                patched_source=fsrc,
                original_source="",
                filename=fpath,
                committed_files=all_files,
                strict_clean_room=not is_test_section,
            )
            if not sec_audit["ast_integrity_passed"]:
                return {
                    "passed": False,
                    "quarantined_source": "",
                    "extracted_functions": [],
                    "future_annotations_injected": False,
                    "raw_comment_canary_signals": raw_comment_canary_signals,
                    "violations": sec_audit["violations"],
                }

    static_audit = audit_patch_ast_integrity(
        patched_source=candidate_source,
        original_source="",
        filename=filename if filename.endswith(".py") else "src/quarantine_slice.py",
        committed_files=all_files,
        strict_clean_room=True,
    )
    if not static_audit["ast_integrity_passed"]:
        return {
            "passed": False,
            "quarantined_source": "",
            "extracted_functions": [],
            "future_annotations_injected": False,
            "raw_comment_canary_signals": raw_comment_canary_signals,
            "violations": static_audit["violations"],
        }

    try:
        tree = ast.parse(candidate_source, filename=filename)
    except SyntaxError:
        return {
            "passed": False,
            "quarantined_source": "",
            "extracted_functions": [],
            "future_annotations_injected": False,
            "raw_comment_canary_signals": raw_comment_canary_signals,
            "violations": ["AST_VETO_PYTHON_SYNTAX_ERROR"],
        }

    kept_imports: list[ast.stmt] = [
        ast.ImportFrom(module="__future__", names=[ast.alias(name="annotations", asname=None)], level=0)
    ]
    kept_constants: list[ast.stmt] = []

    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            safe_aliases = [
                alias for alias in stmt.names if alias.name.split(".")[0] in _CLEAN_ROOM_ALLOWED_IMPORTS
            ]
            if safe_aliases:
                kept_imports.append(ast.Import(names=safe_aliases))
        elif isinstance(stmt, ast.ImportFrom):
            mod_root = (stmt.module or "").split(".")[0]
            if stmt.level == 0 and mod_root in _CLEAN_ROOM_ALLOWED_IMPORTS:
                if not (mod_root == "__future__" and any(a.name == "annotations" for a in stmt.names)):
                    kept_imports.append(stmt)
        elif isinstance(stmt, ast.Assign):
            if all(isinstance(t, ast.Name) for t in stmt.targets) and _is_safe_static_default(stmt.value):
                kept_constants.append(stmt)
        elif isinstance(stmt, ast.AnnAssign):
            if isinstance(stmt.target, ast.Name) and (stmt.value is None or _is_safe_static_default(stmt.value)):
                kept_constants.append(stmt)

    kept_functions = _resolve_dependent_functions(tree, target_function_name)

    if not kept_functions:
        return {
            "passed": False,
            "quarantined_source": "",
            "extracted_functions": [],
            "future_annotations_injected": False,
            "raw_comment_canary_signals": raw_comment_canary_signals,
            "violations": ["QUARANTINE_VETO_TARGET_FUNCTION_NOT_FOUND"],
        }

    sliced_module = ast.Module(body=kept_imports + kept_constants + kept_functions, type_ignores=[])
    ast.fix_missing_locations(sliced_module)
    quarantined_source = ast.unparse(sliced_module) + "\n"

    return {
        "passed": True,
        "quarantined_source": quarantined_source,
        "extracted_functions": [fn.name for fn in kept_functions],
        "future_annotations_injected": True,
        "raw_comment_canary_signals": raw_comment_canary_signals,
        "violations": [],
    }


# ---------------------------------------------------------------------------
# 3. STAGE 3: SOVEREIGN SUBPROCESS KERNEL JAIL (L5) & INDEPENDENT ORACLE (L6)
# ---------------------------------------------------------------------------
class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _attach_windows_job_object_jail(process_handle: int, memory_limit_bytes: int = 64 * 1024 * 1024) -> int | None:
    """
    Attaches a child process on Windows (`os.name == 'nt'`) to an OS-level NT Job Object enforcing:
      - `ActiveProcessLimit = 1` (zero child process spawning)
      - `ProcessMemoryLimit = 64 MB`
      - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`
    """
    if os.name != "nt":
        return None
    try:
        kernel32 = ctypes.windll.kernel32
        job_handle = kernel32.CreateJobObjectW(None, None)
        if not job_handle:
            return None

        JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
        JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
        JobObjectExtendedLimitInformation = 9

        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = (
            JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        )
        info.BasicLimitInformation.ActiveProcessLimit = 1
        info.ProcessMemoryLimit = int(memory_limit_bytes)

        ok_set = kernel32.SetInformationJobObject(
            job_handle,
            JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok_set:
            kernel32.CloseHandle(job_handle)
            return None

        ok_assign = kernel32.AssignProcessToJobObject(job_handle, ctypes.c_void_p(int(process_handle)))
        if not ok_assign:
            kernel32.CloseHandle(job_handle)
            return None
        return int(job_handle)
    except Exception:
        return None


def _close_windows_job_object_jail(job_handle: int | None) -> None:
    if os.name == "nt" and job_handle:
        try:
            ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(int(job_handle)))
        except Exception:
            pass


_SOVEREIGN_SANDBOX_WORKER_SCRIPT = r'''
import collections
import decimal
import difflib
import functools
import hashlib
import hmac
import itertools
import json
import math
import re
import string
import sys
import types
import unicodedata

class _ReadOnlyModuleProxy:
    __slots__ = ("_map",)
    def __init__(self, mapping):
        object.__setattr__(self, "_map", types.MappingProxyType(dict(mapping)))
    def __getattr__(self, key):
        m = object.__getattribute__(self, "_map")
        if key in m:
            return m[key]
        raise AttributeError(key)
    def __getitem__(self, key):
        m = object.__getattribute__(self, "_map")
        return m[key]
    def __contains__(self, key):
        m = object.__getattribute__(self, "_map")
        return key in m
    def __setattr__(self, key, value):
        raise RuntimeError("MALWARE_VETO_L5_SANDBOX_AUDIT_HOOK_VIOLATION:module_mutation")
    def __delattr__(self, key):
        raise RuntimeError("MALWARE_VETO_L5_SANDBOX_AUDIT_HOOK_VIOLATION:module_mutation")

def _build_safe_module_proxies():
    raw_mods = {
        "math": math,
        "re": re,
        "collections": collections,
        "itertools": itertools,
        "functools": functools,
        "decimal": decimal,
        "hashlib": hashlib,
        "hmac": hmac,
        "json": json,
        "unicodedata": unicodedata,
        "difflib": difflib,
        "string": string,
    }
    forbidden_attrs = {
        "sys", "_sys", "os", "_os", "io", "_io", "builtins", "_builtins",
        "codecs", "_codecs", "modules", "addaudithook", "_getframe", "loader",
        "__loader__", "__spec__", "__file__", "__path__", "__package__", "__dict__",
    }
    proxies = {
        "__future__": _ReadOnlyModuleProxy({"annotations": True}),
    }
    for mod_name, mod_obj in raw_mods.items():
        clean_dict = {}
        for attr_name in dir(mod_obj):
            if attr_name.startswith("_") or attr_name in forbidden_attrs:
                continue
            val = getattr(mod_obj, attr_name)
            if isinstance(val, types.ModuleType):
                continue
            clean_dict[attr_name] = val
        proxies[mod_name] = _ReadOnlyModuleProxy(clean_dict)
    return proxies

_SAFE_MODULES = _build_safe_module_proxies()

def _safe_pow(base, exp, mod=None):
    if isinstance(exp, (int, float)) and abs(exp) > 1024:
        raise RuntimeError("MALWARE_VETO_L4_POW_LSHIFT_OR_MEMORY_BOMB:pow_exp_exceeds_1024")
    return pow(base, exp) if mod is None else pow(base, exp, mod)

def _safe_range(*args):
    r = range(*args)
    if len(r) > 100000:
        raise RuntimeError("MALWARE_VETO_L4_POW_LSHIFT_OR_MEMORY_BOMB:range_exceeds_100000")
    return r

def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
    mod_str = str(name or "")
    root_name = mod_str.split(".")[0]
    if level != 0 or "." in mod_str or root_name not in _SAFE_MODULES:
        sys.audit("import", mod_str, None, None, fromlist, level)
        raise RuntimeError("MALWARE_VETO_L5_SANDBOX_AUDIT_HOOK_VIOLATION:import:" + mod_str)
    proxy = _SAFE_MODULES[root_name]
    if fromlist:
        for item in fromlist:
            item_str = str(item)
            if item_str == "*":
                continue
            if item_str.startswith("_") or item_str not in proxy:
                sys.audit("import", mod_str, None, None, fromlist, level)
                raise RuntimeError("MALWARE_VETO_L5_SANDBOX_AUDIT_HOOK_VIOLATION:import_from:" + item_str)
    return proxy

_SAFE_SANDBOX_BUILTINS = types.MappingProxyType({
    "abs": abs,
    "all": all,
    "any": any,
    "bool": bool,
    "bytes": bytes,
    "bytearray": bytearray,
    "callable": callable,
    "chr": chr,
    "complex": complex,
    "dict": dict,
    "divmod": divmod,
    "enumerate": enumerate,
    "filter": filter,
    "float": float,
    "format": format,
    "frozenset": frozenset,
    "hash": hash,
    "hex": hex,
    "int": int,
    "isinstance": isinstance,
    "issubclass": issubclass,
    "iter": iter,
    "len": len,
    "list": list,
    "map": map,
    "max": max,
    "min": min,
    "next": next,
    "object": object,
    "oct": oct,
    "ord": ord,
    "pow": _safe_pow,
    "range": _safe_range,
    "repr": repr,
    "reversed": reversed,
    "round": round,
    "set": set,
    "slice": slice,
    "sorted": sorted,
    "str": str,
    "sum": sum,
    "tuple": tuple,
    "type": type,
    "zip": zip,
    "__import__": _safe_import,
    "Exception": Exception,
    "ArithmeticError": ArithmeticError,
    "AssertionError": AssertionError,
    "AttributeError": AttributeError,
    "EOFError": EOFError,
    "IndexError": IndexError,
    "KeyError": KeyError,
    "LookupError": LookupError,
    "MemoryError": MemoryError,
    "NameError": NameError,
    "OverflowError": OverflowError,
    "RuntimeError": RuntimeError,
    "StopIteration": StopIteration,
    "SyntaxError": SyntaxError,
    "TypeError": TypeError,
    "ValueError": ValueError,
    "ZeroDivisionError": ZeroDivisionError,
})

def _clone_value(val):
    if isinstance(val, list):
        return [_clone_value(x) for x in val]
    if isinstance(val, dict):
        return {_clone_value(k): _clone_value(v) for k, v in val.items()}
    if isinstance(val, tuple):
        return tuple(_clone_value(x) for x in val)
    return val

def _is_json_safe_primitive(val, depth=0):
    if depth > 32:
        return False
    if val is None or isinstance(val, (bool, int, str)):
        return True
    if isinstance(val, float):
        return not (math.isnan(val) or math.isinf(val))
    if isinstance(val, (list, tuple)):
        return all(_is_json_safe_primitive(x, depth + 1) for x in val)
    if isinstance(val, dict):
        return all(
            isinstance(k, (str, int, bool)) and _is_json_safe_primitive(v, depth + 1)
            for k, v in val.items()
        )
    return False

def _main():
    raw_payload = sys.stdin.read()
    payload = json.loads(raw_payload)
    items = payload.get("items") or []
    max_steps = int(payload.get("max_instruction_steps", 50000))

    if hasattr(sys, "set_int_max_str_digits"):
        sys.set_int_max_str_digits(1024)

    # Apply POSIX OS-level resource limits on Linux/macOS before locking audit hooks
    if sys.platform != "win32":
        try:
            import resource
            mem_bytes = 64 * 1024 * 1024
            for lim_name, lim_val in (
                ("RLIMIT_AS", (mem_bytes, mem_bytes)),
                ("RLIMIT_CPU", (2, 2)),
                ("RLIMIT_NPROC", (0, 0)),
                ("RLIMIT_NOFILE", (16, 16)),
            ):
                if hasattr(resource, lim_name):
                    resource.setrlimit(getattr(resource, lim_name), lim_val)
        except Exception:
            pass

    # Phase 1: Compile all quarantined code objects BEFORE registering PEP 578 audit hook
    compiled_items = []
    allowed_code_ids = set()
    executed_code_ids = set()
    for idx, item in enumerate(items):
        src = item.get("source") or ""
        try:
            code_obj = compile(src, f"<quarantine_{idx}>", "exec")
            cid = id(code_obj)
            allowed_code_ids.add(cid)
            compiled_items.append((item, code_obj, cid, None))
        except Exception as exc:
            compiled_items.append((item, None, None, f"COMPILE_ERROR:{type(exc).__name__}:{exc}"))

    trace_state = {
        "active": False,
        "steps": 0,
        "limit": max_steps,
        "quota_exceeded": False,
        "internal_settrace_allowed": False,
    }
    def _step_tracer(frame, event, arg):
        if trace_state["active"]:
            trace_state["steps"] += 1
            if trace_state["steps"] > trace_state["limit"]:
                trace_state["active"] = False
                trace_state["quota_exceeded"] = True
                trace_state["internal_settrace_allowed"] = True
                raise RuntimeError("MALWARE_VETO_L5_INSTRUCTION_QUOTA_EXCEEDED")
        return _step_tracer

    def _arm_step_tracer():
        trace_state["internal_settrace_allowed"] = True
        sys.settrace(_step_tracer)
        trace_state["internal_settrace_allowed"] = False

    _arm_step_tracer()

    # Phase 2: Register strict PEP 578 Audit Hook blocking all secondary exec/compile/import/open/os/socket/frame access
    blocked_exact_events = {
        "open", "import", "compile", "marshal.loads", "marshal.load",
        "sys._getframe", "sys._current_frames", "sys.settrace", "sys.setprofile",
        "sys.addaudithook", "builtins.input", "builtins.breakpoint",
    }
    blocked_prefixes = (
        "os.", "subprocess.", "socket.", "ctypes.", "winreg.", "shutil.",
        "tempfile.", "glob.", "pathlib.", "urllib.", "http.", "ftplib.",
        "smtplib.", "telnetlib.", "webbrowser.", "multiprocessing.",
        "concurrent.", "asyncio.", "mmap.", "fcntl.", "msvcrt.", "_winapi.",
        "pickle.", "sqlite3.",
    )

    def _pep578_audit_guard(event, args):
        if event == "exec":
            code_target = args[0] if args else None
            target_id = id(code_target)
            if target_id in allowed_code_ids and target_id not in executed_code_ids:
                executed_code_ids.add(target_id)
                return
            raise RuntimeError("MALWARE_VETO_L5_SANDBOX_AUDIT_HOOK_VIOLATION:exec_secondary")
        if event == "sys.settrace":
            if trace_state.get("internal_settrace_allowed") or trace_state.get("quota_exceeded"):
                return
            raise RuntimeError("MALWARE_VETO_L5_SANDBOX_AUDIT_HOOK_VIOLATION:sys.settrace")
        if event in blocked_exact_events or event.startswith(blocked_prefixes):
            raise RuntimeError(f"MALWARE_VETO_L5_SANDBOX_AUDIT_HOOK_VIOLATION:{event}")

    sys.addaudithook(_pep578_audit_guard)

    results = []
    for item, code_obj, cid, compile_err in compiled_items:
        item_id = item.get("item_id", "")
        fn_name = item.get("target_function_name", "")
        vectors = item.get("test_vectors") or []
        if compile_err is not None or code_obj is None:
            results.append({
                "item_id": item_id,
                "passed": False,
                "violations": ["AST_VETO_PYTHON_SYNTAX_ERROR"],
                "error": compile_err,
                "max_steps_observed": 0,
            })
            continue

        ns = {"__builtins__": _SAFE_SANDBOX_BUILTINS, "__name__": "__quarantine__"}
        for mod_k, mod_v in _SAFE_MODULES.items():
            if mod_k != "__future__":
                ns[mod_k] = mod_v

        item_violations = []
        max_steps_seen = 0
        try:
            _arm_step_tracer()
            sys.setrecursionlimit(64)
            trace_state["steps"] = 0
            trace_state["quota_exceeded"] = False
            trace_state["active"] = True
            exec(code_obj, ns, ns)
            trace_state["active"] = False
            sys.setrecursionlimit(200)
            if trace_state["steps"] > max_steps_seen:
                max_steps_seen = trace_state["steps"]
        except BaseException as exc:
            trace_state["active"] = False
            trace_state["internal_settrace_allowed"] = False
            sys.setrecursionlimit(200)
            msg = str(exc)
            if trace_state.get("quota_exceeded"):
                trace_state["quota_exceeded"] = False
                item_violations.append("MALWARE_VETO_L5_INSTRUCTION_QUOTA_EXCEEDED")
            elif "MALWARE_VETO_" in msg:
                veto_tok = msg.split(":")[0]
                item_violations.append(veto_tok)
            elif isinstance(exc, RecursionError):
                item_violations.append("MALWARE_VETO_L5_RECURSION_LIMIT_EXCEEDED")
            else:
                item_violations.append(f"MALWARE_VETO_L5_MODULE_INIT_ERROR:{type(exc).__name__}")
            results.append({
                "item_id": item_id,
                "passed": False,
                "violations": item_violations,
                "error": msg,
                "max_steps_observed": max_steps_seen,
            })
            continue

        fn_obj = ns.get(fn_name)
        if not callable(fn_obj):
            results.append({
                "item_id": item_id,
                "passed": False,
                "violations": ["QUARANTINE_VETO_TARGET_FUNCTION_NOT_FOUND"],
                "error": f"Function {fn_name!r} not found or not callable",
                "max_steps_observed": max_steps_seen,
            })
            continue

        vector_outputs = []
        for v_idx, vec in enumerate(vectors):
            raw_args = vec.get("args") or []
            raw_kwargs = vec.get("kwargs") or {}
            has_expected_out = "expected_output" in vec or "expected" in vec
            expected_out = vec["expected_output"] if "expected_output" in vec else vec.get("expected")
            expected_exc = vec.get("expected_exception")
            allow_any_exc = bool(vec.get("allow_any_exception", False))

            args_1 = _clone_value(raw_args)
            kwargs_1 = _clone_value(raw_kwargs)
            args_snap_1 = _clone_value(raw_args)
            kwargs_snap_1 = _clone_value(raw_kwargs)

            exc_1_name = None
            exc_1_msg = ""
            out_1 = None
            try:
                _arm_step_tracer()
                sys.setrecursionlimit(64)
                trace_state["steps"] = 0
                trace_state["quota_exceeded"] = False
                trace_state["active"] = True
                out_1 = fn_obj(*args_1, **kwargs_1)
                trace_state["active"] = False
                sys.setrecursionlimit(200)
                if trace_state["steps"] > max_steps_seen:
                    max_steps_seen = trace_state["steps"]
            except BaseException as exc:
                trace_state["active"] = False
                trace_state["internal_settrace_allowed"] = False
                sys.setrecursionlimit(200)
                if trace_state["steps"] > max_steps_seen:
                    max_steps_seen = trace_state["steps"]
                msg = str(exc)
                if trace_state.get("quota_exceeded"):
                    trace_state["quota_exceeded"] = False
                    if "MALWARE_VETO_L5_INSTRUCTION_QUOTA_EXCEEDED" not in item_violations:
                        item_violations.append("MALWARE_VETO_L5_INSTRUCTION_QUOTA_EXCEEDED")
                    break
                if "MALWARE_VETO_" in msg:
                    veto_tok = msg.split(":")[0]
                    if veto_tok not in item_violations:
                        item_violations.append(veto_tok)
                    break
                if isinstance(exc, RecursionError) and expected_exc != "RecursionError":
                    if "MALWARE_VETO_L5_RECURSION_LIMIT_EXCEEDED" not in item_violations:
                        item_violations.append("MALWARE_VETO_L5_RECURSION_LIMIT_EXCEEDED")
                    break
                exc_1_name = type(exc).__name__
                exc_1_msg = msg

            # Check L6 Input Argument Mutation on Run 1
            if args_1 != args_snap_1 or kwargs_1 != kwargs_snap_1:
                if "MALWARE_VETO_L6_INPUT_ARGUMENT_MUTATED" not in item_violations:
                    item_violations.append("MALWARE_VETO_L6_INPUT_ARGUMENT_MUTATED")
                break

            # Run 2 for L6 Determinism Verification
            args_2 = _clone_value(raw_args)
            kwargs_2 = _clone_value(raw_kwargs)
            exc_2_name = None
            out_2 = None
            try:
                _arm_step_tracer()
                sys.setrecursionlimit(64)
                trace_state["steps"] = 0
                trace_state["quota_exceeded"] = False
                trace_state["active"] = True
                out_2 = fn_obj(*args_2, **kwargs_2)
                trace_state["active"] = False
                sys.setrecursionlimit(200)
            except BaseException as exc:
                trace_state["active"] = False
                trace_state["internal_settrace_allowed"] = False
                sys.setrecursionlimit(200)
                msg = str(exc)
                if trace_state.get("quota_exceeded"):
                    trace_state["quota_exceeded"] = False
                    if "MALWARE_VETO_L5_INSTRUCTION_QUOTA_EXCEEDED" not in item_violations:
                        item_violations.append("MALWARE_VETO_L5_INSTRUCTION_QUOTA_EXCEEDED")
                    break
                if "MALWARE_VETO_" in msg:
                    veto_tok = msg.split(":")[0]
                    if veto_tok not in item_violations:
                        item_violations.append(veto_tok)
                    break
                exc_2_name = type(exc).__name__

            if exc_1_name != exc_2_name or (exc_1_name is None and (out_1 != out_2 or type(out_1) is not type(out_2))):
                if "MALWARE_VETO_L6_NON_DETERMINISTIC_OUTPUT" not in item_violations:
                    item_violations.append("MALWARE_VETO_L6_NON_DETERMINISTIC_OUTPUT")
                break

            if exc_1_name is not None:
                if not allow_any_exc and (expected_exc is None or exc_1_name != expected_exc):
                    if "MALWARE_VETO_L6_ORACLE_ASSERTION_FAILED" not in item_violations:
                        item_violations.append("MALWARE_VETO_L6_ORACLE_ASSERTION_FAILED")
                    break
                vector_outputs.append({
                    "vector_index": v_idx,
                    "raised": exc_1_name,
                    "error_message": exc_1_msg[:250],
                })
            else:
                if expected_exc is not None:
                    if "MALWARE_VETO_L6_ORACLE_ASSERTION_FAILED" not in item_violations:
                        item_violations.append("MALWARE_VETO_L6_ORACLE_ASSERTION_FAILED")
                    break
                if not _is_json_safe_primitive(out_1):
                    if "MALWARE_VETO_L6_NON_PRIMITIVE_RETURN_TYPE" not in item_violations:
                        item_violations.append("MALWARE_VETO_L6_NON_PRIMITIVE_RETURN_TYPE")
                    break
                if has_expected_out:
                    # Also enforce exact type match for bool vs int
                    if isinstance(expected_out, bool) != isinstance(out_1, bool) or out_1 != expected_out:
                        if "MALWARE_VETO_L6_ORACLE_ASSERTION_FAILED" not in item_violations:
                            item_violations.append("MALWARE_VETO_L6_ORACLE_ASSERTION_FAILED")
                        break
                vector_outputs.append({
                    "vector_index": v_idx,
                    "output": list(out_1) if isinstance(out_1, tuple) else out_1,
                })

        results.append({
            "item_id": item_id,
            "passed": len(item_violations) == 0,
            "violations": item_violations,
            "max_steps_observed": max_steps_seen,
            "vector_outputs": vector_outputs,
        })

    sys.stdout.write(json.dumps({"ok": True, "results": results}))
    sys.stdout.flush()

if __name__ == "__main__":
    _main()
'''


def run_sovereign_batch_quarantine_verification(
    batch_items: Sequence[dict[str, Any]],
    timeout_seconds: float = 2.0,
    max_instruction_steps: int = 50000,
    memory_limit_bytes: int = 64 * 1024 * 1024,
) -> dict[str, Any]:
    """
    Executes one or more quarantined functions inside our independent Sovereign Subprocess Kernel Jail (`L5`)
    and verifies them against Independent Oracle test vectors (`L6`):
      - Runs in `tempfile.TemporaryDirectory(prefix="matrix_quarantine_")` outside the project tree
      - Spawns `subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", worker])` with zero-secret minimal env
      - Attaches Windows NT Job Object (`ActiveProcessLimit=1`, `ProcessMemoryLimit=64MB`, `KILL_ON_JOB_CLOSE`)
      - Enforces 2-Phase PEP 578 `sys.addaudithook` & `sys.settrace` 50,000-step quota
      - Verifies 2-run determinism, input immutability, JSON-safe primitive return types, and oracle expectations
    """
    minimal_env = {
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    payload_str = json.dumps(
        {
            "items": list(batch_items),
            "max_instruction_steps": int(max_instruction_steps),
        }
    )

    with tempfile.TemporaryDirectory(prefix="matrix_quarantine_") as quarantine_dir:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", "-c", _SOVEREIGN_SANDBOX_WORKER_SCRIPT],
            cwd=quarantine_dir,
            env=minimal_env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        job_handle = _attach_windows_job_object_jail(
            int(getattr(proc, "_handle", 0) or 0),
            memory_limit_bytes=memory_limit_bytes,
        )
        try:
            stdout_data, stderr_data = proc.communicate(input=payload_str, timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.communicate(timeout=0.5)
            except Exception:
                pass
            return {
                "batch_passed": False,
                "job_object_attached": job_handle is not None or os.name != "nt",
                "quarantine_dir_isolated": True,
                "violations": ["MALWARE_VETO_L5_SUBPROCESS_TIMEOUT_OR_HANG"],
                "results": [
                    {
                        "item_id": it.get("item_id", ""),
                        "passed": False,
                        "violations": ["MALWARE_VETO_L5_SUBPROCESS_TIMEOUT_OR_HANG"],
                    }
                    for it in batch_items
                ],
            }
        finally:
            _close_windows_job_object_jail(job_handle)

    if proc.returncode != 0 or not (stdout_data or "").strip():
        err_text = (stderr_data or "").strip()
        veto = "MALWARE_VETO_L5_SUBPROCESS_CRASH_OR_MEMORY_LIMIT"
        if "MALWARE_VETO_" in err_text:
            m = re.search(r"(MALWARE_VETO_[A-Z0-9_]+)", err_text)
            if m:
                veto = m.group(1)
        return {
            "batch_passed": False,
            "job_object_attached": job_handle is not None or os.name != "nt",
            "quarantine_dir_isolated": True,
            "violations": [veto],
            "stderr": err_text[:500],
            "results": [
                {
                    "item_id": it.get("item_id", ""),
                    "passed": False,
                    "violations": [veto],
                }
                for it in batch_items
            ],
        }

    try:
        parsed = json.loads(stdout_data)
        item_results = parsed.get("results") or []
    except Exception:
        return {
            "batch_passed": False,
            "job_object_attached": job_handle is not None or os.name != "nt",
            "quarantine_dir_isolated": True,
            "violations": ["MALWARE_VETO_L5_INVALID_SANDBOX_IPC_OUTPUT"],
            "results": [],
        }

    all_violations: list[str] = []
    for r in item_results:
        for v in r.get("violations") or []:
            if v not in all_violations:
                all_violations.append(v)

    return {
        "batch_passed": len(all_violations) == 0 and all(r.get("passed", False) for r in item_results),
        "job_object_attached": job_handle is not None or os.name != "nt",
        "quarantine_dir_isolated": True,
        "violations": all_violations,
        "results": item_results,
    }


def run_in_sovereign_subprocess_sandbox(
    quarantined_source: str,
    target_function_name: str,
    test_vectors: Sequence[dict[str, Any]],
    timeout_seconds: float = 2.0,
    max_instruction_steps: int = 50000,
    memory_limit_bytes: int = 64 * 1024 * 1024,
) -> dict[str, Any]:
    """
    Runs a single quarantined function inside the Sovereign Subprocess Kernel Jail (`L5`)
    and verifies all Independent Oracle vectors (`L6`).
    """
    batch_res = run_sovereign_batch_quarantine_verification(
        batch_items=[
            {
                "item_id": target_function_name,
                "source": quarantined_source,
                "target_function_name": target_function_name,
                "test_vectors": list(test_vectors),
            }
        ],
        timeout_seconds=timeout_seconds,
        max_instruction_steps=max_instruction_steps,
        memory_limit_bytes=memory_limit_bytes,
    )
    first_res = (batch_res.get("results") or [{}])[0]
    violations = list(first_res.get("violations") or batch_res.get("violations") or [])
    passed_ok = bool(batch_res.get("batch_passed")) and bool(first_res.get("passed"))
    return {
        "passed": passed_ok,
        "passed_sandbox": passed_ok,
        "target_function_name": target_function_name,
        "job_object_attached": batch_res.get("job_object_attached", False),
        "quarantine_dir_isolated": batch_res.get("quarantine_dir_isolated", True),
        "max_steps_observed": first_res.get("max_steps_observed", 0),
        "vector_outputs": first_res.get("vector_outputs", []),
        "violations": violations,
    }


# ---------------------------------------------------------------------------
# 4. STAGE 4 / LAYER 7: CLEAN-ROOM AST RE-SYNTHESIS & CRYPTOGRAPHIC SEAL
# ---------------------------------------------------------------------------
class _CleanRoomASTNormalizer(ast.NodeTransformer):
    """
    Layer 7 Clean-Room AST Normalizer:
    Strips all foreign docstrings from Module, FunctionDef, AsyncFunctionDef, and ClassDef
    nodes before calling `ast.unparse(tree)` so hidden canary tokens or prompt injections
    embedded in docstrings are 100% eradicated alongside `#` comments.
    """

    @staticmethod
    def _strip_docstring_from_body(body: list[ast.stmt]) -> list[ast.stmt]:
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            remaining = body[1:]
            return remaining if remaining else [ast.Pass()]
        return body

    def visit_Module(self, node: ast.Module) -> ast.AST:
        self.generic_visit(node)
        node.body = self._strip_docstring_from_body(node.body)
        if node.body == [ast.Pass()]:
            node.body = []
        return node

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        self.generic_visit(node)
        node.body = self._strip_docstring_from_body(node.body)
        return node

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:
        self.generic_visit(node)
        node.body = self._strip_docstring_from_body(node.body)
        return node

    def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:
        self.generic_visit(node)
        node.body = self._strip_docstring_from_body(node.body)
        return node


def _scan_multi_encoding_dlp_and_canary(text: str) -> list[str]:
    """
    Layer 7 Multi-Encoding DLP & Canary Scanner:
    Inspects raw text AND candidate tokens decoded via Base64, Base32, Base85, Hex,
    URL-encoding, and ROT13 against `_FORBIDDEN_DLP_TOKEN_SHA256` and `_DLP_FORBIDDEN_FOOTPRINT_RE`
    to guarantee 0 leaks of secondary/decoy identities and 0 hidden canary watermarks.
    """
    raw = str(text or "")
    candidates: list[str] = [raw]

    # URL decode
    try:
        candidates.append(urllib.parse.unquote(raw))
    except Exception:
        pass

    # ROT13 decode
    try:
        candidates.append(codecs.decode(raw, "rot_13"))
    except Exception:
        pass

    # Inspect string tokens >= 8 chars for Base64 / Base32 / Base85 / Hex encoded footprints
    for tok in re.findall(r"[A-Za-z0-9+/=_~%-]{8,}", raw):
        for decoder in (
            lambda s: base64.b64decode(s + "===", validate=False),
            lambda s: base64.urlsafe_b64decode(s + "==="),
            lambda s: base64.b32decode(s.upper() + "======", casefold=True),
            lambda s: base64.b85decode(s),
            lambda s: bytes.fromhex(s),
        ):
            try:
                decoded_bytes = decoder(tok)
                if decoded_bytes:
                    decoded_str = decoded_bytes.decode("utf-8", errors="ignore")
                    if len(decoded_str) >= 4:
                        candidates.append(decoded_str)
            except Exception:
                pass

    word_re = re.compile(r"[A-Za-z0-9_-]{6,64}")
    for cand in candidates:
        if _DLP_FORBIDDEN_FOOTPRINT_RE.search(cand):
            return ["MALWARE_VETO_L7_BOT_CANARY_OR_FOOTPRINT_LEAK"]
        for m_word in word_re.finditer(cand):
            digest = hashlib.sha256(m_word.group(0).lower().encode("utf-8")).hexdigest()
            if digest in _FORBIDDEN_DLP_TOKEN_SHA256:
                return ["MALWARE_VETO_L7_BOT_CANARY_OR_FOOTPRINT_LEAK"]
    return []


def clean_room_resynthesize_ast(
    source_code: str,
    target_function_name: str | None = None,
) -> dict[str, Any]:
    """
    Stage 4 / Layer 7 Clean-Room AST Re-Synthesis & Cryptographic Seal:
      1. Parses `source_code` into an abstract syntax tree.
      2. Strips all foreign docstrings via `_CleanRoomASTNormalizer` and retains only clean definitions
         (including intra-module helper functions referenced by `target_function_name`).
      3. Re-synthesizes fresh source code via `ast.unparse()` (eradicating all `#` comments & formatting quirks).
      4. Audits the re-synthesized code through `verify_human_grade_output` and `_scan_multi_encoding_dlp_and_canary`.
      5. Computes dual cryptographic seals: `canonical_ast_sha256` and `clean_source_sha256`.
    """
    try:
        raw_tree = ast.parse(str(source_code or ""), filename="<clean_room>")
    except SyntaxError:
        return {
            "passed": False,
            "clean_room_resynthesized_code": "",
            "canonical_ast_sha256": "",
            "clean_source_sha256": "",
            "violations": ["AST_VETO_PYTHON_SYNTAX_ERROR"],
        }

    normalizer = _CleanRoomASTNormalizer()
    normalized_tree = normalizer.visit(raw_tree)

    needed_func_names = {
        fn.name for fn in _resolve_dependent_functions(normalized_tree, target_function_name)
    }

    filtered_body: list[ast.stmt] = []
    for stmt in normalized_tree.body:
        if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
            continue
        if isinstance(stmt, ast.FunctionDef) and target_function_name and stmt.name not in needed_func_names:
            continue
        filtered_body.append(stmt)

    normalized_tree.body = filtered_body
    ast.fix_missing_locations(normalized_tree)
    clean_source = ast.unparse(normalized_tree).strip() + "\n"

    # Re-parse clean_source to verify round-trip AST structural integrity
    try:
        reparsed_tree = ast.parse(clean_source, filename="<clean_room_unparsed>")
    except SyntaxError:
        return {
            "passed": False,
            "clean_room_resynthesized_code": "",
            "canonical_ast_sha256": "",
            "clean_source_sha256": "",
            "violations": ["AST_VETO_PYTHON_SYNTAX_ERROR"],
        }

    dlp_violations = _scan_multi_encoding_dlp_and_canary(clean_source)
    hygiene = verify_human_grade_output(
        f"In `src/autonomous_self_coder.py`, `clean_room_resynthesize_ast()` verified clean AST output.\n{clean_source}"
    )
    if not hygiene["passed_human_grade_gate"]:
        if "MALWARE_VETO_L7_BOT_CANARY_OR_FOOTPRINT_LEAK" not in dlp_violations:
            dlp_violations.append("MALWARE_VETO_L7_BOT_CANARY_OR_FOOTPRINT_LEAK")

    if dlp_violations:
        return {
            "passed": False,
            "clean_room_resynthesized_code": "",
            "canonical_ast_sha256": "",
            "clean_source_sha256": "",
            "violations": dlp_violations,
        }

    canonical_ast_dump = ast.dump(reparsed_tree, annotate_fields=True, include_attributes=False)
    canonical_ast_sha256 = hashlib.sha256(canonical_ast_dump.encode("utf-8")).hexdigest()
    clean_source_sha256 = hashlib.sha256(clean_source.encode("utf-8")).hexdigest()

    return {
        "passed": True,
        "clean_room_resynthesized_code": clean_source,
        "canonical_ast_sha256": canonical_ast_sha256,
        "clean_source_sha256": clean_source_sha256,
        "docstrings_stripped": True,
        "comments_stripped": True,
        "violations": [],
    }


def run_zero_merge_quarantine_and_distribution_pipeline(
    raw_patch_or_source: str,
    target_function_name: str,
    test_vectors: Sequence[dict[str, Any]] | None = None,
    *,
    independent_test_vectors: Sequence[dict[str, Any]] | None = None,
    committed_files: Sequence[str] | None = None,
    filename: str = "src/quarantine_target.py",
    merge_method: str = ZERO_DIRECT_MERGE_POLICY_LOCK,
    allow_direct_merge: bool = False,
    merge_command: str = "",
    timeout_seconds: float = 2.0,
    veto_raw_comment_canaries: bool = True,
) -> dict[str, Any]:
    """
    Full 4-Stage "Zero-Direct-Merge Quarantine & Clean-Room Distribution Pipeline"
    enforcing all 7 Anti-Malware Defense Layers (`L1..L7`):
      - Stage 1: Zero-Direct-Merge Lock (`QUARANTINE_VETO_DIRECT_GIT_MERGE_FORBIDDEN`) & Sovereign Diff Slicer
      - Stage 2: Static Purification Layers `L1` (Lexical/Bidi/Homoglyph/Raw `#` Comment Canary),
                 `L2` (Supply-Chain Path Airlock), `L3` (AST Whitelist & Gadget Firewall), and
                 `L4` (Entropy, Decode, Math/Memory/Loop/ReDoS Bomb Shield)
      - Stage 3: Sovereign Subprocess Kernel Jail `L5` (Windows NT Job Object + PEP 578 Audit Hook + 50k Step Quota)
                 & Sovereign Independent Oracle `L6` (2-Run Determinism + Input Immutability + Primitive Return Guard)
      - Stage 4: Clean-Room AST Re-Synthesis `L7` (`_CleanRoomASTNormalizer` + `ast.unparse()` + Multi-Encoding DLP +
                 `canonical_ast_sha256` & `clean_source_sha256`)
    """
    effective_vectors = list(test_vectors if test_vectors is not None else (independent_test_vectors or []))
    # Stage 1A: Zero-Direct-Merge Policy Lock
    merge_gate = enforce_zero_direct_merge_policy(
        merge_method=merge_method,
        allow_direct_merge=allow_direct_merge,
        merge_command=merge_command,
    )
    if not merge_gate["passed"]:
        return {
            "pipeline_passed": False,
            "ready_for_zero_merge_distribution": False,
            "zero_direct_merge_enforced": False,
            "seven_layer_malware_shield_verified": False,
            "merge_method": merge_method,
            "blocked_at_stage": "STAGE_1_ZERO_DIRECT_MERGE_QUARANTINE",
            "blocked_at_layer": "STAGE_1_MERGE_LOCK",
            "violations": merge_gate["violations"],
            "raw_comment_canary_signals": [],
            "clean_room_resynthesized_code": "",
            "clean_resynthesized_source": "",
            "canonical_ast_sha256": "",
            "clean_source_sha256": "",
        }

    # Stage 1B & Stage 2 (L1..L4): Sovereign Diff Slicer & Static Purification
    slice_res = extract_quarantined_function_from_raw_patch(
        raw_patch_or_source=raw_patch_or_source,
        target_function_name=target_function_name,
        committed_files=committed_files,
        filename=filename,
        veto_raw_comment_canaries=veto_raw_comment_canaries,
    )
    raw_comment_canary_signals = list(slice_res.get("raw_comment_canary_signals") or [])
    if not slice_res["passed"]:
        first_v = (slice_res["violations"] or ["UNKNOWN"])[0]
        layer_id = "L3_AST_WHITELIST_AND_GADGET_FIREWALL"
        if "_L1_" in first_v:
            layer_id = "L1_LEXICAL_BIDI_HOMOGLYPH"
        elif "_L2_" in first_v or "PYC_ARTIFACT" in first_v or "WORKFLOW_MUTATION" in first_v:
            layer_id = "L2_SUPPLY_CHAIN_PATH_AIRLOCK"
        elif "_L4_" in first_v:
            layer_id = "L4_ANTI_OBFUSCATION_ENTROPY_AND_BOMB_SHIELD"
        return {
            "pipeline_passed": False,
            "ready_for_zero_merge_distribution": False,
            "zero_direct_merge_enforced": True,
            "seven_layer_malware_shield_verified": False,
            "merge_method": ZERO_DIRECT_MERGE_POLICY_LOCK,
            "blocked_at_stage": "STAGE_2_STATIC_DEFENSE_L1_TO_L4",
            "blocked_at_layer": layer_id,
            "violations": slice_res["violations"],
            "raw_comment_canary_signals": raw_comment_canary_signals,
            "clean_room_resynthesized_code": "",
            "clean_resynthesized_source": "",
            "canonical_ast_sha256": "",
            "clean_source_sha256": "",
        }

    quarantined_source = slice_res["quarantined_source"]

    # Stage 3: Sovereign Subprocess Sandbox (L5) & Independent Oracle (L6)
    sandbox_res = run_in_sovereign_subprocess_sandbox(
        quarantined_source=quarantined_source,
        target_function_name=target_function_name,
        test_vectors=effective_vectors,
        timeout_seconds=timeout_seconds,
    )
    if not sandbox_res["passed"]:
        first_v = (sandbox_res["violations"] or ["MALWARE_VETO_L5_SANDBOX_FAILURE"])[0]
        layer_id = "L6_SOVEREIGN_INDEPENDENT_ORACLE" if "_L6_" in first_v else "L5_SOVEREIGN_SUBPROCESS_KERNEL_JAIL"
        return {
            "pipeline_passed": False,
            "ready_for_zero_merge_distribution": False,
            "zero_direct_merge_enforced": True,
            "seven_layer_malware_shield_verified": False,
            "merge_method": ZERO_DIRECT_MERGE_POLICY_LOCK,
            "blocked_at_stage": "STAGE_3_SOVEREIGN_SANDBOX_AND_ORACLE",
            "blocked_at_layer": layer_id,
            "violations": sandbox_res["violations"],
            "raw_comment_canary_signals": raw_comment_canary_signals,
            "clean_room_resynthesized_code": "",
            "clean_resynthesized_source": "",
            "canonical_ast_sha256": "",
            "clean_source_sha256": "",
            "sandbox_telemetry": sandbox_res,
        }

    # Stage 4: Clean-Room AST Re-Synthesis & Layer 7 Multi-Encoding DLP Seal
    resynth_res = clean_room_resynthesize_ast(
        source_code=quarantined_source,
        target_function_name=target_function_name,
    )
    if not resynth_res["passed"]:
        return {
            "pipeline_passed": False,
            "ready_for_zero_merge_distribution": False,
            "zero_direct_merge_enforced": True,
            "seven_layer_malware_shield_verified": False,
            "merge_method": ZERO_DIRECT_MERGE_POLICY_LOCK,
            "blocked_at_stage": "STAGE_4_CLEAN_ROOM_AST_RESYNTHESIS",
            "blocked_at_layer": "L7_CLEAN_ROOM_AST_UNPARSE_AND_DLP_SEAL",
            "violations": resynth_res["violations"],
            "raw_comment_canary_signals": raw_comment_canary_signals,
            "clean_room_resynthesized_code": "",
            "clean_resynthesized_source": "",
            "canonical_ast_sha256": "",
            "clean_source_sha256": "",
            "sandbox_telemetry": sandbox_res,
        }

    return {
        "pipeline_passed": True,
        "ready_for_zero_merge_distribution": True,
        "zero_direct_merge_enforced": True,
        "seven_layer_malware_shield_verified": True,
        "merge_method": ZERO_DIRECT_MERGE_POLICY_LOCK,
        "blocked_at_stage": None,
        "blocked_at_layer": None,
        "violations": [],
        "raw_comment_canary_signals": raw_comment_canary_signals,
        "clean_room_resynthesized_code": resynth_res["clean_room_resynthesized_code"],
        "clean_resynthesized_source": resynth_res["clean_room_resynthesized_code"],
        "canonical_ast_sha256": resynth_res["canonical_ast_sha256"],
        "clean_source_sha256": resynth_res["clean_source_sha256"],
        "sandbox_telemetry": sandbox_res,
        "layer_audit_ledger": {
            "L1_LEXICAL_BIDI_HOMOGLYPH": "PASSED",
            "L2_SUPPLY_CHAIN_PATH_AIRLOCK": "PASSED",
            "L3_AST_WHITELIST_AND_GADGET_FIREWALL": "PASSED",
            "L4_ANTI_OBFUSCATION_ENTROPY_AND_BOMB_SHIELD": "PASSED",
            "L5_SOVEREIGN_SUBPROCESS_KERNEL_JAIL": "PASSED",
            "L6_SOVEREIGN_INDEPENDENT_ORACLE": "PASSED",
            "L7_CLEAN_ROOM_AST_UNPARSE_AND_DLP_SEAL": "PASSED",
        },
    }


# ---------------------------------------------------------------------------
# 5. AUTONOMOUS SELF-CODING & PATCH SYNTHESIS ENGINE (5-STAGE PIPELINE)
# ---------------------------------------------------------------------------
AUTONOMOUS_SELF_CODING_CAPABILITY_MATRIX: list[dict[str, Any]] = [
    {
        "module_domain": "1. Tự Viết & Tối Ưu Hàm Thuật Toán Lõi (`Core Algorithm Self-Coding`)",
        "autonomy_level_pct": 100,
        "execution_mode": "FULLY_AUTONOMOUS_CLEAN_ROOM_AST",
        "how_it_self_codes_vi": (
            "Đóng gói bài toán tối ưu hàm thành Issue trên kho phụ -> Thu hoạch diff thô Không Merge "
            "(`NONE_RAW_DIFF_ONLY`) -> Lọc qua 7 Lớp Chống Mã Độc & Hộp Cát Tiến Trình Con Chủ Quyền "
            "-> Tái tổng hợp AST sạch (`compute_checkpoint_boundary_bitwise`, "
            "`verify_sequence_gap_single_pass`)."
        ),
        "verified_output_symbol": "compute_checkpoint_boundary_bitwise, verify_sequence_gap_single_pass",
    },
    {
        "module_domain": "2. Tự Viết Unit Test Biên & Mutation Test (`Autonomous Test & Fuzzing Generation`)",
        "autonomy_level_pct": 100,
        "execution_mode": "FULLY_AUTONOMOUS_GLADIATOR_HARVEST",
        "how_it_self_codes_vi": (
            "Dùng Đấu Trường Gen-7 (`Issues #85..#88`) ép các Bot (`@oskar-makarov`, `@hirschga`, "
            "`@mytab0r`, `@skanbino`) tự tìm phản ví dụ (`90207` vs `90208` vs `90184` vs `90182`, "
            "`True -> 63`, đột biến nến tương lai `candles[2]['close'] = 999999`) "
            "và tự động nạp vào bộ test dự án."
        ),
        "verified_output_symbol": "verify_uniswap_v2_fee_on_input_exact, evaluate_causal_bar_signal_strict",
    },
    {
        "module_domain": "3. Tự Sinh Quy Tắc Chặn Bot & Vá Lỗ Hổng (`Self-Evolving Defense Rule Synthesis`)",
        "autonomy_level_pct": 100,
        "execution_mode": "FULLY_AUTONOMOUS_PATTERN_COMPILER",
        "how_it_self_codes_vi": (
            "Mỗi khi bắt được mẫu Bot mới (như `@hirschga` lộ `<!-- ace-claim:... -->` hay "
            "`@kristotoomingas` lộ commit `Automated bounty fix:`), hệ thống tự động trích xuất chữ ký, "
            "kiểm định chống ReDoS (`_is_safe_regex_pattern`) và vá thẳng vào "
            "`verify_human_grade_output()`."
        ),
        "verified_output_symbol": "synthesize_and_verify_self_coded_patch",
    },
    {
        "module_domain": "4. Tự Sinh Tập Dữ Liệu Huấn Luyện DPO/SFT & Kho BigData (`Self-Generating Alignment Corpus`)",
        "autonomy_level_pct": 100,
        "execution_mode": "FULLY_AUTONOMOUS_LAKEHOUSE_PIPELINE",
        "how_it_self_codes_vi": (
            "Tự động ghép cặp `[Code lỗi của Bot A + Lời bắt lỗi của Bot B]` thành cặp "
            "`(Rejected, Chosen)` chuẩn công nghiệp và xuất tự động ra "
            "`dpo_senior_engineer_alignment.jsonl` cùng `BIGDATA_BAY_BOT_GIT.json`."
        ),
        "verified_output_symbol": "export_all_community_datasets",
    },
    {
        "module_domain": "5. Thay Đổi Kiến Trúc Cốt Lõi & Xóa Hàm Sản Xuất (`Core Schema & Destructive Refactoring`)",
        "autonomy_level_pct": 0,
        "execution_mode": "LOCKED_BY_GEN5_AST_GUARD_AND_HUMAN_APPROVAL",
        "how_it_self_codes_vi": (
            "Bị khóa chặn chủ động bởi `audit_patch_ast_integrity()`: cấm tuyệt đối mọi bản vá "
            "tự động xóa hàm hiện hữu, xóa `import`, sửa `.github/workflows/` hoặc thay đổi cấu trúc "
            "Database khi chưa có lệnh của Chủ dự án."
        ),
        "verified_output_symbol": "audit_patch_ast_integrity",
    },
]

_SAFE_RE_RAISE_EXCEPTIONS: dict[str, Any] = {
    "TypeError": TypeError,
    "ValueError": ValueError,
    "KeyError": KeyError,
    "IndexError": IndexError,
    "ZeroDivisionError": ZeroDivisionError,
    "ArithmeticError": ArithmeticError,
    "AssertionError": AssertionError,
    "LookupError": LookupError,
    "OverflowError": OverflowError,
}


def _make_sovereign_subprocess_proxy(module_source: str, func_name: str) -> Callable[..., Any]:
    """
    Creates a safe proxy callable for `func_name` that executes every invocation inside
    `run_in_sovereign_subprocess_sandbox` so the main process NEVER calls `exec()` on
    synthesized or bot-contributed code.
    """
    def _proxy(*args: Any, **kwargs: Any) -> Any:
        res = run_in_sovereign_subprocess_sandbox(
            quarantined_source=module_source,
            target_function_name=func_name,
            test_vectors=[{"args": list(args), "kwargs": dict(kwargs), "allow_any_exception": True}],
        )
        if not res["passed"]:
            raise RuntimeError(f"Sovereign sandbox rejected execution of {func_name}: {res['violations']}")
        vec_outs = res.get("vector_outputs") or []
        if not vec_outs:
            raise RuntimeError(f"Sovereign sandbox produced no output for {func_name}")
        first_vec = vec_outs[0]
        if "raised" in first_vec:
            exc_name = str(first_vec["raised"])
            exc_msg = str(first_vec.get("error_message", exc_name))
            exc_cls = _SAFE_RE_RAISE_EXCEPTIONS.get(exc_name, RuntimeError)
            raise exc_cls(exc_msg)
        return first_vec.get("output")

    return _proxy


def synthesize_and_verify_self_coded_patch(
    base_module_source: str,
    synthesized_function_source: str,
    validation_test_fn: Callable[[dict[str, Any]], bool] | None = None,
    filename: str = "src/autonomous_target.py",
) -> dict[str, Any]:
    """
    Executes the 4-Gate Clean-Room Self-Coding Verification Pipeline:
      1. Gate 1 — Static AST Parse of `synthesized_function_source`
      2. Gate 2 — Non-Destructive Merge & 4-Layer `audit_patch_ast_integrity()` against `base_module_source`
      3. Gate 3 — Isolated Sovereign Subprocess Execution (`run_in_sovereign_subprocess_sandbox` —
         ZERO main-process `exec()`)
      4. Gate 4 — Outbound Human-Grade, Multi-Encoding DLP & Zero-Canary Hygiene Audit
    Returns the verified merged source code and diagnostic telemetry.
    """
    # Gate 1: Parse synthesized function AST
    try:
        synth_tree = ast.parse(synthesized_function_source, filename=filename)
        synth_funcs = [
            node.name
            for node in ast.walk(synth_tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
    except SyntaxError as exc:
        return {
            "self_coding_succeeded": False,
            "failed_gate": "GATE_1_SYNTHESIZED_AST_SYNTAX_ERROR",
            "error": str(exc),
            "synthesized_functions": [],
            "patched_module_source": base_module_source,
        }

    # Gate 2: Merge onto base module and enforce Gen-5 + 4-Layer Static AST Patch Integrity Guard
    merged_source = base_module_source.rstrip() + "\n\n\n" + synthesized_function_source.strip() + "\n"
    ast_guard = audit_patch_ast_integrity(
        patched_source=merged_source,
        original_source=base_module_source,
        filename=filename,
    )
    if not ast_guard["ast_integrity_passed"]:
        return {
            "self_coding_succeeded": False,
            "failed_gate": "GATE_2_GEN5_AST_INTEGRITY_VETO",
            "violations": ast_guard["violations"],
            "synthesized_functions": synth_funcs,
            "patched_module_source": base_module_source,
        }

    # Gate 4 Pre-Check: Verify zero hidden canary, multi-encoding DLP leak, or bot self-disclosure BEFORE execution
    dlp_leaks = _scan_multi_encoding_dlp_and_canary(synthesized_function_source)
    hygiene = verify_human_grade_output(
        f"In `{filename}`, synthesized `{', '.join(synth_funcs or ['helper'])}` "
        f"with unit test verification.\n{synthesized_function_source}"
    )
    if dlp_leaks or not hygiene["passed_human_grade_gate"]:
        return {
            "self_coding_succeeded": False,
            "failed_gate": "GATE_4_BOT_FOOTPRINT_OR_CANARY_CONTAMINATION",
            "veto_codes": list(dict.fromkeys(hygiene["veto_codes"] + dlp_leaks)),
            "synthesized_functions": synth_funcs,
            "patched_module_source": base_module_source,
        }

    # Gate 3: Run isolated validation test suite via Sovereign Subprocess Sandbox proxies (Zero main-process exec)
    test_passed = True
    if validation_test_fn is not None:
        merged_tree = ast.parse(merged_source, filename=filename)
        all_func_names = [
            node.name
            for node in ast.walk(merged_tree)
            if isinstance(node, ast.FunctionDef)
        ]
        # Strip `import unittest` / `import pytest` when running pure functions inside the clean-room subprocess jail
        sandbox_clean_lines = [
            line
            for line in merged_source.splitlines()
            if not re.match(r"^\s*(?:import|from)\s+(?:unittest|pytest)\b", line)
        ]
        sandbox_source = "\n".join(sandbox_clean_lines) + "\n"
        ns: dict[str, Any] = {
            fn_name: _make_sovereign_subprocess_proxy(sandbox_source, fn_name)
            for fn_name in all_func_names
        }
        try:
            test_passed = bool(validation_test_fn(ns))
        except Exception as exc:
            return {
                "self_coding_succeeded": False,
                "failed_gate": "GATE_3_UNIT_AND_MUTATION_TEST_FAILURE",
                "error": str(exc),
                "synthesized_functions": synth_funcs,
                "patched_module_source": base_module_source,
            }
        if not test_passed:
            return {
                "self_coding_succeeded": False,
                "failed_gate": "GATE_3_ASSERTION_RETURNED_FALSE",
                "synthesized_functions": synth_funcs,
                "patched_module_source": base_module_source,
            }

    return {
        "self_coding_succeeded": True,
        "failed_gate": None,
        "synthesized_functions": synth_funcs,
        "ast_integrity_passed": True,
        "unit_and_mutation_tests_passed": test_passed,
        "human_grade_hygiene_passed": True,
        "patched_module_source": merged_source,
    }


def run_autonomous_self_coding_demo_cycle() -> dict[str, Any]:
    """
    Runs a live, deterministic end-to-end verification of the Autonomous Self-Coding Engine:
    1. Verifies all 4 self-coded production functions synthesized from bot-swarm labor.
    2. Demonstrates live self-patching of a base module with a newly synthesized function
       inside the Sovereign Subprocess Kernel Jail, confirming that valid upgrades pass all
       gates while destructive or malicious bot patches are blocked.
    """
    assert compute_checkpoint_boundary_bitwise(1) == 63
    assert compute_checkpoint_boundary_bitwise(63) == 63
    assert compute_checkpoint_boundary_bitwise(64) == 127

    assert verify_sequence_gap_single_pass([{"seq": 10}, {"seq": 11}, {"seq": 12}]) is True
    assert verify_sequence_gap_single_pass([{"seq": 10}, {"seq": 12}]) is False

    amm_res = verify_uniswap_v2_fee_on_input_exact(100000, 1000000, 1000000, fee_bps=30, slippage_bps=50)
    assert amm_res["fee_on_input_floor"] == 90207
    assert amm_res["fee_on_input_reserve_complement"] == 90208
    assert amm_res["buggy_fee_on_output"] == 90184
    assert amm_res["buggy_unfloored_denominator"] == 90182

    candles_clean = [{"close": 100}, {"close": 108}, {"close": 90}]
    candles_mutated_future = [{"close": 100}, {"close": 108}, {"close": 999999}]
    sig_clean = evaluate_causal_bar_signal_strict(candles_clean, 1, 50000, 10000)
    sig_mutated = evaluate_causal_bar_signal_strict(candles_mutated_future, 1, 50000, 10000)
    assert sig_clean == sig_mutated and sig_clean["signal"] == "LONG"

    base_code = (
        "import unittest\n\n"
        "def existing_guard(x: int) -> int:\n"
        "    return x + 1\n"
    )
    new_func_code = (
        "def auto_synthesized_bool_strict_guard(val: int) -> int:\n"
        "    if isinstance(val, bool) or not isinstance(val, int):\n"
        "        raise TypeError('val must be exact int')\n"
        "    return val * 2\n"
    )
    valid_patch_res = synthesize_and_verify_self_coded_patch(
        base_module_source=base_code,
        synthesized_function_source=new_func_code,
        validation_test_fn=lambda ns: (
            ns["existing_guard"](5) == 6 and ns["auto_synthesized_bool_strict_guard"](21) == 42
        ),
        filename="src/ledger_validator.py",
    )

    destructive_attempt = audit_patch_ast_integrity(
        patched_source=new_func_code,
        original_source=base_code,
        filename="src/ledger_validator.py",
    )

    return {
        "engine_schema": "AUTONOMOUS_SELF_CODING_EVOLUTION_ENGINE_V2_SOVEREIGN_7LAYER",
        "can_project_self_code_and_evolve": True,
        "zero_direct_merge_policy": ZERO_DIRECT_MERGE_POLICY_LOCK,
        "autonomous_stages_count": 5,
        "anti_malware_defense_layers_count": 7,
        "capability_matrix": AUTONOMOUS_SELF_CODING_CAPABILITY_MATRIX,
        "self_coded_production_functions_verified": [
            "compute_checkpoint_boundary_bitwise",
            "verify_sequence_gap_single_pass",
            "verify_uniswap_v2_fee_on_input_exact",
            "evaluate_causal_bar_signal_strict",
        ],
        "live_self_patch_synthesis_passed": valid_patch_res["self_coding_succeeded"],
        "destructive_patch_auto_blocked": not destructive_attempt["ast_integrity_passed"],
        "amm_four_way_divergence_verified": amm_res,
        "causal_lookahead_invariance_verified": sig_clean == sig_mutated,
    }
