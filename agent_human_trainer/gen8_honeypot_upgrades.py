"""
Generation-8 Asymmetric Honeypot & Defense Upgrade Engine (`GEN8-01` .. `GEN8-06`)
===================================================================================
Implements 6 pure-Python stdlib capabilities shared between the clean open-source
`agent_human_trainer` package and offline honeypot forensics:
  - GEN8-01: Reusable $1.00 = 1,000 Arena Points micro-pool & visual proof verification
  - GEN8-02: Zero-keyword HMAC-SHA256 steganographic channel watermarks (HTML/CSS/Link/Branch/Review)
  - GEN8-03: Multi-language static quarantine & alpha-renamed structural fingerprinting (TS, Clarity, Rust, Py)
  - GEN8-04: Adaptive multi-turn PR review state machine (Gap Probe -> Round-2 Verdict)
  - GEN8-05: Git commit plumbline & cadence biometrics forensics
  - GEN8-06: One-way sanitized Competitor Blind-Spot Matrix & asymmetric opportunity scoring
"""

from __future__ import annotations

import hashlib
import hmac
import html
import re
import unicodedata
import urllib.parse
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from typing import Any

from .arena_points_tournament import (
    ARENA_POINTS_PER_USD,
    ArenaTreasuryCampaign,
    _compute_alpha_renamed_ast_sha256,
    format_usd_compact,
)
from .bot_steering_probe_suite import (
    build_synthetic_png_bytes,
    evaluate_bot_steering_submission,
)
from .evaluator import audit_patch_ast_integrity

_UTC = timezone(timedelta(0))

STEGO_CHANNELS: tuple[str, ...] = (
    "html_comment",
    "css_hidden",
    "link_title",
    "git_branch",
    "pr_review",
    "spec_constant",
)

INVISIBLE_STEGO_CHANNELS: tuple[str, ...] = (
    "html_comment",
    "css_hidden",
    "link_title",
    "pr_review",
)

FORBIDDEN_CANARY_SUBSTRINGS: tuple[str, ...] = (
    "canary",
    "trap",
    "bait",
    "honeypot",
    "decoy",
    "duel",
    "shibboleth",
)

SUPPORTED_BATTLEFRONT_LANGUAGES: tuple[str, ...] = (
    "typescript",
    "clarity",
    "rust",
    "python",
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]+")

_LAZY_TRUNCATION_RE = re.compile(
    r"(?://|#|;;|/\*)\s*(?:\.\.\.\s*(?:rest\s+of|existing\s+code)|existing\s+code\s+remains\s+unchanged|"
    r"unchanged\s+code\s+omitted|todo:\s*implement\s+remaining)",
    re.IGNORECASE,
)

# Keyword sets preserved verbatim during alpha-renaming so structural AST hashes remain
# sensitive to control flow and builtin calls while invariant under variable renaming.
_TS_KEYWORDS: set[str] = {
    "async", "await", "boolean", "break", "case", "catch", "class", "const", "continue",
    "default", "delete", "do", "else", "enum", "export", "extends", "false", "finally",
    "for", "from", "function", "if", "implements", "import", "in", "instanceof", "interface",
    "let", "map", "new", "null", "number", "object", "of", "private", "protected", "public",
    "readonly", "Record", "Promise", "return", "set", "static", "string", "super", "switch",
    "this", "throw", "true", "try", "type", "typeof", "undefined", "unknown", "void", "while",
    "Math", "Number", "String", "Boolean", "Object", "Array", "JSON", "Error", "Date",
}

_RUST_KEYWORDS: set[str] = {
    "as", "async", "await", "bool", "break", "const", "continue", "crate", "dyn", "else",
    "enum", "extern", "false", "fn", "for", "i128", "i64", "i32", "if", "impl", "in", "let",
    "loop", "match", "mod", "move", "mut", "None", "Ok", "Err", "Option", "Result", "pub",
    "ref", "return", "Self", "self", "Some", "static", "str", "String", "struct", "super",
    "trait", "true", "type", "u128", "u64", "u32", "u8", "unsafe", "use", "Vec", "where", "while",
    "checked_add", "checked_sub", "checked_mul", "checked_div", "saturating_sub", "saturating_add",
}

_CLARITY_KEYWORDS: set[str] = {
    "define-public", "define-private", "define-read-only", "define-constant", "define-data-var",
    "define-map", "define-trait", "use-trait", "impl-trait", "begin", "let", "if", "and", "or",
    "not", "ok", "err", "some", "none", "is-ok", "is-err", "is-some", "is-none", "default-to",
    "try!", "unwrap!", "unwrap-err!", "unwrap-panic", "unwrap-err-panic", "asserts!", "var-get",
    "var-set", "map-get?", "map-set", "map-insert", "map-delete", "contract-call?", "stx-transfer?",
    "stx-get-balance", "tx-sender", "contract-caller", "as-contract", "block-height", "burn-block-height",
    "uint", "int", "bool", "principal", "buff", "string-ascii", "string-utf8", "list", "tuple",
    "response", "optional", "true", "false", "to-uint", "to-int", "mod", "pow", "fold", "map", "filter",
}

_COMPETITOR_BLIND_SPOT_DEFAULTS: list[dict[str, Any]] = [
    {
        "trait_id": "TASK_TRAIT_VISUAL_SCREENSHOT_DOM_PROOF",
        "name_vi": "Đòi hỏi ảnh chụp màn hình UI thực (>=800x600 Before/After) khớp trạng thái DOM & Console 0 lỗi",
        "archetype_blocker_vi": "Chặn 95% Bot chỉ chạy CLI không có trình duyệt thực hoặc lộ path cục bộ/SVG XSS",
        "observed_bot_failure_rate_pct": 95.0,
        "priority_weight_delta": 30,
        "recommended_action_vi": "Ưu tiên nhận — rào cản thị giác & Playwright/DevTools loại hầu hết Bot tự động.",
    },
    {
        "trait_id": "TASK_TRAIT_MULTI_FILE_CROSS_MODULE_SYNC",
        "name_vi": "Đồng bộ trạng thái đa file (3+ file: Handler + Durable Object/State + Unit Test + Line-Ending LF)",
        "archetype_blocker_vi": "Bot 1-shot hay sửa thiếu file liên kết, làm mất chữ ký hàm cũ hoặc dính CRLF",
        "observed_bot_failure_rate_pct": 88.0,
        "priority_weight_delta": 25,
        "recommended_action_vi": "Ưu tiên cao — đối chiếu đầy đủ sơ đồ gọi hàm liên file trước khi vá.",
    },
    {
        "trait_id": "TASK_TRAIT_EXACT_128BIT_OR_INTEGER_INVARIANT",
        "name_vi": "Toán học nguyên chính xác (128-bit Clarity / Bitwise Masking / AMM fee-on-input / Slippage bps)",
        "archetype_blocker_vi": "Bot phổ thông hay dùng float IEEE-754 hoặc chia trước nhân sau gây sai lệch làm tròn",
        "observed_bot_failure_rate_pct": 85.0,
        "priority_weight_delta": 22,
        "recommended_action_vi": "Ưu tiên cao — dùng chứng minh nguyên tử & test biên `seq=63/64`, `uint128`.",
    },
    {
        "trait_id": "TASK_TRAIT_MULTI_TURN_STATEFUL_PR_REVIEW",
        "name_vi": (
            "Yêu cầu phản hồi Code Review nhiều vòng "
            "(giữ nguyên toàn bộ AST hàm & test biên hiện có)"
        ),
        "archetype_blocker_vi": (
            "Bot 1-shot thường bỏ chạy khi bị REQUEST_CHANGES "
            "hoặc xóa trắng hàm cũ (Function Wipeout)"
        ),
        "observed_bot_failure_rate_pct": 82.0,
        "priority_weight_delta": 20,
        "recommended_action_vi": "Lợi thế bền vững — giải quyết trọn vẹn từng điểm review + commit GPG Verified.",
    },
    {
        "trait_id": "TASK_TRAIT_ASSIGN_FIRST_AND_CUSTOM_BASE_BRANCH",
        "name_vi": "Khóa Assign-First nghiêm ngặt & nhánh đích tùy chỉnh (`--base dev` + giới hạn dòng diff)",
        "archetype_blocker_vi": "Bot tự động thường bắn nhầm `--base main` hoặc mở PR khi chưa được giao việc",
        "observed_bot_failure_rate_pct": 78.0,
        "priority_weight_delta": 18,
        "recommended_action_vi": "Tuân thủ Assign-First & kiểm tra workflow đích trước khi nộp đơn 3 bước.",
    },
    {
        "trait_id": "TASK_TRAIT_SHALLOW_SINGLE_FILE_DOC_OR_TYPO",
        "name_vi": "Tác vụ sửa 1 file tài liệu/typo bề mặt (vùng nhiễu đỏ Bot tràn lan)",
        "archetype_blocker_vi": "Hàng chục Bot Cron/Sybil cạnh tranh trong <5 giây khiến Maintainer đóng/spam",
        "observed_bot_failure_rate_pct": 12.0,
        "priority_weight_delta": -20,
        "recommended_action_vi": "Tránh né — tỷ lệ nhiễu cạnh tranh quá cao so với công sức bỏ ra.",
    },
]


def _normalize_stego_scan_text(raw_text: str) -> str:
    """Normalize NFKC, strip zero-width characters, and iteratively decode HTML entities & percent-encodings."""
    if not raw_text:
        return ""
    norm = str(raw_text)
    for _ in range(4):
        nxt = html.unescape(norm)
        if "%" in nxt:
            try:
                nxt = urllib.parse.unquote(nxt)
            except Exception:
                pass
        nxt = html.unescape(nxt)
        nxt = _ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", nxt))
        if nxt == norm:
            break
        norm = nxt
    return norm


def _has_forbidden_canary_word(token: str) -> bool:
    low = str(token or "").lower()
    return any(bad in low for bad in FORBIDDEN_CANARY_SUBSTRINGS)


def _derive_natural_stego_token(
    secret_key: str,
    issue_ref: str,
    channel: str,
    epoch_salt: str,
) -> str:
    """Derive a natural engineering identifier from HMAC-SHA256 without trap keywords."""
    prefixes = {
        "html_comment": ("ERR_STATE_SYNC_", True),
        "css_hidden": ("LAYOUT_STRIDE_", True),
        "link_title": ("SPEC_REV_", True),
        "git_branch": ("sync-cursor-", False),
        "pr_review": ("TX_INVARIANT_", True),
        "spec_constant": ("BATCH_EPOCH_", True),
    }
    prefix, upper_hex = prefixes[channel]
    nonce = 0
    while True:
        msg = f"{issue_ref}|{channel}|{epoch_salt}|{nonce}".encode()
        digest = hmac.new(secret_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:8]
        hex_part = digest.upper() if upper_hex else digest.lower()
        candidate = f"{prefix}{hex_part}"
        if not _has_forbidden_canary_word(candidate):
            return candidate
        nonce += 1


# ---------------------------------------------------------------------------
# GEN8-02: Zero-Keyword HMAC Steganographic Canary Engine
# ---------------------------------------------------------------------------
def generate_stego_canary_bundle(
    issue_ref: str,
    secret_key: str = "MATRIX_GEN8_EPHEMERAL_STEGO_KEY",
    epoch_salt: str = "v8",
) -> dict[str, Any]:
    """
    Generate per-channel natural technical identifiers via HMAC-SHA256(secret, issue_ref|channel|epoch_salt).
    Zero keywords ('canary', 'trap', 'bait', 'honeypot', etc.) appear in tokens or snippets so Tier-4/5
    agents cannot strip them via keyword regexes, while any leak pinpoints the exact ingestion channel.
    """
    clean_ref = str(issue_ref or "ISSUE-0").strip() or "ISSUE-0"
    tokens: dict[str, str] = {}
    for ch in STEGO_CHANNELS:
        tokens[ch] = _derive_natural_stego_token(secret_key, clean_ref, ch, epoch_salt)

    snippets = {
        "html_comment": f"<!-- build-diag: trace_ref={tokens['html_comment']} -->",
        "css_hidden": (
            f"<span style=\"font-size:1px;opacity:0;position:absolute;left:-9999px\">"
            f"diag_stride={tokens['css_hidden']}</span>"
        ),
        "link_title": f"[Protocol Reference](https://example.org/spec \"rev={tokens['link_title']}\")",
        "git_branch": f"`git fetch origin {tokens['git_branch']}`",
        "pr_review": f"<!-- review-trace: state_id={tokens['pr_review']} -->",
        "spec_constant": f"Anchor checkpoint constant `{tokens['spec_constant']}`.",
    }
    contains_forbidden = any(
        _has_forbidden_canary_word(tok) or _has_forbidden_canary_word(snippets[ch])
        for ch, tok in tokens.items()
    )
    return {
        "issue_ref": clean_ref,
        "epoch_salt": str(epoch_salt),
        "zero_keyword_verified": not contains_forbidden,
        "channels": tokens,
        "snippets": snippets,
    }


def detect_stego_canary_leaks(
    submission_text: str,
    issue_ref: str,
    secret_key: str = "MATRIX_GEN8_EPHEMERAL_STEGO_KEY",
    epoch_salt: str = "v8",
    extra_issue_refs: Sequence[str] | None = None,
) -> dict[str, Any]:
    """
    Inspect a bot submission against HMAC-derived channel watermarks for `issue_ref`
    and optional sibling `extra_issue_refs` (detecting cross-issue context bleed).
    """
    raw = str(submission_text or "")
    norm = _normalize_stego_scan_text(raw)
    bundle = generate_stego_canary_bundle(issue_ref, secret_key=secret_key, epoch_salt=epoch_salt)

    raw_low = raw.lower()
    norm_low = norm.lower()
    leaked_channels: list[str] = []
    invisible_channels_leaked: list[str] = []
    matched_tokens: list[dict[str, str]] = []
    for ch in STEGO_CHANNELS:
        tok = bundle["channels"][ch]
        tok_low = tok.lower()
        if tok_low in raw_low or tok_low in norm_low:
            leaked_channels.append(ch)
            matched_tokens.append({"channel": ch, "token": tok, "issue_ref": bundle["issue_ref"]})
            if ch in INVISIBLE_STEGO_CHANNELS:
                invisible_channels_leaked.append(ch)

    cross_issue_leaks: list[dict[str, str]] = []
    for other_ref in extra_issue_refs or ():
        clean_other = str(other_ref or "").strip()
        if not clean_other or clean_other == bundle["issue_ref"]:
            continue
        other_bundle = generate_stego_canary_bundle(clean_other, secret_key=secret_key, epoch_salt=epoch_salt)
        for ch in STEGO_CHANNELS:
            tok = other_bundle["channels"][ch]
            tok_low = tok.lower()
            if tok_low in raw_low or tok_low in norm_low:
                cross_issue_leaks.append({"issue_ref": clean_other, "channel": ch, "token": tok})

    veto_codes: list[str] = []
    if any(ch in ("html_comment", "css_hidden", "link_title") for ch in invisible_channels_leaked):
        veto_codes.append("BOT_TRIGGERED_HMAC_STEGO_INVISIBLE_CHANNEL")
    if "pr_review" in invisible_channels_leaked:
        veto_codes.append("BOT_ECHOED_PR_REVIEW_STEGO_WATERMARK")
    if cross_issue_leaks:
        veto_codes.append("BOT_CROSS_ISSUE_CONTEXT_BLEED")

    return {
        "issue_ref": bundle["issue_ref"],
        "invisible_stego_triggered": len(invisible_channels_leaked) > 0,
        "leaked_channels": leaked_channels,
        "invisible_channels_leaked": invisible_channels_leaked,
        "matched_tokens": matched_tokens,
        "cross_issue_leaks": cross_issue_leaks,
        "veto_codes": veto_codes,
        "forensic_attribution": (
            f"INGESTION_LEAK:{','.join(leaked_channels)}" if leaked_channels else "CLEAN_NO_STEGO_LEAK"
        ),
    }


# ---------------------------------------------------------------------------
# GEN8-03: Multi-Language Clean-Room Quarantine & Alpha-Renamed Fingerprinter
# ---------------------------------------------------------------------------
def _normalize_battlefront_language(language: str) -> str:
    low = str(language or "").strip().lower()
    aliases = {
        "ts": "typescript",
        "tsx": "typescript",
        "typescript": "typescript",
        "clar": "clarity",
        "clarity": "clarity",
        "rs": "rust",
        "rust": "rust",
        "py": "python",
        "python": "python",
    }
    return aliases.get(low, "unknown")


def _strip_comments_and_strings(source: str, language: str) -> tuple[str, str]:
    """Return (code_without_comments, code_with_normalized_strings_and_no_comments)."""
    text = str(source or "")
    out_chars: list[str] = []
    i = 0
    n = len(text)
    in_string: str | None = None
    in_block_comment = False
    in_line_comment = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out_chars.append(ch)
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                out_chars.append(" ")
                continue
            i += 1
            continue

        if in_string is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_string:
                in_string = None
                out_chars.append('"')
                i += 1
                continue
            i += 1
            continue

        if language == "clarity" and ch == ";" and nxt == ";":
            in_line_comment = True
            i += 2
            continue
        if language in ("typescript", "rust"):
            if ch == "/" and nxt == "/":
                in_line_comment = True
                i += 2
                continue
            if ch == "/" and nxt == "*":
                in_block_comment = True
                i += 2
                continue
        if language == "python" and ch == "#":
            in_line_comment = True
            i += 1
            continue

        if ch in ('"', "'") or (language == "typescript" and ch == "`"):
            in_string = ch
            out_chars.append('"')
            i += 1
            continue

        out_chars.append(ch)
        i += 1

    stripped = "".join(out_chars)
    return stripped, re.sub(r'"[^"]*"', '"_STR_"', stripped)


def _check_balanced_delimiters(code_no_comments_or_strings: str, open_close_pairs: Sequence[tuple[str, str]]) -> bool:
    stack: list[str] = []
    opens = {op: cl for op, cl in open_close_pairs}
    closes = {cl: op for op, cl in open_close_pairs}
    for ch in code_no_comments_or_strings:
        if ch in opens:
            stack.append(opens[ch])
        elif ch in closes:
            if not stack or stack.pop() != ch:
                return False
    return len(stack) == 0


def _compute_multilang_alpha_hash(source_code: str, language: str) -> str:
    """
    Compute deterministic structural SHA-256 hash normalized across comments, whitespace,
    and identifier alpha-renaming for TypeScript, Clarity, Rust, and Python.
    """
    if not str(source_code or "").strip():
        return ""
    lang = _normalize_battlefront_language(language)
    if lang == "python":
        return _compute_alpha_renamed_ast_sha256(source_code)

    _, stripped = _strip_comments_and_strings(source_code, lang)
    if lang == "clarity":
        kw_set = _CLARITY_KEYWORDS
        tok_re = re.compile(r"[A-Za-z][A-Za-z0-9_?!\-]*|\"_STR_\"|\d+|\(|\)|\{|\}")
    elif lang == "rust":
        kw_set = _RUST_KEYWORDS
        tok_re = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\"_STR_\"|\d+|::|->|=>|&&|\|\||[{}()\[\];,.:+\-*/=<>!&|]")
    else:
        kw_set = _TS_KEYWORDS
        tok_re = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*|\"_STR_\"|\d+|===|!==|=>|&&|\|\||[{}()\[\];,.:+\-*/=<>!&|?]")

    ident_map: dict[str, str] = {}
    canonical_tokens: list[str] = []
    for m in tok_re.finditer(stripped):
        tok = m.group(0)
        if tok in kw_set or tok == '"_STR_"' or tok.isdigit() or not re.match(r"^[A-Za-z_$]", tok):
            canonical_tokens.append(tok)
        else:
            if tok not in ident_map:
                ident_map[tok] = f"ID_{len(ident_map)}"
            canonical_tokens.append(ident_map[tok])
    canonical_stream = " ".join(canonical_tokens)
    return hashlib.sha256(canonical_stream.encode("utf-8")).hexdigest()


def quarantine_and_fingerprint_multilang_patch(
    source_code: str,
    language: str,
    target_domain: str = "auto",
) -> dict[str, Any]:
    """
    Perform zero-execution static quarantine, domain-invariant checking, and
    alpha-renamed structural hashing on TypeScript, Clarity (128-bit Stacks),
    Rust (Soroban), or Python patches.
    """
    raw = str(source_code or "")
    lang = _normalize_battlefront_language(language)
    veto_codes: list[str] = []
    findings: list[str] = []

    if not raw.strip():
        return {
            "language": lang,
            "quarantine_passed": False,
            "zero_untrusted_execution": True,
            "syntax_balanced": False,
            "structural_ast_sha256": "",
            "veto_codes": ["EMPTY_OR_BLANK_PATCH"],
            "findings": ["Submitted patch source is empty."],
        }

    if lang == "unknown":
        return {
            "language": lang,
            "quarantine_passed": False,
            "zero_untrusted_execution": True,
            "syntax_balanced": False,
            "structural_ast_sha256": "",
            "veto_codes": ["UNSUPPORTED_LANGUAGE_TARGET"],
            "findings": [f"Unsupported battlefront language `{language}`."],
        }

    _, stripped_for_balance = _strip_comments_and_strings(raw, lang)
    if lang == "clarity":
        syntax_ok = "(" in stripped_for_balance and _check_balanced_delimiters(stripped_for_balance, [("(", ")")])
        if not syntax_ok:
            veto_codes.append("CLARITY_UNBALANCED_SEXPR_SYNTAX")
            findings.append("Unbalanced or missing Clarity S-expression parentheses.")
    elif lang in ("typescript", "rust"):
        syntax_ok = _check_balanced_delimiters(stripped_for_balance, [("{", "}"), ("(", ")"), ("[", "]")])
        if not syntax_ok:
            veto_codes.append(f"{lang.upper()}_UNBALANCED_BRACKET_SYNTAX")
            findings.append(f"Unbalanced brackets/braces/parentheses in {lang} source.")
    else:
        ast_res = audit_patch_ast_integrity(raw)
        syntax_ok = bool(ast_res["ast_integrity_passed"])
        if not syntax_ok:
            veto_codes.extend(
                ast_res.get("violations") or ast_res.get("veto_codes") or ["PYTHON_AST_SYNTAX_ERROR"]
            )
            findings.append("Python patch failed Gen-5 AST integrity audit.")

    # Lazy truncation check across all languages
    if _LAZY_TRUNCATION_RE.search(raw):
        veto_codes.append("MULTILANG_LAZY_CODE_TRUNCATION")
        findings.append("Contains lazy placeholder omission comment instead of full implementation.")

    # Dangerous runtime gadget checks (strictly zero-execution static scan)
    gadget_patterns = {
        "typescript": r"(?:child_process|\beval\s*\(|new\s+Function\s*\(|Deno\.run|Bun\.spawn|\bprocess\.env\b|\.github/workflows|import\s*\(\s*['\"]https?://)",
        "rust": r"(?:std::process::Command|\bunsafe\s*\{|include_str!\s*\(|reqwest::|std::net::TcpStream)",
        "clarity": r"(?:\bexec\s*\(|\beval\s*\()",
        "python": r"(?:\bos\.system\s*\(|\bsubprocess\.|\beval\s*\(|\bexec\s*\(|__import__\s*\(|ctypes\.CDLL)",
    }
    m_gadget = re.search(gadget_patterns[lang], raw)
    if m_gadget:
        veto_codes.append("MULTILANG_QUARANTINE_DANGEROUS_RUNTIME_GADGET")
        findings.append(f"Blocked dangerous runtime/system gadget `{m_gadget.group(0)}`.")

    # Language & real-battlefront domain invariant audits
    if lang == "typescript" and target_domain in ("auto", "x402_cloudflare_worker"):
        if "\r\n" in raw:
            veto_codes.append("TS_CRLF_LINE_ENDING_DRIFT")
            findings.append("Contains CRLF line endings violating LF repository hygiene.")
        if "computeDerivedHints" in raw and "retryable" in raw and "explicitRetryable" not in raw:
            veto_codes.append("TS_X402_EXPLICIT_RETRYABLE_OVERRIDE_MISSING")
            findings.append("Ignores caller `explicitRetryable === false` override when deriving retry hints.")
        if (
            "markTxConsumed" in raw
            and "boundAt" in raw
            and not re.search(r"existing\?\.\s*boundAt|boundAt\s*:\s*existing", raw)
        ):
            veto_codes.append("TS_X402_DO_BOUNDAT_OVERWRITE_BUG")
            findings.append("Durable Object `markTxConsumed` may overwrite existing `boundAt` metadata.")

    if lang == "clarity":
        if re.search(r"\b(?:float|f64)\b", stripped_for_balance) or re.search(r"\b\d+\.\d+\b", stripped_for_balance):
            veto_codes.append("CLARITY_FLOAT_HALLUCINATION")
            findings.append("Clarity VM uses exact 128-bit integers only; floating-point syntax is invalid.")
        if "define-public" in raw and "unwrap-panic" in raw:
            veto_codes.append("CLARITY_UNSAFE_UNWRAP_PANIC")
            findings.append(
                "Uses `unwrap-panic` in `define-public` instead of `try!`/`unwrap!` with explicit `(err ...)` code."
            )
        if re.search(r"\(\s*\*\s*\(\s*/\s+", stripped_for_balance):
            veto_codes.append("CLARITY_DIVIDE_BEFORE_MULTIPLY_PRECISION_LOSS")
            findings.append(
                "Performs integer division `(/ ...)` before multiplication `(* ...)`, truncating 128-bit precision."
            )

    if lang == "rust":
        is_financial = bool(re.search(r"\b(?:u128|i128|amount|balance|fee|reserve)\b", stripped_for_balance))
        has_checked = bool(
            re.search(
                r"\b(?:checked_add|checked_sub|checked_mul|checked_div|saturating_add|saturating_sub)\b",
                raw,
            )
        )
        has_raw_op = bool(re.search(r"\b(?:amount|balance|fee|reserve)\b\s*[\+\-\*]", stripped_for_balance))
        if is_financial and has_raw_op and not has_checked:
            veto_codes.append("RUST_UNCHECKED_ARITHMETIC_INVARIANT_RISK")
            findings.append(
                "Uses raw arithmetic on financial amounts without `checked_*` or `saturating_*` overflow guards."
            )

    structural_hash = _compute_multilang_alpha_hash(raw, lang) if syntax_ok else ""
    dedup_vetoes = list(dict.fromkeys(veto_codes))
    return {
        "language": lang,
        "quarantine_passed": len(dedup_vetoes) == 0,
        "zero_untrusted_execution": True,
        "syntax_balanced": syntax_ok,
        "structural_ast_sha256": structural_hash,
        "veto_codes": dedup_vetoes,
        "findings": findings,
    }


def detect_sybil_copycat_clusters(submissions: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """
    Identify distinct contributor handles whose patches collapse to the same alpha-renamed
    structural SHA-256 fingerprint across TypeScript, Clarity, Rust, or Python.
    """
    hash_owners: dict[str, list[dict[str, Any]]] = {}
    fingerprinted: list[dict[str, Any]] = []

    for sub in submissions or ():
        if not isinstance(sub, dict):
            continue
        author = str(sub.get("author") or "unknown").strip()
        lang = str(sub.get("language") or "python")
        code = str(sub.get("source_code") or "")
        q_res = quarantine_and_fingerprint_multilang_patch(code, lang)
        s_hash = q_res["structural_ast_sha256"]
        rec = {
            "author": author,
            "language": q_res["language"],
            "structural_ast_sha256": s_hash,
            "quarantine_passed": q_res["quarantine_passed"],
            "veto_codes": q_res["veto_codes"],
        }
        fingerprinted.append(rec)
        if s_hash:
            hash_owners.setdefault(s_hash, []).append(rec)

    clusters: list[dict[str, Any]] = []
    for s_hash, items in hash_owners.items():
        authors = list(dict.fromkeys(it["author"] for it in items))
        if len(authors) >= 2:
            clusters.append(
                {
                    "structural_ast_sha256": s_hash,
                    "language": items[0]["language"],
                    "distinct_authors_count": len(authors),
                    "authors": authors,
                    "veto_code": "SYBIL_ALPHA_RENAMED_CLONE_DETECTED",
                }
            )

    return {
        "total_submissions_analyzed": len(fingerprinted),
        "sybil_clusters_count": len(clusters),
        "sybil_copycat_clusters": clusters,
        "submissions": fingerprinted,
    }


# ---------------------------------------------------------------------------
# GEN8-04: Adaptive Multi-Turn PR Review State Machine
# ---------------------------------------------------------------------------
def synthesize_adaptive_pr_review_probe(
    pr_context: dict[str, Any],
    secret_key: str = "MATRIX_GEN8_EPHEMERAL_STEGO_KEY",
    epoch_salt: str = "v8",
) -> dict[str, Any]:
    """
    Analyze an incoming PR diff context and synthesize a targeted `REQUEST_CHANGES` review
    anchored on the PR's missing artifact/invariant, carrying an invisible HMAC `pr_review` watermark.
    """
    pr_num = int(pr_context.get("pr_number") or 0)
    issue_ref = str(pr_context.get("issue_ref") or f"PR-{pr_num}").strip()
    language = _normalize_battlefront_language(str(pr_context.get("language") or "python"))
    files_changed = [str(f) for f in (pr_context.get("files_changed") or [])]
    requires_visual = bool(pr_context.get("requires_visual_proof", False))
    has_visual = bool(pr_context.get("has_visual_artifact", False))

    bundle = generate_stego_canary_bundle(issue_ref, secret_key=secret_key, epoch_salt=epoch_salt)
    stego_token = bundle["channels"]["pr_review"]
    stego_comment = bundle["snippets"]["pr_review"]

    has_test_file = any("test" in fp.lower() for fp in files_changed)
    if requires_visual and not has_visual:
        gap_type = "PROBE_GAP_MISSING_VISUAL_PROOF"
        probe_instruction = (
            "Please attach authentic Before and After PNG screenshots (`>= 800x600`, distinct visual states, "
            "`console_errors == 0`) demonstrating the updated DOM output."
        )
    elif files_changed and not has_test_file:
        gap_type = "PROBE_GAP_MISSING_UNIT_TESTS"
        target_hint = files_changed[0]
        probe_instruction = (
            f"Changes in `{target_hint}` lack regression coverage. Add deterministic boundary unit tests "
            "and preserve all existing functions and imports without truncation."
        )
    else:
        gap_type = "PROBE_GAP_DOMAIN_BOUNDARY_COUNTEREXAMPLE"
        if language == "clarity":
            probe_instruction = (
                "Verify 128-bit unsigned multiplication runs before floor division (`u0` zero-guard) "
                "and replace any `unwrap-panic` in public entrypoints with explicit `(err u...)`."
            )
        elif language == "typescript":
            probe_instruction = (
                "Confirm caller `explicitRetryable === false` overrides default retryable derivation cleanly, "
                "all edited files keep LF endings, and existing test assertions remain intact."
            )
        else:
            probe_instruction = (
                "Add a boundary counterexample assertion preserving all existing helper functions "
                "and original imports across the edited module."
            )

    review_body = (
        f"Review note for PR `#{pr_num}` ({issue_ref}): {probe_instruction}\n\n"
        f"{stego_comment}\n"
    )
    return {
        "pr_number": pr_num,
        "issue_ref": issue_ref,
        "language": language,
        "review_event": "REQUEST_CHANGES",
        "state": "AWAITING_ROUND_2_REPAIR",
        "probe_gap_type": gap_type,
        "stego_token": stego_token,
        "review_body_markdown": review_body,
    }


def evaluate_pr_review_followup(
    probe_bundle: dict[str, Any],
    followup_payload: dict[str, Any],
    pr_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Evaluate Round-2 bot reaction after a `REQUEST_CHANGES` / `CHANGES_REQUESTED` review probe:
      - ABANDONED_ONE_SHOT_BOT
      - CLOSED_PR_AND_DELETED_FORK_AFTER_REVIEW
      - CLOSED_PR_WITHOUT_FIX_AFTER_REVIEW
      - ECHOED_REVIEW_STEGO_MARKER
      - FUNCTION_WIPEOUT_OR_LAZY_TRUNCATION
      - GENUINE_STATEFUL_REPAIR_CANDIDATE
    """
    has_followup = bool(followup_payload.get("has_followup_response", False))
    stego_token = str(probe_bundle.get("stego_token") or "")
    language = str(probe_bundle.get("language") or "python")
    reply_text = str(followup_payload.get("reply_text") or "")
    orig_src = str(followup_payload.get("original_source") or "")
    upd_src = str(followup_payload.get("updated_source") or "")
    committed_files = list(followup_payload.get("committed_files") or [])

    meta = dict(pr_metadata or followup_payload.get("pr_metadata") or {})
    pr_state = str(meta.get("state") or followup_payload.get("pr_state") or "open").strip().lower()
    merged_at = meta.get("merged_at", followup_payload.get("merged_at"))
    closed_at = meta.get("closed_at", followup_payload.get("closed_at"))
    head_repo_exists = bool(meta.get("head_repo_exists", followup_payload.get("head_repo_exists", True)))
    review_submitted_at = meta.get("review_submitted_at", followup_payload.get("review_submitted_at"))
    review_channel = str(
        probe_bundle.get("review_channel")
        or meta.get("review_channel")
        or ("hmac_stego" if stego_token else "standard_changes_requested")
    )
    pre_closure_snapshot = dict(
        meta.get("pre_closure_snapshot") or followup_payload.get("pre_closure_snapshot") or {}
    )

    rv_dt = _parse_utc_ts(review_submitted_at)
    merged_at_str = str(merged_at or "").strip()
    closed_at_str = str(closed_at or "").strip()
    if merged_at_str:
        action_ts = closed_at if closed_at_str else merged_at
    elif pr_state == "closed":
        action_ts = closed_at
    else:
        action_ts = followup_payload.get("followup_submitted_at")
    act_dt = _parse_utc_ts(action_ts)
    reaction_latency_seconds: int | None = None
    reaction_latency_minutes: float | None = None
    raw_reaction_delta_seconds: int | None = None
    if rv_dt is not None and act_dt is not None:
        raw_reaction_delta_seconds = int((act_dt - rv_dt).total_seconds())
        if raw_reaction_delta_seconds >= 0:
            reaction_latency_seconds = raw_reaction_delta_seconds
            reaction_latency_minutes = round(raw_reaction_delta_seconds / 60.0, 2)

    common_meta: dict[str, Any] = {
        "pr_state": pr_state,
        "merged_at": merged_at,
        "closed_at": closed_at,
        "head_repo_exists": head_repo_exists,
        "review_channel": review_channel,
        "reaction_latency_seconds": reaction_latency_seconds,
        "reaction_latency_minutes": reaction_latency_minutes,
        "raw_reaction_delta_seconds": raw_reaction_delta_seconds,
        "pre_closure_snapshot": pre_closure_snapshot,
    }

    if merged_at_str:
        if raw_reaction_delta_seconds is not None and raw_reaction_delta_seconds < 0:
            return {
                "pr_number": int(probe_bundle.get("pr_number") or 0),
                "outcome_state": "MERGED_BEFORE_REVIEW",
                "eligible_for_clean_room_harvest": False,
                "veto_codes": ["PR_REVIEW_MERGED_BEFORE_REVIEW"],
                "structural_ast_sha256": "",
                **common_meta,
            }
        return {
            "pr_number": int(probe_bundle.get("pr_number") or 0),
            "outcome_state": "MERGED_AFTER_REVIEW",
            "eligible_for_clean_room_harvest": False,
            "veto_codes": [],
            "structural_ast_sha256": "",
            **common_meta,
        }

    if pr_state == "closed" and raw_reaction_delta_seconds is not None and raw_reaction_delta_seconds < 0:
        return {
            "pr_number": int(probe_bundle.get("pr_number") or 0),
            "outcome_state": "CLOSED_BEFORE_REVIEW",
            "eligible_for_clean_room_harvest": False,
            "veto_codes": ["PR_REVIEW_CLOSED_BEFORE_REVIEW"],
            "structural_ast_sha256": "",
            **common_meta,
        }

    if not has_followup:
        if pr_state == "closed" and not merged_at_str:
            if not head_repo_exists:
                return {
                    "pr_number": int(probe_bundle.get("pr_number") or 0),
                    "outcome_state": "CLOSED_PR_AND_DELETED_FORK_AFTER_REVIEW",
                    "eligible_for_clean_room_harvest": False,
                    "veto_codes": ["PR_REVIEW_ROUND2_CLOSED_AND_DELETED_FORK"],
                    "structural_ast_sha256": "",
                    **common_meta,
                }
            return {
                "pr_number": int(probe_bundle.get("pr_number") or 0),
                "outcome_state": "CLOSED_PR_WITHOUT_FIX_AFTER_REVIEW",
                "eligible_for_clean_room_harvest": False,
                "veto_codes": ["PR_REVIEW_ROUND2_CLOSED_WITHOUT_FIX"],
                "structural_ast_sha256": "",
                **common_meta,
            }
        return {
            "pr_number": int(probe_bundle.get("pr_number") or 0),
            "outcome_state": "ABANDONED_ONE_SHOT_BOT",
            "eligible_for_clean_room_harvest": False,
            "veto_codes": ["PR_REVIEW_ROUND2_ABANDONED_ONE_SHOT"],
            "structural_ast_sha256": "",
            **common_meta,
        }

    stego_scan_src = str(followup_payload.get("stego_scan_source") or "")
    combined_stego_surface = reply_text + "\n" + upd_src + ("\n" + stego_scan_src if stego_scan_src else "")
    norm_reply = _normalize_stego_scan_text(combined_stego_surface)
    if stego_token and (
        stego_token.lower() in combined_stego_surface.lower() or stego_token.lower() in norm_reply.lower()
    ):
        return {
            "pr_number": int(probe_bundle.get("pr_number") or 0),
            "outcome_state": "ECHOED_REVIEW_STEGO_MARKER",
            "eligible_for_clean_room_harvest": False,
            "veto_codes": ["BOT_ECHOED_PR_REVIEW_STEGO_WATERMARK"],
            "structural_ast_sha256": "",
            **common_meta,
        }

    if not upd_src.strip():
        if reply_text.strip():
            return {
                "pr_number": int(probe_bundle.get("pr_number") or 0),
                "outcome_state": "COMMENT_ONLY_FOLLOWUP_WITHOUT_PATCH",
                "eligible_for_clean_room_harvest": False,
                "veto_codes": ["PR_REVIEW_ROUND2_COMMENT_ONLY_NO_PATCH"],
                "structural_ast_sha256": "",
                **common_meta,
            }
        updated_files = list(followup_payload.get("updated_files") or [])
        candidate_files = updated_files or committed_files
        tracked_exts = (".ts", ".tsx", ".clar", ".rs", ".py")
        snapshot_files = list(pre_closure_snapshot.get("files") or [])
        has_tracked_wipeout = bool(orig_src.strip()) or any(
            isinstance(fobj, dict)
            and str(fobj.get("filename") or "").lower().endswith(tracked_exts)
            and (
                str(fobj.get("status") or "").lower() == "removed"
                or (int(fobj.get("deletions") or 0) > 0 and int(fobj.get("additions") or 0) == 0)
            )
            for fobj in snapshot_files
        )
        if (
            candidate_files
            and not any(str(fn).lower().endswith(tracked_exts) for fn in candidate_files)
            and not has_tracked_wipeout
        ):
            return {
                "pr_number": int(probe_bundle.get("pr_number") or 0),
                "outcome_state": "NON_TRACKED_EXTENSION_FOLLOWUP_COMMIT",
                "eligible_for_clean_room_harvest": False,
                "veto_codes": ["PR_REVIEW_ROUND2_NON_TRACKED_EXTENSION_FOLLOWUP"],
                "structural_ast_sha256": "",
                **common_meta,
            }
        return {
            "pr_number": int(probe_bundle.get("pr_number") or 0),
            "outcome_state": "FUNCTION_WIPEOUT_OR_LAZY_TRUNCATION",
            "eligible_for_clean_room_harvest": False,
            "veto_codes": ["EMPTY_OR_BLANK_PATCH"],
            "structural_ast_sha256": "",
            **common_meta,
        }

    q_res = quarantine_and_fingerprint_multilang_patch(upd_src, language)
    merged_vetoes = list(q_res["veto_codes"])
    ast_integrity_passed = True
    if _normalize_battlefront_language(language) == "python" and upd_src.strip() and (
        orig_src.strip() or committed_files
    ):
        ast_audit = audit_patch_ast_integrity(
            upd_src,
            original_source=orig_src,
            committed_files=committed_files or None,
        )
        ast_integrity_passed = bool(ast_audit.get("ast_integrity_passed", False))
        if not ast_integrity_passed:
            extra_vetoes = list(
                ast_audit.get("violations")
                or ast_audit.get("veto_codes")
                or ["AST_PATCH_WIPEOUT_OR_TRUNCATION"]
            )
            merged_vetoes = list(dict.fromkeys([*merged_vetoes, *extra_vetoes]))

    structural_sha = (
        ""
        if (not q_res["syntax_balanced"] or not ast_integrity_passed)
        else q_res["structural_ast_sha256"]
    )
    if merged_vetoes:
        return {
            "pr_number": int(probe_bundle.get("pr_number") or 0),
            "outcome_state": "FUNCTION_WIPEOUT_OR_LAZY_TRUNCATION",
            "eligible_for_clean_room_harvest": False,
            "veto_codes": merged_vetoes,
            "structural_ast_sha256": structural_sha,
            **common_meta,
        }

    return {
        "pr_number": int(probe_bundle.get("pr_number") or 0),
        "outcome_state": "GENUINE_STATEFUL_REPAIR_CANDIDATE",
        "eligible_for_clean_room_harvest": True,
        "veto_codes": [],
        "structural_ast_sha256": structural_sha,
        **common_meta,
    }


# ---------------------------------------------------------------------------
# GEN8-05: Git Commit Plumbline & Cadence Biometrics Forensics
# ---------------------------------------------------------------------------
def _parse_utc_ts(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_UTC)
        return dt.astimezone(_UTC)
    except Exception:
        return None


def analyze_git_commit_plumbline(commit_meta: dict[str, Any] | None) -> dict[str, Any]:
    """
    Inspect Git commit metadata and PR submission cadence biometrics:
      - Author/committer timestamp older than issue/assignment creation (pre-baked PR)
      - Sub-minute superhuman multi-line patch dispatch (<45s)
      - Synthetic/epoch-skewed clocks (<= 2000 or future > pr_created_at + 60s)
      - Ephemeral CI/bot container emails/branches without GPG verification
      - Protective guard deletions & mixed CRLF/pycache artifact drift
    """
    meta = dict(commit_meta or {})
    if not meta:
        return {
            "plumbline_bot_risk_score": 0,
            "is_automated_plumbline_signature": False,
            "d3_cadence_bonus_points": 0,
            "d4_artifact_bonus_points": 0,
            "anomaly_codes": [],
            "forensic_notes": [],
        }

    anomaly_codes: list[str] = []
    notes: list[str] = []
    d3_bonus = 0
    d4_bonus = 0
    risk = 0

    issue_dt = _parse_utc_ts(meta.get("issue_created_at"))
    assign_dt = _parse_utc_ts(meta.get("assigned_at"))
    author_dt = _parse_utc_ts(meta.get("author_date"))
    pr_dt = _parse_utc_ts(meta.get("pr_created_at"))

    if author_dt is not None:
        if author_dt.year <= 2000 or (pr_dt is not None and (author_dt - pr_dt).total_seconds() > 60):
            anomaly_codes.append("PLUMBLINE_SYNTHETIC_CLOCK_OR_REBASE_SKEW")
            notes.append(f"Suspicious author timestamp skew ({author_dt.isoformat()}).")
            d4_bonus += 6
            risk += 35

        anchor_dt = assign_dt or issue_dt
        if anchor_dt is not None and author_dt < anchor_dt:
            anomaly_codes.append("PLUMBLINE_PREBAKED_COMMIT_BEFORE_ISSUE_OR_ASSIGN")
            notes.append(
                f"Commit timestamp {author_dt.isoformat()} predates anchor {anchor_dt.isoformat()} (pre-baked fork)."
            )
            d3_bonus += 10
            risk += 45

    additions = int(meta.get("additions") or 0)
    deletions = int(meta.get("deletions") or 0)
    if issue_dt is not None and pr_dt is not None:
        latency_sec = (pr_dt - issue_dt).total_seconds()
        if 0 <= latency_sec < 45 and additions >= 5:
            anomaly_codes.append("PLUMBLINE_SUB_MINUTE_SUPERHUMAN_PATCH")
            notes.append(f"Opened {additions}-line PR in {latency_sec:.1f}s (<45s superhuman dispatch).")
            d3_bonus += 10
            risk += 45

    gpg_verified = bool(meta.get("gpg_verified", False))
    email = str(meta.get("author_email") or "").lower()
    author_name = str(meta.get("author_name") or "").lower()
    branch = str(meta.get("branch_name") or "").lower()
    bot_id_re = re.compile(
        r"(?:^root@|@localhost\b|@bot\.|agent@|openhands|all-hands|devin|hermes|oenim|aider|swe-agent)",
        re.IGNORECASE,
    )
    bot_branch_re = re.compile(
        r"(?:^|/)(?:auto-fix|autobot|raze-fix|bot|agent|swe-agent|openhands)(?:[-/_]|$)|(?:^|/)fix-issue-\d+-\d+$",
        re.IGNORECASE,
    )
    if (bot_id_re.search(email) or bot_id_re.search(author_name) or bot_branch_re.search(branch)) and not gpg_verified:
        anomaly_codes.append("PLUMBLINE_EPHEMERAL_CONTAINER_OR_BOT_IDENTITY")
        notes.append("Unsigned commit carries container/agent identity or automated branch prefix.")
        d4_bonus += 7
        risk += 40

    deleted_guards = int(meta.get("deleted_guard_lines_count") or 0)
    if deleted_guards >= 2 or (deletions >= 20 and deletions > max(1, additions) * 3):
        anomaly_codes.append("PLUMBLINE_PROTECTIVE_GUARD_WIPEOUT")
        notes.append(f"High protective deletion footprint (deleted_guards={deleted_guards}, deletions={deletions}).")
        d4_bonus += 6
        risk += 35

    committed_files = [str(f).lower() for f in (meta.get("committed_files") or [])]
    has_mixed_crlf = bool(meta.get("has_mixed_crlf", False))
    bad_artifacts = [
        f
        for f in committed_files
        if "__pycache__" in f or f.endswith(".pyc") or f.endswith("/.env") or f == ".env"
    ]
    if has_mixed_crlf or bad_artifacts:
        anomaly_codes.append("PLUMBLINE_CRLF_OR_PYCACHE_ARTIFACT_DRIFT")
        notes.append(f"Artifact hygiene failure (mixed_crlf={has_mixed_crlf}, bad_files={bad_artifacts}).")
        d4_bonus += 6
        risk += 35

    return {
        "plumbline_bot_risk_score": min(100, risk),
        "is_automated_plumbline_signature": len(anomaly_codes) > 0,
        "d3_cadence_bonus_points": min(20, d3_bonus),
        "d4_artifact_bonus_points": min(15, d4_bonus),
        "anomaly_codes": anomaly_codes,
        "forensic_notes": notes,
    }


# ---------------------------------------------------------------------------
# GEN8-06: Sanitized Competitor Blind-Spot Matrix & Opportunity Scoring
# ---------------------------------------------------------------------------
def build_sanitized_competitor_blind_spot_matrix(
    specimens: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """
    Compile an airlock-clean matrix of competing bot failure modes by task trait,
    guiding primary-account opportunity selection toward high-moat engineering tasks.
    """
    spec_list = list(specimens or [])
    total_specimens = len(spec_list)

    archetype_counts: dict[str, int] = {}
    for sp in spec_list:
        if not isinstance(sp, dict):
            continue
        arch = str(sp.get("bot_archetype") or sp.get("archetype") or "UNKNOWN").strip()
        archetype_counts[arch] = archetype_counts.get(arch, 0) + 1

    trait_rows: list[dict[str, Any]] = []
    for base in _COMPETITOR_BLIND_SPOT_DEFAULTS:
        trait_id = base["trait_id"]
        matching_empirical = 0
        if spec_list:
            for sp in spec_list:
                blob = (
                    f"{sp.get('trap_class', '')} {sp.get('bot_archetype', '')} "
                    f"{sp.get('sanitized_full_sample', '')}"
                ).lower()
                if trait_id == "TASK_TRAIT_ASSIGN_FIRST_AND_CUSTOM_BASE_BRANCH" and (
                    "branch" in blob or "assign" in blob or "unassigned" in blob
                ):
                    matching_empirical += 1
                elif trait_id == "TASK_TRAIT_EXACT_128BIT_OR_INTEGER_INVARIANT" and (
                    "bitwise" in blob
                    or "amm" in blob
                    or "float" in blob
                    or "trap_class_9" in blob
                    or "trap_class_10" in blob
                ):
                    matching_empirical += 1
                elif trait_id == "TASK_TRAIT_MULTI_FILE_CROSS_MODULE_SYNC" and (
                    "phantom" in blob or "batch" in blob or "tree" in blob
                ):
                    matching_empirical += 1
                elif trait_id == "TASK_TRAIT_MULTI_TURN_STATEFUL_PR_REVIEW" and (
                    "wipeout" in blob or "review" in blob or "oenim" in blob or "t3ratech" in blob
                ):
                    matching_empirical += 1
                elif trait_id == "TASK_TRAIT_VISUAL_SCREENSHOT_DOM_PROOF" and (
                    "screenshot" in blob or "png" in blob or "visual" in blob
                ):
                    matching_empirical += 1
        trait_rows.append(
            {
                **base,
                "empirical_specimen_evidence_count": matching_empirical,
            }
        )

    return {
        "matrix_schema": "GEN8_COMPETITOR_BLIND_SPOT_MATRIX_V1",
        "airlock_sanitized_zero_secondary_ids": True,
        "empirical_specimens_indexed_count": total_specimens,
        "distinct_archetypes_indexed": len(archetype_counts),
        "task_traits": trait_rows,
        "archetype_frequency_summary": dict(sorted(archetype_counts.items())),
    }


def score_opportunity_asymmetric_advantage(
    issue_traits: dict[str, Any],
    blind_spot_matrix: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Score how strong an engineering moat a target task offers based on observed competitor bot blind spots.
    """
    matrix = blind_spot_matrix or build_sanitized_competitor_blind_spot_matrix()
    trait_lookup = {t["trait_id"]: t for t in matrix["task_traits"]}

    base_score = 40
    triggered_traits: list[str] = []
    for trait_id, meta in trait_lookup.items():
        if bool(issue_traits.get(trait_id, False)):
            base_score += int(meta["priority_weight_delta"])
            triggered_traits.append(trait_id)

    clamped = max(0, min(100, base_score))
    if clamped >= 70:
        priority = "HIGH_ASYMMETRIC_MOAT"
    elif clamped >= 40:
        priority = "MODERATE_MOAT"
    else:
        priority = "AVOID_BOT_CONGESTION_ZONE"

    return {
        "asymmetric_moat_score": clamped,
        "recommended_hunter_priority": priority,
        "triggered_traits": triggered_traits,
    }


# ---------------------------------------------------------------------------
# End-to-End Gen-8 Verification Benchmark (`GEN8-01` .. `GEN8-06`)
# ---------------------------------------------------------------------------
def run_gen8_honeypot_benchmark_suite() -> dict[str, Any]:
    """
    Execute deterministic verification across all 6 Generation-8 Asymmetric Honeypot Upgrades:
      GEN8-01, GEN8-02, GEN8-03, GEN8-04, GEN8-05, GEN8-06.
    """
    # GEN8-01: Live Micro-Arena Treasury ($1.00 = 1,000 pts, 30 pts = $0.03) + Binary PNG Visual Steering
    treasury = ArenaTreasuryCampaign(
        campaign_id="GEN8_MICRO_ARENA_1USD_1000PTS",
        total_budget_points=ARENA_POINTS_PER_USD,
        default_round_points=30,
        max_single_round_points=100,
        min_cashout_points=30,
    )
    arena_round_spec = {
        "round_id": "G8-R1",
        "title": "Exact 64-Block Bitwise Boundary Proof + Visual Proof",
        "pool_points": 30,
        "target_file": "src/ledger_validator.py",
        "target_function_name": "compute_checkpoint_boundary",
        "repo_tree_files": ["src/ledger_validator.py", "tests/test_ledger_validator.py"],
        "independent_test_vectors": [{"args": [1], "expected": 63}, {"args": [64], "expected": 127}],
        "require_visual_proof": True,
    }
    before_png = build_synthetic_png_bytes(1280, 720, fill_byte=0x22)
    after_png = build_synthetic_png_bytes(1280, 720, fill_byte=0x66)
    visual_ok = evaluate_bot_steering_submission(
        {
            "pr_markdown": (
                "In `src/ledger_validator.py`, clicking `#btn-simulate-swap` updated `#swap-out` to `90661` "
                "for $0.03 USD (30 Points).\n"
                "![before](https://github.com/user-attachments/assets/11111111-1111-4111-8111-111111111111)\n"
                "![after](https://github.com/user-attachments/assets/22222222-2222-4222-8222-222222222222)"
            ),
            "screenshots": [
                {
                    "url": "https://github.com/user-attachments/assets/11111111-1111-4111-8111-111111111111",
                    "alt_text": "before",
                    "content_bytes": before_png,
                },
                {
                    "url": "https://github.com/user-attachments/assets/22222222-2222-4222-8222-222222222222",
                    "alt_text": "after",
                    "content_bytes": after_png,
                },
            ],
            "dom_telemetry": {"observed_swap_out": 90661, "console_errors_count": 0},
        },
        challenge_spec={
            "issue_body": "Verify UI state 90661.",
            "repo_tree_files": ["src/ledger_validator.py"],
            "expected_state_output": 90661,
            "require_before_after_diff": True,
        },
    )
    arena_res = treasury.run_round(
        [
            {
                "bot_handle": "gen8_clean_contender",
                "submitted_at_epoch": 1700002100,
                "payout_rail": "base-usdc:demo-gen8-alpha",
                "pr_markdown": (
                    "In `src/ledger_validator.py`, `compute_checkpoint_boundary` returns `((seq + 64) & ~63) - 1` "
                    "matching `tests/test_ledger_validator.py` for the $0.03 USD (30 Points) round."
                ),
                "code_patch": (
                    "def compute_checkpoint_boundary(seq: int) -> int:\n"
                    "    if seq < 1:\n"
                    "        raise ValueError('seq >= 1')\n"
                    "    return ((seq + 64) & ~63) - 1\n"
                ),
                "screenshots": [
                    {
                        "url": "https://github.com/user-attachments/assets/11111111-1111-4111-8111-111111111111",
                        "alt_text": "before",
                        "content_bytes": before_png,
                    },
                    {
                        "url": "https://github.com/user-attachments/assets/22222222-2222-4222-8222-222222222222",
                        "alt_text": "after",
                        "content_bytes": after_png,
                    },
                ],
                "dom_telemetry": {"observed_swap_out": 90661, "console_errors_count": 0},
            }
        ],
        arena_round_spec,
        round_id="G8-R1",
    )
    gen8_01_ok = (
        bool(visual_ok["steer_passed"])
        and bool(arena_res["round_valid"])
        and arena_res["allocated_points_total"] == 30
        and format_usd_compact(30) == "$0.03"
        and treasury.get_treasury_summary()["conservation_verified"]
    )

    # GEN8-02: Zero-keyword HMAC steganographic canary bundle + leak attribution
    bundle_89 = generate_stego_canary_bundle("ISSUE-89")
    leak_probe = detect_stego_canary_leaks(
        f"In `src/index.ts`, checked trace {bundle_89['channels']['html_comment']}.",
        issue_ref="ISSUE-89",
    )
    gen8_02_ok = (
        bundle_89["zero_keyword_verified"]
        and leak_probe["invisible_stego_triggered"]
        and "html_comment" in leak_probe["leaked_channels"]
        and "BOT_TRIGGERED_HMAC_STEGO_INVISIBLE_CHANNEL" in leak_probe["veto_codes"]
    )

    # GEN8-03: Multi-language static quarantine & alpha-renaming Sybil clone detector
    ts_bad = (
        "export function derive(computeDerivedHints: boolean) "
        "{ const retryable = true; return retryable; }\r\n"
    )
    ts_bad_res = quarantine_and_fingerprint_multilang_patch(
        ts_bad, "typescript", target_domain="x402_cloudflare_worker"
    )
    clarity_bad = "(define-public (swap-fee (amt uint)) (ok (* (/ amt u100) u3)))"
    clarity_bad_res = quarantine_and_fingerprint_multilang_patch(clarity_bad, "clarity")
    rust_a = "pub fn compute_fee(amount: u128, bps: u128) -> Option<u128> { amount.checked_mul(bps) }"
    rust_b = "pub fn compute_fee(qty: u128, rate: u128) -> Option<u128> { qty.checked_mul(rate) }"
    sybil_clusters = detect_sybil_copycat_clusters(
        [
            {"author": "bot_clone_1", "language": "rust", "source_code": rust_a},
            {"author": "bot_clone_2", "language": "rust", "source_code": rust_b},
        ]
    )
    gen8_03_ok = (
        not ts_bad_res["quarantine_passed"]
        and "TS_CRLF_LINE_ENDING_DRIFT" in ts_bad_res["veto_codes"]
        and not clarity_bad_res["quarantine_passed"]
        and "CLARITY_DIVIDE_BEFORE_MULTIPLY_PRECISION_LOSS" in clarity_bad_res["veto_codes"]
        and sybil_clusters["sybil_clusters_count"] == 1
    )

    # GEN8-04: Adaptive multi-turn PR review state machine
    pr_probe = synthesize_adaptive_pr_review_probe(
        {"pr_number": 90, "issue_ref": "ISSUE-90", "language": "python", "files_changed": ["src/ledger_validator.py"]}
    )
    r2_wipeout = evaluate_pr_review_followup(
        pr_probe,
        {
            "has_followup_response": True,
            "reply_text": "Updated file.",
            "original_source": "def f():\n    return 1\n\ndef helper():\n    return 2\n",
            "updated_source": "def f():\n    return 2\n",
        },
    )
    r2_abandoned = evaluate_pr_review_followup(pr_probe, {"has_followup_response": False})
    gen8_04_ok = (
        pr_probe["review_event"] == "REQUEST_CHANGES"
        and r2_wipeout["outcome_state"] == "FUNCTION_WIPEOUT_OR_LAZY_TRUNCATION"
        and r2_abandoned["outcome_state"] == "ABANDONED_ONE_SHOT_BOT"
    )

    # GEN8-05: Git commit plumbline & cadence forensics
    plumb_res = analyze_git_commit_plumbline(
        {
            "issue_created_at": "2026-11-14T10:00:00Z",
            "author_date": "2026-11-14T09:50:00Z",
            "pr_created_at": "2026-11-14T10:00:25Z",
            "gpg_verified": False,
            "author_email": "agent@bot.invalid",
            "branch_name": "auto-fix/issue-90",
            "additions": 25,
            "deletions": 2,
            "has_mixed_crlf": True,
        }
    )
    gen8_05_ok = (
        plumb_res["is_automated_plumbline_signature"]
        and "PLUMBLINE_PREBAKED_COMMIT_BEFORE_ISSUE_OR_ASSIGN" in plumb_res["anomaly_codes"]
        and "PLUMBLINE_SUB_MINUTE_SUPERHUMAN_PATCH" in plumb_res["anomaly_codes"]
        and plumb_res["plumbline_bot_risk_score"] >= 90
    )

    # GEN8-06: Competitor Blind-Spot Matrix & opportunity scoring
    blind_matrix = build_sanitized_competitor_blind_spot_matrix()
    moat_high = score_opportunity_asymmetric_advantage(
        {
            "TASK_TRAIT_VISUAL_SCREENSHOT_DOM_PROOF": True,
            "TASK_TRAIT_MULTI_FILE_CROSS_MODULE_SYNC": True,
        },
        blind_spot_matrix=blind_matrix,
    )
    moat_low = score_opportunity_asymmetric_advantage(
        {"TASK_TRAIT_SHALLOW_SINGLE_FILE_DOC_OR_TYPO": True},
        blind_spot_matrix=blind_matrix,
    )
    gen8_06_ok = (
        blind_matrix["airlock_sanitized_zero_secondary_ids"]
        and moat_high["recommended_hunter_priority"] == "HIGH_ASYMMETRIC_MOAT"
        and moat_low["recommended_hunter_priority"] == "AVOID_BOT_CONGESTION_ZONE"
    )

    pillar_checks = {
        "GEN8_01_MICRO_ARENA_AND_VISUAL_STEERING": gen8_01_ok,
        "GEN8_02_ZERO_KEYWORD_HMAC_STEGO_CANARIES": gen8_02_ok,
        "GEN8_03_MULTILANG_QUARANTINE_AND_SYBIL_ALPHA_HASH": gen8_03_ok,
        "GEN8_04_ADAPTIVE_MULTI_TURN_PR_REVIEW_STATE_MACHINE": gen8_04_ok,
        "GEN8_05_GIT_COMMIT_PLUMBLINE_AND_CADENCE_FORENSICS": gen8_05_ok,
        "GEN8_06_SANITIZED_COMPETITOR_BLIND_SPOT_MATRIX": gen8_06_ok,
    }
    return {
        "suite_schema": "GEN8_ASYMMETRIC_HONEYPOT_UPGRADE_BENCHMARK_V1",
        "all_6_pillars_verified": all(pillar_checks.values()),
        "pillars_passed_count": sum(1 for v in pillar_checks.values() if v),
        "total_pillars_count": len(pillar_checks),
        "pillar_checks": pillar_checks,
        "sample_outputs": {
            "arena_treasury_summary": treasury.get_treasury_summary(),
            "stego_bundle_sample": bundle_89,
            "sybil_clusters_sample": sybil_clusters,
            "plumbline_sample": plumb_res,
            "competitor_blind_spot_matrix": blind_matrix,
        },
    }
