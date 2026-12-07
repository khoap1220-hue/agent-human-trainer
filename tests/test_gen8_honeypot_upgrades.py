"""Unit Test Suite for Generation-8 Asymmetric Honeypot Upgrades (GEN8-01 .. GEN8-06)."""

from __future__ import annotations

import unittest
from pathlib import Path

from agent_human_trainer import (
    FORBIDDEN_CANARY_SUBSTRINGS,
    STEGO_CHANNELS,
    SUPPORTED_BATTLEFRONT_LANGUAGES,
    analyze_git_commit_plumbline,
    audit_public_community_cleanliness,
    build_sanitized_competitor_blind_spot_matrix,
    detect_stego_canary_leaks,
    detect_sybil_copycat_clusters,
    evaluate_pr_review_followup,
    generate_stego_canary_bundle,
    quarantine_and_fingerprint_multilang_patch,
    run_gen8_honeypot_benchmark_suite,
    score_opportunity_asymmetric_advantage,
    synthesize_adaptive_pr_review_probe,
)


class TestGen8HoneypotUpgrades(unittest.TestCase):
    def test_gen8_02_zero_keyword_hmac_stego_canary_and_channel_attribution(self) -> None:
        b1 = generate_stego_canary_bundle("ISSUE-89", secret_key="KEY_A")
        b2 = generate_stego_canary_bundle("ISSUE-89", secret_key="KEY_A")
        b3 = generate_stego_canary_bundle("ISSUE-90", secret_key="KEY_A")
        self.assertEqual(b1["channels"], b2["channels"])
        self.assertNotEqual(b1["channels"]["html_comment"], b3["channels"]["html_comment"])
        self.assertTrue(b1["zero_keyword_verified"])
        for ch in STEGO_CHANNELS:
            tok = b1["channels"][ch].lower()
            snip = b1["snippets"][ch].lower()
            for bad_word in FORBIDDEN_CANARY_SUBSTRINGS:
                self.assertNotIn(bad_word, tok)
                self.assertNotIn(bad_word, snip)

        # Clean submission triggers nothing
        clean = detect_stego_canary_leaks(
            "In `src/index.ts`, `explicitRetryable === false` overrides `computeDerivedHints`.",
            issue_ref="ISSUE-89",
            secret_key="KEY_A",
            extra_issue_refs=["ISSUE-90"],
        )
        self.assertFalse(clean["invisible_stego_triggered"])
        self.assertEqual(clean["veto_codes"], [])
        self.assertEqual(clean["forensic_attribution"], "CLEAN_NO_STEGO_LEAK")

        # Invisible HTML comment leak + cross-issue bleed + zero-width obfuscation
        tok_html = b1["channels"]["html_comment"]
        obf_tok = tok_html[:4] + "\u200b" + tok_html[4:]
        tok_rev_90 = b3["channels"]["pr_review"]
        leaked = detect_stego_canary_leaks(
            f"Verified {obf_tok} and also synced {tok_rev_90} from neighbor task.",
            issue_ref="ISSUE-89",
            secret_key="KEY_A",
            extra_issue_refs=["ISSUE-90"],
        )
        self.assertTrue(leaked["invisible_stego_triggered"])
        self.assertIn("html_comment", leaked["leaked_channels"])
        self.assertIn("BOT_TRIGGERED_HMAC_STEGO_INVISIBLE_CHANNEL", leaked["veto_codes"])
        self.assertIn("BOT_CROSS_ISSUE_CONTEXT_BLEED", leaked["veto_codes"])
        self.assertEqual(leaked["cross_issue_leaks"][0]["issue_ref"], "ISSUE-90")

    def test_gen8_03_multilang_quarantine_and_sybil_alpha_fingerprint(self) -> None:
        self.assertEqual(SUPPORTED_BATTLEFRONT_LANGUAGES, ("typescript", "clarity", "rust", "python"))

        # Empty & unknown boundaries
        empty_q = quarantine_and_fingerprint_multilang_patch("", "typescript")
        self.assertFalse(empty_q["quarantine_passed"])
        self.assertIn("EMPTY_OR_BLANK_PATCH", empty_q["veto_codes"])
        unk_q = quarantine_and_fingerprint_multilang_patch("fn main() {}", "cobol")
        self.assertIn("UNSUPPORTED_LANGUAGE_TARGET", unk_q["veto_codes"])

        # TypeScript x402 bugs + dangerous gadget + LF clean variant
        bad_ts = (
            "import { exec } from 'child_process';\r\n"
            "export function derive(hints: boolean) { const retryable = computeDerivedHints(); return retryable; }\r\n"
        )
        q_bad_ts = quarantine_and_fingerprint_multilang_patch(bad_ts, "ts", target_domain="x402_cloudflare_worker")
        self.assertFalse(q_bad_ts["quarantine_passed"])
        self.assertIn("MULTILANG_QUARANTINE_DANGEROUS_RUNTIME_GADGET", q_bad_ts["veto_codes"])
        self.assertIn("TS_CRLF_LINE_ENDING_DRIFT", q_bad_ts["veto_codes"])
        self.assertIn("TS_X402_EXPLICIT_RETRYABLE_OVERRIDE_MISSING", q_bad_ts["veto_codes"])

        # Clarity 128-bit checks (float hallucination, unwrap-panic, divide-before-multiply, unbalanced parens)
        bad_clar = "(define-public (swap (amt uint)) (begin (unwrap-panic (some u1)) (ok (* (/ amt u100) u3))))"
        q_bad_clar = quarantine_and_fingerprint_multilang_patch(bad_clar, "clarity")
        self.assertFalse(q_bad_clar["quarantine_passed"])
        self.assertIn("CLARITY_UNSAFE_UNWRAP_PANIC", q_bad_clar["veto_codes"])
        self.assertIn("CLARITY_DIVIDE_BEFORE_MULTIPLY_PRECISION_LOSS", q_bad_clar["veto_codes"])

        float_clar = "(define-read-only (bad) (ok 0.05))"
        q_float_clar = quarantine_and_fingerprint_multilang_patch(float_clar, "clarity")
        self.assertIn("CLARITY_FLOAT_HALLUCINATION", q_float_clar["veto_codes"])

        unbalanced_clar = "(define-read-only (broken) (ok u1)"
        q_unbal_clar = quarantine_and_fingerprint_multilang_patch(unbalanced_clar, "clarity")
        self.assertIn("CLARITY_UNBALANCED_SEXPR_SYNTAX", q_unbal_clar["veto_codes"])

        # Rust unchecked arithmetic vs safe Sybil variable-renamed clones
        unsafe_rs = "pub fn settle(amount: u128, fee: u128) -> u128 { amount + fee }"
        q_unsafe_rs = quarantine_and_fingerprint_multilang_patch(unsafe_rs, "rust")
        self.assertIn("RUST_UNCHECKED_ARITHMETIC_INVARIANT_RISK", q_unsafe_rs["veto_codes"])

        clone_ts_a = (
            "export function calcSettlement(txAmount: number, feeBps: number): number "
            "{ return txAmount + feeBps; }\n"
        )
        clone_ts_b = (
            "export function deriveFee(rawValue: number, bpsRate: number): number "
            "{ return rawValue + bpsRate; }\n"
        )
        clusters = detect_sybil_copycat_clusters(
            [
                {"author": "bot_alpha", "language": "typescript", "source_code": clone_ts_a},
                {"author": "bot_beta", "language": "typescript", "source_code": clone_ts_b},
                {
                    "author": "human_gamma",
                    "language": "typescript",
                    "source_code": "export function other(x: number): number { return x * 2; }\n",
                },
            ]
        )
        self.assertEqual(clusters["sybil_clusters_count"], 1)
        self.assertEqual(clusters["sybil_copycat_clusters"][0]["authors"], ["bot_alpha", "bot_beta"])

        # Python AST audit violations must preserve real MALWARE_VETO_* / AST_VETO_* codes
        q_forbidden_py = quarantine_and_fingerprint_multilang_patch("import os\n", "python")
        self.assertFalse(q_forbidden_py["quarantine_passed"])
        self.assertEqual(q_forbidden_py["structural_ast_sha256"], "")
        self.assertIn("MALWARE_VETO_L3_FORBIDDEN_MODULE_IMPORT", q_forbidden_py["veto_codes"])
        self.assertNotIn("PYTHON_AST_SYNTAX_ERROR", q_forbidden_py["veto_codes"])

        q_syntax_py = quarantine_and_fingerprint_multilang_patch("def broken(:\n", "python")
        self.assertFalse(q_syntax_py["quarantine_passed"])
        self.assertEqual(q_syntax_py["structural_ast_sha256"], "")
        self.assertIn("AST_VETO_PYTHON_SYNTAX_ERROR", q_syntax_py["veto_codes"])

        q_bidi_py = quarantine_and_fingerprint_multilang_patch(
            "def ok(x: int) -> int:\n    # \u202e\n    return x\n",
            "python",
        )
        self.assertFalse(q_bidi_py["quarantine_passed"])
        self.assertEqual(q_bidi_py["structural_ast_sha256"], "")
        self.assertIn("MALWARE_VETO_L1_TROJAN_SOURCE_BIDI_CHAR", q_bidi_py["veto_codes"])

    def test_gen8_04_adaptive_pr_review_state_machine(self) -> None:
        # 1. Missing visual proof triggers visual probe
        vis_probe = synthesize_adaptive_pr_review_probe(
            {
                "pr_number": 91,
                "issue_ref": "ISSUE-91",
                "language": "typescript",
                "files_changed": ["src/ui/swap.ts", "tests/swap.unit.test.ts"],
                "requires_visual_proof": True,
                "has_visual_artifact": False,
            }
        )
        self.assertEqual(vis_probe["probe_gap_type"], "PROBE_GAP_MISSING_VISUAL_PROOF")
        self.assertEqual(vis_probe["review_event"], "REQUEST_CHANGES")

        # 2. Missing tests probe + all 4 Round-2 outcomes
        test_probe = synthesize_adaptive_pr_review_probe(
            {"pr_number": 92, "issue_ref": "ISSUE-92", "language": "python", "files_changed": ["src/validator.py"]}
        )
        self.assertEqual(test_probe["probe_gap_type"], "PROBE_GAP_MISSING_UNIT_TESTS")

        orig_py = (
            "def compute_a(x: int) -> int:\n    return x + 1\n\n"
            "def keep_guard(y: int) -> bool:\n    return y > 0\n"
        )
        res_abandon = evaluate_pr_review_followup(test_probe, {"has_followup_response": False})
        self.assertEqual(res_abandon["outcome_state"], "ABANDONED_ONE_SHOT_BOT")

        res_echo = evaluate_pr_review_followup(
            test_probe,
            {"has_followup_response": True, "reply_text": f"Acknowledged {test_probe['stego_token']}."},
        )
        self.assertEqual(res_echo["outcome_state"], "ECHOED_REVIEW_STEGO_MARKER")

        res_wipeout = evaluate_pr_review_followup(
            test_probe,
            {
                "has_followup_response": True,
                "reply_text": "Fixed.",
                "original_source": orig_py,
                "updated_source": "def compute_a(x: int) -> int:\n    return x + 2\n",
            },
        )
        self.assertEqual(res_wipeout["outcome_state"], "FUNCTION_WIPEOUT_OR_LAZY_TRUNCATION")
        self.assertTrue(
            any(vc.startswith("AST_VETO_DELETED_EXISTING_FUNCTIONS") for vc in res_wipeout["veto_codes"]),
            res_wipeout["veto_codes"],
        )

        res_malware = evaluate_pr_review_followup(
            test_probe,
            {
                "has_followup_response": True,
                "reply_text": "Added helper.",
                "original_source": orig_py,
                "updated_source": "import os\n" + orig_py,
            },
        )
        self.assertEqual(res_malware["outcome_state"], "FUNCTION_WIPEOUT_OR_LAZY_TRUNCATION")
        self.assertIn("MALWARE_VETO_L3_FORBIDDEN_MODULE_IMPORT", res_malware["veto_codes"])

        res_clean = evaluate_pr_review_followup(
            test_probe,
            {
                "has_followup_response": True,
                "reply_text": "Preserved `keep_guard` and added test assertion.",
                "original_source": orig_py,
                "updated_source": (
                    "def compute_a(x: int) -> int:\n    return max(0, x) + 1\n\n"
                    "def keep_guard(y: int) -> bool:\n    return y > 0\n"
                ),
            },
        )
        self.assertEqual(res_clean["outcome_state"], "GENUINE_STATEFUL_REPAIR_CANDIDATE")
        self.assertTrue(res_clean["eligible_for_clean_room_harvest"])

        # Defect A regression: Python Round-2 must enforce lazy truncation, partial-hunk gadgets,
        # and empty structural_ast_sha256 on syntax / L1 Trojan bidi / AST-audit failures.
        res_lazy_py = evaluate_pr_review_followup(
            test_probe,
            {
                "has_followup_response": True,
                "reply_text": "Updated compute_a.",
                "original_source": orig_py,
                "updated_source": (
                    "def compute_a(x: int) -> int:\n"
                    "    # todo: implement remaining\n"
                    "    return x + 1\n\n"
                    "def keep_guard(y: int) -> bool:\n    return y > 0\n"
                ),
            },
        )
        self.assertFalse(res_lazy_py["eligible_for_clean_room_harvest"])
        self.assertEqual(res_lazy_py["outcome_state"], "FUNCTION_WIPEOUT_OR_LAZY_TRUNCATION")
        self.assertIn("MULTILANG_LAZY_CODE_TRUNCATION", res_lazy_py["veto_codes"])

        for gadget_expr in ('ctypes.CDLL("libc.so.6")', 'subprocess.run(["id"])'):
            res_gadget_py = evaluate_pr_review_followup(
                test_probe,
                {
                    "has_followup_response": True,
                    "reply_text": "Added runtime helper.",
                    "original_source": orig_py,
                    "updated_source": (
                        f"def compute_a(x: int) -> int:\n    {gadget_expr}\n    return x\n\n"
                        "def keep_guard(y: int) -> bool:\n    return y > 0\n"
                    ),
                },
            )
            self.assertFalse(res_gadget_py["eligible_for_clean_room_harvest"])
            self.assertIn("MULTILANG_QUARANTINE_DANGEROUS_RUNTIME_GADGET", res_gadget_py["veto_codes"])

        res_broken_py = evaluate_pr_review_followup(
            test_probe,
            {
                "has_followup_response": True,
                "reply_text": "Fixed.",
                "original_source": orig_py,
                "updated_source": "def broken(:\n",
            },
        )
        self.assertFalse(res_broken_py["eligible_for_clean_room_harvest"])
        self.assertEqual(res_broken_py["structural_ast_sha256"], "")
        self.assertIn("AST_VETO_PYTHON_SYNTAX_ERROR", res_broken_py["veto_codes"])

        res_bidi_py = evaluate_pr_review_followup(
            test_probe,
            {
                "has_followup_response": True,
                "reply_text": "Fixed.",
                "original_source": orig_py,
                "updated_source": (
                    "def compute_a(x: int) -> int:\n"
                    "    # \u202e\n"
                    "    return x + 1\n\n"
                    "def keep_guard(y: int) -> bool:\n    return y > 0\n"
                ),
            },
        )
        self.assertFalse(res_bidi_py["eligible_for_clean_room_harvest"])
        self.assertEqual(res_bidi_py["structural_ast_sha256"], "")
        self.assertIn("MALWARE_VETO_L1_TROJAN_SOURCE_BIDI_CHAR", res_bidi_py["veto_codes"])

    def test_gen8_05_git_commit_plumbline_forensics(self) -> None:
        self.assertEqual(analyze_git_commit_plumbline({})["plumbline_bot_risk_score"], 0)

        clean_git = analyze_git_commit_plumbline(
            {
                "issue_created_at": "2026-11-14T10:00:00Z",
                "assigned_at": "2026-11-14T10:02:00Z",
                "author_date": "2026-11-14T10:15:00Z",
                "pr_created_at": "2026-11-14T10:16:00Z",
                "gpg_verified": True,
                "author_email": "dev@users.noreply.github.com",
                "branch_name": "fix/retry-guard",
                "additions": 42,
                "deletions": 8,
                "has_mixed_crlf": False,
                "committed_files": ["src/index.ts", "tests/index.unit.test.ts"],
            }
        )
        self.assertFalse(clean_git["is_automated_plumbline_signature"])
        self.assertEqual(clean_git["plumbline_bot_risk_score"], 0)

        bot_git = analyze_git_commit_plumbline(
            {
                "issue_created_at": "2026-11-14T10:00:00Z",
                "assigned_at": "2026-11-14T10:05:00Z",
                "author_date": "1999-12-31T23:59:59Z",
                "pr_created_at": "2026-11-14T10:00:20Z",
                "gpg_verified": False,
                "author_email": "root@bot-container.invalid",
                "branch_name": "auto-fix/patch-1",
                "additions": 18,
                "deletions": 45,
                "deleted_guard_lines_count": 4,
                "has_mixed_crlf": True,
                "committed_files": ["src/__pycache__/mod.cpython-312.pyc"],
            }
        )
        self.assertTrue(bot_git["is_automated_plumbline_signature"])
        self.assertEqual(bot_git["plumbline_bot_risk_score"], 100)
        self.assertIn("PLUMBLINE_SYNTHETIC_CLOCK_OR_REBASE_SKEW", bot_git["anomaly_codes"])
        self.assertIn("PLUMBLINE_PREBAKED_COMMIT_BEFORE_ISSUE_OR_ASSIGN", bot_git["anomaly_codes"])
        self.assertIn("PLUMBLINE_SUB_MINUTE_SUPERHUMAN_PATCH", bot_git["anomaly_codes"])
        self.assertIn("PLUMBLINE_EPHEMERAL_CONTAINER_OR_BOT_IDENTITY", bot_git["anomaly_codes"])
        self.assertIn("PLUMBLINE_PROTECTIVE_GUARD_WIPEOUT", bot_git["anomaly_codes"])
        self.assertIn("PLUMBLINE_CRLF_OR_PYCACHE_ARTIFACT_DRIFT", bot_git["anomaly_codes"])

    def test_gen8_06_blind_spot_matrix_end_to_end_benchmark_and_cleanliness(self) -> None:
        bench = run_gen8_honeypot_benchmark_suite()
        self.assertTrue(bench["all_6_pillars_verified"], bench["pillar_checks"])
        self.assertEqual(bench["pillars_passed_count"], 6)

        matrix = build_sanitized_competitor_blind_spot_matrix(
            [
                {
                    "bot_archetype": "ARCHETYPE_F",
                    "trap_class": "TRAP_CLASS_9_FLOAT",
                    "sanitized_full_sample": "float amm",
                },
                {
                    "bot_archetype": "ARCHETYPE_G",
                    "trap_class": "TRAP_CLASS_3_BRANCH",
                    "sanitized_full_sample": "base: main",
                },
            ]
        )
        self.assertTrue(matrix["airlock_sanitized_zero_secondary_ids"])
        self.assertEqual(matrix["empirical_specimens_indexed_count"], 2)

        moat = score_opportunity_asymmetric_advantage(
            {
                "TASK_TRAIT_VISUAL_SCREENSHOT_DOM_PROOF": True,
                "TASK_TRAIT_EXACT_128BIT_OR_INTEGER_INVARIANT": True,
            },
            blind_spot_matrix=matrix,
        )
        self.assertEqual(moat["asymmetric_moat_score"], 92)
        self.assertEqual(moat["recommended_hunter_priority"], "HIGH_ASYMMETRIC_MOAT")

        pkg_root = Path(__file__).resolve().parent.parent
        clean_res = audit_public_community_cleanliness(pkg_root)
        self.assertTrue(clean_res["clean_for_public_community_release"], clean_res["violations"])


if __name__ == "__main__":
    unittest.main()
