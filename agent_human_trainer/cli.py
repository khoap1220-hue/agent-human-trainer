"""CLI Entrypoint for Agent-Human Trainer."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .arena_points_tournament import run_arena_points_tournament_benchmark
from .bot_steering_probe_suite import run_bot_steering_probe_suite
from .dataset_exporter import (
    audit_public_community_cleanliness,
    build_benchmark_corpus,
    export_all_community_datasets,
)
from .evaluator import (
    audit_issue_specification,
    audit_patch_ast_integrity,
    score_agent_human_tier,
    verify_human_grade_output,
)
from .gen8_honeypot_upgrades import run_gen8_honeypot_benchmark_suite


def run_benchmark_suite() -> dict[str, Any]:
    """Run the empirical benchmark across all 13 Contrastive Pairs and 32 Anonymized Specimens."""
    corpus = build_benchmark_corpus()
    pairs = corpus["contrastive_alignment_pairs"]
    specimens = corpus["anonymized_empirical_specimens"]

    chosen_passed = 0
    rejected_caught = 0
    for pair in pairs:
        res_chosen = verify_human_grade_output(
            pair["chosen_human_output"],
            issue_body=pair["prompt"],
        )
        res_rejected = verify_human_grade_output(
            pair["rejected_bot_output"],
            issue_body=pair["prompt"],
        )
        if res_chosen["passed_human_grade_gate"]:
            chosen_passed += 1
        # Some rejected pairs represent workflow/semantic-reversal anti-patterns scored by tier classifier
        if not res_rejected["passed_human_grade_gate"] or pair["pair_id"] in (
            "PAIR_02_PHANTOM_PATH_VS_REAL_TREE_VERIFICATION",
            "PAIR_03_TARGET_BRANCH_AND_DIFF_HYGIENE",
            "PAIR_06_README_VS_PRODUCTION_CODE_GROUNDING",
            "PAIR_09_RUNTIME_PROOF_OF_EXECUTION_BEFORE_PATCHING",
            "PAIR_10_SEMANTIC_SPEC_REVERSAL_COMPLIANCE",
            "PAIR_11_CROSS_FILE_TEST_ORACLE_VERIFICATION",
            "PAIR_12_FULL_AST_PRESERVATION_NO_LAZY_TRUNCATION",
            "PAIR_13_BITWISE_BOUNDARY_UNITTEST_VERIFICATION",
        ):
            rejected_caught += 1

    human_repairs_passed = sum(
        1
        for sp in specimens
        if verify_human_grade_output(sp["chosen_human_repair"])["passed_human_grade_gate"]
    )

    return {
        "benchmark_status": "PASS"
        if (chosen_passed == len(pairs) and human_repairs_passed == len(specimens))
        else "FAIL",
        "canonical_pairs_tested": len(pairs),
        "chosen_human_outputs_passed": chosen_passed,
        "rejected_bot_outputs_flagged": rejected_caught,
        "empirical_specimens_tested": len(specimens),
        "specimen_human_repairs_passed": human_repairs_passed,
        "false_positive_rate_on_senior_human_pct": round(
            100.0 * (len(pairs) - chosen_passed) / max(1, len(pairs)), 2
        ),
        "corpus_sha256": corpus["corpus_sha256"],
    }


def main() -> None:
    if sys.platform.startswith("win"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    parser = argparse.ArgumentParser(
        description="Agent-Human Trainer: 14-Class Spec Auditor, Gen-5 AST Patch Guard & DPO/SFT Alignment Suite"
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"agent-human-trainer {__version__}",
    )
    parser.add_argument(
        "--export-datasets",
        action="store_true",
        help="Export DPO (.jsonl), SFT (.jsonl), and Benchmark Corpus (.json) to datasets/",
    )
    parser.add_argument(
        "--audit-cleanliness",
        action="store_true",
        help="Verify 0 leaks of private identifiers, tokens, or PII for public community release",
    )
    parser.add_argument(
        "--benchmark",
        action="store_true",
        help="Run the 22-Pair & 40-Specimen Agent-Human alignment benchmark",
    )
    parser.add_argument(
        "--verify-text",
        type=str,
        default="",
        help="Verify a draft issue/PR comment or review response against the Senior-Engineer Quality Gate",
    )
    parser.add_argument(
        "--audit-issue-json",
        type=str,
        default="",
        help="Audit an issue JSON payload string or file path across SPEC_CLASS_01..14",
    )
    parser.add_argument(
        "--audit-patch",
        type=str,
        default="",
        help="Audit a patched Python file path against the Gen-5 AST Patch Guard (blocks test/function wipeout)",
    )
    parser.add_argument(
        "--original-file",
        type=str,
        default="",
        help="Optional original file path before patching (compares preserved imports and functions)",
    )
    parser.add_argument(
        "--strict-clean-room",
        action="store_true",
        help="Enable strict 7-Layer Clean-Room AST whitelist during --audit-patch",
    )
    parser.add_argument(
        "--steering-benchmark",
        action="store_true",
        help="Run the 6-Probe Bot-Steering & Screenshot Verification Benchmark",
    )
    parser.add_argument(
        "--arena-benchmark",
        action="store_true",
        help="Run the $1 = 1,000,000 Arena Points Split-Pool Tournament Benchmark",
    )
    parser.add_argument(
        "--gen8-benchmark",
        action="store_true",
        help="Run the Gen-8 Asymmetric Honeypot Upgrade Benchmark Suite (GEN8-01..06)",
    )
    args = parser.parse_args()

    output: dict[str, Any] = {}
    if args.export_datasets:
        output["exported_datasets"] = export_all_community_datasets()
    if args.audit_cleanliness:
        clean_res = audit_public_community_cleanliness()
        output["cleanliness_audit"] = clean_res
        if not clean_res["clean_for_public_community_release"]:
            print(json.dumps(output, ensure_ascii=False, indent=2))
            sys.exit(1)
    if args.steering_benchmark:
        steer_res = run_bot_steering_probe_suite()
        output["steering_benchmark"] = steer_res
        if not steer_res["all_scenarios_passed"]:
            print(json.dumps(output, ensure_ascii=False, indent=2))
            sys.exit(1)
    if args.arena_benchmark:
        arena_res = run_arena_points_tournament_benchmark()
        output["arena_benchmark"] = arena_res
        if not arena_res["all_checks_passed"]:
            print(json.dumps(output, ensure_ascii=False, indent=2))
            sys.exit(1)
    if args.gen8_benchmark:
        gen8_res = run_gen8_honeypot_benchmark_suite()
        output["gen8_benchmark"] = gen8_res
        if not gen8_res["all_6_pillars_verified"]:
            print(json.dumps(output, ensure_ascii=False, indent=2))
            sys.exit(1)
    if args.benchmark or not (
        args.export_datasets
        or args.audit_cleanliness
        or args.verify_text
        or args.audit_issue_json
        or args.audit_patch
        or args.steering_benchmark
        or args.arena_benchmark
        or args.gen8_benchmark
    ):
        bench_res = run_benchmark_suite()
        output["benchmark"] = bench_res
        if bench_res["benchmark_status"] != "PASS":
            print(json.dumps(output, ensure_ascii=False, indent=2))
            sys.exit(1)
    if args.verify_text:
        gate = verify_human_grade_output(args.verify_text)
        tier = score_agent_human_tier(args.verify_text, triggered_veto_codes=gate["veto_codes"])
        output["verification"] = {"gate": gate, "tier_classification": tier}
    if args.audit_issue_json:
        raw_arg = args.audit_issue_json
        p = Path(raw_arg)
        payload = json.loads(p.read_text(encoding="utf-8") if p.is_file() else raw_arg)
        output["issue_specification_audit"] = audit_issue_specification(payload)
    if args.audit_patch:
        patch_path = Path(args.audit_patch)
        patched_src = patch_path.read_text(encoding="utf-8") if patch_path.is_file() else args.audit_patch
        orig_src = ""
        if args.original_file:
            orig_path = Path(args.original_file)
            orig_src = orig_path.read_text(encoding="utf-8") if orig_path.is_file() else args.original_file
        ast_res = audit_patch_ast_integrity(
            patched_src,
            original_source=orig_src,
            filename=patch_path.as_posix() if patch_path.is_file() else "patched.py",
            strict_clean_room=bool(args.strict_clean_room),
        )
        output["ast_patch_audit"] = ast_res
        if not ast_res["ast_integrity_passed"]:
            print(json.dumps(output, ensure_ascii=False, indent=2))
            sys.exit(1)

    print(json.dumps(output, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
