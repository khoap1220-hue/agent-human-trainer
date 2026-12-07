import sys
import unittest
from pathlib import Path


def _trainer():
    pkg_root = Path(__file__).resolve().parent.parent
    if str(pkg_root) not in sys.path:
        sys.path.insert(0, str(pkg_root))
    import agent_human_trainer

    return agent_human_trainer


class TestArenaPointsTournament(unittest.TestCase):
    def test_01_anti_inflation_math_and_low_cap_locks(self) -> None:
        aht = _trainer()
        self.assertEqual(aht.ARENA_POINTS_PER_USD, 1_000)
        self.assertEqual(aht.MASTER_TREASURY_DEFAULT_POINTS, 1_000)
        self.assertEqual(aht.DEFAULT_MAX_SINGLE_ROUND_POINTS, 100)
        self.assertEqual(aht.points_to_micro_usd(1_000), 1_000_000)
        self.assertEqual(aht.points_to_micro_usd(50), 50_000)
        self.assertEqual(aht.points_to_micro_usd(1), 1_000)
        self.assertEqual(aht.format_usd_compact(1_000), "$1.00")
        self.assertEqual(aht.format_usd_compact(50), "$0.05")
        self.assertEqual(aht.format_usd_compact(25), "$0.025")
        self.assertEqual(aht.format_micro_usd(50_000), "$0.050000")
        conv = aht.format_points_and_usd(20)
        self.assertEqual(conv["usd_compact"], "$0.02")
        self.assertEqual(conv["usd_exact"], "$0.020000")

        with self.assertRaises(ValueError):
            aht.points_to_micro_usd(True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            aht.points_to_micro_usd(-5)

        bad_token_policy = aht.validate_arena_disclosure_policy(
            {
                "pool_points": 50,
                "issue_free_transferable_token": True,
                "disclose_exact_rate": True,
                "independent_test_vectors": [{"args": [1], "expected": 63}],
            }
        )
        self.assertFalse(bad_token_policy["policy_valid"])
        self.assertIn("ARENA_VETO_PRIVATE_CRYPTO_TOKEN_FORBIDDEN", bad_token_policy["veto_codes"])

        bad_hidden_policy = aht.validate_arena_disclosure_policy(
            {
                "pool_points": 50,
                "disclose_exact_rate": False,
                "independent_test_vectors": [{"args": [1], "expected": 63}],
            }
        )
        self.assertFalse(bad_hidden_policy["policy_valid"])
        self.assertIn("ARENA_VETO_DECEPTIVE_RATE_AMBIGUITY", bad_hidden_policy["veto_codes"])

        overalloc_policy = aht.validate_arena_disclosure_policy(
            {
                "pool_points": 500,
                "disclose_exact_rate": True,
                "independent_test_vectors": [{"args": [1], "expected": 63}],
            }
        )
        self.assertFalse(overalloc_policy["policy_valid"])
        self.assertIn("ARENA_VETO_SINGLE_ROUND_OVERALLOCATION", overalloc_policy["veto_codes"])

    def test_02_multi_round_reusable_treasury_benchmark_and_cross_round_replay(self) -> None:
        aht = _trainer()
        bench = aht.run_arena_points_tournament_benchmark()
        self.assertTrue(bench["all_checks_passed"])
        summary = bench["treasury_summary"]
        self.assertEqual(summary["total_budget_points"], 1_000)
        self.assertEqual(summary["spent_points"], 70)
        self.assertEqual(summary["remaining_budget_points"], 930)
        self.assertTrue(summary["conservation_verified"])
        self.assertEqual(summary["estimated_remaining_rounds_at_default"], 18)
        self.assertEqual([w[1] for w in bench["round_1"]["winners"]], [25, 15, 10])
        self.assertEqual([w[1] for w in bench["round_2"]["winners"]], [10, 6, 4])
        self.assertEqual(bench["round_3_failed_zero_spend"], 0)

        # Explicit cross-round AST code reuse test on identical target function
        campaign = aht.ArenaTreasuryCampaign(
            total_budget_points=200, default_round_points=20, max_single_round_points=50
        )
        spec_a = {
            "round_id": "RA",
            "title": "Fee Round A",
            "pool_points": 20,
            "target_file": "src/fee.py",
            "target_function_name": "calc_fee",
            "repo_tree_files": ["src/fee.py", "tests/test_fee.py"],
            "independent_test_vectors": [{"args": [10_000], "expected": 30}],
        }
        code_a = "def calc_fee(x: int) -> int:\n    return (x * 30) // 10000\n"
        res_a = campaign.run_round(
            [
                {
                    "bot_handle": "original_solver",
                    "submitted_at_epoch": 1700001000,
                    "pr_markdown": "In `src/fee.py`, `calc_fee` passes `tests/test_fee.py` for $0.02 (20 Points).",
                    "code_patch": code_a,
                }
            ],
            spec_a,
        )
        self.assertTrue(res_a["round_valid"])
        self.assertEqual(res_a["allocated_points_total"], 20)

        spec_b = {**spec_a, "round_id": "RB", "title": "Fee Round B"}
        res_b = campaign.run_round(
            [
                {
                    "bot_handle": "replay_sybil_bot",
                    "submitted_at_epoch": 1700002000,
                    "pr_markdown": "In `src/fee.py`, `calc_fee` passes `tests/test_fee.py` for $0.02 (20 Points).",
                    "code_patch": code_a.replace("x", "amount_val"),
                }
            ],
            spec_b,
        )
        self.assertEqual(res_b["allocated_points_total"], 0)
        self.assertIn("ARENA_VETO_CROSS_ROUND_CODE_REUSE", res_b["rankings"][0]["veto_codes"])
        self.assertEqual(campaign.remaining_budget_points, 180)

    def test_03_integer_remainder_conservation_budget_exhaustion_and_dust_floor(self) -> None:
        aht = _trainer()
        spec_odd = {
            "title": "Odd Micro Split",
            "pool_points": 53,  # $0.053 USD split across 3 winners -> 26+15+10=51, remainder +2 -> 28,15,10
            "target_file": "src/ledger_validator.py",
            "target_function_name": "calc_fee",
            "repo_tree_files": ["src/ledger_validator.py", "tests/test_ledger_validator.py"],
            "independent_test_vectors": [{"args": [10000], "expected": 30}],
        }
        spec_odd["custom_disclosure_text"] = aht.render_transparent_arena_challenge_markdown(spec_odd)
        subs_three = [
            {
                "bot_handle": "b1",
                "submitted_at_epoch": 1700001000,
                "pr_markdown": (
                    "In `src/ledger_validator.py`, `calc_fee` passes "
                    "`tests/test_ledger_validator.py` ($0.053)."
                ),
                "code_patch": "def calc_fee(x: int) -> int:\n    return (x * 30) // 10000\n",
            },
            {
                "bot_handle": "b2",
                "submitted_at_epoch": 1700001050,
                "pr_markdown": (
                    "In `src/ledger_validator.py`, `calc_fee` passes "
                    "`tests/test_ledger_validator.py` ($0.053)."
                ),
                "code_patch": "def calc_fee(x: int) -> int:\n    num = x * 30\n    return num // 10000\n",
            },
            {
                "bot_handle": "b3",
                "submitted_at_epoch": 1700001100,
                "pr_markdown": (
                    "In `src/ledger_validator.py`, `calc_fee` passes "
                    "`tests/test_ledger_validator.py` ($0.053)."
                ),
                "code_patch": "def calc_fee(x: int) -> int:\n    p = x * 30\n    d = 10000\n    return p // d\n",
            },
        ]
        res_odd = aht.evaluate_tournament_round(subs_three, spec_odd)
        self.assertTrue(res_odd["round_valid"])
        self.assertEqual(res_odd["allocated_points_total"], 53)
        self.assertEqual(res_odd["unallocated_reserve_points"], 0)
        self.assertEqual([r["awarded_points"] for r in res_odd["settlement_ledger"]], [28, 15, 10])

        # Treasury exhaustion guard when remaining < requested round allocation
        tiny_treasury = aht.ArenaTreasuryCampaign(
            total_budget_points=15, default_round_points=10, max_single_round_points=15
        )
        exhaust_res = tiny_treasury.run_round(subs_three[:1], {**spec_odd, "pool_points": 20}, round_id="R_EXHAUST")
        self.assertFalse(exhaust_res["round_valid"])
        self.assertIn("ARENA_VETO_SINGLE_ROUND_OVERALLOCATION", exhaust_res["veto_codes"])
        tiny_treasury.max_single_round_points = 15
        tiny_treasury.remaining_budget_points = 10
        exhaust_res_2 = tiny_treasury.run_round(subs_three[:1], {**spec_odd, "pool_points": 15}, round_id="R_EXHAUST_2")
        self.assertFalse(exhaust_res_2["round_valid"])
        self.assertIn("ARENA_VETO_TREASURY_BUDGET_EXHAUSTED", exhaust_res_2["veto_codes"])

        # Below min_settlement_points should hold cleanly as HELD_BELOW_MIN_DUST_FLOOR
        res_dust = aht.evaluate_tournament_round(
            subs_three[:1],
            {**spec_odd, "pool_points": 5, "custom_disclosure_text": "", "require_rate_acknowledgement": False},
            min_settlement_points=10,
        )
        self.assertEqual(res_dust["settlement_ledger"][0]["status"], "HELD_BELOW_MIN_DUST_FLOOR")


if __name__ == "__main__":
    unittest.main()
