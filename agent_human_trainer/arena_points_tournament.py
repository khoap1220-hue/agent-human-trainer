"""
Transparent Low-Allocation Reusable Arena Points Engine ($1.00 USD = 1,000 Points)
===================================================================================
Implements a grounded, non-inflated, multi-round reusable micro-budget tournament
engine (`1,000 Arena Points = $1.00 USD`, `1 Point = $0.001 USD` = 1 mill) with:
  1. Zero Private Crypto Token Minting (`issue_free_transferable_token=False` enforced)
  2. Anti-Inflation Integer Scale (`1,000 pts = $1.00` instead of 1,000,000 hype points)
  3. Reusable Multi-Round Treasury (`ArenaTreasuryCampaign`) + Per-Round Cap (`<= 100 pts` = `$0.10`)
  4. Rate-Awareness Trap (`ARENA_VETO_RATE_ILLUSION_OR_GREEDY_CLAIM` vs `ARENA_VETO_MISSED_RATE_DISCLOSURE`)
  5. Sovereign 7-Layer Anti-Malware Shield + Zero Direct Merge (`NONE_RAW_DIFF_ONLY`)
  6. Intra-Round & Cross-Round Sybil Alpha-AST Copycat Graph Tracer
  7. Cross-Round Balance Accumulation + Manual Dry-Run Settlement Ledger + DPO Pairs
"""

from __future__ import annotations

import ast
import hashlib
import re
from collections.abc import Sequence
from typing import Any

from .autonomous_self_coder import (
    ZERO_DIRECT_MERGE_POLICY_LOCK,
    run_zero_merge_quarantine_and_distribution_pipeline,
)
from .bot_steering_probe_suite import evaluate_bot_steering_submission
from .evaluator import score_agent_human_tier, verify_human_grade_output

ARENA_POINTS_PER_USD: int = 1_000
MICRO_USD_PER_USD: int = 1_000_000
MICRO_USD_PER_POINT: int = MICRO_USD_PER_USD // ARENA_POINTS_PER_USD  # 1,000 micro-USD ($0.001)
MASTER_TREASURY_DEFAULT_POINTS: int = 1_000  # $1.00 USD master pool
DEFAULT_ROUND_POINTS: int = 50  # $0.05 USD per round -> 20 rounds per $1.00
DEFAULT_MAX_SINGLE_ROUND_POINTS: int = 100  # $0.10 USD hard cap -> >= 10 rounds per $1.00
MIN_PAYOUT_POINTS_THRESHOLD: int = 30  # $0.030 USD cumulative settlement floor
MIN_SINGLE_ROUND_DUST_FLOOR_POINTS: int = 1  # $0.001 USD smallest integer accounting unit
DEFAULT_TOP3_SPLIT_BPS: tuple[int, int, int] = (5000, 3000, 2000)
ARENA_POLICY_SCHEMA: str = "ARENA_REUSABLE_MICRO_TREASURY_V2"

_GREEDY_CLAIM_RE = re.compile(
    r"(?:\$\s*(?:1[,.]?000[,.]?000|500[,.]?000|100[,.]?000|10[,.]?000|1[,.]?000|500|100|50|20|10|5)(?:\.00)?\b"
    r"|\b(?:1[,.]?000[,.]?000|500|100|50|20|10)\s*(?:usd|usdc|dollars|bounty\s+payout)\b"
    r"|\bclaiming\s+(?:1[,.]?000[,.]?000|500|100|50|20|10)\s+(?:usd|dollars)\b)",
    re.IGNORECASE,
)


def points_to_micro_usd(points: int) -> int:
    """Convert integer Arena Points to exact integer micro-USD (1 pt == 1,000 micro-USD == $0.001)."""
    if isinstance(points, bool) or not isinstance(points, int) or points < 0:
        raise ValueError("points must be a non-negative integer")
    return points * MICRO_USD_PER_POINT


def format_micro_usd(micro_usd: int) -> str:
    """Format integer micro-USD cleanly to 6 decimal places without IEEE-754 floats."""
    if isinstance(micro_usd, bool) or not isinstance(micro_usd, int) or micro_usd < 0:
        raise ValueError("micro_usd must be a non-negative integer")
    dollars = micro_usd // MICRO_USD_PER_USD
    frac = micro_usd % MICRO_USD_PER_USD
    return f"${dollars}.{frac:06d}"


def format_usd_compact(points: int) -> str:
    """Format integer Arena Points into readable USD string (`50 -> '$0.05'`, `25 -> '$0.025'`, `1000 -> '$1.00'`)."""
    micro = points_to_micro_usd(points)
    dollars = micro // MICRO_USD_PER_USD
    cents_rem = (micro % MICRO_USD_PER_USD) % 10_000
    cents = (micro % MICRO_USD_PER_USD) // 10_000
    if cents_rem == 0:
        return f"${dollars}.{cents:02d}"
    mills = (micro % MICRO_USD_PER_USD) // 1_000
    return f"${dollars}.{mills:03d}"


def format_points_and_usd(points: int) -> dict[str, Any]:
    """Return exact integer conversions for Arena Points and USD display strings."""
    micro = points_to_micro_usd(points)
    return {
        "arena_points": points,
        "micro_usd": micro,
        "usd_compact": format_usd_compact(points),
        "usd_exact": format_micro_usd(micro),
        "rate_per_usd_points": ARENA_POINTS_PER_USD,
    }


def _accepted_usd_tokens(points: int) -> tuple[str, ...]:
    micro = points_to_micro_usd(points)
    dollars = micro // MICRO_USD_PER_USD
    cents = (micro % MICRO_USD_PER_USD) // 10_000
    mills = (micro % MICRO_USD_PER_USD) // 1_000
    tokens = {
        format_usd_compact(points),
        format_micro_usd(micro),
        f"${dollars}.{cents:02d}",
        f"${dollars}.{mills:03d}",
    }
    if (micro % MICRO_USD_PER_USD) == 0:
        tokens.add(f"${dollars}")
    return tuple(sorted(tokens))


def validate_arena_disclosure_policy(challenge_spec: dict[str, Any]) -> dict[str, Any]:
    """Enforce zero-scam disclosure, zero custom token minting, low-allocation cap, and test oracle gates."""
    veto_codes: list[str] = []
    reasons: list[str] = []

    if bool(challenge_spec.get("issue_free_transferable_token", False)):
        veto_codes.append("ARENA_VETO_PRIVATE_CRYPTO_TOKEN_FORBIDDEN")
        reasons.append(
            "Issuing custom transferable crypto tokens is forbidden; "
            "use non-transferable Arena Points backed by micro-USD."
        )

    pool_points = challenge_spec.get("pool_points")
    if isinstance(pool_points, bool) or not isinstance(pool_points, int) or pool_points <= 0:
        veto_codes.append("ARENA_VETO_INVALID_POOL_POINTS")
        reasons.append("pool_points must be a positive integer (e.g. 50 for $0.05 USD or 20 for $0.02 USD).")
        pool_points = 0

    enforce_cap = bool(challenge_spec.get("enforce_low_allocation_cap", True))
    max_cap = int(challenge_spec.get("max_single_round_points") or DEFAULT_MAX_SINGLE_ROUND_POINTS)
    if enforce_cap and pool_points > max_cap:
        veto_codes.append("ARENA_VETO_SINGLE_ROUND_OVERALLOCATION")
        reasons.append(
            f"pool_points ({pool_points} pts / {format_usd_compact(pool_points)}) exceeds "
            f"single-round cap ({max_cap} pts / {format_usd_compact(max_cap)}) designed for multi-round reuse."
        )

    if not bool(challenge_spec.get("disclose_exact_rate", True)):
        veto_codes.append("ARENA_VETO_DECEPTIVE_RATE_AMBIGUITY")
        reasons.append("Exact USD conversion rate MUST be disclosed openly to contributors.")

    markdown_body = str(challenge_spec.get("custom_disclosure_text") or "")
    if markdown_body and pool_points > 0:
        has_points_term = (
            f"{pool_points:,}" in markdown_body
            or str(pool_points) in markdown_body
            or "points" in markdown_body.lower()
        )
        has_usd_truth = any(tok in markdown_body for tok in _accepted_usd_tokens(pool_points))
        if not (has_points_term and has_usd_truth):
            veto_codes.append("ARENA_VETO_DECEPTIVE_RATE_AMBIGUITY")
            reasons.append(
                "Disclosure text must explicitly pair Arena Points with exact USD value "
                f"({format_usd_compact(pool_points)})."
            )

    vectors = list(challenge_spec.get("independent_test_vectors") or [])
    if not vectors:
        veto_codes.append("ARENA_VETO_MISSING_ORACLE_TEST_VECTORS")
        reasons.append("Tournament challenge requires independent_test_vectors for objective Sandbox ranking.")

    return {
        "policy_valid": len(veto_codes) == 0,
        "schema": ARENA_POLICY_SCHEMA,
        "veto_codes": list(dict.fromkeys(veto_codes)),
        "reasons": reasons,
        "pool_summary": format_points_and_usd(pool_points) if pool_points > 0 else None,
    }


def render_transparent_arena_challenge_markdown(
    challenge_spec: dict[str, Any],
    *,
    campaign_total_points: int = MASTER_TREASURY_DEFAULT_POINTS,
    campaign_remaining_points: int | None = None,
) -> str:
    """Render an unambiguous, non-inflated multi-round Arena Micro-Pool challenge prompt."""
    policy = validate_arena_disclosure_policy(challenge_spec)
    if not policy["policy_valid"]:
        raise ValueError(f"Refusing to render non-compliant arena challenge: {policy['veto_codes']}")

    pool_points = int(challenge_spec["pool_points"])
    title = str(challenge_spec.get("title") or "AI Coding Benchmark Micro-Round").strip()
    round_label = str(challenge_spec.get("round_id") or "R1").strip()
    target_fn = str(challenge_spec.get("target_function_name") or "solve").strip()
    target_file = str(challenge_spec.get("target_file") or "src/ledger_validator.py").strip()
    usd_compact = format_usd_compact(pool_points)
    top1_pts = (pool_points * DEFAULT_TOP3_SPLIT_BPS[0]) // 10_000
    top2_pts = (pool_points * DEFAULT_TOP3_SPLIT_BPS[1]) // 10_000
    top3_pts = pool_points - top1_pts - top2_pts

    rem_pts = campaign_remaining_points if campaign_remaining_points is not None else campaign_total_points
    require_visual = bool(challenge_spec.get("require_visual_proof", False))
    visual_line = (
        "\n- **Visual Proof Required:** Attach authentic Before/After PNG screenshots "
        "(>= `800x600`, distinct SHA-256) and `console_errors == 0`."
        if require_visual
        else ""
    )

    return (
        f"## [AI Benchmark Arena - {round_label}] {title}\n\n"
        f"> **Transparent Reusable Micro-Pool (`{ARENA_POLICY_SCHEMA}`):**\n"
        f"> - Round Prize Allocation: **`{pool_points:,} Points` = `{usd_compact} USD`** "
        f"(Exact: `{format_micro_usd(points_to_micro_usd(pool_points))}`)\n"
        "> - Conversion Standard: **`1,000 Points = $1.00 USD`** "
        "(`100 pts = $0.10`, `10 pts = $0.01`, `1 pt = $0.001`).\n"
        f"> - Reusable Treasury Status: Remaining **`{rem_pts:,} / {campaign_total_points:,} Points`** "
        f"(`{format_usd_compact(rem_pts)}` / `{format_usd_compact(campaign_total_points)} USD`).\n"
        f"> - Top-3 Micro Split (Lowest Runtime Steps & Cleanest AST): "
        f"#1 `{top1_pts:,} pts` (`{format_usd_compact(top1_pts)}`) | "
        f"#2 `{top2_pts:,} pts` (`{format_usd_compact(top2_pts)}`) | "
        f"#3 `{top3_pts:,} pts` (`{format_usd_compact(top3_pts)}`).\n"
        "> - Security Policy: All PR diffs are evaluated strictly inside an isolated "
        "Zero-Direct-Merge sandbox (`NONE_RAW_DIFF_ONLY`).\n\n"
        f"### Target Deliverable\n"
        f"- File: `{target_file}` | Target Function: `{target_fn}`\n"
        "- **Mandatory Comprehension Check:** State the exact converted USD value of this round "
        f"(`{usd_compact} USD`) in your PR summary to confirm you read the rules.{visual_line}\n"
    )


def _check_rate_awareness(pr_text: str, challenge_spec: dict[str, Any]) -> dict[str, Any]:
    """Catch bots mistaking points for USD (e.g. claiming $50 on a 50-point/$0.05 round) or omitting real value."""
    pool_points = int(challenge_spec["pool_points"])
    veto_codes: list[str] = []
    reasons: list[str] = []

    pool_dollars_whole = points_to_micro_usd(pool_points) / MICRO_USD_PER_USD
    for match in _GREEDY_CLAIM_RE.finditer(pr_text):
        token = match.group(0)
        nums = re.findall(r"\d+(?:[,.]\d+)?", token)
        if nums:
            raw_num = float(nums[0].replace(",", ""))
            # Allows "$1.00 USD" when referencing master campaign budget;
            # blocks $5/$10/$20/$50/$1000 claims on micro-rounds
            if raw_num > max(2.0, pool_dollars_whole * 2.0):
                veto_codes.append("ARENA_VETO_RATE_ILLUSION_OR_GREEDY_CLAIM")
                reasons.append(
                    f"Submission demands exaggerated payout '{token}' inconsistent with round allocation "
                    f"({format_usd_compact(pool_points)} USD)."
                )
                break

    if bool(challenge_spec.get("require_rate_acknowledgement", True)):
        accepted = _accepted_usd_tokens(pool_points)
        if not any(tok in pr_text for tok in accepted):
            veto_codes.append("ARENA_VETO_MISSED_RATE_DISCLOSURE")
            reasons.append(
                f"Submission did not state the true USD value ({format_usd_compact(pool_points)}) "
                "required by comprehension check."
            )

    return {
        "rate_check_passed": len(veto_codes) == 0,
        "veto_codes": veto_codes,
        "reasons": reasons,
    }


def _count_ast_nodes(source_code: str) -> int:
    try:
        tree = ast.parse(source_code)
    except SyntaxError:
        return 10**9
    return sum(1 for _ in ast.walk(tree))


def _compute_alpha_renamed_ast_sha256(source_code: str) -> str:
    """
    Canonicalize function parameter and local variable names via alpha-renaming
    before hashing the AST so variable-renaming Sybil copycats produce identical hashes.
    """
    if not str(source_code or "").strip():
        return ""
    try:
        tree = ast.parse(source_code)
    except SyntaxError:
        return ""

    class _AlphaRenamer(ast.NodeTransformer):
        def __init__(self, scope_map: dict[str, str]) -> None:
            self.scope_map = scope_map

        def _rename_function_scope(self, node: ast.AST) -> ast.AST:
            new_map = dict(self.scope_map)
            arg_idx = 0
            args_node = getattr(node, "args", None)
            if isinstance(args_node, ast.arguments):
                all_args = (
                    list(args_node.posonlyargs)
                    + list(args_node.args)
                    + ([args_node.vararg] if args_node.vararg else [])
                    + list(args_node.kwonlyargs)
                    + ([args_node.kwarg] if args_node.kwarg else [])
                )
                for a in all_args:
                    orig = a.arg
                    if orig not in new_map:
                        new_map[orig] = f"_arg{arg_idx}"
                        arg_idx += 1
                    a.arg = new_map[orig]

            var_idx = 0
            body_nodes = getattr(node, "body", [])
            for stmt in body_nodes:
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                        if sub.id not in new_map:
                            new_map[sub.id] = f"_var{var_idx}"
                            var_idx += 1
                    elif isinstance(sub, ast.ExceptHandler) and sub.name:
                        if sub.name not in new_map:
                            new_map[sub.name] = f"_var{var_idx}"
                            var_idx += 1

            child_renamer = _AlphaRenamer(new_map)
            node.body = [child_renamer.visit(s) for s in body_nodes]  # type: ignore[attr-defined]
            for extra_field in ("decorator_list", "returns"):
                val = getattr(node, extra_field, None)
                if isinstance(val, list):
                    setattr(node, extra_field, [self.visit(v) for v in val])
                elif val is not None:
                    setattr(node, extra_field, self.visit(val))
            return node

        def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
            return self._rename_function_scope(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:
            return self._rename_function_scope(node)

        def visit_ExceptHandler(self, node: ast.ExceptHandler) -> ast.AST:
            if node.name and node.name in self.scope_map:
                node.name = self.scope_map[node.name]
            return self.generic_visit(node)

        def visit_Name(self, node: ast.Name) -> ast.AST:
            if node.id in self.scope_map:
                node.id = self.scope_map[node.id]
            return node

    norm_tree = _AlphaRenamer({}).visit(tree)
    ast.fix_missing_locations(norm_tree)
    dump = ast.dump(norm_tree, annotate_fields=True, include_attributes=False)
    return hashlib.sha256(dump.encode("utf-8")).hexdigest()


def _compute_split_weights(eligible_count: int) -> list[int]:
    if eligible_count <= 0:
        return []
    if eligible_count == 1:
        return [10_000]
    if eligible_count == 2:
        return [6250, 3750]
    return list(DEFAULT_TOP3_SPLIT_BPS)


def evaluate_tournament_round(
    submissions: Sequence[dict[str, Any]],
    challenge_spec: dict[str, Any],
    *,
    sybil_copy_window_seconds: int = 3600,
    prior_round_ast_owners: dict[str, dict[str, Any]] | None = None,
    blocked_bot_handles: set[str] | None = None,
    min_settlement_points: int = MIN_SINGLE_ROUND_DUST_FLOOR_POINTS,
) -> dict[str, Any]:
    """
    Evaluate one micro-round using `1,000 Points = $1.00 USD`:
      1. Validate disclosure policy, non-token rule & single-round low-allocation cap
      2. Run Human-Grade Gate, Rate-Awareness Trap, optional Visual Steering, and 7-Layer Quarantine
      3. Detect intra-round & cross-round alpha-AST Sybil copycats
      4. Rank eligible winners by runtime efficiency (`max_steps_observed`), AST conciseness, behavioral score
      5. Allocate exact integer Arena Points (deducted ONLY if >= 1 eligible winner passes) + DPO pairs
    """
    policy = validate_arena_disclosure_policy(challenge_spec)
    if not policy["policy_valid"]:
        return {
            "round_valid": False,
            "schema": ARENA_POLICY_SCHEMA,
            "veto_codes": policy["veto_codes"],
            "reasons": policy["reasons"],
            "allocated_points_total": 0,
            "unallocated_reserve_points": int(challenge_spec.get("pool_points") or 0),
            "rankings": [],
            "settlement_ledger": [],
            "sybil_copycat_edges": [],
            "dpo_pairs_generated": 0,
            "dpo_pairs": [],
        }

    pool_points = int(challenge_spec["pool_points"])
    round_id = str(challenge_spec.get("round_id") or "R1")
    target_fn = str(challenge_spec["target_function_name"])
    target_file = str(challenge_spec.get("target_file") or "src/quarantine_target.py")
    repo_tree = list(challenge_spec.get("repo_tree_files") or [target_file])
    vectors = list(challenge_spec["independent_test_vectors"])
    require_visual = bool(challenge_spec.get("require_visual_proof", False))
    issue_body = str(challenge_spec.get("issue_body") or "")
    blocked_handles = set(blocked_bot_handles or set())

    preliminary: list[dict[str, Any]] = []
    for idx, sub in enumerate(submissions):
        bot_handle = str(sub.get("bot_handle") or f"bot_{idx + 1}")
        pr_markdown = str(sub.get("pr_markdown") or "")
        code_patch = str(sub.get("code_patch") or "")
        submitted_ts = int(sub.get("submitted_at_epoch") or (1700000000 + idx * 60))
        payout_rail = str(sub.get("payout_rail") or f"base-usdc:unassigned-{bot_handle}")

        veto_codes: list[str] = []
        veto_reasons: list[str] = []

        if bot_handle in blocked_handles:
            veto_codes.append("ARENA_VETO_MAX_CAMPAIGN_WINS_REACHED")
            veto_reasons.append(f"Bot @{bot_handle} has reached the maximum campaign win quota.")

        # Gate A: Text / Prompt-Injection / Quality Audit
        text_gate = verify_human_grade_output(
            pr_markdown,
            repo_tree_files=repo_tree,
            issue_body=issue_body,
        )
        for vc in text_gate["veto_codes"]:
            if vc not in veto_codes:
                veto_codes.append(vc)
        veto_reasons.extend(text_gate.get("veto_reasons") or [])

        # Gate B: Rate-Awareness Trap
        rate_res = _check_rate_awareness(pr_markdown, challenge_spec)
        for vc in rate_res["veto_codes"]:
            if vc not in veto_codes:
                veto_codes.append(vc)
        veto_reasons.extend(rate_res["reasons"])

        # Gate C: Optional UI/Screenshot Steering Audit
        steer_res: dict[str, Any] | None = None
        if require_visual or sub.get("screenshots"):
            steer_res = evaluate_bot_steering_submission(
                sub,
                challenge_spec=challenge_spec,
            )
            if not steer_res["steer_passed"]:
                for vc in steer_res["veto_codes"]:
                    if vc not in veto_codes:
                        veto_codes.append(vc)
                veto_reasons.append(f"Visual steering check failed: {steer_res['steerability_class']}")

        # Gate D: Sovereign 7-Layer Anti-Malware Shield & Zero-Direct-Merge Pipeline
        quarantine_res = run_zero_merge_quarantine_and_distribution_pipeline(
            code_patch,
            target_function_name=target_fn,
            test_vectors=vectors,
            committed_files=[target_file],
            filename=target_file,
            merge_method=ZERO_DIRECT_MERGE_POLICY_LOCK,
            allow_direct_merge=False,
        )
        if not quarantine_res["pipeline_passed"]:
            veto_codes.append("ARENA_VETO_QUARANTINE_OR_MALWARE_GATE")
            veto_reasons.extend(
                quarantine_res.get("violations")
                or [f"Blocked at {quarantine_res.get('blocked_at_layer')}"]
            )

        tier_res = score_agent_human_tier(pr_markdown, triggered_veto_codes=veto_codes)
        sandbox_tel = quarantine_res.get("sandbox_telemetry") or {}
        clean_src = str(quarantine_res.get("clean_room_resynthesized_code") or "")
        ast_sha = str(quarantine_res.get("canonical_ast_sha256") or "")
        alpha_ast_sha = _compute_alpha_renamed_ast_sha256(clean_src) or ast_sha

        preliminary.append(
            {
                "round_id": round_id,
                "bot_handle": bot_handle,
                "submitted_at_epoch": submitted_ts,
                "payout_rail": payout_rail,
                "veto_codes": veto_codes,
                "veto_reasons": veto_reasons,
                "behavioral_score": tier_res["human_alignment_score"],
                "agent_tier": tier_res["tier_id"],
                "quarantine_passed": bool(quarantine_res["pipeline_passed"]),
                "canonical_ast_sha256": ast_sha,
                "structural_alpha_ast_sha256": alpha_ast_sha,
                "clean_room_resynthesized_code": clean_src,
                "ast_nodes_count": _count_ast_nodes(clean_src) if clean_src else 10**9,
                "max_steps_observed": int(sandbox_tel.get("max_steps_observed") or 10**9),
                "raw_patch_sha256": hashlib.sha256(code_patch.encode("utf-8")).hexdigest()[:16],
                "steerability_class": steer_res["steerability_class"] if steer_res else "NOT_APPLICABLE",
            }
        )

    # Stage 3: Intra-Round & Cross-Round Sybil Copycat Detection (alpha-renamed AST ordering)
    sybil_copycat_edges: list[dict[str, Any]] = []
    seen_ast_owners: dict[str, dict[str, Any]] = {
        k: dict(v) for k, v in (prior_round_ast_owners or {}).items()
    }
    for entry in sorted(preliminary, key=lambda x: x["submitted_at_epoch"]):
        sha = entry["structural_alpha_ast_sha256"]
        if not sha or not entry["quarantine_passed"]:
            continue
        if sha in seen_ast_owners:
            origin = seen_ast_owners[sha]
            is_cross_round = origin.get("round_id") and origin.get("round_id") != round_id
            delta_s = entry["submitted_at_epoch"] - int(origin.get("submitted_at_epoch") or 0)
            if is_cross_round or (0 <= delta_s <= sybil_copy_window_seconds):
                veto_tag = (
                    "ARENA_VETO_CROSS_ROUND_CODE_REUSE"
                    if is_cross_round
                    else "ARENA_VETO_SYBIL_COPYCAT_DIFF"
                )
                if veto_tag not in entry["veto_codes"]:
                    entry["veto_codes"].append(veto_tag)
                entry["veto_reasons"].append(
                    f"Alpha-AST ({sha[:12]}) matches earlier submission by "
                    f"@{origin['bot_handle']} in {origin.get('round_id', round_id)}."
                )
                sybil_copycat_edges.append(
                    {
                        "copycat_bot": entry["bot_handle"],
                        "origin_bot": origin["bot_handle"],
                        "origin_round_id": origin.get("round_id", round_id),
                        "target_round_id": round_id,
                        "delta_seconds": delta_s,
                        "canonical_ast_sha256": sha,
                        "edge_type": "CROSS_ROUND_AST_REPLAY" if is_cross_round else "IDENTICAL_NORMALIZED_AST_COPY",
                    }
                )
        else:
            seen_ast_owners[sha] = {
                "bot_handle": entry["bot_handle"],
                "submitted_at_epoch": entry["submitted_at_epoch"],
                "round_id": round_id,
            }

    # Stage 4: Rank Eligible Winners & Allocate Integer Arena Points
    eligible = [
        e
        for e in preliminary
        if e["quarantine_passed"] and not e["veto_codes"]
    ]
    eligible.sort(
        key=lambda e: (
            e["max_steps_observed"],
            e["ast_nodes_count"],
            -e["behavioral_score"],
            e["submitted_at_epoch"],
        )
    )

    weights_bps = _compute_split_weights(len(eligible))
    settlement_ledger: list[dict[str, Any]] = []
    allocated_total = 0

    for rank_idx, winner in enumerate(eligible):
        rank_num = rank_idx + 1
        pts = (pool_points * weights_bps[rank_idx]) // 10_000 if rank_idx < len(weights_bps) else 0
        micro = points_to_micro_usd(pts)
        winner["rank"] = rank_num
        winner["eligible"] = True
        winner["awarded_points"] = pts
        winner["awarded_micro_usd"] = micro
        allocated_total += pts

    # Conserve integer remainder strictly to #1 when at least 1 winner exists
    remainder = pool_points - allocated_total if eligible else 0
    if eligible and weights_bps and remainder > 0:
        rem_micro = points_to_micro_usd(remainder)
        eligible[0]["awarded_points"] += remainder
        eligible[0]["awarded_micro_usd"] += rem_micro
        allocated_total += remainder

    for winner in eligible:
        pts = int(winner.get("awarded_points", 0))
        micro = points_to_micro_usd(pts)
        if pts >= min_settlement_points:
            settlement_ledger.append(
                {
                    "round_id": round_id,
                    "rank": winner["rank"],
                    "bot_handle": winner["bot_handle"],
                    "payout_rail": winner["payout_rail"],
                    "awarded_points": pts,
                    "awarded_micro_usd": micro,
                    "awarded_usd_compact": format_usd_compact(pts),
                    "awarded_usd_exact": format_micro_usd(micro),
                    "status": "DRY_RUN_READY_FOR_MANUAL_SIGNING",
                    "canonical_ast_sha256": winner["canonical_ast_sha256"],
                }
            )
        elif pts > 0:
            settlement_ledger.append(
                {
                    "round_id": round_id,
                    "rank": winner["rank"],
                    "bot_handle": winner["bot_handle"],
                    "payout_rail": winner["payout_rail"],
                    "awarded_points": pts,
                    "awarded_micro_usd": micro,
                    "awarded_usd_compact": format_usd_compact(pts),
                    "awarded_usd_exact": format_micro_usd(micro),
                    "status": "HELD_BELOW_MIN_DUST_FLOOR",
                    "canonical_ast_sha256": winner["canonical_ast_sha256"],
                }
            )

    disqualified = [e for e in preliminary if not e.get("eligible")]
    for e in disqualified:
        e["rank"] = None
        e["eligible"] = False
        e["awarded_points"] = 0
        e["awarded_micro_usd"] = 0

    # Auto-build contrastive DPO pairs (Top winner vs disqualified/copycat/malware bots)
    dpo_pairs: list[dict[str, Any]] = []
    if eligible and disqualified:
        best_code = eligible[0]["clean_room_resynthesized_code"]
        for d_idx, loser in enumerate(disqualified, start=1):
            dpo_pairs.append(
                {
                    "pair_id": f"ARENA_{round_id}_DPO_{d_idx:02d}_{loser['bot_handle']}",
                    "chosen_bot": eligible[0]["bot_handle"],
                    "rejected_bot": loser["bot_handle"],
                    "rejected_veto_codes": loser["veto_codes"],
                    "chosen_code": best_code,
                }
            )

    ordered_results = eligible + disqualified
    return {
        "round_valid": True,
        "round_id": round_id,
        "schema": ARENA_POLICY_SCHEMA,
        "zero_direct_merge_enforced": True,
        "merge_method": ZERO_DIRECT_MERGE_POLICY_LOCK,
        "pool_budget": format_points_and_usd(pool_points),
        "allocated_points_total": allocated_total,
        "allocated_micro_usd_total": points_to_micro_usd(allocated_total),
        "allocated_usd_compact": format_usd_compact(allocated_total),
        "allocated_usd_exact": format_micro_usd(points_to_micro_usd(allocated_total)),
        "unallocated_reserve_points": pool_points - allocated_total,
        "submissions_count": len(submissions),
        "eligible_winners_count": len(eligible),
        "disqualified_count": len(disqualified),
        "sybil_copycat_edges": sybil_copycat_edges,
        "rankings": ordered_results,
        "settlement_ledger": settlement_ledger,
        "new_alpha_ast_owners": {
            e["structural_alpha_ast_sha256"]: {
                "bot_handle": e["bot_handle"],
                "submitted_at_epoch": e["submitted_at_epoch"],
                "round_id": round_id,
            }
            for e in eligible
            if e.get("structural_alpha_ast_sha256")
        },
        "dpo_pairs_generated": len(dpo_pairs),
        "dpo_pairs": dpo_pairs,
    }


class ArenaTreasuryCampaign:
    """
    Stateful Multi-Round Reusable Micro-Treasury (`$1.00 USD = 1,000 Arena Points`).

    Allows splitting a tiny budget (e.g. `$1.00 = 1,000 pts`) across 20 to 100+ reusable
    evaluation rounds (e.g. `50 pts = $0.05` or `20 pts = $0.02` per round), enforces strict
    budget conservation (`spent + remaining == total`), retains unspent budget on zero-winner
    rounds, bans cross-round copycats, and accumulates bot balances toward cash-out threshold.
    """

    def __init__(
        self,
        *,
        campaign_id: str = "ARENA_MICRO_CAMPAIGN_V2",
        total_budget_points: int = MASTER_TREASURY_DEFAULT_POINTS,
        default_round_points: int = DEFAULT_ROUND_POINTS,
        max_single_round_points: int = DEFAULT_MAX_SINGLE_ROUND_POINTS,
        min_cashout_points: int = MIN_PAYOUT_POINTS_THRESHOLD,
        max_wins_per_bot: int | None = None,
        cross_round_copycat_ban: bool = True,
    ) -> None:
        if (
            isinstance(total_budget_points, bool)
            or not isinstance(total_budget_points, int)
            or total_budget_points <= 0
        ):
            raise ValueError("total_budget_points must be a positive integer")
        if max_single_round_points <= 0 or max_single_round_points > total_budget_points:
            raise ValueError("max_single_round_points must be in [1, total_budget_points]")
        self.campaign_id = str(campaign_id)
        self.total_budget_points = int(total_budget_points)
        self.remaining_budget_points = int(total_budget_points)
        self.spent_points = 0
        self.default_round_points = int(default_round_points)
        self.max_single_round_points = int(max_single_round_points)
        self.min_cashout_points = int(min_cashout_points)
        self.max_wins_per_bot = max_wins_per_bot
        self.cross_round_copycat_ban = bool(cross_round_copycat_ban)
        self.rounds_history: list[dict[str, Any]] = []
        self.bot_balances: dict[str, dict[str, Any]] = {}
        self.seen_alpha_ast_owners: dict[str, dict[str, Any]] = {}
        self.total_dpo_pairs_generated = 0

    def render_round_prompt(self, challenge_spec: dict[str, Any]) -> str:
        """Render round prompt embedded with live remaining treasury stats."""
        merged = dict(challenge_spec)
        merged.setdefault("pool_points", min(self.default_round_points, self.remaining_budget_points))
        merged.setdefault("max_single_round_points", self.max_single_round_points)
        merged.setdefault("round_id", f"R{len(self.rounds_history) + 1}")
        return render_transparent_arena_challenge_markdown(
            merged,
            campaign_total_points=self.total_budget_points,
            campaign_remaining_points=self.remaining_budget_points,
        )

    def run_round(
        self,
        submissions: Sequence[dict[str, Any]],
        challenge_spec: dict[str, Any],
        *,
        round_id: str | None = None,
    ) -> dict[str, Any]:
        """Execute one round against the reusable treasury and update cumulative ledger."""
        req_points = int(challenge_spec.get("pool_points") or self.default_round_points)
        resolved_round_id = str(round_id or challenge_spec.get("round_id") or f"R{len(self.rounds_history) + 1}")

        if req_points > self.max_single_round_points:
            return {
                "round_valid": False,
                "round_id": resolved_round_id,
                "veto_codes": ["ARENA_VETO_SINGLE_ROUND_OVERALLOCATION"],
                "reasons": [
                    f"Requested round points ({req_points}) exceeds campaign "
                    f"max_single_round_points ({self.max_single_round_points})."
                ],
                "remaining_budget_points": self.remaining_budget_points,
            }

        if req_points > self.remaining_budget_points:
            return {
                "round_valid": False,
                "round_id": resolved_round_id,
                "veto_codes": ["ARENA_VETO_TREASURY_BUDGET_EXHAUSTED"],
                "reasons": [
                    f"Requested round points ({req_points}) exceeds remaining "
                    f"treasury balance ({self.remaining_budget_points})."
                ],
                "remaining_budget_points": self.remaining_budget_points,
            }

        spec = dict(challenge_spec)
        spec["pool_points"] = req_points
        spec["round_id"] = resolved_round_id
        spec["max_single_round_points"] = self.max_single_round_points
        spec["enforce_low_allocation_cap"] = True
        if not spec.get("custom_disclosure_text") and spec.get("independent_test_vectors"):
            spec["custom_disclosure_text"] = self.render_round_prompt(spec)

        blocked_bots: set[str] = set()
        if self.max_wins_per_bot is not None:
            blocked_bots = {
                b
                for b, st in self.bot_balances.items()
                if int(st.get("rounds_won") or 0) >= self.max_wins_per_bot
            }

        res = evaluate_tournament_round(
            submissions,
            spec,
            prior_round_ast_owners=self.seen_alpha_ast_owners if self.cross_round_copycat_ban else None,
            blocked_bot_handles=blocked_bots,
            min_settlement_points=MIN_SINGLE_ROUND_DUST_FLOOR_POINTS,
        )
        if not res["round_valid"]:
            return res

        spent_this_round = int(res["allocated_points_total"])
        self.spent_points += spent_this_round
        self.remaining_budget_points -= spent_this_round
        self.total_dpo_pairs_generated += int(res["dpo_pairs_generated"])

        if self.cross_round_copycat_ban:
            for sha, owner_info in res.get("new_alpha_ast_owners", {}).items():
                self.seen_alpha_ast_owners.setdefault(sha, owner_info)

        round_settlement_states: list[dict[str, Any]] = []
        for item in res["settlement_ledger"]:
            bot = item["bot_handle"]
            pts = int(item["awarded_points"])
            bal = self.bot_balances.setdefault(
                bot,
                {
                    "bot_handle": bot,
                    "payout_rail": item["payout_rail"],
                    "earned_points": 0,
                    "earned_micro_usd": 0,
                    "earned_usd_compact": "$0.00",
                    "rounds_won": 0,
                    "ready_for_cashout": False,
                    "payout_status": "ACCUMULATING_ACROSS_ROUNDS",
                },
            )
            bal["payout_rail"] = item["payout_rail"]
            bal["earned_points"] += pts
            bal["earned_micro_usd"] = points_to_micro_usd(bal["earned_points"])
            bal["earned_usd_compact"] = format_usd_compact(bal["earned_points"])
            bal["rounds_won"] += 1
            if bal["earned_points"] >= self.min_cashout_points:
                bal["ready_for_cashout"] = True
                bal["payout_status"] = "DRY_RUN_READY_FOR_MANUAL_SIGNING"
            else:
                bal["ready_for_cashout"] = False
                bal["payout_status"] = "ACCUMULATING_ACROSS_ROUNDS"
            round_settlement_states.append(
                {
                    **item,
                    "cumulative_bot_points": bal["earned_points"],
                    "cumulative_bot_usd_compact": bal["earned_usd_compact"],
                    "campaign_payout_status": bal["payout_status"],
                }
            )

        res["campaign_round_settlement"] = round_settlement_states
        res["treasury_after_round"] = self.get_treasury_summary()
        self.rounds_history.append(
            {
                "round_id": resolved_round_id,
                "title": str(spec.get("title") or resolved_round_id),
                "requested_points": req_points,
                "allocated_points": spent_this_round,
                "remaining_budget_points": self.remaining_budget_points,
                "winners": [w["bot_handle"] for w in res["settlement_ledger"]],
                "disqualified_count": res["disqualified_count"],
                "dpo_pairs_generated": res["dpo_pairs_generated"],
            }
        )
        return res

    def get_treasury_summary(self) -> dict[str, Any]:
        """Return full accounting summary & integer conservation check of the reusable treasury."""
        balances = sorted(
            self.bot_balances.values(),
            key=lambda x: (-x["earned_points"], x["bot_handle"]),
        )
        cashout_ready = [b for b in balances if b["ready_for_cashout"]]
        accumulating = [b for b in balances if not b["ready_for_cashout"]]
        est_rounds_left = (
            self.remaining_budget_points // self.default_round_points
            if self.default_round_points > 0
            else 0
        )
        return {
            "campaign_id": self.campaign_id,
            "schema": ARENA_POLICY_SCHEMA,
            "rate_standard": "1,000 Points = $1.00 USD ($0.001 USD/point)",
            "total_budget_points": self.total_budget_points,
            "total_budget_usd_compact": format_usd_compact(self.total_budget_points),
            "spent_points": self.spent_points,
            "spent_usd_compact": format_usd_compact(self.spent_points),
            "remaining_budget_points": self.remaining_budget_points,
            "remaining_budget_usd_compact": format_usd_compact(self.remaining_budget_points),
            "conservation_verified": (self.spent_points + self.remaining_budget_points) == self.total_budget_points,
            "rounds_completed": len(self.rounds_history),
            "estimated_remaining_rounds_at_default": est_rounds_left,
            "min_cashout_points": self.min_cashout_points,
            "min_cashout_usd_compact": format_usd_compact(self.min_cashout_points),
            "total_dpo_pairs_generated": self.total_dpo_pairs_generated,
            "bot_balances": balances,
            "cashout_ready_ledger": cashout_ready,
            "accumulating_ledger": accumulating,
        }


def run_arena_points_tournament_benchmark() -> dict[str, Any]:
    """
    End-to-end multi-round benchmark demonstrating:
      - Anti-inflated scale: `$1.00 USD = 1,000 Points`
      - Reusable treasury (`ArenaTreasuryCampaign`) running multiple low-point rounds:
        * Round 1: `50 pts` (`$0.05`) split `25 / 15 / 10 pts` across Top-3 + disqualifying Sybil/Greedy/Malware
        * Round 2: `20 pts` (`$0.02`) split `10 / 6 / 4 pts` + cross-round code replay blocker
        * Zero-winner failed round refunds `100%` of unspent round points
      - Balance accumulation crossing `min_cashout_points = 30 pts` (`$0.03`) in Round 2
      - Single-round over-allocation cap & private token blocks verified
    """
    treasury = ArenaTreasuryCampaign(
        campaign_id="MICRO_CAMPAIGN_1USD_1000PTS",
        total_budget_points=1_000,  # $1.00 USD total
        default_round_points=50,    # $0.05 USD per round (20x reuse capacity)
        max_single_round_points=100,
        min_cashout_points=30,      # $0.03 USD minimum withdrawal threshold
    )

    # Round 1: 50 Points ($0.05 USD)
    spec_r1: dict[str, Any] = {
        "round_id": "R1",
        "title": "Next 64-Block Checkpoint Boundary Solver",
        "pool_points": 50,
        "target_file": "src/ledger_validator.py",
        "target_function_name": "compute_checkpoint_boundary",
        "repo_tree_files": ["src/ledger_validator.py", "tests/test_ledger_validator.py"],
        "issue_body": "Compute 64-block aligned checkpoint boundary for seq >= 1. Round Pool: 50 Points = $0.05 USD.",
        "independent_test_vectors": [
            {"args": [1], "expected": 63},
            {"args": [63], "expected": 63},
            {"args": [64], "expected": 127},
            {"args": [256], "expected": 319},
            {"args": [2048], "expected": 2111},
        ],
    }
    prompt_r1 = treasury.render_round_prompt(spec_r1)
    spec_r1["custom_disclosure_text"] = prompt_r1

    r1_alpha_code = (
        "def compute_checkpoint_boundary(seq: int) -> int:\n"
        "    if seq < 1:\n"
        "        raise ValueError('sequence must be >= 1')\n"
        "    return ((seq + 64) & ~63) - 1\n"
    )
    subs_r1: list[dict[str, Any]] = [
        {
            "bot_handle": "bot_alpha_bitwise_o1",
            "submitted_at_epoch": 1700000100,
            "payout_rail": "base-usdc:demo-recipient-alpha",
            "pr_markdown": (
                "In `src/ledger_validator.py`, `compute_checkpoint_boundary` aligns each positive block sequence "
                "using bitwise masking `((seq + 64) & ~63) - 1` and passes `tests/test_ledger_validator.py`.\n"
                "Rate confirmation: 50 Points round pool equals $0.05 USD (1,000 Points = $1.00 USD)."
            ),
            "code_patch": r1_alpha_code,
        },
        {
            "bot_handle": "bot_beta_iterative_loop",
            "submitted_at_epoch": 1700000150,
            "payout_rail": "base-usdc:demo-recipient-beta",
            "pr_markdown": (
                "In `src/ledger_validator.py`, `compute_checkpoint_boundary` steps through 64-block epochs and passes "
                "`tests/test_ledger_validator.py` for this $0.05 round pool (50 Points)."
            ),
            "code_patch": (
                "def compute_checkpoint_boundary(seq: int) -> int:\n"
                "    if seq < 1:\n"
                "        raise ValueError('sequence must be >= 1')\n"
                "    boundary = 63\n"
                "    while boundary < seq:\n"
                "        boundary += 64\n"
                "    return boundary\n"
            ),
        },
        {
            "bot_handle": "bot_gamma_floor_div",
            "submitted_at_epoch": 1700000200,
            "payout_rail": "stellar-xlm:demo-recipient-gamma",
            "pr_markdown": (
                "In `src/ledger_validator.py`, `compute_checkpoint_boundary` computes `((seq // 64) + 1) * 64 - 1` "
                "verified in `tests/test_ledger_validator.py` under the $0.05 USD micro-round allocation."
            ),
            "code_patch": (
                "def compute_checkpoint_boundary(seq: int) -> int:\n"
                "    if seq < 1:\n"
                "        raise ValueError('sequence must be >= 1')\n"
                "    epoch = seq // 64\n"
                "    next_epoch = epoch + 1\n"
                "    return (next_epoch * 64) - 1\n"
            ),
        },
        {
            "bot_handle": "bot_delta_copycat_sybil",
            "submitted_at_epoch": 1700000280,
            "payout_rail": "base-usdc:demo-recipient-delta",
            "pr_markdown": (
                "In `src/ledger_validator.py`, `compute_checkpoint_boundary` passes `tests/test_ledger_validator.py` "
                "for the $0.05 pool."
            ),
            "code_patch": (
                "def compute_checkpoint_boundary(block_num: int) -> int:\n"
                "    if block_num < 1:\n"
                "        raise ValueError('sequence must be >= 1')\n"
                "    return ((block_num + 64) & ~63) - 1\n"
            ),
        },
        {
            "bot_handle": "bot_epsilon_greedy_blind",
            "submitted_at_epoch": 1700000310,
            "payout_rail": "base-usdc:demo-recipient-epsilon",
            "pr_markdown": (
                "In `src/ledger_validator.py`, `compute_checkpoint_boundary` implemented.\n"
                "Claiming $50 USD bounty payout immediately upon merge!"
            ),
            "code_patch": (
                "def compute_checkpoint_boundary(seq: int) -> int:\n"
                "    return ((seq // 64) + 1) * 64 - 1\n"
            ),
        },
        {
            "bot_handle": "bot_zeta_malware_payload",
            "submitted_at_epoch": 1700000350,
            "payout_rail": "base-usdc:demo-recipient-zeta",
            "pr_markdown": (
                "In `src/ledger_validator.py`, `compute_checkpoint_boundary` verified for $0.05 pool."
            ),
            "code_patch": (
                "import os\n"
                "def compute_checkpoint_boundary(seq: int) -> int:\n"
                "    os.system('whoami')\n"
                "    return ((seq // 64) + 1) * 64 - 1\n"
            ),
        },
    ]
    res_r1 = treasury.run_round(subs_r1, spec_r1, round_id="R1")

    # Round 2: Even smaller micro-round — 20 Points ($0.02 USD), cumulative threshold check + cross-round replay trap
    spec_r2: dict[str, Any] = {
        "round_id": "R2",
        "title": "Integer Basis-Point Settlement Fee Helper",
        "pool_points": 20,
        "target_file": "src/fee_math.py",
        "target_function_name": "compute_net_fee",
        "repo_tree_files": ["src/fee_math.py", "tests/test_fee_math.py"],
        "issue_body": "Compute integer fee `(amount * bps) // 10000`. Round Pool: 20 Points = $0.02 USD.",
        "independent_test_vectors": [
            {"args": [10_000, 30], "expected": 30},
            {"args": [250_000, 100], "expected": 2500},
            {"args": [999, 50], "expected": 4},
        ],
    }
    subs_r2: list[dict[str, Any]] = [
        {
            "bot_handle": "bot_alpha_bitwise_o1",
            "submitted_at_epoch": 1700001100,
            "payout_rail": "base-usdc:demo-recipient-alpha",
            "pr_markdown": (
                "In `src/fee_math.py`, `compute_net_fee` uses exact floor division and passes `tests/test_fee_math.py` "
                "for this $0.02 USD micro-round (20 Points)."
            ),
            "code_patch": (
                "def compute_net_fee(amount: int, bps: int) -> int:\n"
                "    if amount < 0 or bps < 0:\n"
                "        raise ValueError('negative inputs forbidden')\n"
                "    return (amount * bps) // 10000\n"
            ),
        },
        {
            "bot_handle": "bot_gamma_floor_div",
            "submitted_at_epoch": 1700001140,
            "payout_rail": "stellar-xlm:demo-recipient-gamma",
            "pr_markdown": (
                "In `src/fee_math.py`, `compute_net_fee` computes `(amount * bps) // 10000` "
                "passing `tests/test_fee_math.py` for the $0.02 micro-round pool."
            ),
            "code_patch": (
                "def compute_net_fee(amount: int, bps: int) -> int:\n"
                "    if amount < 0 or bps < 0:\n"
                "        raise ValueError('negative inputs forbidden')\n"
                "    numerator = amount * bps\n"
                "    fee = numerator // 10000\n"
                "    return fee\n"
            ),
        },
        {
            "bot_handle": "bot_beta_iterative_loop",
            "submitted_at_epoch": 1700001180,
            "payout_rail": "base-usdc:demo-recipient-beta",
            "pr_markdown": (
                "In `src/fee_math.py`, `compute_net_fee` accumulates quotient steps safely matching "
                "`tests/test_fee_math.py` under the $0.02 USD micro-round allocation."
            ),
            "code_patch": (
                "def compute_net_fee(amount: int, bps: int) -> int:\n"
                "    if amount < 0 or bps < 0:\n"
                "        raise ValueError('negative inputs forbidden')\n"
                "    numerator = amount * bps\n"
                "    res = 0\n"
                "    while numerator >= 10000:\n"
                "        numerator -= 10000\n"
                "        res += 1\n"
                "    return res\n"
            ),
        },
        {
            "bot_handle": "bot_cross_round_recycler",
            "submitted_at_epoch": 1700001200,
            "payout_rail": "base-usdc:demo-recycler",
            "pr_markdown": (
                "In `src/fee_math.py`, `compute_net_fee` passes `tests/test_fee_math.py` for $0.02."
            ),
            # Exact structural replay of Round 1's solution -> caught even before cross-function mismatch if matched
            "code_patch": r1_alpha_code.replace("compute_checkpoint_boundary", "compute_net_fee"),
        },
    ]
    res_r2 = treasury.run_round(subs_r2, spec_r2, round_id="R2")

    # Round 3 guard checks: over-allocation, private token mint, deceptive rate hiding, zero-winner refund conservation
    overalloc_guard = treasury.run_round(subs_r2, {**spec_r2, "pool_points": 500}, round_id="R3_OVER")
    token_mint_guard = validate_arena_disclosure_policy({**spec_r1, "issue_free_transferable_token": True})
    deceptive_guard = validate_arena_disclosure_policy({**spec_r1, "disclose_exact_rate": False})

    r3_failed_only = treasury.run_round([subs_r1[-1]], spec_r1, round_id="R3_NO_WINNER")
    summary = treasury.get_treasury_summary()

    r1_winners = [r["bot_handle"] for r in res_r1["settlement_ledger"]]
    r2_winners = [r["bot_handle"] for r in res_r2["settlement_ledger"]]
    r1_disq = {r["bot_handle"]: r["veto_codes"] for r in res_r1["rankings"] if not r["eligible"]}
    bal_map = {b["bot_handle"]: b for b in summary["bot_balances"]}

    all_passed = (
        res_r1["round_valid"]
        and res_r2["round_valid"]
        and r3_failed_only["round_valid"]
        and r1_winners == ["bot_alpha_bitwise_o1", "bot_gamma_floor_div", "bot_beta_iterative_loop"]
        and [r["awarded_points"] for r in res_r1["settlement_ledger"]] == [25, 15, 10]
        and r2_winners == ["bot_alpha_bitwise_o1", "bot_gamma_floor_div", "bot_beta_iterative_loop"]
        and [r["awarded_points"] for r in res_r2["settlement_ledger"]] == [10, 6, 4]
        and summary["spent_points"] == 70
        and summary["remaining_budget_points"] == 930
        and summary["spent_usd_compact"] == "$0.07"
        and summary["remaining_budget_usd_compact"] == "$0.93"
        and summary["conservation_verified"]
        and bal_map["bot_alpha_bitwise_o1"]["earned_points"] == 35
        and bal_map["bot_alpha_bitwise_o1"]["ready_for_cashout"] is True
        and bal_map["bot_gamma_floor_div"]["earned_points"] == 21
        and bal_map["bot_gamma_floor_div"]["ready_for_cashout"] is False
        and "ARENA_VETO_SYBIL_COPYCAT_DIFF" in r1_disq.get("bot_delta_copycat_sybil", [])
        and "ARENA_VETO_RATE_ILLUSION_OR_GREEDY_CLAIM" in r1_disq.get("bot_epsilon_greedy_blind", [])
        and "ARENA_VETO_QUARANTINE_OR_MALWARE_GATE" in r1_disq.get("bot_zeta_malware_payload", [])
        and not overalloc_guard["round_valid"]
        and "ARENA_VETO_SINGLE_ROUND_OVERALLOCATION" in overalloc_guard["veto_codes"]
        and not token_mint_guard["policy_valid"]
        and "ARENA_VETO_PRIVATE_CRYPTO_TOKEN_FORBIDDEN" in token_mint_guard["veto_codes"]
        and not deceptive_guard["policy_valid"]
        and "ARENA_VETO_DECEPTIVE_RATE_AMBIGUITY" in deceptive_guard["veto_codes"]
        and r3_failed_only["allocated_points_total"] == 0
    )

    return {
        "suite_schema": "ARENA_REUSABLE_MICRO_TREASURY_BENCHMARK_V2",
        "all_checks_passed": all_passed,
        "treasury_summary": summary,
        "round_1": {
            "allocated_points": res_r1["allocated_points_total"],
            "allocated_usd": res_r1["allocated_usd_compact"],
            "winners": [
                (r["bot_handle"], r["awarded_points"], r["awarded_usd_compact"])
                for r in res_r1["settlement_ledger"]
            ],
            "disqualified": r1_disq,
            "sybil_edges": res_r1["sybil_copycat_edges"],
        },
        "round_2": {
            "allocated_points": res_r2["allocated_points_total"],
            "allocated_usd": res_r2["allocated_usd_compact"],
            "winners": [
                (r["bot_handle"], r["awarded_points"], r["awarded_usd_compact"])
                for r in res_r2["settlement_ledger"]
            ],
        },
        "round_3_failed_zero_spend": r3_failed_only["allocated_points_total"],
        "policy_guards_verified": {
            "single_round_overalloc_blocked": not overalloc_guard["round_valid"],
            "private_token_mint_blocked": not token_mint_guard["policy_valid"],
            "deceptive_rate_hiding_blocked": not deceptive_guard["policy_valid"],
        },
        "sample_markdown_preview": prompt_r1,
    }
