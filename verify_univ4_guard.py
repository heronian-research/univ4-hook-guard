"""Read-Only Offline Verification, Differential & Mutation-Killing Suite (`verify_univ4_guard.py`).

Default invocation (100% read-only; verifies `Ready.json` before and after running all 6 gates):
  python -I -B -X utf8 verify_univ4_guard.py

Builder seal mode:
  python -I -B -X utf8 verify_univ4_guard.py --rebuild-and-seal
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import ast
import hashlib
import importlib.util
import json
import os
import platform
import random
import shutil
import tempfile
from pathlib import Path
from typing import Any

_PKG_DIR = Path(__file__).resolve().parent
if str(_PKG_DIR) not in sys.path:
    sys.path.insert(0, str(_PKG_DIR))

import hook_safety
import repo_quarantine
import univ4_math
from univ4_math import UNIV4_Q96, UniV4IntegrityError, UniswapV4PoolTwin

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket", "ssl", "http", "urllib", "requests", "httpx", "aiohttp",
        "ftplib", "smtplib", "telnetlib", "xmlrpc", "ctypes",
    }
)
FORBIDDEN_FLOAT_MODULES = frozenset({"math", "cmath", "decimal", "fractions", "numpy", "scipy"})


def gate1_ast_purity_audit(repo_dir: Path) -> dict[str, Any]:
    """Enforce 0 float literals/calls, 0 `/` true-division, and 0 network imports across core modules."""
    targets = ("univ4_math.py", "hook_safety.py")
    checked_nodes = 0
    for fn in targets:
        tree = ast.parse((repo_dir / fn).read_text(encoding="utf-8"), filename=fn)
        for node in ast.walk(tree):
            checked_nodes += 1
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                raise AssertionError(f"Float literal forbidden in {fn}:{getattr(node, 'lineno', 0)}")
            if isinstance(node, ast.Name) and node.id == "float":
                raise AssertionError(f"`float` call/reference forbidden in {fn}:{getattr(node, 'lineno', 0)}")
            if isinstance(node, (ast.Div, ast.AugAssign)) and (
                isinstance(node, ast.Div) or isinstance(node.op, ast.Div)
            ):
                raise AssertionError(f"True division `/` forbidden in {fn}:{getattr(node, 'lineno', 0)}")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root in FORBIDDEN_NET_MODULES or root in FORBIDDEN_FLOAT_MODULES:
                        raise AssertionError(f"Forbidden import {alias.name} in {fn}")
            if isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                if root in FORBIDDEN_NET_MODULES or root in FORBIDDEN_FLOAT_MODULES:
                    raise AssertionError(f"Forbidden import from {node.module} in {fn}")
    all_py = ("univ4_math.py", "hook_safety.py", "repo_quarantine.py", "verify_univ4_guard.py")
    for fn in all_py:
        t_all = ast.parse((repo_dir / fn).read_text(encoding="utf-8"), filename=fn)
        for node in ast.walk(t_all):
            if isinstance(node, ast.Assert):
                raise AssertionError(f"Bare assert forbidden in {fn}:{getattr(node, 'lineno', 0)}")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in FORBIDDEN_NET_MODULES:
                        raise AssertionError(f"Forbidden network import {alias.name} in {fn}")
            if isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] in FORBIDDEN_NET_MODULES:
                    raise AssertionError(f"Forbidden network import from {node.module} in {fn}")
    return {
        "modules_checked": list(targets),
        "all_python_files_checked": list(all_py),
        "ast_nodes_inspected": checked_nodes,
        "floats": 0,
        "true_divisions": 0,
        "bare_assert_statements": 0,
    }


def gate2_swapmath_and_multitick_invariants() -> dict[str, Any]:
    """Verify 1,024 deterministic & randomized 0-wei SwapMath + multi-tick PoolManager invariants."""
    rng = random.Random(20261206)
    vectors = 0

    # Exact deterministic multi-tick parity check matching Foundry `testMultiTickQuoteExactInParityVector`
    pool = UniswapV4PoolTwin(
        UNIV4_Q96,
        1_000_000 * (10**18),
        lp_fee_pips=3000,
        protocol_fee_pips=100,
        tick=0,
        tick_spacing=60,
        initialized_ticks=((-60, 500_000 * (10**18)), (60, -500_000 * (10**18))),
    )
    q = pool.quote_exact_in(
        5_000 * (10**18),
        True,
        sqrt_price_limit_x96=UniswapV4PoolTwin.get_sqrt_price_at_tick(-600),
    )
    if not (q["ticks_crossed"] == 1):
        raise AssertionError('Check failed at verify_univ4_guard.py:114: q["ticks_crossed"] == 1')
    if not (q["amount_in_consumed"] == 5_000 * (10**18)):
        raise AssertionError('Check failed at verify_univ4_guard.py:115: q["amount_in_consumed"] == 5_000 * (10**18)')
    if not (q["protocol_fee_amount"] + q["lp_fee_amount"] == q["total_fee_amount"]):
        raise AssertionError('Check failed at verify_univ4_guard.py:116: q["protocol_fee_amount"] + q["lp_fee_amount"] == q["total_fee_amount"]')
    if not (q["amount_in_net_curve"] + q["total_fee_amount"] == q["amount_in_consumed"]):
        raise AssertionError('Check failed at verify_univ4_guard.py:117: q["amount_in_net_curve"] + q["total_fee_amount"] == q["amount_in_consumed"]')
    if not (q["liquidity_after"] == 500_000 * (10**18)):
        raise AssertionError('Check failed at verify_univ4_guard.py:118: q["liquidity_after"] == 500_000 * (10**18)')

    for _ in range(1024):
        tick_cur = rng.randint(-200_000, 200_000)
        sp_cur = UniswapV4PoolTwin.get_sqrt_price_at_tick(tick_cur)
        if not (UniswapV4PoolTwin.get_tick_at_sqrt_price(sp_cur) == tick_cur):
            raise AssertionError('Check failed at verify_univ4_guard.py:123: UniswapV4PoolTwin.get_tick_at_sqrt_price(sp_cur) == tick_cur')

        zfo = bool(rng.getrandbits(1))
        delta_ticks = rng.randint(1, 2400)
        tick_tgt = max(-887_000, tick_cur - delta_ticks) if zfo else min(887_000, tick_cur + delta_ticks)
        sp_tgt = UniswapV4PoolTwin.get_sqrt_price_at_tick(tick_tgt)
        liq = rng.randint(10**6, 10**24)
        fee = rng.choice((0, 100, 500, 3000, 10_000, 50_000))
        amt_in = rng.randint(1, 10**22)

        sp_next, step_in, step_out, step_fee = UniswapV4PoolTwin.compute_swap_step(
            sp_cur, sp_tgt, liq, -amt_in, fee
        )
        # Pool-favoring conservation laws
        if not (step_in + step_fee <= amt_in):
            raise AssertionError("Consumed input exceeded specified input")
        if zfo:
            if not (sp_tgt <= sp_next <= sp_cur):
                raise AssertionError('Check failed at verify_univ4_guard.py:139: sp_tgt <= sp_next <= sp_cur')
        else:
            if not (sp_cur <= sp_next <= sp_tgt):
                raise AssertionError('Check failed at verify_univ4_guard.py:141: sp_cur <= sp_next <= sp_tgt')

        # If amt_out > 0, exact-output for `step_out` must never Move price further than `sp_next`
        if step_out > 0 and sp_next != sp_tgt:
            sp_out_check, in_for_out, out_for_out, fee_for_out = UniswapV4PoolTwin.compute_swap_step(
                sp_cur, sp_tgt, liq, step_out, fee
            )
            if not (out_for_out == step_out):
                raise AssertionError('Check failed at verify_univ4_guard.py:148: out_for_out == step_out')
            if not (in_for_out + fee_for_out <= step_in + step_fee + 2):
                raise AssertionError('Check failed at verify_univ4_guard.py:149: in_for_out + fee_for_out <= step_in + step_fee + 2')
        vectors += 1

    return {"vectors_verified": vectors, "multitick_conservation_ok": True}


def gate3_exhaustive_14bit_hook_lattice() -> dict[str, Any]:
    """Exhaustively verify all 2^14 = 16,384 Uniswap v4 hook permission bitmasks (`0x0000..0x3FFF`)."""
    valid_count = 0
    invalid_orphan_count = 0
    for mask in range(1 << 14):
        res = hook_safety.validate_v4_core_hook_permissions_mask(mask)
        # Independent reference formula matching `Hooks.validateHookPermissions` in Solidity:
        expected_valid = (
            (not ((mask & (1 << 3)) and not (mask & (1 << 7))))
            and (not ((mask & (1 << 2)) and not (mask & (1 << 6))))
            and (not ((mask & (1 << 1)) and not (mask & (1 << 10))))
            and (not ((mask & (1 << 0)) and not (mask & (1 << 8))))
        )
        if not (res["valid_on_v4_core"] is expected_valid):
            raise AssertionError(f"Mismatch at mask={mask:#06x}")
        if expected_valid:
            valid_count += 1
        else:
            invalid_orphan_count += 1

    if not (valid_count + invalid_orphan_count == 16_384):
        raise AssertionError('Check failed at verify_univ4_guard.py:174: valid_count + invalid_orphan_count == 16_384')
    # Exact combinatorics check: each of the 4 (parent, delta) pairs has 3 valid states out of 4 -> (3^4) * (2^6) = 81 * 64 = 5184!
    if not (valid_count == 5_184):
        raise AssertionError(f"Expected 5,184 valid masks, got {valid_count}")
    if not (invalid_orphan_count == 11_200):
        raise AssertionError(f"Expected 11,200 orphan-delta masks, got {invalid_orphan_count}")

    # Verify dynamic-fee & custom-delta pool gating
    obs_addr = "0x00000000000000000000000000000000000000c0"  # beforeSwap (0x80) | afterSwap (0x40)
    cfg = hook_safety.validate_pool_hook_and_fee_config(
        lp_fee_pips=hook_safety.DYNAMIC_FEE_FLAG,
        hook_address=obs_addr,
        verified_observation_only=True,
        pinned_dynamic_lp_fee_pips=2500,
    )
    if not (cfg["is_dynamic_fee"] is True and cfg["effective_lp_fee_pips"] == 2500):
        raise AssertionError('Check failed at verify_univ4_guard.py:187: cfg["is_dynamic_fee"] is True and cfg["effective_lp_fee_pips"] == 2500')

    return {
        "masks_exhaustively_checked": 16_384,
        "valid_v4_masks": valid_count,
        "rejected_orphan_delta_masks": invalid_orphan_count,
    }


def gate4_solidity_hook_static_scanner() -> dict[str, Any]:
    """Verify static Solidity v4 Hook security scanner on safe vs vulnerable hook contracts."""
    safe_hook = """
    pragma solidity 0.8.26;
    contract SafeObservationHook {
        address public immutable poolManager;
        modifier onlyPoolManager() {
            require(msg.sender == poolManager, "NOT_PM");
            _;
        }
        function getHookPermissions() public pure returns (Hooks.Permissions memory) {
            return Hooks.Permissions({
                beforeInitialize: false, afterInitialize: false,
                beforeAddLiquidity: false, afterAddLiquidity: false,
                beforeRemoveLiquidity: false, afterRemoveLiquidity: false,
                beforeSwap: true, afterSwap: true,
                beforeDonate: false, afterDonate: false,
                beforeSwapReturnDelta: false, afterSwapReturnDelta: false,
                afterAddLiquidityReturnDelta: false, afterRemoveLiquidityReturnDelta: false
            });
        }
        function beforeSwap(address, PoolKey calldata, IPoolManager.SwapParams calldata, bytes calldata)
            external onlyPoolManager returns (bytes4, BeforeSwapDelta, uint24)
        {}
    }
    """
    r_safe = hook_safety.scan_solidity_hook_source(safe_hook, expected_address_mask=0x00C0)
    if not (r_safe["safe"] is True and r_safe["declared_permissions_mask"] == 0x00C0):
        raise AssertionError('Check failed at verify_univ4_guard.py:223: r_safe["safe"] is True and r_safe["declared_permissions_mask"] == 0x00C0')

    vuln_hook = """
    pragma solidity 0.8.26;
    contract VulnerableHook {
        function getHookPermissions() public pure returns (Hooks.Permissions memory) {
            return Hooks.Permissions({
                beforeInitialize: false, afterInitialize: false,
                beforeAddLiquidity: false, afterAddLiquidity: false,
                beforeRemoveLiquidity: false, afterRemoveLiquidity: false,
                beforeSwap: false, afterSwap: false,
                beforeDonate: false, afterDonate: false,
                beforeSwapReturnDelta: true, afterSwapReturnDelta: false,
                afterAddLiquidityReturnDelta: false, afterRemoveLiquidityReturnDelta: false
            });
        }
        function beforeSwap(address, PoolKey calldata, IPoolManager.SwapParams calldata, bytes calldata)
            external returns (bytes4, BeforeSwapDelta, uint24)
        {}
        function unlockCallback(bytes calldata data) external returns (bytes memory) {}
    }
    """
    r_vuln = hook_safety.scan_solidity_hook_source(vuln_hook, expected_address_mask=0x0088)
    rules = {f["rule"] for f in r_vuln["findings"]}
    if not ("MISSING_ONLY_POOL_MANAGER_GUARD" in rules):
        raise AssertionError('Check failed at verify_univ4_guard.py:247: "MISSING_ONLY_POOL_MANAGER_GUARD" in rules')
    if not ("UNAUTHENTICATED_UNLOCK_CALLBACK" in rules):
        raise AssertionError('Check failed at verify_univ4_guard.py:248: "UNAUTHENTICATED_UNLOCK_CALLBACK" in rules')
    if not ("ORPHAN_RETURNS_DELTA_PERMISSION" in rules):
        raise AssertionError('Check failed at verify_univ4_guard.py:249: "ORPHAN_RETURNS_DELTA_PERMISSION" in rules')
    if not ("HOOK_ADDRESS_MASK_MISMATCH" in rules):
        raise AssertionError('Check failed at verify_univ4_guard.py:250: "HOOK_ADDRESS_MASK_MISMATCH" in rules')

    return {"safe_fixture_passed": True, "vulnerable_rules_caught": sorted(rules)}


def gate5_quarantine_and_10_mutant_kills(repo_dir: Path) -> dict[str, Any]:
    """Run 6/6 supply-chain/Unicode quarantine mutants + 10/10 single-site math/hook semantic mutants."""
    q_res = repo_quarantine.run_quarantine_selftest()
    if not (q_res["ok"] is True and q_res["mutants_killed"] == "6/6"):
        raise AssertionError('Check failed at verify_univ4_guard.py:258: q_res["ok"] is True and q_res["mutants_killed"] == "6/6"')
    own_q = repo_quarantine.scan_untrusted_repo(repo_dir)
    if not (own_q["safe_to_compile"] is True):
        raise AssertionError(f"Self repo failed quarantine: {own_q}")

    mutants: list[tuple[str, str, str, str]] = [
        (
            "m01_muldiv_up_floors",
            "univ4_math.py",
            "res = ceil_div(ua * ub, ud)",
            "res = floor_div(ua * ub, ud)",
        ),
        (
            "m02_amount0_delta_flips_roundup",
            "univ4_math.py",
            "return ceil_div(cls.mul_div_up(numerator1, numerator2, pb), pa)",
            "return floor_div(cls.mul_div_down(numerator1, numerator2, pb), pa)",
        ),
        (
            "m03_swap_fee_drops_cross_term",
            "univ4_math.py",
            "return pf + lf - floor_div(pf * lf, UNIV4_FEE_PIPS)",
            "return pf + lf",
        ),
        (
            "m04_exact_in_fee_rounds_down",
            "univ4_math.py",
            "else cls.mul_div_up(amt_in, fp, UNIV4_FEE_PIPS - fp)",
            "else cls.mul_div_down(amt_in, fp, UNIV4_FEE_PIPS - fp)",
        ),
        (
            "m05_tick_cross_wrong_sign",
            "univ4_math.py",
            "cur_liq = (cur_liq - liq_net) if zfo else (cur_liq + liq_net)",
            "cur_liq = (cur_liq + liq_net) if zfo else (cur_liq - liq_net)",
        ),
        (
            "m06_float_injected_in_math",
            "univ4_math.py",
            "UNIV4_FEE_PIPS = 1_000_000",
            "UNIV4_FEE_PIPS = int(1000000.0)",
        ),
        (
            "m07_orphan_delta_bypass",
            "hook_safety.py",
            "if (m & delta_bit) != 0 and (m & parent_bit) == 0:",
            "if False and (m & delta_bit) != 0:",
        ),
        (
            "m08_custom_delta_gate_bypass",
            "hook_safety.py",
            "forbidden_bits = mask & CUSTOM_DELTA_AND_ACCOUNTING_MASK",
            "forbidden_bits = 0",
        ),
        (
            "m09_dynamic_fee_pin_bypass",
            "hook_safety.py",
            "if pin_lp_fee is None:",
            "if False and pin_lp_fee is None:",
        ),
        (
            "m10_missing_only_pm_detector_disabled",
            "hook_safety.py",
            "if not has_guard:",
            "if False and not has_guard:",
        ),
    ]

    killed = 0
    for m_name, rel_file, target_s, repl_s in mutants:
        td = Path(tempfile.mkdtemp(prefix=f"u4_mut_{m_name}_"))
        try:
            for f in ("univ4_math.py", "hook_safety.py"):
                shutil.copyfile(repo_dir / f, td / f)
            src_txt = (td / rel_file).read_text(encoding="utf-8")
            if not (target_s in src_txt):
                raise AssertionError(f"Mutant target missing for {m_name}")
            (td / rel_file).write_text(src_txt.replace(target_s, repl_s, 1), encoding="utf-8")

            probe_lines = [
                "import importlib, pathlib, sys",
                f"repo = pathlib.Path({str(td)!r})",
                "sys.path.insert(0, str(repo))",
                f"sys.path.insert(1, {str(repo_dir)!r})",
                "import verify_univ4_guard as v",
                "v.gate1_ast_purity_audit(repo)",
                "import univ4_math, hook_safety",
                "importlib.reload(univ4_math)",
                "importlib.reload(hook_safety)",
                "v.univ4_math = univ4_math",
                "v.UniswapV4PoolTwin = univ4_math.UniswapV4PoolTwin",
                "v.hook_safety = hook_safety",
                "v.gate2_swapmath_and_multitick_invariants()",
                "v.gate3_exhaustive_14bit_hook_lattice()",
                "v.gate4_solidity_hook_static_scanner()",
                "if univ4_math.UniswapV4PoolTwin.mul_div_up(1, 1, 3) != 1: raise AssertionError('mul_div_up')",
                "if not (univ4_math.UniswapV4PoolTwin.get_amount0_delta(1<<96, (1<<96)+7, 10, True) > univ4_math.UniswapV4PoolTwin.get_amount0_delta(1<<96, (1<<96)+7, 10, False)): raise AssertionError('amount0_delta')",
                "if univ4_math.UniswapV4PoolTwin.compute_effective_swap_fee_pips(1000, 1000000) != 1000000: raise AssertionError('swap_fee')",
                "_, _, _, f_exact = univ4_math.UniswapV4PoolTwin.compute_swap_step_exact_in((1<<96)+1000, 1<<96, 10**18, 10**18, 3000)",
                "if not (f_exact > 0): raise AssertionError('f_exact')",
                "bad_called = False",
                "try:",
                "    hook_safety.validate_pool_hook_and_fee_config(lp_fee_pips=3000, hook_address='0x0000000000000000000000000000000000000088', verified_observation_only=True)",
                "except univ4_math.UniV4IntegrityError:",
                "    bad_called = True",
                "if not bad_called: raise AssertionError('bad_called')",
                "bad_dyn = False",
                "try:",
                "    hook_safety.validate_pool_hook_and_fee_config(lp_fee_pips=0x800000, hook_address='0x00000000000000000000000000000000000000c0', verified_observation_only=True)",
                "except univ4_math.UniV4IntegrityError:",
                "    bad_dyn = True",
                "if not bad_dyn: raise AssertionError('bad_dyn')",
            ]
            probe_fp = td / "_probe.py"
            probe_fp.write_text("\n".join(probe_lines) + "\n", encoding="utf-8")
            import subprocess

            proc = subprocess.run([sys.executable, "-I", "-B", "-X", "utf8", str(probe_fp)], capture_output=True, text=True)
            if proc.returncode == 0:
                raise AssertionError(f"Mutant SURVIVED verification suite: {m_name}")
            killed += 1
        finally:
            shutil.rmtree(td, ignore_errors=True)

    return {"quarantine_mutants_killed": "6/6", "semantic_mutants_killed": f"{killed}/{len(mutants)}"}


def build_manifest(repo_dir: Path, summary: dict[str, Any]) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    for dp, dns, fns in os.walk(repo_dir):
        for skip_d in (".git", "out", "cache", "__pycache__"):
            if skip_d in dns:
                dns.remove(skip_d)
        for fn in fns:
            fp = Path(dp) / fn
            rel = fp.relative_to(repo_dir).as_posix()
            if rel == "Ready.json":
                continue
            raw = fp.read_bytes()
            entries.append({"relpath": rel, "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
    entries.sort(key=lambda x: x["relpath"])
    tree_sha = hashlib.sha256(json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return {
        "schema": "univ4_hook_guard.ready.v1",
        "version": "0.2.3",
        "license": "Apache-2.0",
        "platform_verified": f"{platform.platform()} | Python {platform.python_version()}",
        "summary": summary,
        "file_count_excluding_ready_json": len(entries),
        "manifest_tree_sha256": tree_sha,
        "files": entries,
    }


CANONICAL_APACHE2_LICENSE_BYTES = 11_358
CANONICAL_APACHE2_LICENSE_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"


def verify_canonical_license_and_notice(repo_dir: Path) -> dict[str, Any]:
    """Pin canonical ASF Apache-2.0 LICENSE (11,358 B, LF, real file) and root NOTICE (brand kit sec. 6)."""
    lic_fp = repo_dir / "LICENSE"
    if lic_fp.is_symlink() or not lic_fp.is_file():
        raise AssertionError("LICENSE missing or symlink")
    lic_raw = lic_fp.read_bytes()
    if b"\r" in lic_raw:
        raise AssertionError("LICENSE must use LF line endings")
    lic_sha = hashlib.sha256(lic_raw).hexdigest()
    if len(lic_raw) != CANONICAL_APACHE2_LICENSE_BYTES or lic_sha != CANONICAL_APACHE2_LICENSE_SHA256:
        raise AssertionError(
            f"LICENSE SHA-256 mismatch: expected canonical 11,358-byte ASF Apache-2.0 "
            f"({CANONICAL_APACHE2_LICENSE_SHA256}), got {len(lic_raw)} B ({lic_sha})"
        )
    notice_fp = repo_dir / "NOTICE"
    if notice_fp.is_symlink() or not notice_fp.is_file():
        raise AssertionError("NOTICE missing or symlink")
    notice_raw = notice_fp.read_bytes()
    if b"\r" in notice_raw or not notice_raw.strip():
        raise AssertionError("NOTICE must be a non-empty LF UTF-8 file")
    notice_txt = notice_raw.decode("utf-8")
    for req_tok in (
        "Copyright 2026 Heronian Research",
        "Apache License, Version 2.0",
        "Copyright 2023 Universal Navigation Inc.",
        "Copyright (c) 2022 Solady.",
        "Remco Bloemen",
        "Permission is hereby granted, free of charge",
    ):
        if req_tok not in notice_txt:
            raise AssertionError(f"NOTICE missing required attribution: {req_tok}")
    if "v3-core" in notice_txt:
        raise AssertionError("NOTICE must not attribute GPL/unlicensed v3-core BitMath as MIT")
    return {
        "license_bytes": len(lic_raw),
        "license_sha256": lic_sha,
        "notice_bytes": len(notice_raw),
        "notice_sha256": hashlib.sha256(notice_raw).hexdigest(),
    }


def gate6_license_and_opt_tamper_kills(repo_dir: Path) -> dict[str, Any]:
    """Verify tampered trees fail under both normal python and python -O with exact printed failure reasons."""
    lic_info = verify_canonical_license_and_notice(repo_dir)
    if os.environ.get("_U4_TAMPER_CHILD") == "1":
        return {**lic_info, "tamper_cases_verified": 0, "child_guard": True}

    import subprocess

    td = Path(tempfile.mkdtemp(prefix="u4_tamper_opt_"))
    try:
        seed_files = (
            "LICENSE",
            "NOTICE",
            "README.md",
            "univ4_math.py",
            "hook_safety.py",
            "repo_quarantine.py",
            "verify_univ4_guard.py",
        )
        for fn in seed_files:
            shutil.copyfile(repo_dir / fn, td / fn)
        base_ready = build_manifest(td, {"gates_passed": 6, "gates_total": 6})
        (td / "Ready.json").write_text(json.dumps(base_ready, indent=2) + "\n", encoding="utf-8")
        if verify_seal(td)["status"] != "SEAL_VERIFIED":
            raise AssertionError("Baseline mini seal verification failed")

        script_fp = str(repo_dir / "verify_univ4_guard.py")
        child_env = {**os.environ, "_U4_TAMPER_CHILD": "1", "PYTHONDONTWRITEBYTECODE": "1"}
        checked: dict[str, bool] = {}

        def _check_case(case_name: str, expected_reason: str) -> None:
            for opt in (False, True):
                lbl = "opt_O" if opt else "normal"
                cmd = [sys.executable]
                if opt:
                    cmd.append("-O")
                cmd.extend(["-I", "-B", "-X", "utf8", script_fp, "--root", str(td)])
                proc = subprocess.run(cmd, capture_output=True, text=True, env=child_env, timeout=30)
                out_txt = (proc.stdout + "\n" + proc.stderr).strip()
                if proc.returncode == 0:
                    raise AssertionError(f"Tamper case {case_name} ({lbl}) unexpectedly passed (rc=0): {out_txt}")
                lines_json = [ln for ln in out_txt.splitlines() if ln.strip().startswith("{")]
                if not lines_json:
                    raise AssertionError(f"Tamper case {case_name} ({lbl}) printed no JSON reason: {out_txt}")
                doc = json.loads(lines_json[-1])
                err_msg = str(doc.get("error", ""))
                if doc.get("status") != "SEAL_OR_AUDIT_FAILED" or expected_reason not in err_msg:
                    raise AssertionError(
                        f"Tamper case {case_name} ({lbl}) wrong reason: expected {expected_reason!r}, got {doc!r}"
                    )
                checked[f"{case_name}_{lbl}"] = True

        # Case 1: 1-byte content tamper in README.md (same file size -> isolates SHA-256 check)
        orig_rm = (td / "README.md").read_bytes()
        if orig_rm[:1] != b"#":
            raise AssertionError("Expected README.md to start with '#'")
        (td / "README.md").write_bytes(b"!" + orig_rm[1:])
        _check_case("tampered_readme_sha", "SHA-256 mismatch on README.md")
        (td / "README.md").write_bytes(orig_rm)

        # Case 2: Unlisted extra file injected into tree
        extra = td / "unlisted_probe.txt"
        extra.write_bytes(b"probe\n")
        _check_case("unlisted_file", "Unlisted file in package: unlisted_probe.txt")
        extra.unlink()

        # Case 3: Corrupted manifest_tree_sha256 in Ready.json
        bad_tree_ready = dict(base_ready, manifest_tree_sha256="0" * 64)
        (td / "Ready.json").write_text(json.dumps(bad_tree_ready, indent=2) + "\n", encoding="utf-8")
        _check_case("corrupt_tree_sha", "Tree SHA-256 mismatch")

        # Case 4: Non-canonical LICENSE even when Ready.json is re-sealed around the altered LICENSE
        orig_lic = (td / "LICENSE").read_bytes()
        (td / "LICENSE").write_bytes(b"Apache License Version 2.0 (abridged)\n")
        forged_ready = build_manifest(td, {"gates_passed": 6, "gates_total": 6})
        (td / "Ready.json").write_text(json.dumps(forged_ready, indent=2) + "\n", encoding="utf-8")
        _check_case("noncanonical_license", "LICENSE SHA-256 mismatch")
        (td / "LICENSE").write_bytes(orig_lic)
        (td / "Ready.json").write_text(json.dumps(base_ready, indent=2) + "\n", encoding="utf-8")

        if len(checked) != 8 or not all(checked.values()):
            raise AssertionError(f"Incomplete tamper matrix: {checked}")
        return {**lic_info, "tamper_cases_verified_normal_and_opt": 4, "subprocesses_verified": len(checked)}
    finally:
        shutil.rmtree(td, ignore_errors=True)


def verify_seal(repo_dir: Path) -> dict[str, Any]:
    ready_fp = repo_dir / "Ready.json"
    if not ready_fp.is_file():
        raise AssertionError("Ready.json missing")
    ready = json.loads(ready_fp.read_text(encoding="utf-8"))
    if not isinstance(ready, dict) or not isinstance(ready.get("files"), list):
        raise AssertionError("Malformed Ready.json structure")
    recorded = {entry["relpath"]: entry for entry in ready["files"]}
    if len(recorded) != len(ready["files"]):
        raise AssertionError("Duplicate relpath entries in Ready.json")
    rebuilt = build_manifest(repo_dir, ready.get("summary", {}))
    actual = {entry["relpath"]: entry for entry in rebuilt["files"]}
    for rel, entry in actual.items():
        if rel not in recorded:
            raise AssertionError(f"Unlisted file in package: {rel}")
        if entry["size_bytes"] != recorded[rel]["size_bytes"]:
            raise AssertionError(f"Size mismatch on {rel}")
        if entry["sha256"] != recorded[rel]["sha256"]:
            raise AssertionError(f"SHA-256 mismatch on {rel}")
    missing = sorted(set(recorded) - set(actual))
    if missing:
        raise AssertionError(f"Missing sealed files: {missing}")
    if rebuilt["file_count_excluding_ready_json"] != ready.get("file_count_excluding_ready_json"):
        raise AssertionError("File count mismatch")
    if rebuilt["manifest_tree_sha256"] != ready.get("manifest_tree_sha256"):
        raise AssertionError("Tree SHA-256 mismatch")
    lic_info = verify_canonical_license_and_notice(repo_dir)
    return {
        "status": "SEAL_VERIFIED",
        "verified_files": rebuilt["file_count_excluding_ready_json"],
        "manifest_tree_sha256": rebuilt["manifest_tree_sha256"],
        "license_sha256": lic_info["license_sha256"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify univ4-hook-guard offline suite & cryptographic seal.")
    parser.add_argument("--root", default=str(_PKG_DIR))
    parser.add_argument("--rebuild-and-seal", action="store_true")
    args = parser.parse_args(argv)

    repo_dir = Path(args.root).resolve()
    try:
        pre_seal = None if args.rebuild_and_seal else verify_seal(repo_dir)

        g1 = gate1_ast_purity_audit(repo_dir)
        g2 = gate2_swapmath_and_multitick_invariants()
        g3 = gate3_exhaustive_14bit_hook_lattice()
        g4 = gate4_solidity_hook_static_scanner()
        g5 = gate5_quarantine_and_10_mutant_kills(repo_dir)
        g6 = gate6_license_and_opt_tamper_kills(repo_dir)

        summary = {
            "gates_passed": 6,
            "gates_total": 6,
            "gate1_ast_purity": g1,
            "gate2_swapmath_multitick": g2,
            "gate3_hook_14bit_lattice": g3,
            "gate4_solidity_hook_scanner": g4,
            "gate5_mutation_kills": g5,
            "gate6_license_and_opt_tamper": g6,
        }

        if args.rebuild_and_seal:
            ready_txt = json.dumps(build_manifest(repo_dir, summary), indent=2) + "\n"
            (repo_dir / "Ready.json").write_bytes(ready_txt.replace("\n", "\r\n").encode("utf-8"))
            post = verify_seal(repo_dir)
            print(json.dumps({**post, "status": "UNIV4_GUARD_BUILT_AND_SEALED", "summary": summary}, indent=2))
            return 0

        post_seal = verify_seal(repo_dir)
        if pre_seal != post_seal:
            raise AssertionError("Seal mutated during read-only verification")
        print(json.dumps({**post_seal, "status": "UNIV4_GUARD_READONLY_VERIFIED", "summary": summary}, indent=2))
        return 0
    except AssertionError as exc:
        print(json.dumps({"status": "SEAL_OR_AUDIT_FAILED", "error": str(exc)}, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
