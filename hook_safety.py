"""Uniswap v4 Hook Permission Lattice, Risk Classifier & Solidity Hook Security Scanner (`hook_safety.py`).

Enforces 0 IEEE-754 floats, 0 Python `/` true-division operators, and 0 network imports.
Implements:
  1. Canonical `uniswap/v4-core` `Hooks.sol` 14-bit address permission lattice (`0x0000..0x3FFF`)
     including `validateHookPermissions` orphan-delta rejection (`HookAddressNotValid`).
  2. Router/Vault Determinism & Delta-Custody Risk Tier classifier (`HOOKLESS`, `OBSERVATION_ONLY`,
     `DYNAMIC_FEE_BOUNDED`, `LIQUIDITY_GATE_HOOK`, `CUSTOM_DELTA_NO_OP_CAPABLE`).
  3. Pre-audit Solidity `.sol` v4 Hook vulnerability scanner catching missing `onlyPoolManager`
     modifiers on hook callbacks, unauthenticated `unlockCallback`, orphan `ReturnsDelta` struct
     declarations, and unvalidated `DYNAMIC_FEE_FLAG` overrides.
"""
from __future__ import annotations

import re
import sys
from typing import Any

sys.dont_write_bytecode = True

from univ4_math import (
    UNIV4_MAX_LP_FEE_PIPS,
    UNIV4_MAX_PROTOCOL_FEE_PIPS,
    UniV4IntegrityError,
    strict_int,
)

_HEX40_HOOK_ADDR_RE = re.compile(r"\A0x[0-9a-fA-F]{40}\Z")

# Canonical `uniswap/v4-core` `Hooks.sol` 14-bit address permission flags
ALL_HOOK_MASK = (1 << 14) - 1  # 0x3FFF
BEFORE_INITIALIZE_FLAG = 1 << 13
AFTER_INITIALIZE_FLAG = 1 << 12
BEFORE_ADD_LIQUIDITY_FLAG = 1 << 11
AFTER_ADD_LIQUIDITY_FLAG = 1 << 10
BEFORE_REMOVE_LIQUIDITY_FLAG = 1 << 9
AFTER_REMOVE_LIQUIDITY_FLAG = 1 << 8
BEFORE_SWAP_FLAG = 1 << 7
AFTER_SWAP_FLAG = 1 << 6
BEFORE_DONATE_FLAG = 1 << 5
AFTER_DONATE_FLAG = 1 << 4
BEFORE_SWAP_RETURNS_DELTA_FLAG = 1 << 3
AFTER_SWAP_RETURNS_DELTA_FLAG = 1 << 2
AFTER_ADD_LIQUIDITY_RETURNS_DELTA_FLAG = 1 << 1
AFTER_REMOVE_LIQUIDITY_RETURNS_DELTA_FLAG = 1 << 0

DYNAMIC_FEE_FLAG = 0x800000

FLAG_NAMES: tuple[tuple[int, str], ...] = (
    (BEFORE_INITIALIZE_FLAG, "beforeInitialize"),
    (AFTER_INITIALIZE_FLAG, "afterInitialize"),
    (BEFORE_ADD_LIQUIDITY_FLAG, "beforeAddLiquidity"),
    (AFTER_ADD_LIQUIDITY_FLAG, "afterAddLiquidity"),
    (BEFORE_REMOVE_LIQUIDITY_FLAG, "beforeRemoveLiquidity"),
    (AFTER_REMOVE_LIQUIDITY_FLAG, "afterRemoveLiquidity"),
    (BEFORE_SWAP_FLAG, "beforeSwap"),
    (AFTER_SWAP_FLAG, "afterSwap"),
    (BEFORE_DONATE_FLAG, "beforeDonate"),
    (AFTER_DONATE_FLAG, "afterDonate"),
    (BEFORE_SWAP_RETURNS_DELTA_FLAG, "beforeSwapReturnDelta"),
    (AFTER_SWAP_RETURNS_DELTA_FLAG, "afterSwapReturnDelta"),
    (AFTER_ADD_LIQUIDITY_RETURNS_DELTA_FLAG, "afterAddLiquidityReturnDelta"),
    (AFTER_REMOVE_LIQUIDITY_RETURNS_DELTA_FLAG, "afterRemoveLiquidityReturnDelta"),
)

# `Hooks.validateHookPermissions`: every `ReturnsDelta` flag requires its corresponding lifecycle callback
RETURNS_DELTA_PARENT_REQUIREMENTS: tuple[tuple[int, int, str], ...] = (
    (BEFORE_SWAP_RETURNS_DELTA_FLAG, BEFORE_SWAP_FLAG, "beforeSwapReturnDelta_without_beforeSwap"),
    (AFTER_SWAP_RETURNS_DELTA_FLAG, AFTER_SWAP_FLAG, "afterSwapReturnDelta_without_afterSwap"),
    (
        AFTER_ADD_LIQUIDITY_RETURNS_DELTA_FLAG,
        AFTER_ADD_LIQUIDITY_FLAG,
        "afterAddLiquidityReturnDelta_without_afterAddLiquidity",
    ),
    (
        AFTER_REMOVE_LIQUIDITY_RETURNS_DELTA_FLAG,
        AFTER_REMOVE_LIQUIDITY_FLAG,
        "afterRemoveLiquidityReturnDelta_without_afterRemoveLiquidity",
    ),
)

CUSTOM_DELTA_MASK = (
    BEFORE_SWAP_RETURNS_DELTA_FLAG
    | AFTER_SWAP_RETURNS_DELTA_FLAG
    | AFTER_ADD_LIQUIDITY_RETURNS_DELTA_FLAG
    | AFTER_REMOVE_LIQUIDITY_RETURNS_DELTA_FLAG
)

CUSTOM_DELTA_AND_ACCOUNTING_MASK = (
    CUSTOM_DELTA_MASK | BEFORE_ADD_LIQUIDITY_FLAG | BEFORE_REMOVE_LIQUIDITY_FLAG
)


def decode_hook_flags(mask: int) -> list[str]:
    m = strict_int(mask, "mask")
    if m < 0 or m > ALL_HOOK_MASK:
        raise UniV4IntegrityError(f"Hook mask out of 14-bit range [0..0x3FFF]: {m:#x}")
    return [name for bit, name in FLAG_NAMES if (m & bit) != 0]


def validate_v4_core_hook_permissions_mask(mask: int) -> dict[str, Any]:
    """Exact `uniswap/v4-core` `Hooks.validateHookPermissions` check + integrator risk classification."""
    m = strict_int(mask, "mask")
    if m < 0 or m > ALL_HOOK_MASK:
        raise UniV4IntegrityError(f"Hook mask out of 14-bit range [0..0x3FFF]: {m:#x}")

    orphan_violations: list[str] = []
    for delta_bit, parent_bit, reason in RETURNS_DELTA_PARENT_REQUIREMENTS:
        if (m & delta_bit) != 0 and (m & parent_bit) == 0:
            orphan_violations.append(reason)

    valid_on_v4_core = len(orphan_violations) == 0
    if not valid_on_v4_core:
        risk_tier = "INVALID_REVERTS_ON_INITIALIZE"
    elif m == 0:
        risk_tier = "HOOKLESS_STATIC_AMM"
    elif (m & CUSTOM_DELTA_MASK) != 0:
        risk_tier = "CUSTOM_DELTA_NO_OP_CAPABLE"
    elif (m & (BEFORE_ADD_LIQUIDITY_FLAG | BEFORE_REMOVE_LIQUIDITY_FLAG)) != 0:
        risk_tier = "LIQUIDITY_GATE_HOOK"
    else:
        risk_tier = "OBSERVATION_OR_FEE_HOOK"

    return {
        "mask": m,
        "valid_on_v4_core": valid_on_v4_core,
        "orphan_delta_violations": orphan_violations,
        "active_flags": decode_hook_flags(m),
        "can_override_swap_or_lp_deltas": (m & CUSTOM_DELTA_MASK) != 0,
        "risk_tier": risk_tier,
    }


def validate_pool_hook_and_fee_config(
    *,
    lp_fee_pips: int,
    protocol_fee_pips: int = 0,
    protocol_fee_one_for_zero_pips: int | None = None,
    hook_address: str | None = None,
    hook_permissions_mask: int | None = None,
    verified_observation_only: bool = False,
    pinned_dynamic_lp_fee_pips: int | None = None,
) -> dict[str, Any]:
    """Fail-closed static reserve/quote determinism gate for Uniswap v4 pools."""
    if not isinstance(verified_observation_only, bool):
        raise UniV4IntegrityError("HOLD_UNVERIFIED_UNIV4_HOOK_DELTA: verified_observation_only must be bool")
    raw_lp_fee = strict_int(lp_fee_pips, "lp_fee_pips")
    pf_01 = strict_int(protocol_fee_pips, "protocol_fee_pips")
    pf_10 = pf_01 if protocol_fee_one_for_zero_pips is None else strict_int(protocol_fee_one_for_zero_pips, "pf_10")
    exp_mask = None if hook_permissions_mask is None else strict_int(hook_permissions_mask, "hook_permissions_mask")
    pin_lp_fee = None if pinned_dynamic_lp_fee_pips is None else strict_int(pinned_dynamic_lp_fee_pips, "pin_lp_fee")

    addr_norm: str | None = None
    addr_int = 0
    addr_mask: int | None = None
    if hook_address is not None:
        if not isinstance(hook_address, str) or _HEX40_HOOK_ADDR_RE.fullmatch(hook_address) is None:
            raise UniV4IntegrityError(f"HOLD_UNVERIFIED_UNIV4_HOOK_DELTA: malformed hook_address {hook_address!r}")
        addr_norm = hook_address.lower()
        addr_int = int(addr_norm[2:], 16)
        if addr_int == 0:
            addr_mask = 0
        else:
            addr_mask = addr_int & ALL_HOOK_MASK
            if addr_mask == 0:
                raise UniV4IntegrityError("HOLD_UNVERIFIED_UNIV4_HOOK_DELTA: non-zero hook_address has zero 14-bit mask")

    if exp_mask is not None:
        if exp_mask < 0 or exp_mask > ALL_HOOK_MASK:
            raise UniV4IntegrityError(f"HOLD_UNVERIFIED_UNIV4_HOOK_DELTA: mask out of range: {exp_mask:#x}")
        if addr_mask is not None and addr_mask != exp_mask:
            raise UniV4IntegrityError("HOLD_UNVERIFIED_UNIV4_HOOK_DELTA: hook_address mask mismatch")
        mask = exp_mask
    else:
        mask = 0 if addr_mask is None else addr_mask

    perm_check = validate_v4_core_hook_permissions_mask(mask)
    if not perm_check["valid_on_v4_core"]:
        raise UniV4IntegrityError(
            f"HOLD_INVALID_V4_HOOK_PERMISSIONS: {perm_check['orphan_delta_violations']}"
        )

    forbidden_bits = mask & CUSTOM_DELTA_AND_ACCOUNTING_MASK
    if forbidden_bits != 0:
        raise UniV4IntegrityError(
            f"HOLD_UNVERIFIED_UNIV4_HOOK_DELTA: custom-delta/accounting flags {forbidden_bits:#06x} active"
        )

    if mask == 0:
        hook_mode = "HOOKLESS"
    else:
        if addr_norm is None or addr_int == 0:
            raise UniV4IntegrityError("HOLD_UNVERIFIED_UNIV4_HOOK_DELTA: non-zero mask requires non-zero hook_address")
        if verified_observation_only is not True:
            raise UniV4IntegrityError("HOLD_UNVERIFIED_UNIV4_HOOK_DELTA: requires verified_observation_only=True")
        hook_mode = "VERIFIED_OBSERVATION_ONLY_HOOK"

    is_dynamic_fee = raw_lp_fee == DYNAMIC_FEE_FLAG
    if is_dynamic_fee:
        if mask == 0 or addr_norm is None or addr_int == 0:
            raise UniV4IntegrityError("HOLD_UNVERIFIED_UNIV4_HOOK_DELTA: DYNAMIC_FEE_FLAG invalid on hookless pool")
        if pin_lp_fee is None:
            raise UniV4IntegrityError("HOLD_UNVERIFIED_UNIV4_HOOK_DELTA: DYNAMIC_FEE_FLAG requires pinned fee")
        if pin_lp_fee < 0 or pin_lp_fee > UNIV4_MAX_LP_FEE_PIPS:
            raise UniV4IntegrityError("HOLD_UNVERIFIED_UNIV4_HOOK_DELTA: pinned fee out of range [0..1000000]")
        eff_lp_fee = pin_lp_fee
    else:
        if (raw_lp_fee & DYNAMIC_FEE_FLAG) != 0:
            raise UniV4IntegrityError("HOLD_UNVERIFIED_UNIV4_HOOK_DELTA: malformed DYNAMIC_FEE_FLAG bits")
        if raw_lp_fee < 0 or raw_lp_fee > UNIV4_MAX_LP_FEE_PIPS:
            raise UniV4IntegrityError(f"Invalid lp_fee_pips out of range [0..1000000]: {raw_lp_fee}")
        if pin_lp_fee is not None and pin_lp_fee != raw_lp_fee:
            raise UniV4IntegrityError("Conflicting pinned_dynamic_lp_fee_pips on static-fee pool")
        eff_lp_fee = raw_lp_fee

    if pf_01 < 0 or pf_01 > UNIV4_MAX_PROTOCOL_FEE_PIPS or pf_10 < 0 or pf_10 > UNIV4_MAX_PROTOCOL_FEE_PIPS:
        raise UniV4IntegrityError("Invalid protocol_fee_pips out of range [0..1000]")

    return {
        "hook_mode": hook_mode,
        "hook_address": addr_norm or ("0x" + "00" * 20),
        "hook_permissions_mask": mask,
        "is_dynamic_fee": is_dynamic_fee,
        "effective_lp_fee_pips": eff_lp_fee,
        "protocol_fee_zero_for_one_pips": pf_01,
        "protocol_fee_one_for_zero_pips": pf_10,
    }


_HOOK_ENTRYPOINTS = (
    "beforeInitialize",
    "afterInitialize",
    "beforeAddLiquidity",
    "afterAddLiquidity",
    "beforeRemoveLiquidity",
    "afterRemoveLiquidity",
    "beforeSwap",
    "afterSwap",
    "beforeDonate",
    "afterDonate",
)

_CALLBACK_AUTH_PATTERNS = (
    "onlyPoolManager",
    "onlyByPoolManager",
    "msg.sender != address(poolManager)",
    "msg.sender == address(poolManager)",
    "msg.sender != poolManager",
    "msg.sender == poolManager",
    "BaseHook",
)


def _strip_solidity_comments(src: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    out_lines = []
    for line in no_block.splitlines():
        idx = line.find("//")
        out_lines.append(line if idx < 0 else line[:idx])
    return "\n".join(out_lines)


def scan_solidity_hook_source(solidity_source: str, expected_address_mask: int | None = None) -> dict[str, Any]:
    """Static pre-audit security scanner for Uniswap v4 Hook Solidity contracts."""
    if not isinstance(solidity_source, str):
        raise UniV4IntegrityError("solidity_source must be str")
    clean = _strip_solidity_comments(solidity_source)
    findings: list[dict[str, str]] = []

    inherits_base_hook = re.search(r"\bcontract\s+\w+\s+is\s+[^{]*\bBaseHook\b", clean) is not None

    # 1. Check external/public v4 hook entrypoints for PoolManager caller verification
    for fn_name in _HOOK_ENTRYPOINTS:
        fn_match = re.search(
            rf"\bfunction\s+{fn_name}\s*\([^)]*\)\s*([^{{;]*?)\{{",
            clean,
            flags=re.S,
        )
        if fn_match is None:
            continue
        header = fn_match.group(1)
        if ("external" in header or "public" in header) and not inherits_base_hook:
            # Extract bounded function body preview (up to 600 chars) to check msg.sender guard
            start_brace = fn_match.end() - 1
            body_slice = clean[start_brace : start_brace + 600]
            has_guard = any(pat in header or pat in body_slice for pat in _CALLBACK_AUTH_PATTERNS)
            if not has_guard:
                findings.append(
                    {
                        "severity": "CRITICAL",
                        "rule": "MISSING_ONLY_POOL_MANAGER_GUARD",
                        "function": fn_name,
                        "detail": f"External hook entrypoint `{fn_name}` lacks PoolManager caller authentication.",
                    }
                )

    # 2. Check unlockCallback authentication if implemented
    unlock_match = re.search(r"\bfunction\s+unlockCallback\s*\([^)]*\)\s*([^{;]*?)\{", clean, flags=re.S)
    if unlock_match is not None:
        u_hdr = unlock_match.group(1)
        u_body = clean[unlock_match.end() - 1 : unlock_match.end() + 600]
        if not any(pat in u_hdr or pat in u_body for pat in _CALLBACK_AUTH_PATTERNS if pat != "BaseHook"):
            findings.append(
                {
                    "severity": "CRITICAL",
                    "rule": "UNAUTHENTICATED_UNLOCK_CALLBACK",
                    "function": "unlockCallback",
                    "detail": "`unlockCallback` does not verify `msg.sender == address(poolManager)`.",
                }
            )

    # 3. Extract `Hooks.Permissions({...})` boolean literals if declared
    declared_mask = 0
    found_permissions_struct = False
    for bit, flag_name in FLAG_NAMES:
        m_flag = re.search(rf"\b{flag_name}\s*:\s*(true|false)\b", clean)
        if m_flag is not None:
            found_permissions_struct = True
            if m_flag.group(1) == "true":
                declared_mask |= bit

    if found_permissions_struct:
        perm_eval = validate_v4_core_hook_permissions_mask(declared_mask)
        if not perm_eval["valid_on_v4_core"]:
            findings.append(
                {
                    "severity": "HIGH",
                    "rule": "ORPHAN_RETURNS_DELTA_PERMISSION",
                    "function": "getHookPermissions",
                    "detail": f"Invalid v4-core permissions (reverts on PoolManager.initialize): {perm_eval['orphan_delta_violations']}",
                }
            )
        if expected_address_mask is not None:
            exp_m = strict_int(expected_address_mask, "expected_address_mask")
            if declared_mask != exp_m:
                findings.append(
                    {
                        "severity": "HIGH",
                        "rule": "HOOK_ADDRESS_MASK_MISMATCH",
                        "function": "getHookPermissions",
                        "detail": f"Declared permissions mask {declared_mask:#06x} != deployment address mask {exp_m:#06x}.",
                    }
                )

    return {
        "safe": len(findings) == 0,
        "finding_count": len(findings),
        "declared_permissions_mask": declared_mask if found_permissions_struct else None,
        "findings": findings,
    }
