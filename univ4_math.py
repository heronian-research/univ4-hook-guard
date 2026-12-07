"""Pure-Integer 256-Bit EVM Reference Math for Uniswap v4 (`univ4_math.py`).

Enforces 0 IEEE-754 floats, 0 Python `/` true-division operators, and 0 network imports.
Implements canonical `uniswap/v4-core` `FullMath`, `TickMath`, `SqrtPriceMath`,
`ProtocolFeeLibrary`, `SwapMath`, and 256-tick `TickBitmap` multi-tick `Pool.swap` traversal.
"""
from __future__ import annotations

import bisect
import sys
from typing import Any

sys.dont_write_bytecode = True

MAX_UINT256 = (1 << 256) - 1
MAX_UINT160 = (1 << 160) - 1
MAX_UINT128 = (1 << 128) - 1
MIN_INT128 = -(1 << 127)
MAX_INT128 = (1 << 127) - 1
MIN_INT256 = -(1 << 255)
MAX_INT256 = (1 << 255) - 1

UNIV4_MAX_EXACT_IN_SPECIFIED = 1 << 255
UNIV4_Q96 = 1 << 96
UNIV4_MIN_TICK = -887_272
UNIV4_MAX_TICK = 887_272
UNIV4_MIN_TICK_SPACING = 1
UNIV4_MAX_TICK_SPACING = 32_767
UNIV4_MIN_SQRT_PRICE = 4295128739
UNIV4_MAX_SQRT_PRICE = 1461446703485210103287273052203988822378723970342
UNIV4_FEE_PIPS = 1_000_000
UNIV4_MAX_LP_FEE_PIPS = 1_000_000
UNIV4_MAX_PROTOCOL_FEE_PIPS = 1_000
UNIV4_MAX_BALANCE_DELTA_IN = 1 << 127
UNIV4_MAX_BALANCE_DELTA_OUT = MAX_INT128

_TICK_MATH_MAGICS: tuple[tuple[int, int], ...] = (
    (0x2, 0xFFF97272373D413259A46990580E213A),
    (0x4, 0xFFF2E50F5F656932EF12357CF3C7FDCC),
    (0x8, 0xFFE5CACA7E10E4E61C3624EAA0941CD0),
    (0x10, 0xFFCB9843D60F6159C9DB58835C926644),
    (0x20, 0xFF973B41FA98C081472E6896DFB254C0),
    (0x40, 0xFF2EA16466C96A3843EC78B326B52861),
    (0x80, 0xFE5DEE046A99A2A811C461F1969C3053),
    (0x100, 0xFCBE86C7900A88AEDCFFC83B479AA3A4),
    (0x200, 0xF987A7253AC413176F2B074CF7815E54),
    (0x400, 0xF3392B0822B70005940C7A398E4B70F3),
    (0x800, 0xE7159475A2C29B7443B29C7FA6E889D9),
    (0x1000, 0xD097F3BDFD2022B8845AD8F792AA5825),
    (0x2000, 0xA9F746462D870FDF8A65DC1F90E061E5),
    (0x4000, 0x70D869A156D2A1B890BB3DF62BAF32F7),
    (0x8000, 0x31BE135F97D08FD981231505542FCFA6),
    (0x10000, 0x9AA508B5B7A84E1C677DE54F3E99BC9),
    (0x20000, 0x5D6AF8DEDB81196699C329225EE604),
    (0x40000, 0x2216E584F5FA1EA926041BEDFE98),
    (0x80000, 0x48A170391F7DC42444E8FA2),
)


class UniV4IntegrityError(ValueError):
    """Raised on any invalid domain input, overflow, or unsafe hook configuration."""


def strict_int(val: Any, label: str = "int") -> int:
    if not isinstance(val, int) or isinstance(val, bool):
        raise UniV4IntegrityError(f"Non-integer input in {label}: got {type(val).__name__}")
    return val


def u256(val: int, label: str = "uint256") -> int:
    v = strict_int(val, label)
    if v < 0 or v > MAX_UINT256:
        raise UniV4IntegrityError(f"EVM uint256 bounds exceeded in {label}: {v}")
    return v


def floor_div(num: int, den: int) -> int:
    n = strict_int(num, "floor_div.num")
    d = strict_int(den, "floor_div.den")
    if n < 0 or d <= 0:
        raise UniV4IntegrityError(f"floor_div requires num >= 0 and den > 0, got ({n}, {d})")
    return n // d


def ceil_div(num: int, den: int) -> int:
    n = strict_int(num, "ceil_div.num")
    d = strict_int(den, "ceil_div.den")
    if n < 0 or d <= 0:
        raise UniV4IntegrityError(f"ceil_div requires num >= 0 and den > 0, got ({n}, {d})")
    if n == 0:
        return 0
    return ((n - 1) // d) + 1


class UniswapV4PoolTwin:
    """Exact 256-bit Q64.96 Uniswap v4 concentrated-liquidity & hook-gated pool twin."""

    def __init__(
        self,
        sqrt_price_x96: int,
        liquidity: int,
        *,
        lp_fee_pips: int = 3_000,
        protocol_fee_pips: int = 0,
        protocol_fee_one_for_zero_pips: int | None = None,
        tick: int | None = None,
        tick_spacing: int = 60,
        initialized_ticks: tuple[tuple[int, int], ...] | list[tuple[int, int]] = (),
        hook_address: str | None = None,
        hook_permissions_mask: int | None = None,
        verified_observation_only_hook: bool = False,
        pinned_dynamic_lp_fee_pips: int | None = None,
    ) -> None:
        from hook_safety import validate_pool_hook_and_fee_config

        gate_res = validate_pool_hook_and_fee_config(
            lp_fee_pips=lp_fee_pips,
            protocol_fee_pips=protocol_fee_pips,
            protocol_fee_one_for_zero_pips=protocol_fee_one_for_zero_pips,
            hook_address=hook_address,
            hook_permissions_mask=hook_permissions_mask,
            verified_observation_only=verified_observation_only_hook,
            pinned_dynamic_lp_fee_pips=pinned_dynamic_lp_fee_pips,
        )
        sp = strict_int(sqrt_price_x96, "sqrt_price_x96")
        if sp < UNIV4_MIN_SQRT_PRICE or sp >= UNIV4_MAX_SQRT_PRICE:
            raise UniV4IntegrityError(
                f"UNIV4_INVALID_SQRT_PRICE: sqrt_price_x96={sp} outside [{UNIV4_MIN_SQRT_PRICE}, {UNIV4_MAX_SQRT_PRICE})"
            )
        liq = strict_int(liquidity, "liquidity")
        if liq < 0 or liq > MAX_UINT128:
            raise UniV4IntegrityError(f"UNIV4_INVALID_LIQUIDITY: liquidity={liq} outside uint128")
        ts = strict_int(tick_spacing, "tick_spacing")
        if ts < UNIV4_MIN_TICK_SPACING or ts > UNIV4_MAX_TICK_SPACING:
            raise UniV4IntegrityError(f"UNIV4_INVALID_TICK_SPACING: {ts}")

        implied_tick = self.get_tick_at_sqrt_price(sp)
        if tick is not None:
            tk = strict_int(tick, "tick")
            valid_boundary_minus_one = (
                tk == implied_tick - 1
                and tk >= UNIV4_MIN_TICK
                and (implied_tick % ts) == 0
                and self.get_sqrt_price_at_tick(implied_tick) == sp
            )
            if tk != implied_tick and not valid_boundary_minus_one:
                raise UniV4IntegrityError(
                    f"UNIV4_TICK_PRICE_MISMATCH: tick={tk} != implied_tick={implied_tick} for sqrt_price_x96={sp}"
                )
            eff_tick = tk
        else:
            eff_tick = implied_tick

        self.sqrt_price_x96 = sp
        self.liquidity = liq
        self.tick = eff_tick
        self.tick_spacing = ts
        self.lp_fee_pips = int(lp_fee_pips)
        self.effective_lp_fee_pips = int(gate_res["effective_lp_fee_pips"])
        self.protocol_fee_zero_for_one_pips = int(gate_res["protocol_fee_zero_for_one_pips"])
        self.protocol_fee_one_for_zero_pips = int(gate_res["protocol_fee_one_for_zero_pips"])
        self.hook_address = str(gate_res["hook_address"])
        self.hook_permissions_mask = int(gate_res["hook_permissions_mask"])
        self.hook_mode = str(gate_res["hook_mode"])
        self.verified_observation_only_hook = bool(verified_observation_only_hook)

        tick_map: dict[int, int] = {}
        for item in initialized_ticks:
            t_idx = strict_int(item[0], "initialized_ticks.tick")
            l_net = strict_int(item[1], "initialized_ticks.liquidity_net")
            if t_idx < UNIV4_MIN_TICK or t_idx > UNIV4_MAX_TICK:
                raise UniV4IntegrityError(f"UNIV4_TICK_OUT_OF_BOUNDS: {t_idx}")
            if t_idx % ts != 0:
                raise UniV4IntegrityError(f"UNIV4_UNALIGNED_INITIALIZED_TICK: tick={t_idx} spacing={ts}")
            if l_net < MIN_INT128 or l_net > MAX_INT128:
                raise UniV4IntegrityError(f"UNIV4_LIQUIDITY_NET_OUT_OF_INT128: {l_net}")
            if t_idx in tick_map:
                raise UniV4IntegrityError(f"UNIV4_DUPLICATE_INITIALIZED_TICK: {t_idx}")
            tick_map[t_idx] = l_net

        self.tick_liquidity_net: dict[int, int] = dict(sorted(tick_map.items()))
        self.sorted_initialized_ticks: tuple[int, ...] = tuple(self.tick_liquidity_net.keys())

    @staticmethod
    def mul_div_down(a: int, b: int, denominator: int) -> int:
        ua = u256(a, "mul_div_down.a")
        ub = u256(b, "mul_div_down.b")
        ud_raw = strict_int(denominator, "mul_div_down.denominator")
        if ud_raw <= 0:
            raise UniV4IntegrityError(f"UNIV4_MULDIV_OVERFLOW: denominator={denominator} <= 0")
        ud = u256(ud_raw, "mul_div_down.denominator")
        res = floor_div(ua * ub, ud)
        if res > MAX_UINT256:
            raise UniV4IntegrityError(f"UNIV4_MULDIV_OVERFLOW: mul_div_down result {res} > MAX_UINT256")
        return res

    @staticmethod
    def mul_div_up(a: int, b: int, denominator: int) -> int:
        ua = u256(a, "mul_div_up.a")
        ub = u256(b, "mul_div_up.b")
        ud_raw = strict_int(denominator, "mul_div_up.denominator")
        if ud_raw <= 0:
            raise UniV4IntegrityError(f"UNIV4_MULDIV_OVERFLOW: denominator={denominator} <= 0")
        ud = u256(ud_raw, "mul_div_up.denominator")
        res = ceil_div(ua * ub, ud)
        if res > MAX_UINT256:
            raise UniV4IntegrityError(f"UNIV4_MULDIV_OVERFLOW: mul_div_up result {res} > MAX_UINT256")
        return res

    @staticmethod
    def get_sqrt_price_at_tick(tick: int) -> int:
        tk = strict_int(tick, "tick")
        abs_tick = -tk if tk < 0 else tk
        if abs_tick > UNIV4_MAX_TICK:
            raise UniV4IntegrityError(f"UNIV4_TICK_OUT_OF_BOUNDS: {tk}")
        ratio = (
            0xFFFCB933BD6FAD37AA2D162D1A594001
            if (abs_tick & 0x1) != 0
            else 0x100000000000000000000000000000000
        )
        for bit_mask, magic in _TICK_MATH_MAGICS:
            if (abs_tick & bit_mask) != 0:
                ratio = (ratio * magic) >> 128
        if tk > 0:
            ratio = floor_div(MAX_UINT256, ratio)
        rem_mask = (1 << 32) - 1
        return (ratio >> 32) + (1 if (ratio & rem_mask) != 0 else 0)

    @classmethod
    def get_tick_at_sqrt_price(cls, sqrt_price_x96: int) -> int:
        sp = strict_int(sqrt_price_x96, "sqrt_price_x96")
        if sp < UNIV4_MIN_SQRT_PRICE or sp >= UNIV4_MAX_SQRT_PRICE:
            raise UniV4IntegrityError(
                f"UNIV4_INVALID_SQRT_PRICE_FOR_TICK: {sp} not in [{UNIV4_MIN_SQRT_PRICE}, {UNIV4_MAX_SQRT_PRICE})"
            )
        lo = UNIV4_MIN_TICK
        hi = UNIV4_MAX_TICK - 1
        while lo < hi:
            mid = (lo + hi + 1) >> 1
            if cls.get_sqrt_price_at_tick(mid) <= sp:
                lo = mid
            else:
                hi = mid - 1
        return lo

    @classmethod
    def get_next_sqrt_price_from_amount0_rounding_up(
        cls, sqrt_px96: int, liquidity: int, amount: int, add: bool
    ) -> int:
        sp = strict_int(sqrt_px96, "sqrt_px96")
        liq = strict_int(liquidity, "liquidity")
        amt = u256(amount, "amount0")
        if not isinstance(add, bool):
            raise UniV4IntegrityError("UNIV4_INVALID_BOOL_ADD")
        if sp < 0 or sp > MAX_UINT160 or liq < 0 or liq > MAX_UINT128:
            raise UniV4IntegrityError("UNIV4_INVALID_SQRT_OR_LIQUIDITY")
        if amt == 0:
            return sp
        numerator1 = liq << 96
        product = amt * sp
        if add:
            if product <= MAX_UINT256:
                denominator = numerator1 + product
                if denominator <= MAX_UINT256:
                    return cls.mul_div_up(numerator1, sp, denominator)
            if sp == 0:
                raise UniV4IntegrityError("UNIV4_AMOUNT0_ZERO_SQRT_FALLBACK")
            denom_fallback = floor_div(numerator1, sp) + amt
            if denom_fallback > MAX_UINT256:
                raise UniV4IntegrityError("UNIV4_AMOUNT0_FALLBACK_DENOM_OVERFLOW")
            return ceil_div(numerator1, denom_fallback)
        if product > MAX_UINT256 or numerator1 <= product:
            raise UniV4IntegrityError("UNIV4_PRICE_OVERFLOW_AMOUNT0_OUT")
        denominator = numerator1 - product
        res = cls.mul_div_up(numerator1, sp, denominator)
        if res > MAX_UINT160:
            raise UniV4IntegrityError("UNIV4_UINT160_OVERFLOW_AMOUNT0_OUT")
        return res

    @classmethod
    def get_next_sqrt_price_from_amount1_rounding_down(
        cls, sqrt_px96: int, liquidity: int, amount: int, add: bool
    ) -> int:
        sp = strict_int(sqrt_px96, "sqrt_px96")
        liq = strict_int(liquidity, "liquidity")
        amt = u256(amount, "amount1")
        if not isinstance(add, bool):
            raise UniV4IntegrityError("UNIV4_INVALID_BOOL_ADD")
        if sp < 0 or sp > MAX_UINT160 or liq < 0 or liq > MAX_UINT128:
            raise UniV4IntegrityError("UNIV4_INVALID_SQRT_OR_LIQUIDITY")
        if add:
            if liq == 0:
                raise UniV4IntegrityError("UNIV4_AMOUNT1_ZERO_LIQUIDITY")
            quotient = floor_div(amt << 96, liq) if amt <= MAX_UINT160 else cls.mul_div_down(amt, UNIV4_Q96, liq)
            res = sp + quotient
            if res > MAX_UINT160:
                raise UniV4IntegrityError("UNIV4_UINT160_OVERFLOW_AMOUNT1_IN")
            return res
        quotient = (
            (0 if liq == 0 else ceil_div(amt << 96, liq))
            if amt <= MAX_UINT160
            else cls.mul_div_up(amt, UNIV4_Q96, liq)
        )
        if sp <= quotient:
            raise UniV4IntegrityError("UNIV4_NOT_ENOUGH_LIQUIDITY_AMOUNT1_OUT")
        return sp - quotient

    @classmethod
    def get_next_sqrt_price_from_input(
        cls, sqrt_px96: int, liquidity: int, amount_in: int, zero_for_one: bool
    ) -> int:
        sp = strict_int(sqrt_px96, "sqrt_px96")
        liq = strict_int(liquidity, "liquidity")
        if not isinstance(zero_for_one, bool):
            raise UniV4IntegrityError("UNIV4_INVALID_BOOL_ZERO_FOR_ONE")
        if sp <= 0 or sp > MAX_UINT160 or liq <= 0 or liq > MAX_UINT128:
            raise UniV4IntegrityError("UNIV4_INVALID_SQRT_OR_LIQUIDITY")
        if zero_for_one:
            return cls.get_next_sqrt_price_from_amount0_rounding_up(sp, liq, amount_in, True)
        return cls.get_next_sqrt_price_from_amount1_rounding_down(sp, liq, amount_in, True)

    @classmethod
    def get_next_sqrt_price_from_output(
        cls, sqrt_px96: int, liquidity: int, amount_out: int, zero_for_one: bool
    ) -> int:
        sp = strict_int(sqrt_px96, "sqrt_px96")
        liq = strict_int(liquidity, "liquidity")
        if not isinstance(zero_for_one, bool):
            raise UniV4IntegrityError("UNIV4_INVALID_BOOL_ZERO_FOR_ONE")
        if sp <= 0 or sp > MAX_UINT160 or liq <= 0 or liq > MAX_UINT128:
            raise UniV4IntegrityError("UNIV4_INVALID_SQRT_OR_LIQUIDITY")
        if zero_for_one:
            return cls.get_next_sqrt_price_from_amount1_rounding_down(sp, liq, amount_out, False)
        return cls.get_next_sqrt_price_from_amount0_rounding_up(sp, liq, amount_out, False)

    @classmethod
    def get_amount0_delta(
        cls, sqrt_price_a_x96: int, sqrt_price_b_x96: int, liquidity: int, round_up: bool
    ) -> int:
        pa = strict_int(sqrt_price_a_x96, "sqrt_price_a_x96")
        pb = strict_int(sqrt_price_b_x96, "sqrt_price_b_x96")
        liq = strict_int(liquidity, "liquidity")
        if not isinstance(round_up, bool):
            raise UniV4IntegrityError("UNIV4_INVALID_BOOL_ROUND_UP")
        if pa > pb:
            pa, pb = pb, pa
        if pa <= 0 or pb > MAX_UINT160 or liq < 0 or liq > MAX_UINT128:
            raise UniV4IntegrityError("UNIV4_INVALID_AMOUNT0_DELTA_BOUNDS")
        numerator1 = liq << 96
        numerator2 = pb - pa
        if numerator2 == 0 or liq == 0:
            return 0
        if round_up:
            return ceil_div(cls.mul_div_up(numerator1, numerator2, pb), pa)
        return floor_div(cls.mul_div_down(numerator1, numerator2, pb), pa)

    @classmethod
    def get_amount1_delta(
        cls, sqrt_price_a_x96: int, sqrt_price_b_x96: int, liquidity: int, round_up: bool
    ) -> int:
        pa = strict_int(sqrt_price_a_x96, "sqrt_price_a_x96")
        pb = strict_int(sqrt_price_b_x96, "sqrt_price_b_x96")
        liq = strict_int(liquidity, "liquidity")
        if not isinstance(round_up, bool):
            raise UniV4IntegrityError("UNIV4_INVALID_BOOL_ROUND_UP")
        if pa > pb:
            pa, pb = pb, pa
        if pa < 0 or pb > MAX_UINT160 or liq < 0 or liq > MAX_UINT128:
            raise UniV4IntegrityError("UNIV4_INVALID_AMOUNT1_DELTA_BOUNDS")
        diff = pb - pa
        if diff == 0 or liq == 0:
            return 0
        if round_up:
            return cls.mul_div_up(liq, diff, UNIV4_Q96)
        return cls.mul_div_down(liq, diff, UNIV4_Q96)

    @staticmethod
    def compute_effective_swap_fee_pips(protocol_fee_pips: int, lp_fee_pips: int) -> int:
        pf = strict_int(protocol_fee_pips, "protocol_fee_pips")
        lf = strict_int(lp_fee_pips, "lp_fee_pips")
        if pf < 0 or pf > UNIV4_MAX_PROTOCOL_FEE_PIPS or lf < 0 or lf > UNIV4_MAX_LP_FEE_PIPS:
            raise UniV4IntegrityError(f"UNIV4_INVALID_FEE_PIPS: protocol={pf} lp={lf}")
        return pf + lf - floor_div(pf * lf, UNIV4_FEE_PIPS)

    @classmethod
    def compute_swap_step_exact_in(
        cls,
        sqrt_price_current_x96: int,
        sqrt_price_target_x96: int,
        liquidity: int,
        amount_remaining_in: int,
        fee_pips: int,
    ) -> tuple[int, int, int, int]:
        cur = strict_int(sqrt_price_current_x96, "sqrt_price_current_x96")
        tgt = strict_int(sqrt_price_target_x96, "sqrt_price_target_x96")
        liq = strict_int(liquidity, "liquidity")
        amt_rem = u256(amount_remaining_in, "amount_remaining_in")
        fp = strict_int(fee_pips, "fee_pips")
        if cur < 0 or cur > MAX_UINT160 or tgt < 0 or tgt > MAX_UINT160:
            raise UniV4IntegrityError("UNIV4_INVALID_SWAP_STEP_SQRT_PRICE")
        if liq < 0 or liq > MAX_UINT128:
            raise UniV4IntegrityError("UNIV4_INVALID_SWAP_STEP_LIQUIDITY")
        if fp < 0 or fp > UNIV4_FEE_PIPS:
            raise UniV4IntegrityError(f"UNIV4_INVALID_SWAP_STEP_FEE: {fp}")

        zero_for_one = cur >= tgt
        amt_rem_less_fee = cls.mul_div_down(amt_rem, UNIV4_FEE_PIPS - fp, UNIV4_FEE_PIPS)
        amt_in_to_tgt = (
            cls.get_amount0_delta(tgt, cur, liq, True)
            if zero_for_one
            else cls.get_amount1_delta(cur, tgt, liq, True)
        )
        if amt_rem_less_fee >= amt_in_to_tgt:
            sqrt_next = tgt
            amt_in = amt_in_to_tgt
            fee_amt = (
                amt_in
                if fp == UNIV4_FEE_PIPS
                else cls.mul_div_up(amt_in, fp, UNIV4_FEE_PIPS - fp)
            )
        else:
            amt_in = amt_rem_less_fee
            sqrt_next = cls.get_next_sqrt_price_from_input(cur, liq, amt_rem_less_fee, zero_for_one)
            fee_amt = amt_rem - amt_in

        amt_out = (
            cls.get_amount1_delta(sqrt_next, cur, liq, False)
            if zero_for_one
            else cls.get_amount0_delta(cur, sqrt_next, liq, False)
        )
        return sqrt_next, amt_in, amt_out, fee_amt

    @classmethod
    def compute_swap_step(
        cls,
        sqrt_price_current_x96: int,
        sqrt_price_target_x96: int,
        liquidity: int,
        amount_remaining: int,
        fee_pips: int,
        *,
        exact_in: bool | None = None,
    ) -> tuple[int, int, int, int]:
        if exact_in is not None and not isinstance(exact_in, bool):
            raise UniV4IntegrityError("UNIV4_INVALID_BOOL_EXACT_IN")
        if exact_in is True:
            return cls.compute_swap_step_exact_in(
                sqrt_price_current_x96, sqrt_price_target_x96, liquidity, amount_remaining, fee_pips
            )
        if exact_in is None:
            ar = strict_int(amount_remaining, "amount_remaining")
            if ar < MIN_INT256 or ar > MAX_INT256:
                raise UniV4IntegrityError(f"UNIV4_INT256_BOUNDS_EXCEEDED: {ar}")
            if ar < 0:
                return cls.compute_swap_step_exact_in(
                    sqrt_price_current_x96, sqrt_price_target_x96, liquidity, -ar, fee_pips
                )
            amt_out_rem = ar
        else:
            amt_out_rem = u256(amount_remaining, "amount_remaining_out")

        cur = strict_int(sqrt_price_current_x96, "sqrt_price_current_x96")
        tgt = strict_int(sqrt_price_target_x96, "sqrt_price_target_x96")
        liq = strict_int(liquidity, "liquidity")
        fp = strict_int(fee_pips, "fee_pips")
        if cur < 0 or cur > MAX_UINT160 or tgt < 0 or tgt > MAX_UINT160:
            raise UniV4IntegrityError("UNIV4_INVALID_SWAP_STEP_SQRT_PRICE")
        if liq < 0 or liq > MAX_UINT128:
            raise UniV4IntegrityError("UNIV4_INVALID_SWAP_STEP_LIQUIDITY")
        if fp < 0 or fp >= UNIV4_FEE_PIPS:
            raise UniV4IntegrityError(f"UNIV4_INVALID_EXACT_OUT_FEE: {fp}")

        zero_for_one = cur >= tgt
        amt_out_to_tgt = (
            cls.get_amount1_delta(tgt, cur, liq, False)
            if zero_for_one
            else cls.get_amount0_delta(cur, tgt, liq, False)
        )
        if amt_out_rem >= amt_out_to_tgt:
            sqrt_next = tgt
            amt_out = amt_out_to_tgt
        else:
            amt_out = amt_out_rem
            sqrt_next = cls.get_next_sqrt_price_from_output(cur, liq, amt_out, zero_for_one)
        amt_in = (
            cls.get_amount0_delta(sqrt_next, cur, liq, True)
            if zero_for_one
            else cls.get_amount1_delta(cur, sqrt_next, liq, True)
        )
        fee_amt = cls.mul_div_up(amt_in, fp, UNIV4_FEE_PIPS - fp)
        return sqrt_next, amt_in, amt_out, fee_amt

    def next_initialized_tick_within_one_word(self, cur_tick: int, zero_for_one: bool) -> tuple[int, bool]:
        ts = self.tick_spacing
        compressed = int(cur_tick) // ts
        if zero_for_one:
            bit_pos = compressed & 0xFF
            word_min_tick = (compressed - bit_pos) * ts
            search_max_tick = compressed * ts
            idx = bisect.bisect_right(self.sorted_initialized_ticks, search_max_tick) - 1
            if idx >= 0 and self.sorted_initialized_ticks[idx] >= word_min_tick:
                tick_next = self.sorted_initialized_ticks[idx]
                is_init = True
            else:
                tick_next = word_min_tick
                is_init = False
        else:
            c_start = compressed + 1
            bit_pos = c_start & 0xFF
            word_max_tick = (c_start + (255 - bit_pos)) * ts
            search_min_tick = c_start * ts
            idx = bisect.bisect_left(self.sorted_initialized_ticks, search_min_tick)
            if idx < len(self.sorted_initialized_ticks) and self.sorted_initialized_ticks[idx] <= word_max_tick:
                tick_next = self.sorted_initialized_ticks[idx]
                is_init = True
            else:
                tick_next = word_max_tick
                is_init = False

        if tick_next < UNIV4_MIN_TICK:
            tick_next = UNIV4_MIN_TICK
        elif tick_next > UNIV4_MAX_TICK:
            tick_next = UNIV4_MAX_TICK
        return tick_next, is_init

    def quote_exact_in(
        self,
        amount_in: int,
        zero_for_one: bool,
        *,
        sqrt_price_limit_x96: int | None = None,
        pinned_dynamic_lp_fee_pips: int | None = None,
        allow_partial_fill: bool = False,
    ) -> dict[str, Any]:
        from hook_safety import validate_pool_hook_and_fee_config

        amt_in_req = strict_int(amount_in, "quote_exact_in.amount_in")
        if amt_in_req <= 0:
            raise UniV4IntegrityError(f"UNIV4_NONPOSITIVE_SWAP_INPUT: {amount_in}")
        if amt_in_req > UNIV4_MAX_EXACT_IN_SPECIFIED:
            raise UniV4IntegrityError(f"UNIV4_AMOUNT_SPECIFIED_INT256_OVERFLOW: {amt_in_req}")
        if not isinstance(zero_for_one, bool):
            raise UniV4IntegrityError("UNIV4_INVALID_BOOL_ZERO_FOR_ONE")
        amt_rem = amt_in_req
        zfo = zero_for_one

        if pinned_dynamic_lp_fee_pips is not None:
            gate_override = validate_pool_hook_and_fee_config(
                lp_fee_pips=self.lp_fee_pips,
                protocol_fee_pips=self.protocol_fee_zero_for_one_pips,
                protocol_fee_one_for_zero_pips=self.protocol_fee_one_for_zero_pips,
                hook_address=self.hook_address,
                hook_permissions_mask=self.hook_permissions_mask,
                verified_observation_only=self.verified_observation_only_hook,
                pinned_dynamic_lp_fee_pips=pinned_dynamic_lp_fee_pips,
            )
            eff_lp_fee = int(gate_override["effective_lp_fee_pips"])
        else:
            eff_lp_fee = self.effective_lp_fee_pips

        pf_dir = self.protocol_fee_zero_for_one_pips if zfo else self.protocol_fee_one_for_zero_pips
        swap_fee = self.compute_effective_swap_fee_pips(pf_dir, eff_lp_fee)

        if sqrt_price_limit_x96 is None:
            limit_x96 = (UNIV4_MIN_SQRT_PRICE + 1) if zfo else (UNIV4_MAX_SQRT_PRICE - 1)
        else:
            limit_x96 = strict_int(sqrt_price_limit_x96, "sqrt_price_limit_x96")
        if zfo:
            if limit_x96 >= self.sqrt_price_x96 or limit_x96 <= UNIV4_MIN_SQRT_PRICE:
                raise UniV4IntegrityError("UNIV4_INVALID_PRICE_LIMIT_ZERO_FOR_ONE")
        else:
            if limit_x96 <= self.sqrt_price_x96 or limit_x96 >= UNIV4_MAX_SQRT_PRICE:
                raise UniV4IntegrityError("UNIV4_INVALID_PRICE_LIMIT_ONE_FOR_ZERO")

        cur_sqrt = self.sqrt_price_x96
        cur_tick = self.tick
        cur_liq = self.liquidity
        total_out = 0
        total_in_net = 0
        total_fee = 0
        total_proto_fee = 0
        total_lp_fee = 0
        ticks_crossed = 0
        word_steps_count = 0
        words_visited_count = 0
        words_visited: list[int] = []
        prev_word_pos: int | None = None

        while amt_rem > 0 and cur_sqrt != limit_x96:
            word_steps_count += 1
            compressed_cur = cur_tick // self.tick_spacing
            cur_word_pos = (compressed_cur >> 8) if zfo else ((compressed_cur + 1) >> 8)
            if prev_word_pos is None or cur_word_pos != prev_word_pos:
                words_visited_count += 1
                words_visited.append(cur_word_pos)
                prev_word_pos = cur_word_pos

            step_start_sqrt = cur_sqrt
            tick_next, is_init = self.next_initialized_tick_within_one_word(cur_tick, zfo)
            sqrt_next_tick = self.get_sqrt_price_at_tick(tick_next)
            target_sqrt = max(sqrt_next_tick, limit_x96) if zfo else min(sqrt_next_tick, limit_x96)

            sqrt_next, step_in, step_out, step_fee = self.compute_swap_step_exact_in(
                cur_sqrt, target_sqrt, cur_liq, amt_rem, swap_fee
            )
            step_consumed = step_in + step_fee
            if step_consumed > amt_rem:
                raise UniV4IntegrityError("UNIV4_STEP_CONSUMED_EXCEEDED_REMAINING")
            amt_rem -= step_consumed
            total_in_net += step_in
            total_out += step_out
            total_fee += step_fee

            if pf_dir > 0 and step_fee > 0:
                proto_delta = (
                    step_fee
                    if swap_fee == pf_dir
                    else floor_div(step_consumed * pf_dir, UNIV4_FEE_PIPS)
                )
                total_proto_fee += proto_delta
                total_lp_fee += step_fee - proto_delta
            else:
                total_lp_fee += step_fee

            cur_sqrt = sqrt_next
            if cur_sqrt == sqrt_next_tick:
                if is_init:
                    liq_net = self.tick_liquidity_net[tick_next]
                    cur_liq = (cur_liq - liq_net) if zfo else (cur_liq + liq_net)
                    if cur_liq < 0 or cur_liq > MAX_UINT128:
                        raise UniV4IntegrityError(f"UNIV4_LIQUIDITY_CROSS_OVERFLOW: tick={tick_next}")
                    ticks_crossed += 1
                cur_tick = (tick_next - 1) if zfo else tick_next
            elif cur_sqrt != step_start_sqrt:
                cur_tick = self.get_tick_at_sqrt_price(cur_sqrt)

        consumed = amt_in_req - amt_rem
        if consumed > UNIV4_MAX_BALANCE_DELTA_IN or total_out > UNIV4_MAX_BALANCE_DELTA_OUT:
            raise UniV4IntegrityError("UNIV4_BALANCE_DELTA_INT128_OVERFLOW")
        if amt_rem > 0 and not allow_partial_fill:
            raise UniV4IntegrityError("UNIV4_UNCONSUMED_INPUT_AT_PRICE_LIMIT")

        return {
            "amount_in_requested": amt_in_req,
            "amount_in_consumed": consumed,
            "amount_in_unconsumed": amt_rem,
            "amount_in_net_curve": total_in_net,
            "amount_out": total_out,
            "total_fee_amount": total_fee,
            "protocol_fee_amount": total_proto_fee,
            "lp_fee_amount": total_lp_fee,
            "effective_lp_fee_pips": eff_lp_fee,
            "protocol_fee_pips": pf_dir,
            "effective_swap_fee_pips": swap_fee,
            "zero_for_one": zfo,
            "sqrt_price_after_x96": cur_sqrt,
            "tick_after": cur_tick,
            "liquidity_after": cur_liq,
            "ticks_crossed": ticks_crossed,
            "word_steps_count": word_steps_count,
            "words_visited_count": words_visited_count,
            "words_visited": tuple(words_visited),
            "hook_mode": self.hook_mode,
        }
