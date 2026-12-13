// SPDX-License-Identifier: Apache-2.0 AND MIT
pragma solidity 0.8.26;

/// @title UniV4ReferenceMath
/// @notice Standalone 256-bit Solidity reference for Uniswap v4 FullMath, TickMath, SqrtPriceMath,
///         ProtocolFeeLibrary, SwapMath, 256-bit TickBitmap multi-tick swap traversal, and 14-bit Hook masks.
/// @dev Original multi-tick quote harness, bitmap word builder, and scaffolding: Copyright 2026 Heronian Research
///      (Apache-2.0). Adapted and reproduced Uniswap v4 library constants and functions marked below: Copyright 2023
///      Universal Navigation Inc., licensed under the MIT License (Uniswap/v4-core v4.0.0, commit e50237c43811,
///      src/libraries/), with mulDivDown crediting Remco Bloemen under the MIT License
///      (https://xn--2-umb.com/21/muldiv) and BitMath derived from Solady LibBit.sol (Copyright (c) 2022 Solady,
///      MIT License). See NOTICE in the repository root for the full MIT permission text.
contract UniV4ReferenceMath {
    error FullMathMulDivFailed();
    error InvalidTick(int24 tick);
    error DuplicateTick(int24 tick);
    error InvalidTickSpacing(int24 tickSpacing);
    error InvalidSqrtPrice(uint160 sqrtPriceX96);
    error InvalidPriceLimit(uint160 sqrtPriceLimitX96, uint160 sqrtPriceCurrentX96);
    error InvalidLiquidity();
    error InvalidFee(uint24 feePips);
    error PriceOverflow();
    error NotEnoughLiquidity();
    error LiquidityCrossOverflow(int24 tick);
    error NonPositiveSwapInput();
    error AmountSpecifiedOverflow(uint256 amountIn);
    error BalanceDeltaOverflow(uint256 amountInConsumed, uint256 amountOut);


    // Constants adapted from Uniswap/v4-core FixedPoint96, TickMath, ProtocolFeeLibrary, and SwapMath (MIT License)
    uint256 internal constant Q96 = 1 << 96;
    int24 internal constant MIN_TICK = -887272;
    int24 internal constant MAX_TICK = 887272;
    int24 internal constant MIN_TICK_SPACING = 1;
    int24 internal constant MAX_TICK_SPACING = type(int16).max;
    uint160 internal constant MIN_SQRT_PRICE = 4295128739;
    uint160 internal constant MAX_SQRT_PRICE = 1461446703485210103287273052203988822378723970342;
    uint24 internal constant MAX_SWAP_FEE = 1_000_000;
    uint16 internal constant MAX_PROTOCOL_FEE = 1_000;
    uint256 internal constant MAX_EXACT_IN_SPECIFIED = uint256(1) << 255;
    uint256 internal constant MAX_BALANCE_DELTA_IN = uint256(1) << 127;
    uint256 internal constant MAX_BALANCE_DELTA_OUT = (uint256(1) << 127) - 1;

    struct TickInfo {
        int24 tick;
        int128 liquidityNet;
    }

    struct QuoteExactInParams {
        uint160 sqrtPriceX96;
        int24 tick;
        int24 tickSpacing;
        uint128 liquidity;
        uint24 lpFeePips;
        uint16 protocolFeePips;
        uint256 amountIn;
        bool zeroForOne;
        uint160 sqrtPriceLimitX96;
    }

    struct QuoteExactInResult {
        uint256 amountInConsumed;
        uint256 amountInUnconsumed;
        uint256 amountInNetCurve;
        uint256 amountOut;
        uint256 totalFeeAmount;
        uint256 protocolFeeAmount;
        uint256 lpFeeAmount;
        uint160 sqrtPriceAfterX96;
        int24 tickAfter;
        uint128 liquidityAfter;
        uint256 ticksCrossed;
        uint256 wordStepsCount;
        uint256 wordsVisitedCount;
        uint24 effectiveSwapFeePips;
        int16[] wordsVisited;
    }

    // =========================================================================
    // 1. Canonical 512-bit FullMath (mulDivDown / mulDivUp) & UnsafeMath
    // =========================================================================

    /// @dev Adapted from Uniswap/v4-core src/libraries/FullMath.sol (mulDiv, MIT License;
    ///      credit to Remco Bloemen under MIT license https://xn--2-umb.com/21/muldiv).
    function mulDivDown(uint256 a, uint256 b, uint256 denominator) public pure returns (uint256 result) {
        unchecked {
            uint256 prod0;
            uint256 prod1;
            assembly {
                let mm := mulmod(a, b, not(0))
                prod0 := mul(a, b)
                prod1 := sub(sub(mm, prod0), lt(mm, prod0))
            }

            if (prod1 == 0) {
                if (denominator == 0) revert FullMathMulDivFailed();
                assembly {
                    result := div(prod0, denominator)
                }
                return result;
            }

            if (denominator <= prod1) revert FullMathMulDivFailed();

            uint256 remainder;
            assembly {
                remainder := mulmod(a, b, denominator)
                prod1 := sub(prod1, gt(remainder, prod0))
                prod0 := sub(prod0, remainder)
            }

            uint256 twos = denominator & (0 - denominator);
            assembly {
                denominator := div(denominator, twos)
                prod0 := div(prod0, twos)
                twos := add(div(sub(0, twos), twos), 1)
            }
            prod0 |= prod1 * twos;

            uint256 inv = (3 * denominator) ^ 2;
            inv *= 2 - denominator * inv;
            inv *= 2 - denominator * inv;
            inv *= 2 - denominator * inv;
            inv *= 2 - denominator * inv;
            inv *= 2 - denominator * inv;
            inv *= 2 - denominator * inv;

            result = prod0 * inv;
            return result;
        }
    }

    /// @dev Adapted from Uniswap/v4-core src/libraries/FullMath.sol (mulDivRoundingUp, MIT License).
    function mulDivUp(uint256 a, uint256 b, uint256 denominator) public pure returns (uint256 result) {
        unchecked {
            result = mulDivDown(a, b, denominator);
            if (mulmod(a, b, denominator) > 0) {
                if (result == type(uint256).max) revert FullMathMulDivFailed();
                result++;
            }
        }
    }

    /// @dev Reproduced verbatim from Uniswap/v4-core src/libraries/UnsafeMath.sol (divRoundingUp, MIT License;
    ///      EVM div(x, 0) == 0, mod(x, 0) == 0).
    function unsafeDivRoundingUp(uint256 x, uint256 y) internal pure returns (uint256 z) {
        assembly ("memory-safe") {
            z := add(div(x, y), gt(mod(x, y), 0))
        }
    }


    // =========================================================================
    // 4. Uniswap v4 TickMath, ProtocolFeeLibrary, SqrtPriceMath & SwapMath
    // =========================================================================

    /// @dev Adapted from Uniswap/v4-core v4.0.0 src/libraries/TickMath.sol (getSqrtPriceAtTick, MIT License).
    function getSqrtPriceAtTick(int24 tick) public pure returns (uint160 sqrtPriceX96) {
        unchecked {
            uint256 absTick;
            assembly ("memory-safe") {
                tick := signextend(2, tick)
                let mask := sar(255, tick)
                absTick := xor(mask, add(mask, tick))
            }

            if (absTick > uint256(int256(MAX_TICK))) revert InvalidTick(tick);

            uint256 price;
            assembly ("memory-safe") {
                price := xor(shl(128, 1), mul(xor(shl(128, 1), 0xfffcb933bd6fad37aa2d162d1a594001), and(absTick, 0x1)))
            }
            if (absTick & 0x2 != 0) price = (price * 0xfff97272373d413259a46990580e213a) >> 128;
            if (absTick & 0x4 != 0) price = (price * 0xfff2e50f5f656932ef12357cf3c7fdcc) >> 128;
            if (absTick & 0x8 != 0) price = (price * 0xffe5caca7e10e4e61c3624eaa0941cd0) >> 128;
            if (absTick & 0x10 != 0) price = (price * 0xffcb9843d60f6159c9db58835c926644) >> 128;
            if (absTick & 0x20 != 0) price = (price * 0xff973b41fa98c081472e6896dfb254c0) >> 128;
            if (absTick & 0x40 != 0) price = (price * 0xff2ea16466c96a3843ec78b326b52861) >> 128;
            if (absTick & 0x80 != 0) price = (price * 0xfe5dee046a99a2a811c461f1969c3053) >> 128;
            if (absTick & 0x100 != 0) price = (price * 0xfcbe86c7900a88aedcffc83b479aa3a4) >> 128;
            if (absTick & 0x200 != 0) price = (price * 0xf987a7253ac413176f2b074cf7815e54) >> 128;
            if (absTick & 0x400 != 0) price = (price * 0xf3392b0822b70005940c7a398e4b70f3) >> 128;
            if (absTick & 0x800 != 0) price = (price * 0xe7159475a2c29b7443b29c7fa6e889d9) >> 128;
            if (absTick & 0x1000 != 0) price = (price * 0xd097f3bdfd2022b8845ad8f792aa5825) >> 128;
            if (absTick & 0x2000 != 0) price = (price * 0xa9f746462d870fdf8a65dc1f90e061e5) >> 128;
            if (absTick & 0x4000 != 0) price = (price * 0x70d869a156d2a1b890bb3df62baf32f7) >> 128;
            if (absTick & 0x8000 != 0) price = (price * 0x31be135f97d08fd981231505542fcfa6) >> 128;
            if (absTick & 0x10000 != 0) price = (price * 0x9aa508b5b7a84e1c677de54f3e99bc9) >> 128;
            if (absTick & 0x20000 != 0) price = (price * 0x5d6af8dedb81196699c329225ee604) >> 128;
            if (absTick & 0x40000 != 0) price = (price * 0x2216e584f5fa1ea926041bedfe98) >> 128;
            if (absTick & 0x80000 != 0) price = (price * 0x48a170391f7dc42444e8fa2) >> 128;

            assembly ("memory-safe") {
                if sgt(tick, 0) { price := div(not(0), price) }
                sqrtPriceX96 := shr(32, add(price, sub(shl(32, 1), 1)))
            }
        }
    }

    /// @dev Adapted bounds for Uniswap/v4-core src/libraries/TickMath.sol (getTickAtSqrtPrice, MIT License),
    ///      implemented via binary search over getSqrtPriceAtTick.
    function getTickAtSqrtPrice(uint160 sqrtPriceX96) public pure returns (int24 tick) {
        if (sqrtPriceX96 < MIN_SQRT_PRICE || sqrtPriceX96 >= MAX_SQRT_PRICE) {
            revert InvalidSqrtPrice(sqrtPriceX96);
        }
        int256 lo = int256(MIN_TICK);
        int256 hi = int256(MAX_TICK) - 1;
        while (lo < hi) {
            int256 mid = (lo + hi + 1) >> 1;
            if (getSqrtPriceAtTick(int24(mid)) <= sqrtPriceX96) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        tick = int24(lo);
    }

    /// @dev Adapted from Uniswap/v4-core src/libraries/ProtocolFeeLibrary.sol (calculateSwapFee, MIT License).
    function calculateSwapFee(uint16 protocolFeePips, uint24 lpFeePips) public pure returns (uint24) {
        if (protocolFeePips > MAX_PROTOCOL_FEE || lpFeePips > MAX_SWAP_FEE) revert InvalidFee(lpFeePips);
        uint256 numerator = uint256(protocolFeePips) * uint256(lpFeePips);
        return uint24(uint256(protocolFeePips) + uint256(lpFeePips) - (numerator / MAX_SWAP_FEE));
    }

    /// @dev Adapted from Uniswap/v4-core src/libraries/SqrtPriceMath.sol (next sqrt price from amount0 rounding up, MIT License).
    function getNextSqrtPriceFromAmount0RoundingUp(
        uint160 sqrtPX96,
        uint128 liquidity,
        uint256 amount,
        bool add
    ) public pure returns (uint160) {
        if (amount == 0) return sqrtPX96;
        uint256 numerator1 = uint256(liquidity) << 96;

        if (add) {
            unchecked {
                uint256 product = amount * sqrtPX96;
                if (product / amount == sqrtPX96) {
                    uint256 denominator = numerator1 + product;
                    if (denominator >= numerator1) {
                        return uint160(mulDivUp(numerator1, sqrtPX96, denominator));
                    }
                }
            }
            // Checked division & addition matching v4-core SqrtPriceMath.sol fallback
            return uint160(unsafeDivRoundingUp(numerator1, (numerator1 / sqrtPX96) + amount));
        } else {
            unchecked {
                uint256 product = amount * sqrtPX96;
                if (product / amount != sqrtPX96 || numerator1 <= product) revert PriceOverflow();
                uint256 denominator = numerator1 - product;
                uint256 res = mulDivUp(numerator1, sqrtPX96, denominator);
                if (res > type(uint160).max) revert PriceOverflow();
                return uint160(res);
            }
        }
    }

    /// @dev Adapted from Uniswap/v4-core src/libraries/SqrtPriceMath.sol (next sqrt price from amount1 rounding down, MIT License).
    function getNextSqrtPriceFromAmount1RoundingDown(
        uint160 sqrtPX96,
        uint128 liquidity,
        uint256 amount,
        bool add
    ) public pure returns (uint160) {
        if (add) {
            uint256 quotient = amount <= type(uint160).max
                ? (amount << 96) / liquidity
                : mulDivDown(amount, Q96, liquidity);
            uint256 res = uint256(sqrtPX96) + quotient;
            if (res > type(uint160).max) revert PriceOverflow();
            return uint160(res);
        } else {
            uint256 quotient = amount <= type(uint160).max
                ? unsafeDivRoundingUp(amount << 96, liquidity)
                : mulDivUp(amount, Q96, liquidity);
            if (sqrtPX96 <= quotient) revert NotEnoughLiquidity();
            unchecked {
                return uint160(sqrtPX96 - quotient);
            }
        }
    }

    /// @dev Adapted from Uniswap/v4-core src/libraries/SqrtPriceMath.sol (getNextSqrtPriceFromInput, MIT License).
    function getNextSqrtPriceFromInput(
        uint160 sqrtPX96,
        uint128 liquidity,
        uint256 amountIn,
        bool zeroForOne
    ) public pure returns (uint160) {
        if (sqrtPX96 == 0 || liquidity == 0) revert InvalidLiquidity();
        return zeroForOne
            ? getNextSqrtPriceFromAmount0RoundingUp(sqrtPX96, liquidity, amountIn, true)
            : getNextSqrtPriceFromAmount1RoundingDown(sqrtPX96, liquidity, amountIn, true);
    }

    /// @dev Adapted from Uniswap/v4-core src/libraries/SqrtPriceMath.sol (getNextSqrtPriceFromOutput, MIT License).
    function getNextSqrtPriceFromOutput(
        uint160 sqrtPX96,
        uint128 liquidity,
        uint256 amountOut,
        bool zeroForOne
    ) public pure returns (uint160) {
        if (sqrtPX96 == 0 || liquidity == 0) revert InvalidLiquidity();
        return zeroForOne
            ? getNextSqrtPriceFromAmount1RoundingDown(sqrtPX96, liquidity, amountOut, false)
            : getNextSqrtPriceFromAmount0RoundingUp(sqrtPX96, liquidity, amountOut, false);
    }

    /// @dev Adapted from Uniswap/v4-core src/libraries/SqrtPriceMath.sol (getAmount0Delta, MIT License).
    function getAmount0Delta(
        uint160 sqrtPriceAX96,
        uint160 sqrtPriceBX96,
        uint128 liquidity,
        bool roundUp
    ) public pure returns (uint256) {
        unchecked {
            if (sqrtPriceAX96 > sqrtPriceBX96) {
                (sqrtPriceAX96, sqrtPriceBX96) = (sqrtPriceBX96, sqrtPriceAX96);
            }
            if (sqrtPriceAX96 == 0) revert InvalidSqrtPrice(0);
            uint256 numerator1 = uint256(liquidity) << 96;
            uint256 numerator2 = sqrtPriceBX96 - sqrtPriceAX96;
            return roundUp
                ? unsafeDivRoundingUp(mulDivUp(numerator1, numerator2, sqrtPriceBX96), sqrtPriceAX96)
                : mulDivDown(numerator1, numerator2, sqrtPriceBX96) / sqrtPriceAX96;
        }
    }

    /// @dev Adapted from Uniswap/v4-core src/libraries/SqrtPriceMath.sol (getAmount1Delta, MIT License).
    function getAmount1Delta(
        uint160 sqrtPriceAX96,
        uint160 sqrtPriceBX96,
        uint128 liquidity,
        bool roundUp
    ) public pure returns (uint256) {
        unchecked {
            if (sqrtPriceAX96 > sqrtPriceBX96) {
                (sqrtPriceAX96, sqrtPriceBX96) = (sqrtPriceBX96, sqrtPriceAX96);
            }
            uint256 diff = sqrtPriceBX96 - sqrtPriceAX96;
            return roundUp ? mulDivUp(liquidity, diff, Q96) : mulDivDown(liquidity, diff, Q96);
        }
    }

    /// @dev Exact-input branch adapted from Uniswap/v4-core src/libraries/SwapMath.sol (computeSwapStep, MIT License).
    function computeSwapStepExactIn(
        uint160 sqrtPriceCurrentX96,
        uint160 sqrtPriceTargetX96,
        uint128 liquidity,
        uint256 amountRemainingIn,
        uint24 feePips
    )
        public
        pure
        returns (uint160 sqrtPriceNextX96, uint256 amountIn, uint256 amountOut, uint256 feeAmount)
    {
        if (feePips > MAX_SWAP_FEE) revert InvalidFee(feePips);

        bool zeroForOne = sqrtPriceCurrentX96 >= sqrtPriceTargetX96;
        uint256 amountRemainingLessFee = mulDivDown(amountRemainingIn, MAX_SWAP_FEE - feePips, MAX_SWAP_FEE);
        amountIn = zeroForOne
            ? getAmount0Delta(sqrtPriceTargetX96, sqrtPriceCurrentX96, liquidity, true)
            : getAmount1Delta(sqrtPriceCurrentX96, sqrtPriceTargetX96, liquidity, true);

        if (amountRemainingLessFee >= amountIn) {
            sqrtPriceNextX96 = sqrtPriceTargetX96;
            feeAmount = feePips == MAX_SWAP_FEE
                ? amountIn
                : mulDivUp(amountIn, feePips, MAX_SWAP_FEE - feePips);
        } else {
            amountIn = amountRemainingLessFee;
            sqrtPriceNextX96 = getNextSqrtPriceFromInput(
                sqrtPriceCurrentX96,
                liquidity,
                amountRemainingLessFee,
                zeroForOne
            );
            unchecked {
                feeAmount = amountRemainingIn - amountIn;
            }
        }

        amountOut = zeroForOne
            ? getAmount1Delta(sqrtPriceNextX96, sqrtPriceCurrentX96, liquidity, false)
            : getAmount0Delta(sqrtPriceCurrentX96, sqrtPriceNextX96, liquidity, false);
    }

    /// @dev Adapted from Uniswap/v4-core src/libraries/SwapMath.sol (computeSwapStep, MIT License).
    function computeSwapStep(
        uint160 sqrtPriceCurrentX96,
        uint160 sqrtPriceTargetX96,
        uint128 liquidity,
        int256 amountRemaining,
        uint24 feePips
    )
        public
        pure
        returns (uint160 sqrtPriceNextX96, uint256 amountIn, uint256 amountOut, uint256 feeAmount)
    {
        if (amountRemaining < 0) {
            uint256 remIn;
            unchecked {
                remIn = uint256(-amountRemaining);
            }
            return computeSwapStepExactIn(sqrtPriceCurrentX96, sqrtPriceTargetX96, liquidity, remIn, feePips);
        }
        if (feePips >= MAX_SWAP_FEE) revert InvalidFee(feePips);

        bool zeroForOne = sqrtPriceCurrentX96 >= sqrtPriceTargetX96;
        uint256 amtOutRem = uint256(amountRemaining);
        amountOut = zeroForOne
            ? getAmount1Delta(sqrtPriceTargetX96, sqrtPriceCurrentX96, liquidity, false)
            : getAmount0Delta(sqrtPriceCurrentX96, sqrtPriceTargetX96, liquidity, false);
        if (amtOutRem >= amountOut) {
            sqrtPriceNextX96 = sqrtPriceTargetX96;
        } else {
            amountOut = amtOutRem;
            sqrtPriceNextX96 = getNextSqrtPriceFromOutput(sqrtPriceCurrentX96, liquidity, amountOut, zeroForOne);
        }
        amountIn = zeroForOne
            ? getAmount0Delta(sqrtPriceNextX96, sqrtPriceCurrentX96, liquidity, true)
            : getAmount1Delta(sqrtPriceCurrentX96, sqrtPriceNextX96, liquidity, true);
        feeAmount = mulDivUp(amountIn, feePips, MAX_SWAP_FEE - feePips);
    }

    // =========================================================================
    // 5. Canonical Uniswap v4 BitMath + 256-Bit TickBitmap Word Stepping
    // =========================================================================

    struct BitmapWord {
        int16 wordPos;
        uint256 mask;
    }

    /// @dev Adapted from Uniswap/v4-core v4.0.0 src/libraries/BitMath.sol (mostSignificantBit, MIT License;
    ///      derived from Vectorized/solady src/utils/LibBit.sol commit 8200a70e8dc2, Copyright (c) 2022 Solady, MIT License).
    function mostSignificantBit(uint256 x) public pure returns (uint8 r) {
        require(x > 0);

        assembly ("memory-safe") {
            r := shl(7, lt(0xffffffffffffffffffffffffffffffff, x))
            r := or(r, shl(6, lt(0xffffffffffffffff, shr(r, x))))
            r := or(r, shl(5, lt(0xffffffff, shr(r, x))))
            r := or(r, shl(4, lt(0xffff, shr(r, x))))
            r := or(r, shl(3, lt(0xff, shr(r, x))))
            r := or(r, byte(and(0x1f, shr(shr(r, x), 0x8421084210842108cc6318c6db6d54be)),
                0x0706060506020500060203020504000106050205030304010505030400000000))
        }
    }

    /// @dev Adapted from Uniswap/v4-core v4.0.0 src/libraries/BitMath.sol (leastSignificantBit, MIT License;
    ///      derived from Vectorized/solady src/utils/LibBit.sol commit 8200a70e8dc2, Copyright (c) 2022 Solady, MIT License,
    ///      with De Bruijn upper-bit lookup credited to adhusson https://blog.adhusson.com/cheap-find-first-set-evm/).
    function leastSignificantBit(uint256 x) public pure returns (uint8 r) {
        require(x > 0);

        assembly ("memory-safe") {
            x := and(x, sub(0, x))
            r := shl(5, shr(252, shl(shl(2, shr(250, mul(x,
                0xb6db6db6ddddddddd34d34d349249249210842108c6318c639ce739cffffffff))),
                0x8040405543005266443200005020610674053026020000107506200176117077)))
            r := or(r, byte(and(div(0xd76453e0, shr(r, x)), 0x1f),
                0x001f0d1e100c1d070f090b19131c1706010e11080a1a141802121b1503160405))
        }
    }

    /// @dev Adapted from Uniswap/v4-core src/libraries/TickBitmap.sol (compress, MIT License).
    function _compress(int24 tick, int24 tickSpacing) internal pure returns (int24 compressed) {
        compressed = tick / tickSpacing;
        if (tick < 0 && (tick % tickSpacing != 0)) {
            unchecked {
                compressed--;
            }
        }
    }

    /// @dev Adapted from Uniswap/v4-core src/libraries/TickBitmap.sol (position, MIT License).
    function _position(int24 compressed) internal pure returns (int16 wordPos, uint8 bitPos) {
        assembly {
            wordPos := sar(8, signextend(2, compressed))
            bitPos := and(compressed, 0xff)
        }
    }

    function _buildBitmapWords(
        TickInfo[] calldata ticks,
        int24 tickSpacing
    ) internal pure returns (BitmapWord[] memory words) {
        uint256 len = ticks.length;
        BitmapWord[] memory tmp = new BitmapWord[](len);
        uint256 wCount = 0;
        for (uint256 i = 0; i < len; ++i) {
            int24 tk = ticks[i].tick;
            if (tk < MIN_TICK || tk > MAX_TICK) revert InvalidTick(tk);
            if (tk % tickSpacing != 0) revert InvalidTick(tk);
            for (uint256 d = 0; d < i; ++d) {
                if (ticks[d].tick == tk) revert DuplicateTick(tk);
            }
            (int16 wp, uint8 bp) = _position(tk / tickSpacing);
            uint256 bitMask = uint256(1) << bp;
            bool merged = false;
            for (uint256 k = 0; k < wCount; ++k) {
                if (tmp[k].wordPos == wp) {
                    tmp[k].mask |= bitMask;
                    merged = true;
                    break;
                }
            }
            if (!merged) {
                tmp[wCount] = BitmapWord({wordPos: wp, mask: bitMask});
                wCount++;
            }
        }
        words = new BitmapWord[](wCount);
        for (uint256 j = 0; j < wCount; ++j) {
            words[j] = tmp[j];
        }
    }

    function _getBitmapWord(BitmapWord[] memory words, int16 wordPos) internal pure returns (uint256) {
        uint256 len = words.length;
        for (uint256 i = 0; i < len; ++i) {
            if (words[i].wordPos == wordPos) return words[i].mask;
        }
        return 0;
    }

    function _lookupLiquidityNet(TickInfo[] calldata ticks, int24 tick) internal pure returns (int128) {
        uint256 len = ticks.length;
        for (uint256 i = 0; i < len; ++i) {
            if (ticks[i].tick == tick) return ticks[i].liquidityNet;
        }
        return 0;
    }

    /// @dev Adapted from Uniswap/v4-core src/libraries/TickBitmap.sol (nextInitializedTickWithinOneWord, MIT License)
    ///      over an in-memory BitmapWord[] array.
    function _nextInitializedTickWithinOneWord(
        BitmapWord[] memory words,
        int24 tick,
        int24 tickSpacing,
        bool lte
    ) internal pure returns (int24 next, bool initialized) {
        unchecked {
            int24 compressed = _compress(tick, tickSpacing);
            if (lte) {
                (int16 wordPos, uint8 bitPos) = _position(compressed);
                uint256 mask = ((uint256(1) << bitPos) - 1) + (uint256(1) << bitPos);
                uint256 masked = _getBitmapWord(words, wordPos) & mask;
                initialized = masked != 0;
                next = initialized
                    ? (compressed - int24(uint24(bitPos - mostSignificantBit(masked)))) * tickSpacing
                    : (compressed - int24(uint24(bitPos))) * tickSpacing;
            } else {
                (int16 wordPos, uint8 bitPos) = _position(compressed + 1);
                uint256 mask = ~((uint256(1) << bitPos) - 1);
                uint256 masked = _getBitmapWord(words, wordPos) & mask;
                initialized = masked != 0;
                next = initialized
                    ? (compressed + 1 + int24(uint24(leastSignificantBit(masked) - bitPos))) * tickSpacing
                    : (compressed + 1 + int24(uint24(type(uint8).max - bitPos))) * tickSpacing;
            }
            if (next < MIN_TICK) {
                next = MIN_TICK;
            } else if (next > MAX_TICK) {
                next = MAX_TICK;
            }
        }
    }

    struct _LoopState {
        uint160 curSqrt;
        int24 curTick;
        int24 tickSpacing;
        uint128 curLiq;
        uint256 amtRem;
        uint160 limitX96;
        uint24 swapFee;
        uint16 protoFee;
        bool zeroForOne;
        uint160 stepStartSqrt;
        int24 tickNext;
        bool isInit;
        int128 liqNet;
        uint160 sqrtNextTick;
        bool hasPrevWord;
        int16 prevWordPos;
    }

    function quoteExactInMultiTick(
        QuoteExactInParams calldata params,
        TickInfo[] calldata ticks
    ) external pure returns (QuoteExactInResult memory res) {
        if (params.tickSpacing < MIN_TICK_SPACING || params.tickSpacing > MAX_TICK_SPACING) {
            revert InvalidTickSpacing(params.tickSpacing);
        }
        // Pool slot0 domain is [MIN_SQRT_PRICE, MAX_SQRT_PRICE) strictly (matching v4-core Pool.initialize)
        if (params.sqrtPriceX96 < MIN_SQRT_PRICE || params.sqrtPriceX96 >= MAX_SQRT_PRICE) {
            revert InvalidSqrtPrice(params.sqrtPriceX96);
        }
        int24 impliedTick = getTickAtSqrtPrice(params.sqrtPriceX96);
        bool validBoundaryMinusOne = (
            params.tick == impliedTick - 1
                && params.tick >= MIN_TICK
                && (impliedTick % params.tickSpacing == 0)
                && getSqrtPriceAtTick(impliedTick) == params.sqrtPriceX96
        );
        if (params.tick != impliedTick && !validBoundaryMinusOne) {
            revert InvalidTick(params.tick);
        }
        if (params.amountIn == 0) revert NonPositiveSwapInput();
        // Exact-input amountSpecified = -int256(amountIn) represents magnitudes up to 2^255 inclusive (type(int256).min)
        if (params.amountIn > MAX_EXACT_IN_SPECIFIED) {
            revert AmountSpecifiedOverflow(params.amountIn);
        }
        if (params.zeroForOne) {
            if (params.sqrtPriceLimitX96 >= params.sqrtPriceX96 || params.sqrtPriceLimitX96 <= MIN_SQRT_PRICE) {
                revert InvalidPriceLimit(params.sqrtPriceLimitX96, params.sqrtPriceX96);
            }
        } else {
            if (params.sqrtPriceLimitX96 <= params.sqrtPriceX96 || params.sqrtPriceLimitX96 >= MAX_SQRT_PRICE) {
                revert InvalidPriceLimit(params.sqrtPriceLimitX96, params.sqrtPriceX96);
            }
        }

        BitmapWord[] memory words = _buildBitmapWords(ticks, params.tickSpacing);

        _LoopState memory st;
        st.curSqrt = params.sqrtPriceX96;
        st.curTick = params.tick;
        st.tickSpacing = params.tickSpacing;
        st.curLiq = params.liquidity;
        st.amtRem = params.amountIn;
        st.limitX96 = params.sqrtPriceLimitX96;
        st.protoFee = params.protocolFeePips;
        st.zeroForOne = params.zeroForOne;
        st.swapFee = calculateSwapFee(st.protoFee, params.lpFeePips);
        res.effectiveSwapFeePips = st.swapFee;

        uint256 wCap = 16;
        int16[] memory wBuf = new int16[](wCap);

        while (st.amtRem > 0 && st.curSqrt != st.limitX96) {
            res.wordStepsCount += 1;
            int24 curComp = _compress(st.curTick, st.tickSpacing);
            (int16 curWp, ) = _position(st.zeroForOne ? curComp : (curComp + 1));
            if (!st.hasPrevWord || curWp != st.prevWordPos) {
                if (res.wordsVisitedCount == wCap) {
                    uint256 nextCap = wCap * 2;
                    int16[] memory grown = new int16[](nextCap);
                    for (uint256 wi = 0; wi < wCap; ++wi) {
                        grown[wi] = wBuf[wi];
                    }
                    wBuf = grown;
                    wCap = nextCap;
                }
                wBuf[res.wordsVisitedCount] = curWp;
                res.wordsVisitedCount += 1;
                st.prevWordPos = curWp;
                st.hasPrevWord = true;
            }

            st.stepStartSqrt = st.curSqrt;
            (st.tickNext, st.isInit) = _nextInitializedTickWithinOneWord(
                words,
                st.curTick,
                st.tickSpacing,
                st.zeroForOne
            );
            st.liqNet = st.isInit ? _lookupLiquidityNet(ticks, st.tickNext) : int128(0);
            st.sqrtNextTick = getSqrtPriceAtTick(st.tickNext);
            uint160 targetSqrt = st.zeroForOne
                ? (st.sqrtNextTick > st.limitX96 ? st.sqrtNextTick : st.limitX96)
                : (st.sqrtNextTick < st.limitX96 ? st.sqrtNextTick : st.limitX96);

            (uint160 sqrtNext, uint256 stepIn, uint256 stepOut, uint256 stepFee) = computeSwapStepExactIn(
                st.curSqrt,
                targetSqrt,
                st.curLiq,
                st.amtRem,
                st.swapFee
            );

            st.amtRem -= (stepIn + stepFee);
            res.amountInNetCurve += stepIn;
            res.amountOut += stepOut;
            res.totalFeeAmount += stepFee;

            if (st.protoFee > 0 && stepFee > 0) {
                uint256 protoDelta = st.swapFee == st.protoFee
                    ? stepFee
                    : ((stepIn + stepFee) * uint256(st.protoFee)) / MAX_SWAP_FEE;
                res.protocolFeeAmount += protoDelta;
                res.lpFeeAmount += stepFee - protoDelta;
            } else {
                res.lpFeeAmount += stepFee;
            }

            st.curSqrt = sqrtNext;
            if (st.curSqrt == st.sqrtNextTick) {
                if (st.isInit) {
                    int256 nextLiqSigned = st.zeroForOne
                        ? int256(uint256(st.curLiq)) - int256(st.liqNet)
                        : int256(uint256(st.curLiq)) + int256(st.liqNet);
                    if (nextLiqSigned < 0 || nextLiqSigned > int256(uint256(type(uint128).max))) {
                        revert LiquidityCrossOverflow(st.tickNext);
                    }
                    st.curLiq = uint128(uint256(nextLiqSigned));
                    res.ticksCrossed += 1;
                }
                st.curTick = st.zeroForOne ? (st.tickNext - 1) : st.tickNext;
            } else if (st.curSqrt != st.stepStartSqrt) {
                st.curTick = getTickAtSqrtPrice(st.curSqrt);
            }
        }

        res.amountInConsumed = params.amountIn - st.amtRem;
        if (res.amountInConsumed > MAX_BALANCE_DELTA_IN || res.amountOut > MAX_BALANCE_DELTA_OUT) {
            revert BalanceDeltaOverflow(res.amountInConsumed, res.amountOut);
        }
        res.amountInUnconsumed = st.amtRem;
        res.sqrtPriceAfterX96 = st.curSqrt;
        res.tickAfter = st.curTick;
        res.liquidityAfter = st.curLiq;

        int16[] memory wFinal = new int16[](res.wordsVisitedCount);
        for (uint256 wi = 0; wi < res.wordsVisitedCount; ++wi) {
            wFinal[wi] = wBuf[wi];
        }
        res.wordsVisited = wFinal;
    }


    /// @notice Canonical Uniswap v4 Hooks.validateHookPermissions 14-bit orphan-delta check.
    /// @dev Adapted from Uniswap/v4-core src/libraries/Hooks.sol (validateHookPermissions, MIT License).
    function isValidV4HookMask(uint16 mask) external pure returns (bool) {
        if (mask > 0x3FFF) return false;
        if ((mask & (1 << 3)) != 0 && (mask & (1 << 7)) == 0) return false;
        if ((mask & (1 << 2)) != 0 && (mask & (1 << 6)) == 0) return false;
        if ((mask & (1 << 1)) != 0 && (mask & (1 << 10)) == 0) return false;
        if ((mask & (1 << 0)) != 0 && (mask & (1 << 8)) == 0) return false;
        return true;
    }
}
