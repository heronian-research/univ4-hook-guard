// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.26;

// Test harness: exposes uniswap/v4-core v4.0.0 library functions (commit e50237c4)
// under the same names and signatures as univ4-hook-guard's UniV4ReferenceMath, so that the same
// calldata can be sent to both contracts and the results compared byte for byte. Test-only.

import {FullMath} from "v4-core/src/libraries/FullMath.sol";
import {TickMath} from "v4-core/src/libraries/TickMath.sol";
import {SqrtPriceMath} from "v4-core/src/libraries/SqrtPriceMath.sol";
import {SwapMath} from "v4-core/src/libraries/SwapMath.sol";
import {BitMath} from "v4-core/src/libraries/BitMath.sol";
import {ProtocolFeeLibrary} from "v4-core/src/libraries/ProtocolFeeLibrary.sol";
import {Hooks} from "v4-core/src/libraries/Hooks.sol";
import {LPFeeLibrary} from "v4-core/src/libraries/LPFeeLibrary.sol";
import {IHooks} from "v4-core/src/interfaces/IHooks.sol";

contract V4CoreHarness {
    error ExactInAmountNotRepresentable(uint256 amountRemainingIn);
    error MaskOutside14Bits(uint16 mask);

    function mulDivDown(uint256 a, uint256 b, uint256 denominator) external pure returns (uint256) {
        return FullMath.mulDiv(a, b, denominator);
    }

    function mulDivUp(uint256 a, uint256 b, uint256 denominator) external pure returns (uint256) {
        return FullMath.mulDivRoundingUp(a, b, denominator);
    }

    function getSqrtPriceAtTick(int24 tick) external pure returns (uint160) {
        return TickMath.getSqrtPriceAtTick(tick);
    }

    function getTickAtSqrtPrice(uint160 sqrtPriceX96) external pure returns (int24) {
        return TickMath.getTickAtSqrtPrice(sqrtPriceX96);
    }

    function calculateSwapFee(uint16 protocolFeePips, uint24 lpFeePips) external pure returns (uint24) {
        return ProtocolFeeLibrary.calculateSwapFee(protocolFeePips, lpFeePips);
    }

    function getNextSqrtPriceFromAmount0RoundingUp(uint160 sqrtPX96, uint128 liquidity, uint256 amount, bool add)
        external
        pure
        returns (uint160)
    {
        return SqrtPriceMath.getNextSqrtPriceFromAmount0RoundingUp(sqrtPX96, liquidity, amount, add);
    }

    function getNextSqrtPriceFromAmount1RoundingDown(uint160 sqrtPX96, uint128 liquidity, uint256 amount, bool add)
        external
        pure
        returns (uint160)
    {
        return SqrtPriceMath.getNextSqrtPriceFromAmount1RoundingDown(sqrtPX96, liquidity, amount, add);
    }

    function getNextSqrtPriceFromInput(uint160 sqrtPX96, uint128 liquidity, uint256 amountIn, bool zeroForOne)
        external
        pure
        returns (uint160)
    {
        return SqrtPriceMath.getNextSqrtPriceFromInput(sqrtPX96, liquidity, amountIn, zeroForOne);
    }

    function getNextSqrtPriceFromOutput(uint160 sqrtPX96, uint128 liquidity, uint256 amountOut, bool zeroForOne)
        external
        pure
        returns (uint160)
    {
        return SqrtPriceMath.getNextSqrtPriceFromOutput(sqrtPX96, liquidity, amountOut, zeroForOne);
    }

    function getAmount0Delta(uint160 sqrtPriceAX96, uint160 sqrtPriceBX96, uint128 liquidity, bool roundUp)
        external
        pure
        returns (uint256)
    {
        return SqrtPriceMath.getAmount0Delta(sqrtPriceAX96, sqrtPriceBX96, liquidity, roundUp);
    }

    function getAmount1Delta(uint160 sqrtPriceAX96, uint160 sqrtPriceBX96, uint128 liquidity, bool roundUp)
        external
        pure
        returns (uint256)
    {
        return SqrtPriceMath.getAmount1Delta(sqrtPriceAX96, sqrtPriceBX96, liquidity, roundUp);
    }

    function computeSwapStep(
        uint160 sqrtPriceCurrentX96,
        uint160 sqrtPriceTargetX96,
        uint128 liquidity,
        int256 amountRemaining,
        uint24 feePips
    ) external pure returns (uint160, uint256, uint256, uint256) {
        return SwapMath.computeSwapStep(sqrtPriceCurrentX96, sqrtPriceTargetX96, liquidity, amountRemaining, feePips);
    }

    /// v4-core marks exact input with a negative amountRemaining; the guard takes the input as uint256.
    function computeSwapStepExactIn(
        uint160 sqrtPriceCurrentX96,
        uint160 sqrtPriceTargetX96,
        uint128 liquidity,
        uint256 amountRemainingIn,
        uint24 feePips
    ) external pure returns (uint160, uint256, uint256, uint256) {
        int256 amountRemaining;
        if (amountRemainingIn == uint256(1) << 255) {
            amountRemaining = type(int256).min;
        } else if (amountRemainingIn < uint256(1) << 255) {
            amountRemaining = -int256(amountRemainingIn);
        } else {
            revert ExactInAmountNotRepresentable(amountRemainingIn);
        }
        return SwapMath.computeSwapStep(sqrtPriceCurrentX96, sqrtPriceTargetX96, liquidity, amountRemaining, feePips);
    }

    function mostSignificantBit(uint256 x) external pure returns (uint8) {
        return BitMath.mostSignificantBit(x);
    }

    function leastSignificantBit(uint256 x) external pure returns (uint8) {
        return BitMath.leastSignificantBit(x);
    }

    /// A 14-bit mask placed in the low bits of a nonzero hook address, checked with a dynamic LP fee,
    /// so that v4-core's rule "a hook needs a flag or a dynamic fee" never decides the result.
    function isValidV4HookMask(uint16 mask) external pure returns (bool) {
        if (mask > 0x3FFF) revert MaskOutside14Bits(mask);
        address hook = address(uint160(1 << 20) | uint160(mask));
        return Hooks.isValidHookAddress(IHooks(hook), LPFeeLibrary.DYNAMIC_FEE_FLAG);
    }

    /// The same mask with a static LP fee: v4-core then also rejects a hook address with no flags.
    function isValidV4HookMaskStaticFee(uint16 mask) external pure returns (bool) {
        if (mask > 0x3FFF) revert MaskOutside14Bits(mask);
        address hook = address(uint160(1 << 20) | uint160(mask));
        return Hooks.isValidHookAddress(IHooks(hook), 3000);
    }
}
