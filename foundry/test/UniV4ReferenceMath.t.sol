// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.26;

import {UniV4ReferenceMath} from "../src/UniV4ReferenceMath.sol";

contract UniV4ReferenceMathTest {
    UniV4ReferenceMath internal math;

    uint160 internal constant Q96 = uint160(1 << 96);

    function setUp() public {
        math = new UniV4ReferenceMath();
    }

    function testTickMathBoundariesAndRoundtrip() public view {
        uint160 minSp = math.getSqrtPriceAtTick(-887272);
        require(minSp == 4295128739, "minSp mismatch");
        uint160 zeroSp = math.getSqrtPriceAtTick(0);
        require(zeroSp == Q96, "tick 0 mismatch");
        require(math.getTickAtSqrtPrice(Q96) == 0, "inverse tick 0 mismatch");
        require(math.getTickAtSqrtPrice(minSp) == -887272, "inverse minTick mismatch");
    }

    function testExactInAndOutPoolFavoringConservation() public view {
        (uint160 spNext, uint256 amtIn, uint256 amtOut, uint256 feeAmt) = math.computeSwapStep(
            Q96,
            math.getSqrtPriceAtTick(-600),
            1_000_000e18,
            -int256(100e18),
            3000
        );
        require(amtIn + feeAmt <= 100e18, "consumed exceeded input");
        require(amtOut > 0 && spNext < Q96, "invalid swap output");

        // Exact-output step for that exact amtOut must never charge less input than exact-in consumed
        (, uint256 amtInExactOut, uint256 amtOutCheck, ) = math.computeSwapStep(
            Q96,
            math.getSqrtPriceAtTick(-600),
            1_000_000e18,
            int256(amtOut),
            3000
        );
        require(amtOutCheck == amtOut, "exactOut mismatch");
        require(amtInExactOut <= amtIn + 1, "rounding drift");
    }

    function testMultiTickQuoteExactInParityVector() public view {
        UniV4ReferenceMath.TickInfo[] memory ticks = new UniV4ReferenceMath.TickInfo[](2);
        ticks[0] = UniV4ReferenceMath.TickInfo({tick: -60, liquidityNet: int128(500_000e18)});
        ticks[1] = UniV4ReferenceMath.TickInfo({tick: 60, liquidityNet: -int128(500_000e18)});

        UniV4ReferenceMath.QuoteExactInParams memory p = UniV4ReferenceMath.QuoteExactInParams({
            sqrtPriceX96: Q96,
            tick: 0,
            tickSpacing: 60,
            liquidity: 1_000_000e18,
            lpFeePips: 3000,
            protocolFeePips: 100,
            amountIn: 5_000e18,
            zeroForOne: true,
            sqrtPriceLimitX96: math.getSqrtPriceAtTick(-600)
        });

        UniV4ReferenceMath.QuoteExactInResult memory r = math.quoteExactInMultiTick(p, ticks);
        require(r.ticksCrossed == 1, "expected 1 tick crossed");
        require(r.amountInConsumed == 5_000e18, "expected full fill");
        require(r.protocolFeeAmount + r.lpFeeAmount == r.totalFeeAmount, "fee split conservation");
        require(r.liquidityAfter == 500_000e18, "liquidity net cross mismatch");
    }

    function testHooks14BitValidatePermissions() public view {
        // Valid: beforeSwap + beforeSwapReturnDelta
        require(math.isValidV4HookMask((1 << 7) | (1 << 3)) == true, "valid delta hook rejected");
        // Invalid orphan: beforeSwapReturnDelta without beforeSwap
        require(math.isValidV4HookMask(1 << 3) == false, "orphan beforeSwapReturnDelta accepted");
        // Invalid orphan: afterRemoveLiquidityReturnDelta without afterRemoveLiquidity
        require(math.isValidV4HookMask(1 << 0) == false, "orphan afterRemoveDelta accepted");
    }
}
