// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.26;

import {Pool} from "v4-core/src/libraries/Pool.sol";
import {BalanceDelta} from "v4-core/src/types/BalanceDelta.sol";
import {Slot0} from "v4-core/src/types/Slot0.sol";

/// One uniswap/v4-core pool held in storage and changed only through v4-core's own Pool library, in the
/// order the PoolManager uses it: initialize, setProtocolFee, modifyLiquidity, then swap. No hooks, no
/// tokens: the PoolManager's checks before each call are kept by the test's inputs. Test-only; never deployed.
contract V4CorePoolHarness {
    using Pool for Pool.State;

    Pool.State internal pool;

    /// What a swapper sees after an exact-input swap, read from v4-core's BalanceDelta and SwapResult.
    struct SwapOut {
        uint256 amountIn;
        uint256 amountOut;
        uint256 amountToProtocol;
        uint24 swapFee;
        uint160 sqrtPriceX96;
        int24 tick;
        uint128 liquidity;
    }

    function initialize(uint160 sqrtPriceX96, uint24 lpFee) external returns (int24 tick) {
        tick = pool.initialize(sqrtPriceX96, lpFee);
    }

    function setProtocolFee(uint24 protocolFee) external {
        pool.setProtocolFee(protocolFee);
    }

    function addLiquidity(int24 tickLower, int24 tickUpper, uint128 liquidity, int24 tickSpacing) external {
        require(liquidity <= uint128(type(int128).max), "liquidity above int128");
        pool.modifyLiquidity(
            Pool.ModifyLiquidityParams({
                owner: address(this),
                tickLower: tickLower,
                tickUpper: tickUpper,
                liquidityDelta: int128(liquidity),
                tickSpacing: tickSpacing,
                salt: bytes32(0)
            })
        );
    }

    /// Exact input, as the PoolManager passes it: amountSpecified = -amountIn (2^255 is type(int256).min).
    function swapExactIn(uint256 amountIn, bool zeroForOne, uint160 sqrtPriceLimitX96, int24 tickSpacing)
        external
        returns (SwapOut memory o)
    {
        require(amountIn > 0 && amountIn <= uint256(1) << 255, "amount outside 1 to 2^255");
        int256 specified = amountIn == uint256(1) << 255 ? type(int256).min : -int256(amountIn);
        (BalanceDelta delta, uint256 toProtocol, uint24 fee, Pool.SwapResult memory r) = pool.swap(
            Pool.SwapParams({
                amountSpecified: specified,
                tickSpacing: tickSpacing,
                zeroForOne: zeroForOne,
                sqrtPriceLimitX96: sqrtPriceLimitX96,
                lpFeeOverride: 0
            })
        );
        int256 paid = zeroForOne ? int256(delta.amount0()) : int256(delta.amount1());
        int256 received = zeroForOne ? int256(delta.amount1()) : int256(delta.amount0());
        o.amountIn = uint256(-paid);
        o.amountOut = uint256(received);
        o.amountToProtocol = toProtocol;
        o.swapFee = fee;
        o.sqrtPriceX96 = r.sqrtPriceX96;
        o.tick = r.tick;
        o.liquidity = r.liquidity;
    }

    function state() external view returns (uint160 sqrtPriceX96, int24 tick, uint128 liquidity) {
        Slot0 s = pool.slot0;
        return (s.sqrtPriceX96(), s.tick(), pool.liquidity);
    }

    function tickLiquidity(int24 tick) external view returns (uint128 liquidityGross, int128 liquidityNet) {
        Pool.TickInfo storage t = pool.ticks[tick];
        return (t.liquidityGross, t.liquidityNet);
    }
}
