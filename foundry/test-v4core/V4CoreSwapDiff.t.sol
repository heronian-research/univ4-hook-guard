// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.26;

import {UniV4ReferenceMath} from "../src/UniV4ReferenceMath.sol";
import {V4CoreHarness} from "./V4CoreHarness.sol";
import {V4CorePoolHarness} from "./V4CorePoolHarness.sol";

/// Multi-tick exact-input swaps: UniV4ReferenceMath.quoteExactInMultiTick against uniswap/v4-core v4.0.0's
/// Pool.swap on the same pool. The pool is built only through v4-core's own initialize, setProtocolFee and
/// modifyLiquidity, so every state compared is one the PoolManager can reach. Both sides must revert, or both
/// must report the same input taken, output paid, protocol fee, swap fee, and price, tick and liquidity after.
contract V4CoreSwapDiffTest {
    UniV4ReferenceMath internal ref;
    V4CoreHarness internal v4;
    V4CorePoolHarness internal pool;

    int24 internal constant MIN_TICK = -887272;
    int24 internal constant MAX_TICK = 887272;
    uint160 internal constant MIN_SQRT = 4295128739;
    uint160 internal constant MAX_SQRT = 1461446703485210103287273052203988822378723970342;
    uint24 internal constant MAX_FEE = 1_000_000;

    /// One per comparison: whether both sides swapped (false: both reverted), and how far the swap went.
    event SwapCompared(bool swapped, uint256 ticksCrossed, uint256 wordSteps, uint256 amountIn, uint256 amountOut);

    struct Setup {
        int24 tickSpacing;
        uint24 lpFee;
        uint24 protocolFee; // zeroForOne fee in the low 12 bits, oneForZero fee in the high 12 bits
    }

    function setUp() public {
        ref = new UniV4ReferenceMath();
        v4 = new V4CoreHarness();
        pool = new V4CorePoolHarness();
    }

    /// forge-config: v4core.fuzz.runs = 3000
    function testFuzz_swapExactIn(
        uint256 shape,
        int24 tickSeed,
        uint256 priceOffset,
        uint256 positionsSeed,
        uint256 amountIn,
        bool zeroForOne,
        uint256 limitSeed
    ) public {
        (Setup memory s, UniV4ReferenceMath.TickInfo[] memory ticks) =
            _build(shape, tickSeed, priceOffset, positionsSeed);
        _compareSwap(s, ticks, _amount(amountIn), zeroForOne, limitSeed);
    }

    /// The second swap starts where v4-core left the first one, for example on the tick below a crossed
    /// boundary after a zeroForOne swap. The direction of each swap is the low bit of its limit seed.
    /// forge-config: v4core.fuzz.runs = 2000
    function testFuzz_twoSwapsInARow(
        uint256 shape,
        int24 tickSeed,
        uint256 priceOffset,
        uint256 positionsSeed,
        uint256 amount1,
        uint256 limit1,
        uint256 amount2,
        uint256 limit2
    ) public {
        (Setup memory s, UniV4ReferenceMath.TickInfo[] memory ticks) =
            _build(shape, tickSeed, priceOffset, positionsSeed);
        _compareSwap(s, ticks, _amount(amount1), limit1 & 1 == 1, limit1 >> 1);
        _compareSwap(s, ticks, _amount(amount2), limit2 & 1 == 1, limit2 >> 1);
    }

    // ---- the comparison ----

    function _compareSwap(
        Setup memory s,
        UniV4ReferenceMath.TickInfo[] memory ticks,
        uint256 amountIn,
        bool zeroForOne,
        uint256 limitSeed
    ) internal {
        (uint160 price, int24 tick, uint128 liquidity) = pool.state();
        UniV4ReferenceMath.QuoteExactInParams memory p = UniV4ReferenceMath.QuoteExactInParams({
            sqrtPriceX96: price,
            tick: tick,
            tickSpacing: s.tickSpacing,
            liquidity: liquidity,
            lpFeePips: s.lpFee,
            protocolFeePips: zeroForOne ? uint16(s.protocolFee % 4096) : uint16(s.protocolFee >> 12),
            amountIn: amountIn,
            zeroForOne: zeroForOne,
            sqrtPriceLimitX96: _limit(price, zeroForOne, limitSeed)
        });
        _check(p, ticks);
    }

    function _check(UniV4ReferenceMath.QuoteExactInParams memory p, UniV4ReferenceMath.TickInfo[] memory ticks)
        internal
    {
        (bool okRef, bytes memory outRef) =
            address(ref).staticcall(abi.encodeCall(UniV4ReferenceMath.quoteExactInMultiTick, (p, ticks)));
        (bool okPool, bytes memory outPool) = address(pool).call(
            abi.encodeCall(
                V4CorePoolHarness.swapExactIn, (p.amountIn, p.zeroForOne, p.sqrtPriceLimitX96, p.tickSpacing)
            )
        );
        require(okRef == okPool, okRef ? "only v4-core reverts" : "only the reference reverts");
        if (!okRef) {
            emit SwapCompared(false, 0, 0, 0, 0);
            return;
        }
        UniV4ReferenceMath.QuoteExactInResult memory q = abi.decode(outRef, (UniV4ReferenceMath.QuoteExactInResult));
        V4CorePoolHarness.SwapOut memory o = abi.decode(outPool, (V4CorePoolHarness.SwapOut));
        require(q.amountInConsumed == o.amountIn, "amount in");
        require(q.amountOut == o.amountOut, "amount out");
        require(q.protocolFeeAmount == o.amountToProtocol, "protocol fee");
        require(q.effectiveSwapFeePips == o.swapFee, "swap fee");
        require(q.sqrtPriceAfterX96 == o.sqrtPriceX96, "price after");
        require(q.tickAfter == o.tick, "tick after");
        require(q.liquidityAfter == o.liquidity, "liquidity after");
        require(q.amountInUnconsumed == p.amountIn - o.amountIn, "input left over");
        emit SwapCompared(true, q.ticksCrossed, q.wordStepsCount, o.amountIn, o.amountOut);
    }

    // ---- building a pool the PoolManager could hold ----

    function _build(uint256 shape, int24 tickSeed, uint256 priceOffset, uint256 positionsSeed)
        internal
        returns (Setup memory s, UniV4ReferenceMath.TickInfo[] memory ticks)
    {
        s.tickSpacing = _spacing(shape);
        s.lpFee = _lpFee(shape >> 8);
        s.protocolFee = _protocolFee(shape >> 64) | (_protocolFee(shape >> 96) << 12);
        int24 tick = _tickIn(tickSeed, MIN_TICK, MAX_TICK - 1);
        uint160 p0 = v4.getSqrtPriceAtTick(tick);
        uint160 p1 = v4.getSqrtPriceAtTick(tick + 1);
        pool.initialize(p0 + uint160(priceOffset % (p1 - p0)), s.lpFee);
        pool.setProtocolFee(s.protocolFee);
        ticks = _addPositions(s.tickSpacing, tick, positionsSeed);
    }

    function _addPositions(int24 spacing, int24 tick, uint256 seed)
        internal
        returns (UniV4ReferenceMath.TickInfo[] memory ticks)
    {
        int24[] memory edges = new int24[](8);
        uint256 n;
        int24 cur = _compress(tick, spacing);
        for (uint256 i = 0; i < 1 + seed % 4; i++) {
            (bool added, int24 lower, int24 upper) = _addOne(uint256(keccak256(abi.encode(seed, i))), spacing, cur);
            if (!added) continue;
            edges[n++] = lower;
            edges[n++] = upper;
        }
        ticks = _tickInfos(edges, n);
    }

    /// One position through v4-core's modifyLiquidity, with liquidity from 1 to 2^62 on a log scale.
    function _addOne(uint256 h, int24 spacing, int24 cur) internal returns (bool added, int24 lower, int24 upper) {
        (lower, upper) = _range(h, spacing, cur);
        if (lower >= upper) return (false, lower, upper);
        uint128 liquidity = uint128(1 + (h >> 128) % (uint256(1) << (1 + (h >> 72) % 62)));
        try pool.addLiquidity(lower, upper, liquidity, spacing) {
            added = true;
        } catch {}
    }

    /// Four kinds of position: around the current tick, anywhere, full range, one spacing at the current tick.
    function _range(uint256 h, int24 spacing, int24 cur) internal pure returns (int24 lower, int24 upper) {
        int24 minC = -(MAX_TICK / spacing);
        int24 maxC = MAX_TICK / spacing;
        uint256 kind = h % 4;
        if (kind == 0) {
            lower = cur - 1 - int24(int256((h >> 8) % 64));
            upper = cur + 1 + int24(int256((h >> 16) % 64));
        } else if (kind == 1) {
            uint256 span = uint256(int256(maxC) - int256(minC) + 1);
            int24 a = int24(int256(minC) + int256((h >> 8) % span));
            int24 b = int24(int256(minC) + int256((h >> 40) % span));
            (lower, upper) = a < b ? (a, b) : (b, a);
        } else if (kind == 2) {
            (lower, upper) = (minC, maxC);
        } else {
            (lower, upper) = (cur, cur + 1);
        }
        if (lower < minC) lower = minC;
        if (upper > maxC) upper = maxC;
        lower *= spacing;
        upper *= spacing;
    }

    /// Every tick some position starts or ends at, once, with v4-core's liquidityNet; gross 0 means uninitialized.
    function _tickInfos(int24[] memory edges, uint256 n)
        internal
        view
        returns (UniV4ReferenceMath.TickInfo[] memory out)
    {
        UniV4ReferenceMath.TickInfo[] memory tmp = new UniV4ReferenceMath.TickInfo[](n);
        uint256 m;
        for (uint256 i = 0; i < n; i++) {
            bool seen;
            for (uint256 j = 0; j < m; j++) {
                if (tmp[j].tick == edges[i]) seen = true;
            }
            if (seen) continue;
            (uint128 gross, int128 net) = pool.tickLiquidity(edges[i]);
            if (gross == 0) continue;
            tmp[m++] = UniV4ReferenceMath.TickInfo({tick: edges[i], liquidityNet: net});
        }
        out = new UniV4ReferenceMath.TickInfo[](m);
        for (uint256 i = 0; i < m; i++) {
            out[i] = tmp[i];
        }
    }

    // ---- shaping fuzz inputs into the PoolManager's domain ----

    function _spacing(uint256 shape) internal pure returns (int24) {
        uint256 k = shape % 8;
        if (k == 0) return 1;
        if (k == 1) return 10;
        if (k == 2) return 60;
        if (k == 3) return 200;
        if (k == 4) return 32767;
        if (k == 5) return 16384;
        if (k == 6) return int24(int256(2 + (shape >> 3) % 99));
        return int24(int256(1 + (shape >> 3) % 32767));
    }

    function _lpFee(uint256 x) internal pure returns (uint24) {
        uint256 k = x % 8;
        if (k == 0) return 0;
        if (k == 1) return 500;
        if (k == 2) return 3000;
        if (k == 3) return 10000;
        if (k == 4) return MAX_FEE;
        return uint24((x >> 3) % (uint256(MAX_FEE) + 1));
    }

    function _protocolFee(uint256 x) internal pure returns (uint24) {
        uint256 k = x % 4;
        if (k == 0) return 0;
        if (k == 1) return 1000;
        return uint24((x >> 2) % 1001);
    }

    /// From 1 to 2^255 on a log scale, with 2^255 itself.
    function _amount(uint256 x) internal pure returns (uint256) {
        uint256 bits = x % 257;
        if (bits == 256) return uint256(1) << 255;
        return 1 + (x >> 9) % (uint256(1) << bits);
    }

    /// A limit the PoolManager accepts when one exists: the widest, the tightest, a tick price, or any.
    function _limit(uint160 price, bool zeroForOne, uint256 seed) internal view returns (uint160) {
        uint256 k = seed % 4;
        if (zeroForOne) {
            if (price <= MIN_SQRT + 1) return MIN_SQRT + 1;
            if (k == 0) return MIN_SQRT + 1;
            if (k == 1) return price - 1;
            if (k == 2) {
                uint160 t = v4.getSqrtPriceAtTick(_tickIn(int24(int256(seed >> 8)), MIN_TICK, MAX_TICK));
                return t > MIN_SQRT && t < price ? t : MIN_SQRT + 1;
            }
            return MIN_SQRT + 1 + uint160((seed >> 8) % (price - MIN_SQRT - 1));
        }
        if (price >= MAX_SQRT - 1) return MAX_SQRT - 1;
        if (k == 0) return MAX_SQRT - 1;
        if (k == 1) return price + 1;
        if (k == 2) {
            uint160 t = v4.getSqrtPriceAtTick(_tickIn(int24(int256(seed >> 8)), MIN_TICK, MAX_TICK));
            return t > price && t < MAX_SQRT ? t : MAX_SQRT - 1;
        }
        return price + 1 + uint160((seed >> 8) % (MAX_SQRT - price - 1));
    }

    function _tickIn(int24 x, int24 lo, int24 hi) internal pure returns (int24) {
        int256 span = int256(hi) - int256(lo) + 1;
        int256 r = int256(x) % span;
        if (r < 0) r += span;
        return int24(int256(lo) + r);
    }

    function _compress(int24 tick, int24 spacing) internal pure returns (int24 c) {
        c = tick / spacing;
        if (tick < 0 && tick % spacing != 0) c--;
    }
}
