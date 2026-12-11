// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.26;

import {UniV4ReferenceMath} from "../src/UniV4ReferenceMath.sol";
import {V4CoreHarness} from "./V4CoreHarness.sol";

/// Differential tests of univ4-hook-guard's UniV4ReferenceMath against uniswap/v4-core v4.0.0
/// (commit e50237c43811bd9b526eff40f26772152a42daba). CI fetches that commit into lib/v4-core for
/// this profile only; v4-core never becomes a dependency of the tool.
///
/// The same calldata goes to both contracts. Inside the inputs that v4-core's PoolManager can pass
/// to each library function, both must revert, or both must return the same bytes. Where the
/// PoolManager checks an input before the library sees it (fees, protocol fees, zero amounts), the
/// fuzzed input is kept inside that check; the guard checks those inputs itself and refuses the rest.
contract V4CoreDiffTest {
    UniV4ReferenceMath internal ref;
    V4CoreHarness internal v4;

    uint160 internal constant MIN_SQRT = 4295128739;
    uint160 internal constant MAX_SQRT = 1461446703485210103287273052203988822378723970342;
    int24 internal constant MIN_TICK = -887272;
    int24 internal constant MAX_TICK = 887272;
    uint24 internal constant MAX_FEE = 1_000_000;
    uint16 internal constant MAX_PROTOCOL_FEE = 1_000;

    function setUp() public {
        ref = new UniV4ReferenceMath();
        v4 = new V4CoreHarness();
    }

    // ---- helpers ----

    function _same(bytes memory data) internal view {
        (bool okRef, bytes memory outRef) = address(ref).staticcall(data);
        (bool okV4, bytes memory outV4) = address(v4).staticcall(data);
        require(okRef == okV4, "one side reverts and the other does not");
        if (okRef) require(keccak256(outRef) == keccak256(outV4), "results differ");
    }

    function _price(uint160 x) internal pure returns (uint160) {
        return MIN_SQRT + uint160(uint256(x) % uint256(MAX_SQRT - MIN_SQRT));
    }

    function _tick(int24 x) internal pure returns (int24) {
        int256 span = int256(MAX_TICK) - int256(MIN_TICK) + 1;
        int256 r = int256(x) % span;
        if (r < 0) r += span;
        return int24(int256(MIN_TICK) + r);
    }

    // ---- FullMath ----

    function testFuzz_mulDivDown(uint256 a, uint256 b, uint256 d) public view {
        _same(abi.encodeCall(UniV4ReferenceMath.mulDivDown, (a, b, d)));
    }

    function testFuzz_mulDivUp(uint256 a, uint256 b, uint256 d) public view {
        _same(abi.encodeCall(UniV4ReferenceMath.mulDivUp, (a, b, d)));
    }

    // ---- TickMath ----

    function testFuzz_getSqrtPriceAtTick(int24 tick) public view {
        _same(abi.encodeCall(UniV4ReferenceMath.getSqrtPriceAtTick, (tick)));
    }

    function testFuzz_getTickAtSqrtPrice(uint160 sqrtPriceX96) public view {
        _same(abi.encodeCall(UniV4ReferenceMath.getTickAtSqrtPrice, (sqrtPriceX96)));
    }

    /// The rounding edges: the exact price of a tick, one below and one above.
    function testFuzz_getTickAtSqrtPriceAtTickBoundaries(int24 tick) public view {
        uint160 p = v4.getSqrtPriceAtTick(_tick(tick));
        _same(abi.encodeCall(UniV4ReferenceMath.getTickAtSqrtPrice, (p - 1)));
        _same(abi.encodeCall(UniV4ReferenceMath.getTickAtSqrtPrice, (p)));
        _same(abi.encodeCall(UniV4ReferenceMath.getTickAtSqrtPrice, (p + 1)));
    }

    // ---- ProtocolFeeLibrary (the PoolManager accepts at most 1,000 and 1,000,000 pips) ----

    function testFuzz_calculateSwapFee(uint16 protocolFeePips, uint24 lpFeePips) public view {
        protocolFeePips = uint16(protocolFeePips % (MAX_PROTOCOL_FEE + 1));
        lpFeePips = uint24(lpFeePips % (MAX_FEE + 1));
        _same(abi.encodeCall(UniV4ReferenceMath.calculateSwapFee, (protocolFeePips, lpFeePips)));
    }

    // ---- SqrtPriceMath ----

    function testFuzz_getNextSqrtPriceFromAmount0RoundingUp(uint160 p, uint128 l, uint256 amount, bool add)
        public
        view
    {
        _same(abi.encodeCall(UniV4ReferenceMath.getNextSqrtPriceFromAmount0RoundingUp, (p, l, amount, add)));
    }

    function testFuzz_getNextSqrtPriceFromAmount1RoundingDown(uint160 p, uint128 l, uint256 amount, bool add)
        public
        view
    {
        _same(abi.encodeCall(UniV4ReferenceMath.getNextSqrtPriceFromAmount1RoundingDown, (p, l, amount, add)));
    }

    function testFuzz_getNextSqrtPriceFromInput(uint160 p, uint128 l, uint256 amountIn, bool zeroForOne) public view {
        _same(abi.encodeCall(UniV4ReferenceMath.getNextSqrtPriceFromInput, (p, l, amountIn, zeroForOne)));
    }

    function testFuzz_getNextSqrtPriceFromOutput(uint160 p, uint128 l, uint256 amountOut, bool zeroForOne)
        public
        view
    {
        _same(abi.encodeCall(UniV4ReferenceMath.getNextSqrtPriceFromOutput, (p, l, amountOut, zeroForOne)));
    }

    function testFuzz_getAmount0Delta(uint160 a, uint160 b, uint128 l, bool roundUp) public view {
        _same(abi.encodeCall(UniV4ReferenceMath.getAmount0Delta, (a, b, l, roundUp)));
    }

    function testFuzz_getAmount1Delta(uint160 a, uint160 b, uint128 l, bool roundUp) public view {
        _same(abi.encodeCall(UniV4ReferenceMath.getAmount1Delta, (a, b, l, roundUp)));
    }

    // ---- SwapMath (prices inside the tick range; a non-zero amount; no exact output at a 100% fee) ----

    function testFuzz_computeSwapStep(uint160 current, uint160 target, uint128 l, int256 amountRemaining, uint24 fee)
        public
        view
    {
        fee = uint24(fee % (MAX_FEE + 1));
        if (amountRemaining == 0) amountRemaining = -1;
        if (amountRemaining > 0 && fee == MAX_FEE) fee = MAX_FEE - 1;
        _same(
            abi.encodeCall(
                UniV4ReferenceMath.computeSwapStep, (_price(current), _price(target), l, amountRemaining, fee)
            )
        );
    }

    function testFuzz_computeSwapStepExactIn(uint160 current, uint160 target, uint128 l, uint256 amountIn, uint24 fee)
        public
        view
    {
        fee = uint24(fee % (MAX_FEE + 1));
        amountIn = 1 + amountIn % (uint256(1) << 255);
        _same(
            abi.encodeCall(
                UniV4ReferenceMath.computeSwapStepExactIn, (_price(current), _price(target), l, amountIn, fee)
            )
        );
    }

    // ---- BitMath ----

    function testFuzz_mostSignificantBit(uint256 x) public view {
        _same(abi.encodeCall(UniV4ReferenceMath.mostSignificantBit, (x)));
    }

    function testFuzz_leastSignificantBit(uint256 x) public view {
        _same(abi.encodeCall(UniV4ReferenceMath.leastSignificantBit, (x)));
    }

    // ---- Hooks: every 14-bit mask ----

    /// With a dynamic LP fee, v4-core's address check reduces to the four "returns delta" rules.
    function testEveryHookMaskDynamicFee() public view {
        for (uint16 m = 0; m <= 0x3FFF; m++) {
            _same(abi.encodeCall(UniV4ReferenceMath.isValidV4HookMask, (m)));
        }
    }

    /// With a static fee, v4-core also refuses a hook address with no flags at all. The guard's mask
    /// check counts flag consistency only, so mask 0 is the one known difference, pinned here.
    function testEveryHookMaskStaticFeeDiffersOnlyAtZero() public view {
        for (uint16 m = 0; m <= 0x3FFF; m++) {
            bool g = ref.isValidV4HookMask(m);
            bool c = v4.isValidV4HookMaskStaticFee(m);
            if (m == 0) require(g && !c, "mask 0: expected guard valid, v4-core invalid");
            else require(g == c, "a mask other than 0 differs");
        }
    }
}
