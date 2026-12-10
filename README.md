# UniV4 Hook Guard (`univ4-hook-guard`)

**Zero-dependency Uniswap v4 & Unichain hook permission verifier, static Solidity callback scanner, and `0`-wei conservation checks of our own `PoolManager` / `SwapMath` model in Python and Solidity, not yet compared with a pinned `uniswap/v4-core` commit.**

- **License:** `Apache-2.0`
- **Python Runtime:** `100%` Python `>= 3.10` standard library (`0` third-party packages, `0` floats, `0` true-division `/` drift, `0` network sockets)
- **Solidity Reference Tests:** Zero-submodule Foundry tests of our own Solidity reference (`foundry/`, `solc 0.8.26`, `cancun`, `ffi = false`): tick-math bounds and roundtrip, swap-step conservation, one multi-tick scenario also checked in Python, and hook masks; not yet compared with a pinned `uniswap/v4-core` commit
- **Verified Gates (`6/6 PASS`):** AST zero-float/division audit, `1,024` `SwapMath` + multi-tick `TickBitmap` conservation vectors, exhaustive **`16,384`-mask (`2^14`)** `Hooks.sol` permission verification, static Solidity hook vulnerability detection, `6/6` pre-build quarantine mutants, and **`10/10` single-site math/hook semantic mutants killed (`100%`)**.

---

## Why Builders & Auditors Need This on Uniswap v4 and Unichain

Uniswap v4 moves custom pool behavior into **Hooks** whose on-chain capabilities are encoded directly in the **lowest 14 bits (`0x0000..0x3FFF`) of the hook contract's address**, paired with `PoolManager` `BalanceDelta` accounting and optional `0x800000` dynamic LP fees.

Across hook hackathons, Unichain deployments, and pre-audit submissions to the **Uniswap Foundation Security Fund (UFSF)**, the same four classes of bugs recur:

1. **Orphan `ReturnsDelta` Address Masks (`Hooks.validateHookPermissions` Reverts):** Mining a `CREATE2` hook address with `beforeSwapReturnDelta` (`1 << 3`), `afterSwapReturnDelta` (`1 << 2`), `afterAddLiquidityReturnDelta` (`1 << 1`), or `afterRemoveLiquidityReturnDelta` (`1 << 0`) enabled *without* its parent callback bit (`11,200` of the `16,384` possible 14-bit masks!) causes `PoolManager.initialize` to revert on-chain, or mismatches `getHookPermissions()`.
2. **Missing `onlyPoolManager` / `unlockCallback` Authentication:** Custom hooks that do not inherit `BaseHook` (or implement custom `unlockCallback` settlement) frequently forget to verify `msg.sender == address(poolManager)`, allowing arbitrary external callers to spoof swap/liquidity callbacks.
3. **Silent `BalanceDelta` & Dynamic-Fee Assumption Drift:** Routers, lending markets, and LP vaults integrating v4 pools often treat custom-delta hooks (`beforeSwapReturnDelta` / `afterSwapReturnDelta`) or unpinned `0x800000` dynamic-fee pools as static constant-product curves, exposing vaults to share-price manipulation or `1`-wei rounding leaks.
4. **Untrusted Hook Repo Build Traps:** Auditing third-party hook repositories with `ffi = true` in `foundry.toml` or hidden Trojan-Source bidirectional Unicode exposes developer workstations during `forge test`.

---

## 30-Second Quickstart

Run the complete read-only 6-gate verification & 16-mutant kill suite (zero dependencies, `< 5 seconds`, mutates zero files):

```sh
python -I -B -X utf8 verify_univ4_guard.py
```

If Foundry (`forge`) is installed, run the companion Solidity `0.8.26` (`cancun`) reference & differential unit tests completely offline:

```sh
cd foundry
forge test --offline -vv
```

---

## Included Modules

| Path | Role | Verified Guarantee |
| :--- | :--- | :--- |
| [`univ4_math.py`](univ4_math.py) | `PoolManager` & `SwapMath` model with `0`-wei conservation checks | Pure 256-bit integer `FullMath`, `TickMath`, `SqrtPriceMath`, `ProtocolFeeLibrary`, `SwapMath` (`exact_in` & `exact_out`), and 256-tick `TickBitmap` multi-word traversal (`0` floats, AST-checked). |
| [`hook_safety.py`](hook_safety.py) | `14`-bit `Hooks.sol` & `.sol` static analyzer | Exhaustively validates all `16,384` 14-bit hook masks (`5,184` valid / `11,200` orphan-delta rejected), classifies integrator delta risk tiers, and flags missing `onlyPoolManager` / `unlockCallback` guards in Solidity hook sources. |
| [`repo_quarantine.py`](repo_quarantine.py) | Pre-compile Foundry & repo quarantine | Blocks `foundry.toml` `ffi = true`, `fs_permissions`, unsafe `.gitmodules`, and Trojan-Source / Unicode prompt injection (`6/6` mutants killed). |
| [`foundry/src/UniV4ReferenceMath.sol`](foundry/src/UniV4ReferenceMath.sol) | Standalone Solidity `0.8.26` reference | Zero-submodule Solidity implementation of 512-bit `mulDivDown`/`mulDivUp`, `TickMath`, `SqrtPriceMath`, `SwapMath`, multi-tick `quoteExactInMultiTick`, and `isValidV4HookMask`. |
| [`verify_univ4_guard.py`](verify_univ4_guard.py) | Cryptographic seal & mutation-kill runner | Verifies [`Ready.json`](Ready.json) SHA-256 seal and kills `10/10` single-site math/hook mutants + `6/6` quarantine mutants. |
