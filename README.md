# UniV4 Hook Guard (`univ4-hook-guard`)

[![verify](https://github.com/heronian-research/univ4-hook-guard/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/heronian-research/univ4-hook-guard/actions/workflows/verify.yml)

**Zero-dependency Uniswap v4 & Unichain hook permission verifier, static Solidity callback scanner, and `0`-wei conservation checks of our own `PoolManager` / `SwapMath` model in Python and Solidity, with differential tests of the Solidity model against `uniswap/v4-core` v4.0.0 at a pinned commit.**

- **License:** `Apache-2.0`
- **Python Runtime:** `100%` Python `>= 3.10` standard library (`0` third-party packages, `0` floats, `0` true-division `/` drift, `0` network sockets)
- **Solidity Reference Tests:** Zero-submodule Foundry tests of our own Solidity reference (`foundry/`, `solc 0.8.26`, `cancun`, `ffi = false`): tick-math bounds and roundtrip, swap-step conservation, one multi-tick scenario also checked in Python, and hook masks
- **Differential Tests against `uniswap/v4-core`:** `foundry/test-v4core/` calls every public function of the Solidity reference, its multi-tick exact-input quote included, side by side with `uniswap/v4-core` v4.0.0 (commit `e50237c43811bd9b526eff40f26772152a42daba`). CI fetches that commit for the `v4core` profile only, so the default profile keeps zero dependencies. That profile fixes the fuzz seed at `0x227` and disables FFI; the project adds no filesystem permissions, so Forge keeps only its default read access to `out`. The swap comparisons start from pool states built through v4-core's own `Pool` library, and the fee and swap-step comparisons map each fuzzed input into what v4-core's `PoolManager` accepts; the other primitive comparisons also take inputs outside those bounds, so invalid inputs are compared too. A revert on both sides counts as agreement, and revert reasons are not compared. One known difference is pinned in a test: with a static fee, v4-core rejects a nonzero hook address that has no flag bits set, while `isValidV4HookMask`, which checks only that the 14 flag bits are consistent, accepts that empty mask. The zero address means "no hook" and follows a separate upstream rule: v4-core accepts it only with a static fee.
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

If Foundry (`forge`) is installed, two separate examples run the Solidity tests. Both use Unix shell syntax (on Windows, a POSIX shell such as Git Bash), and both pass `--offline`, so Forge does not download a compiler: solc `0.8.26` must already be installed.

**Example 1: the reference tests.** From the repository root, run the four local tests of the Solidity `0.8.26` (`cancun`) reference, completely offline:

```sh
cd foundry
forge test --offline -vv
```

**Example 2: the differential tests against `uniswap/v4-core` v4.0.0.** This is a separate example. It starts in a new temporary folder with a fresh checkout, so nothing in your own copy changes, and git fetches the pinned commit once:

```sh
cd "$(mktemp -d)" &&
git clone https://github.com/heronian-research/univ4-hook-guard.git &&
cd univ4-hook-guard/foundry &&
if [ -e lib/v4-core ]; then
  echo "foundry/lib/v4-core already exists: stopping, nothing removed" >&2
  false
else
  git init lib/v4-core &&
  git -C lib/v4-core fetch --depth 1 https://github.com/Uniswap/v4-core.git e50237c43811bd9b526eff40f26772152a42daba &&
  git -C lib/v4-core checkout --detach FETCH_HEAD &&
  FOUNDRY_PROFILE=v4core forge test --offline -vv
  tests_rc=$?
  rm -rf lib/v4-core
  rmdir lib 2>/dev/null
  cd .. && python -I -B -X utf8 verify_univ4_guard.py && [ "$tests_rc" -eq 0 ]
fi
```

The example stops, with a non-zero exit status, if `foundry/lib/v4-core` already exists. Otherwise it removes only the `lib/v4-core` folder it created, and `lib` too if nothing else is in it, then reruns the seal check from the repository root; the cleanup and the seal check run even when the fetch or the tests fail. The example ends with status 0 only if the fetch, the tests and the seal check all pass. The seal check passes only once the fetched copy is gone: `verify_univ4_guard.py` counts the files in the folder against the seal, and its quarantine scan refuses v4-core's own `foundry.toml`, which sets `ffi = true`.

---

## Included Modules

| Path | Role | Verified Guarantee |
| :--- | :--- | :--- |
| [`univ4_math.py`](univ4_math.py) | `PoolManager` & `SwapMath` model with `0`-wei conservation checks | Pure 256-bit integer `FullMath`, `TickMath`, `SqrtPriceMath`, `ProtocolFeeLibrary`, `SwapMath` (`exact_in` & `exact_out`), and 256-tick `TickBitmap` multi-word traversal (`0` floats, AST-checked). |
| [`hook_safety.py`](hook_safety.py) | `14`-bit `Hooks.sol` & `.sol` static analyzer | Exhaustively validates all `16,384` 14-bit hook masks (`5,184` valid / `11,200` orphan-delta rejected), classifies integrator delta risk tiers, and flags missing `onlyPoolManager` / `unlockCallback` guards in Solidity hook sources. |
| [`repo_quarantine.py`](repo_quarantine.py) | Pre-compile Foundry & repo quarantine | Blocks `foundry.toml` `ffi = true`, `fs_permissions`, unsafe `.gitmodules`, and Trojan-Source / Unicode prompt injection (`6/6` mutants killed). |
| [`foundry/src/UniV4ReferenceMath.sol`](foundry/src/UniV4ReferenceMath.sol) | Standalone Solidity `0.8.26` reference | Zero-submodule Solidity implementation of 512-bit `mulDivDown`/`mulDivUp`, `TickMath`, `SqrtPriceMath`, `SwapMath`, multi-tick `quoteExactInMultiTick`, and `isValidV4HookMask`. |
| [`verify_univ4_guard.py`](verify_univ4_guard.py) | Cryptographic seal & mutation-kill runner | Verifies [`Ready.json`](Ready.json) SHA-256 seal and kills `10/10` single-site math/hook mutants + `6/6` quarantine mutants. |
