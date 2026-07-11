// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";

/// @dev Minimal Uniswap v4 PoolManager surface (vendored — matches v4-core).
///      Currency is an address (address(0) = native ETH); PoolKey tuple layout
///      must stay (address,address,uint24,int24,address) to match the ABI.
interface IV4PoolManager {
    struct PoolKey {
        address currency0;
        address currency1;
        uint24 fee;
        int24 tickSpacing;
        address hooks;
    }

    struct SwapParams {
        bool zeroForOne;
        int256 amountSpecified; // NEGATIVE = exact input (v4 convention)
        uint160 sqrtPriceLimitX96;
    }

    function unlock(bytes calldata data) external returns (bytes memory);
    function swap(PoolKey memory key, SwapParams memory params, bytes calldata hookData) external returns (int256 delta);
    function sync(address currency) external;
    function settle() external payable returns (uint256);
    function take(address currency, address to, uint256 amount) external;
}

interface IWETH9 {
    function deposit() external payable;
    function withdraw(uint256) external;
}


contract EpsilonV4Executor {
    using SafeTransferLib for address;

    error NotPoolManager();
    error InsufficientOutput();
    error ZeroAmount();
    error EmptyPath();
    error BadSwapDelta();
    error CurrencyNotInPool();
    error ETHTransferFailed();

    IV4PoolManager public immutable MANAGER;
    address public immutable WETH;

    /// @dev TickMath.MIN_SQRT_PRICE + 1 / MAX_SQRT_PRICE - 1: "no price limit"
    ///      bounds for exact-in swaps (slippage is enforced on minAmountOut).
    uint160 private constant MIN_SQRT_PRICE_LIMIT = 4295128740;
    uint160 private constant MAX_SQRT_PRICE_LIMIT = 1461446703485210103287273052203988822378723970341;

    /// @notice One multihop step: swap the running currency into
    ///         `intermediateCurrency` (address(0) = native ETH) through the
    ///         pool it forms with it. Mirrors v4-periphery's PathKey shape.
    struct Hop {
        address intermediateCurrency;
        uint24 fee;
        int24 tickSpacing;
        address hooks;
    }

    constructor(address manager, address weth) {
        MANAGER = IV4PoolManager(manager);
        WETH = weth;
    }

    /// @dev ETH arrives from WETH.withdraw and MANAGER.take(native).
    receive() external payable {}

    /// @notice Exact-in single-hop swap through one v4 pool.
    /// @param currencyIn The POOL-side input currency: key.currency0 or
    ///        key.currency1; address(0) means the native side (caller pays WETH).
    function swapExactIn(
        IV4PoolManager.PoolKey calldata key,
        address currencyIn,
        uint256 amountIn,
        uint256 minAmountOut
    ) external returns (uint256 amountOut) {
        if (currencyIn != key.currency0 && currencyIn != key.currency1) revert CurrencyNotInPool();
        Hop[] memory path = new Hop[](1);
        path[0] = Hop({
            intermediateCurrency: currencyIn == key.currency0 ? key.currency1 : key.currency0,
            fee: key.fee,
            tickSpacing: key.tickSpacing,
            hooks: key.hooks
        });
        return _run(currencyIn, path, amountIn, minAmountOut);
    }

    /// @notice Exact-in multihop: currencyIn -> path[0].intermediateCurrency
    ///         -> ... -> path[last].intermediateCurrency (the output currency).
    function swapExactInPath(
        address currencyIn,
        Hop[] calldata path,
        uint256 amountIn,
        uint256 minAmountOut
    ) external returns (uint256 amountOut) {
        if (path.length == 0) revert EmptyPath();
        Hop[] memory p = new Hop[](path.length);
        for (uint256 i; i < path.length; ++i) p[i] = path[i];
        return _run(currencyIn, p, amountIn, minAmountOut);
    }

    function _run(address currencyIn, Hop[] memory path, uint256 amountIn, uint256 minAmountOut)
        internal
        returns (uint256 amountOut)
    {
        if (amountIn == 0) revert ZeroAmount();

        // Pull the input from the caller. The caller always pays ERC20 — WETH
        // when the pool side is native (unwrapped here so the callback can
        // settle with value).
        if (currencyIn == address(0)) {
            WETH.safeTransferFrom(msg.sender, address(this), amountIn);
            IWETH9(WETH).withdraw(amountIn);
        } else {
            currencyIn.safeTransferFrom(msg.sender, address(this), amountIn);
        }

        bytes memory result = MANAGER.unlock(abi.encode(currencyIn, path, amountIn));
        amountOut = abi.decode(result, (uint256));
        if (amountOut < minAmountOut) revert InsufficientOutput();

        // Return the output to the caller (EpsilonRouter): wrap native to WETH
        // so the router's ERC20 balance-delta accounting sees it.
        address currencyOut = path[path.length - 1].intermediateCurrency;
        if (currencyOut == address(0)) {
            IWETH9(WETH).deposit{value: amountOut}();
            WETH.safeTransfer(msg.sender, amountOut);
        } else {
            currencyOut.safeTransfer(msg.sender, amountOut);
        }
    }

    /// @notice PoolManager unlock callback: run every hop, then settle the
    ///         input once and take the final output once — intermediate hop
    ///         deltas net to zero inside the manager's flash accounting.
    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        if (msg.sender != address(MANAGER)) revert NotPoolManager();
        (address currencyIn, Hop[] memory path, uint256 amountIn) = abi.decode(data, (address, Hop[], uint256));

        address current = currencyIn;
        uint256 amount = amountIn;

        for (uint256 i; i < path.length; ++i) {
            address next = path[i].intermediateCurrency;
            (address c0, address c1) = current < next ? (current, next) : (next, current);
            bool zeroForOne = current == c0;

            int256 delta = MANAGER.swap(
                IV4PoolManager.PoolKey({currency0: c0, currency1: c1, fee: path[i].fee, tickSpacing: path[i].tickSpacing, hooks: path[i].hooks}),
                IV4PoolManager.SwapParams({
                    zeroForOne: zeroForOne,
                    amountSpecified: -int256(amount), // negative = exact input
                    sqrtPriceLimitX96: zeroForOne ? MIN_SQRT_PRICE_LIMIT : MAX_SQRT_PRICE_LIMIT
                }),
                ""
            );

            // BalanceDelta packs amount0 in the high 128 bits (arithmetic shift
            // preserves the sign) and amount1 in the low 128. The output side
            // must be a positive credit.
            int128 outSigned = zeroForOne ? int128(delta) : int128(delta >> 128);
            if (outSigned <= 0) revert BadSwapDelta();
            amount = uint256(uint128(outSigned));
            current = next;
        }

        // Pay the input leg (v4 payment protocol).
        if (currencyIn == address(0)) {
            MANAGER.settle{value: amountIn}();
        } else {
            MANAGER.sync(currencyIn);
            currencyIn.safeTransfer(address(MANAGER), amountIn);
            MANAGER.settle();
        }

        // Collect the final output (native take sends ETH to receive()).
        MANAGER.take(current, address(this), amount);

        return abi.encode(amount);
    }
}
