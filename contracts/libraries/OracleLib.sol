// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IOracleAdapter} from "../interfaces/IOracleAdapter.sol";

interface IEpsilonPriceVerifier {
    /// @return price tokenOut-per-tokenIn (tokenOut smallest units); 0 = no oracle path.
    function getPrice(address tokenIn, address tokenOut) external view returns (uint256);
    function validateSwap(
        address tokenIn, address tokenOut,
        uint256 amountIn, uint256 amountOut,
        uint256 maxSlippageOverride, bool isStopLoss
    ) external view;
}

/// @notice Direct-args oracle plumbing.
///
/// The RedStone-era mechanism this replaces set a 7-field "pending context" in
/// the verifier's storage and then forwarded the tx's calldata suffix to
/// no-arg selectors — necessary when prices rode in on signed RedStone payloads,
/// pure waste on 4663 where the verifier reads Chainlink/TWAP on-chain: the
/// context writes alone cost ~9 SSTOREs per fill. RedStone does not exist on
/// this chain; both hot-path calls are now plain view staticcalls with args.
///
/// Entry points stay `internal` so they inline into the Router's bytecode.
library OracleLib {
    error PriceTooHigh();
    error PriceVerifierNotSet();
    error NoOracleAvailable();

    function getPriceWithFallback(
        address primaryVerifier,
        address[] storage fallbackAdapters,
        address tokenIn,
        address tokenOut
    ) internal view returns (uint256 price) {
        if (primaryVerifier == address(0)) revert PriceVerifierNotSet();

        // Soft read: a reverting primary (PriceStale, sequencer down, …) means
        // "advance to the fallback adapters", same as the old 0-on-revert forward.
        try IEpsilonPriceVerifier(primaryVerifier).getPrice(tokenIn, tokenOut) returns (uint256 p) {
            price = p;
        } catch {
            price = 0;
        }
        if (price != 0) {
            if (price > type(uint128).max) revert PriceTooHigh();
            return price;
        }

        price = _tryFallbackAdapters(fallbackAdapters, tokenIn, tokenOut);
        if (price != 0) return price;

        revert NoOracleAvailable();
    }

    function validateSwapOutput(
        address primaryVerifier,
        address tokenIn, address tokenOut,
        uint256 amountIn, uint256 amountOut,
        uint256 maxSlippageOverride, bool isStopLoss, bool skipValidation
    ) internal view {
        if (primaryVerifier == address(0)) revert PriceVerifierNotSet();
        // Skip used to round-trip a context write + a call that early-returned;
        // now it costs nothing.
        if (skipValidation) return;
        // Strict: verifier reverts (SlippageTooHigh etc.) bubble to the caller.
        IEpsilonPriceVerifier(primaryVerifier).validateSwap(
            tokenIn, tokenOut, amountIn, amountOut, maxSlippageOverride, isStopLoss
        );
    }

    function _tryFallbackAdapters(
        address[] storage fallbackAdapters, address tokenIn, address tokenOut
    ) private view returns (uint256 price) {
        uint256 n = fallbackAdapters.length;
        for (uint256 i; i < n;) {
            address adapter = fallbackAdapters[i];
            if (adapter != address(0)) {
                try IOracleAdapter(adapter).getPrice(tokenIn, tokenOut) returns (uint256 p) {
                    if (p != 0) {
                        if (p > type(uint128).max) revert PriceTooHigh();
                        return p;
                    }
                } catch {}
            }
            unchecked { ++i; }
        }
        return 0;
    }
}
