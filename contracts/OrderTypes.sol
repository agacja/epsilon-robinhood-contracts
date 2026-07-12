// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {MakerTraits} from "./libraries/TraitsLib.sol";

struct Order {
    uint256 salt;
    address maker;
    address receiver;
    address tokenIn;
    address tokenOut;
    uint256 amountIn;
    uint256 triggerPrice;
    MakerTraits makerTraits;
    address referrer;
    // PPM (1e6 denominator; 1 bps = 100 ppm) — wider than bps so sub-bps
    // referral fees stay representable on low-margin (RWA) pairs.
    uint32 referralFeePpm;
}
