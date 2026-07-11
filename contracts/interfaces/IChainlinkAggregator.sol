// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @notice Minimal Chainlink AggregatorV3Interface used by ChainlinkPriceVerifier.
///         Robinhood Chain (chain id 4663) exposes standard AggregatorV3 proxies
///         for its Data Feeds (USD pairs at 8 decimals, exchange-rate feeds at 18).
///         Same interface is used for the L2 Sequencer Uptime Feed, where `answer`
///         is 0 (up) / 1 (down) and `startedAt` is the last status-change time.
interface IChainlinkAggregator {
    function decimals() external view returns (uint8);

    function latestRoundData()
        external
        view
        returns (
            uint80 roundId,
            int256 answer,
            uint256 startedAt,
            uint256 updatedAt,
            uint80 answeredInRound
        );
}
