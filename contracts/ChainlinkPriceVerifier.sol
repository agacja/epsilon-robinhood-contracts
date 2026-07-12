// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ownable} from "solady/auth/Ownable.sol";
import {FullMath} from "v3-core/libraries/FullMath.sol";
import {IERC20Metadata} from "openzeppelin-contracts/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {IChainlinkAggregator} from "./interfaces/IChainlinkAggregator.sol";

interface IEpsilonTWAPOracle {
    function isTWAPAvailable(address tokenIn, address tokenOut) external view returns (bool);
    function getTWAPPrice(address tokenIn, address tokenOut) external view returns (uint256);
    function tryGetTWAPPrice(address tokenIn, address tokenOut) external view returns (uint256);
    function validateSwapOutput(address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOut, uint256 maxSlippagePpm) external view;
    function validateSpotVsTWAP(address tokenIn, address tokenOut) external view;
}

interface IEpsilonOracleComposer {
    function getDerivedPrice(address tokenIn, address tokenOut) external view returns (uint256 price, address intermediate);
    function derivedPriceSlippagePpmBonus() external view returns (uint32);
}

/// @title  ChainlinkPriceVerifier — Robinhood Chain drop-in replacement for EpsilonPriceVerifier
/// @notice ██ SKELETON / PORT SCAFFOLD ██  See docs/robinhood-port/ORACLE-SWAP.md.
///
/// WHY THIS EXISTS
/// ---------------
/// Robinhood Chain (chain id 4663) has NO RedStone support; Chainlink is the
/// chain's official oracle (Data Feeds live day one, incl. tokenized-stock feeds).
/// This contract reproduces EpsilonPriceVerifier's EXACT external ABI so it drops
/// in behind the Router with a single `router.setPriceVerifier(this)` — the
/// Router, OracleLib, TWAP oracle and Composer are UNCHANGED. Only the price
/// source changes: `latestRoundData()` reads instead of RedStone calldata payloads.
///
/// HOT-PATH ABI (called by the Router via OracleLib, plain view staticcalls):
///   * getPrice(tokenIn, tokenOut)            — 0 = no oracle path.
///   * validateSwap(in,out,amtIn,amtOut,…)    — reverts SlippageTooHigh on violation.
/// The RedStone-era pending-context storage + no-arg selectors are REMOVED
/// (they cost ~9 SSTOREs per fill and RedStone does not exist on 4663).
///
/// WHAT CHANGED vs the RedStone verifier (search for `// PORT:`):
///   1. `redstoneFeedIds` (token=>bytes32) → `chainlinkFeeds` (token=>aggregator addr).
///   2. RedStone payload extraction → `latestRoundData()` + per-feed `decimals()`.
///   3. Single global 120s staleness → PER-FEED staleness (Chainlink heartbeats
///      run to 86400s / 24h, and equity feeds hold last price over weekends).
///   4. Added round validation (`answer > 0`, `updatedAt` heartbeat).
///   5. Added L2 Sequencer Uptime Feed gate (owner-settable; DISABLED by default
///      because Chainlink has not published a sequencer feed for chain 4663 yet).
///
/// STILL TODO before mainnet (see CHANGE-CHECKLIST.md):
///   [ ] Decide price18 normalisation vs consumers that assumed RedStone's 8-dec.
///   [ ] Wire per-feed heartbeats from docs.chain.link (setFeedMaxStaleness).
///   [ ] Port/extend the test suite (test/mocks/MockPriceVerifier.sol defines the ABI).
///   [x] Per-call pending-context REMOVED entirely (was transient on Base, then
///       SSTORE after the port) — hot path is direct-args views now.
contract ChainlinkPriceVerifier is Ownable {

    // PPM (1e6) denominator — matches EpsilonRouter (1 bps = 100 ppm).
    uint256 private constant PPM_DENOMINATOR = 1_000_000;
    uint256 private constant PRICE_SCALE = 1e18; // internal normalised USD scale

    address public router;

    IEpsilonTWAPOracle public twapOracle;
    IEpsilonOracleComposer public oracleComposer;

    /// @notice Master on/off switch for the Chainlink direct-price path.
    ///         DEFAULT OFF: Chainlink is integrated but inactive — the verifier
    ///         behaves as if no token has a direct feed, so pricing falls through
    ///         to TWAP → composed → fail-open. Flip on with setChainlinkEnabled(true)
    ///         once feeds are configured and verified. Lets you ship the integration
    ///         now and enable it later without a redeploy. Off-chain services follow
    ///         automatically because getOracleSource() stops returning 1 when off.
    bool public chainlinkEnabled;

    // PORT: was `mapping(address => bytes32) redstoneFeedIds`.
    /// @notice Chainlink USD aggregator per token (address(0) = no direct feed).
    mapping(address => address) public chainlinkFeeds;

    /// @notice Per-feed max staleness (seconds). 0 => use `defaultMaxStaleness`.
    ///         Set from the feed's published heartbeat (docs.chain.link). Equity
    ///         feeds are 24/5 and legitimately stale over weekends — size for that.
    mapping(address => uint32) public feedMaxStaleness;

    /// @notice Oracle preference per pair (true = prefer TWAP, false = prefer Chainlink).
    mapping(bytes32 => bool) public pairPrefersTWAP;

    uint32 public maxSlippagePpm = 30_000; // 300 bps
    /// @notice Fallback staleness when a feed has no explicit heartbeat set.
    ///         PORT: was 120s for RedStone; Chainlink heartbeats are much longer.
    uint32 public defaultMaxStaleness = 86400; // 24h — TODO tighten per feed

    /// @notice L2 Sequencer Uptime Feed. address(0) = check disabled.
    ///         Chainlink has NOT published one for chain 4663 as of 2026-07; leave
    ///         at address(0) until an address appears, then set it here.
    address public sequencerUptimeFeed;
    uint256 public sequencerGracePeriod = 3600; // 1h after sequencer restart

    // ============ EVENTS ============
    event RouterSet(address indexed router);
    event TWAPOracleSet(address indexed oracle);
    event OracleComposerSet(address indexed composer);
    event ChainlinkEnabledSet(bool enabled);
    event ChainlinkFeedSet(address indexed token, address indexed aggregator);
    event FeedMaxStalenessSet(address indexed token, uint32 seconds_);
    event MaxSlippageSet(uint32 ppm);
    event DefaultMaxStalenessSet(uint32 seconds_);
    event SequencerUptimeFeedSet(address indexed feed, uint256 gracePeriod);
    event PairOraclePreferenceSet(address indexed tokenA, address indexed tokenB, bool preferTWAP);

    // ============ ERRORS ============
    error FeedNotSet();
    error InvalidPrice();
    error SlippageTooHigh();
    error AddressZero();
    error NoOracleAvailable();
    error PriceStale();
    error MaxSlippageTooHigh();
    error LengthMismatch();
    error FeedDecimalsTooHigh();
    error SequencerDown();       // PORT: new — Arbitrum-family sequencer gate
    error GracePeriodNotOver();  // PORT: new

    constructor() {
        _initializeOwner(msg.sender);
    }

    // ============ ADMIN ============

    function setRouter(address _router) external onlyOwner {
        if (_router == address(0)) revert AddressZero();
        router = _router;
        emit RouterSet(_router);
    }

    function setTWAPOracle(address _twapOracle) external onlyOwner {
        twapOracle = IEpsilonTWAPOracle(_twapOracle);
        emit TWAPOracleSet(_twapOracle);
    }

    function setOracleComposer(address _composer) external onlyOwner {
        oracleComposer = IEpsilonOracleComposer(_composer);
        emit OracleComposerSet(_composer);
    }

    /// @notice Master on/off switch for the Chainlink direct path (default OFF).
    function setChainlinkEnabled(bool enabled) external onlyOwner {
        chainlinkEnabled = enabled;
        emit ChainlinkEnabledSet(enabled);
    }

    // PORT: replaces setRedstoneFeedId(token, bytes32).
    function setChainlinkFeed(address token, address aggregator) external onlyOwner {
        chainlinkFeeds[token] = aggregator;
        emit ChainlinkFeedSet(token, aggregator);
    }

    function setChainlinkFeeds(address[] calldata tokens, address[] calldata aggregators) external onlyOwner {
        if (tokens.length != aggregators.length) revert LengthMismatch();
        for (uint256 i = 0; i < tokens.length; i++) {
            chainlinkFeeds[tokens[i]] = aggregators[i];
            emit ChainlinkFeedSet(tokens[i], aggregators[i]);
        }
    }

    function setFeedMaxStaleness(address token, uint32 seconds_) external onlyOwner {
        feedMaxStaleness[token] = seconds_;
        emit FeedMaxStalenessSet(token, seconds_);
    }

    function setMaxSlippage(uint32 _maxSlippagePpm) external onlyOwner {
        if (_maxSlippagePpm > 100_000) revert MaxSlippageTooHigh();
        maxSlippagePpm = _maxSlippagePpm;
        emit MaxSlippageSet(_maxSlippagePpm);
    }

    function setDefaultMaxStaleness(uint32 _seconds) external onlyOwner {
        defaultMaxStaleness = _seconds;
        emit DefaultMaxStalenessSet(_seconds);
    }

    function setSequencerUptimeFeed(address _feed, uint256 _gracePeriod) external onlyOwner {
        sequencerUptimeFeed = _feed;
        sequencerGracePeriod = _gracePeriod;
        emit SequencerUptimeFeedSet(_feed, _gracePeriod);
    }

    function setPairOraclePreference(address tokenA, address tokenB, bool preferTWAP) external onlyOwner {
        (address token0, address token1) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
        bytes32 pairKey = keccak256(abi.encodePacked(token0, token1));
        pairPrefersTWAP[pairKey] = preferTWAP;
        emit PairOraclePreferenceSet(token0, token1, preferTWAP);
    }

    // ============ CONTEXT SETTERS (UNCHANGED ABI — Router calls these) ============

    // ============ SEQUENCER GATE (PORT: new) ============

    /// @dev Reverts if the L2 sequencer is down or within the grace period after a
    ///      restart. No-op while `sequencerUptimeFeed == address(0)`.
    function _requireSequencerUp() internal view {
        address feed = sequencerUptimeFeed;
        if (feed == address(0)) return; // disabled until a feed exists for chain 4663
        (, int256 answer, uint256 startedAt, , ) = IChainlinkAggregator(feed).latestRoundData();
        if (answer != 0) revert SequencerDown(); // 1 = down, 0 = up
        // Chainlink docs: startedAt == 0 means the round is not yet populated —
        // without this check, block.timestamp - 0 dwarfs the grace period and an
        // uninitialized feed would read as "up and past grace".
        if (startedAt == 0) revert SequencerDown();
        if (block.timestamp - startedAt <= sequencerGracePeriod) revert GracePeriodNotOver();
    }

    // ============ CHAINLINK READS (PORT: replaces RedStone extraction) ============

    /// @return price18 USD price of one whole `token`, normalised to 1e18.
    function _chainlinkUsdPrice18(address token) internal view returns (uint256 price18) {
        address agg = chainlinkFeeds[token];
        if (agg == address(0)) revert FeedNotSet();

        _requireSequencerUp();

        (, int256 answer, , uint256 updatedAt, ) = IChainlinkAggregator(agg).latestRoundData();
        if (answer <= 0) revert InvalidPrice();
        if (updatedAt == 0) revert InvalidPrice();

        uint32 staleness = feedMaxStaleness[token];
        if (staleness == 0) staleness = defaultMaxStaleness;
        if (block.timestamp > updatedAt + staleness) revert PriceStale();

        uint8 feedDecimals = IChainlinkAggregator(agg).decimals();
        if (feedDecimals > 18) revert FeedDecimalsTooHigh();

        // Normalise every feed to 1e18 so the priceIn/priceOut ratio is scale-safe
        // even when USD feeds (8-dec) and exchange-rate feeds (18-dec) are mixed.
        price18 = uint256(answer) * (10 ** (18 - feedDecimals));
    }

    // ============ ORACLE SELECTION (UNCHANGED semantics) ============

    function _getPairKey(address tokenIn, address tokenOut) internal pure returns (bytes32) {
        (address token0, address token1) = tokenIn < tokenOut ? (tokenIn, tokenOut) : (tokenOut, tokenIn);
        return keccak256(abi.encodePacked(token0, token1));
    }

    function _hasChainlinkFeed(address tokenIn, address tokenOut) internal view returns (bool) {
        // Master switch: when disabled, no pair is considered Chainlink-priced, so
        // _selectOracle / getOracleSource fall through to TWAP → composed.
        if (!chainlinkEnabled) return false;
        return chainlinkFeeds[tokenIn] != address(0) && chainlinkFeeds[tokenOut] != address(0);
    }

    function _hasTWAPOracle(address tokenIn, address tokenOut) internal view returns (bool) {
        if (address(twapOracle) == address(0)) return false;
        try twapOracle.isTWAPAvailable(tokenIn, tokenOut) returns (bool available) {
            return available;
        } catch {
            return false;
        }
    }

    /// @return useChainlink True if the Chainlink direct path should be used.
    /// @return useTWAP      True if the TWAP path should be used.
    function _selectOracle(address tokenIn, address tokenOut) internal view returns (bool useChainlink, bool useTWAP) {
        bool hasChainlink = _hasChainlinkFeed(tokenIn, tokenOut);
        bool prefersTWAP = pairPrefersTWAP[_getPairKey(tokenIn, tokenOut)];
        // Short-circuit: when Chainlink wins anyway, skip the TWAP availability
        // sweep entirely — isTWAPAvailable walks factory pools + observation
        // buffers (~30k gas) and its answer would be discarded here.
        if (hasChainlink && !prefersTWAP) return (true, false);
        if (_hasTWAPOracle(tokenIn, tokenOut)) return (false, true);
        if (hasChainlink) return (true, false);
        return (false, false);
    }

    // ============ PRICE (UNCHANGED external names → selectors preserved) ============

    /// @return price tokenOut per 1 tokenIn (tokenOut smallest units). 0 if no path.
    function _resolvePrice(address tokenIn, address tokenOut)
        internal
        view
        returns (uint256 price, bool direct, address intermediate)
    {
        // Fill-path gas: exactly ONE oracle call per source attempted. The old
        // shape paid two full getBestPool sweeps (isTWAPAvailable during
        // selection + getTWAPPrice for the read, ~6-10 external calls each);
        // tryGetTWAPPrice does one sweep and returns the 0 sentinel instead of
        // reverting (OLD-safety lives in the oracle), so no try/catch is needed
        // and a TWAP failure can never revert the fill.
        bool hasChainlink = _hasChainlinkFeed(tokenIn, tokenOut);
        bool prefersTWAP = pairPrefersTWAP[_getPairKey(tokenIn, tokenOut)];

        if (hasChainlink && !prefersTWAP) {
            return (_getChainlinkPriceInternal(tokenIn, tokenOut), true, address(0));
        }
        if (address(twapOracle) != address(0)) {
            uint256 twapPrice = twapOracle.tryGetTWAPPrice(tokenIn, tokenOut);
            if (twapPrice > 0) return (twapPrice, true, address(0));
        }
        // TWAP-preferred pair whose TWAP is unavailable: Chainlink is still a
        // better direct source than the composed path.
        if (hasChainlink) {
            return (_getChainlinkPriceInternal(tokenIn, tokenOut), true, address(0));
        }
        if (address(oracleComposer) != address(0)) {
            (price, intermediate) = oracleComposer.getDerivedPrice(tokenIn, tokenOut);
            if (price > 0) return (price, false, intermediate);
        }
        return (0, false, address(0));
    }

    /// @notice Direct-args price read. 0 = no oracle path (the Router's OracleLib
    ///         advances to fallback adapters on 0 or on revert). Replaces the
    ///         RedStone-era setPriceContext + getRedstonePrice() round-trip.
    function getPrice(address tokenIn, address tokenOut) external view returns (uint256 price) {
        (price, , ) = _resolvePrice(tokenIn, tokenOut);
    }

    function _getChainlinkPriceInternal(address tokenIn, address tokenOut) internal view returns (uint256 price) {
        uint256 pIn18 = _chainlinkUsdPrice18(tokenIn);
        uint256 pOut18 = _chainlinkUsdPrice18(tokenOut);
        if (pIn18 == 0 || pOut18 == 0) revert InvalidPrice();

        uint8 decimalsOut = IERC20Metadata(tokenOut).decimals();
        // price = (USD/tokenIn) / (USD/tokenOut) * 10^decOut ; 1e18 scales cancel.
        price = FullMath.mulDiv(pIn18, 10 ** decimalsOut, pOut18);
    }

    /// @notice Direct-args swap validation (reverts SlippageTooHigh on violation).
    ///         Replaces the RedStone-era setSwapValidationContext + no-arg
    ///         validateSwapOutput() round-trip; skip-validation is decided by the
    ///         Router and simply not called.
    function validateSwap(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 amountOut,
        uint256 maxSlippageOverride,
        bool isStopLoss
    ) external view {
        uint256 maxSlippage = maxSlippageOverride > 0 ? maxSlippageOverride : maxSlippagePpm;
        if (isStopLoss) maxSlippage = maxSlippage * 2;

        (bool useChainlink, bool useTWAP) = _selectOracle(tokenIn, tokenOut);

        if (useTWAP) {
            twapOracle.validateSwapOutput(tokenIn, tokenOut, amountIn, amountOut, maxSlippage);
            return;
        }
        if (useChainlink) {
            _validateWithChainlink(tokenIn, tokenOut, amountIn, amountOut, maxSlippage);
            return;
        }

        // Composition fallback (unchanged policy).
        if (address(oracleComposer) != address(0)) {
            (uint256 derivedPrice, ) = oracleComposer.getDerivedPrice(tokenIn, tokenOut);
            if (derivedPrice > 0) {
                uint32 bonus = oracleComposer.derivedPriceSlippagePpmBonus();
                uint256 effectiveSlippage = maxSlippage + bonus;
                if (effectiveSlippage > PPM_DENOMINATOR) effectiveSlippage = PPM_DENOMINATOR;

                uint256 unitIn = 10 ** IERC20Metadata(tokenIn).decimals();
                uint256 expectedOut = FullMath.mulDiv(amountIn, derivedPrice, unitIn);
                uint256 minAcceptable = FullMath.mulDiv(expectedOut, PPM_DENOMINATOR - effectiveSlippage, PPM_DENOMINATOR);
                if (amountOut < minAcceptable) revert SlippageTooHigh();
                return;
            }
        }

        // Fail-open when no oracle path (unchanged V1 policy; front-door gated by
        // the indexer preflight).
        return;
    }

    function _validateWithChainlink(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 amountOut,
        uint256 maxSlippage
    ) internal view {
        uint256 pIn18 = _chainlinkUsdPrice18(tokenIn);
        uint256 pOut18 = _chainlinkUsdPrice18(tokenOut);
        if (pIn18 == 0 || pOut18 == 0) revert InvalidPrice();

        uint8 decimalsIn = IERC20Metadata(tokenIn).decimals();
        uint8 decimalsOut = IERC20Metadata(tokenOut).decimals();

        uint256 expectedOut;
        if (decimalsOut >= decimalsIn) {
            uint256 decimalAdjustment = 10 ** (decimalsOut - decimalsIn);
            expectedOut = FullMath.mulDiv(amountIn * decimalAdjustment, pIn18, pOut18);
        } else {
            uint256 decimalAdjustment = 10 ** (decimalsIn - decimalsOut);
            expectedOut = FullMath.mulDiv(amountIn, pIn18, pOut18 * decimalAdjustment);
        }

        uint256 minAcceptable = FullMath.mulDiv(expectedOut, PPM_DENOMINATOR - maxSlippage, PPM_DENOMINATOR);
        if (amountOut < minAcceptable) revert SlippageTooHigh();
    }

    // ============ VIEW HELPERS (UNCHANGED ABI) ============

    function getOracleForPair(address tokenIn, address tokenOut) external view returns (
        bool hasRedstone, // PORT: name kept for ABI compat — now "hasChainlink"
        bool hasTWAP,
        bool willUseRedstone,
        bool willUseTWAP
    ) {
        hasRedstone = _hasChainlinkFeed(tokenIn, tokenOut);
        hasTWAP = _hasTWAPOracle(tokenIn, tokenOut);
        (willUseRedstone, willUseTWAP) = _selectOracle(tokenIn, tokenOut);
    }

    /// @notice 0=none, 1=Chainlink direct, 2=TWAP direct, 3=composed.
    ///         Source code kept at "1" so the keeper/indexer `getOracleSource`
    ///         dispatch (case 1) is unchanged — it just means Chainlink now.
    function getOracleSource(address tokenIn, address tokenOut)
        external
        view
        returns (uint8 source, address intermediate)
    {
        (bool useChainlink, bool useTWAP) = _selectOracle(tokenIn, tokenOut);
        if (useChainlink) return (1, address(0));
        if (useTWAP) return (2, address(0));
        if (address(oracleComposer) != address(0)) {
            (uint256 p, address inter) = oracleComposer.getDerivedPrice(tokenIn, tokenOut);
            if (p > 0) return (3, inter);
        }
        return (0, address(0));
    }
}
