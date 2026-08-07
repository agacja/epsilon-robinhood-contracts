// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {EIP712} from "solady/utils/EIP712.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {ReentrancyGuardTransient as ReentrancyGuard} from "solady/utils/ReentrancyGuardTransient.sol";
import {Ownable} from "solady/auth/Ownable.sol";
import {InvalidationLib} from "./libraries/InvalidationLib.sol";
import {RemainingInvalidatorLib, RemainingInvalidator} from "./libraries/RemainingInvalidatorLib.sol";
import {TraitsLib, MakerTraits} from "./libraries/TraitsLib.sol";
import {OracleLib} from "./libraries/OracleLib.sol";
import {Order} from "./OrderTypes.sol";
import {FullMath} from "v3-core/libraries/FullMath.sol";

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes memory signature) external view returns (bytes4 magicValue);
}

interface IWETH {
    function deposit() external payable;
    function withdraw(uint256 amount) external;
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address) external view returns (uint256);
}

interface IPermit2 {
    struct TokenPermissions { address token; uint256 amount; }
    struct PermitTransferFrom { TokenPermissions permitted; uint256 nonce; uint256 deadline; }
    struct SignatureTransferDetails { address to; uint256 requestedAmount; }
    function permitTransferFrom(PermitTransferFrom calldata permit, SignatureTransferDetails calldata transferDetails, address owner, bytes calldata signature) external;
}

interface IERC20Metadata {
    function decimals() external view returns (uint8);
}

interface IPostExecutionHook {
    function postExecutionHook(bytes32 orderHash, address maker, address tokenIn, address tokenOut, uint256 amountIn, uint256 grossAmountOut, uint256 netAmountOut, uint256 surplusCaptured) external;
}

contract EpsilonRouter is EIP712, ReentrancyGuard, Ownable {
    // ───────────────────────── Using-for ─────────────────────────

    using SafeTransferLib for address;
    using InvalidationLib for InvalidationLib.Data;
    using RemainingInvalidatorLib for RemainingInvalidator;
    using TraitsLib for MakerTraits;

    // ───────────────────────── Structs ─────────────────────────

    struct SwapRoutes {
        address[] targets;
        bytes[] callDatas;
        uint256[] amounts;
    }

    struct OrderData {
        uint256 slot1;
        uint256 slot2;
        uint128 totalAmountIn;
        uint32 flexibilityPpm;
        bool exists;
        bool shortCircuit;
        bool triggerReached;
    }

    struct DcaExecutionParams {
        uint128 intervalSeconds;
        uint128 totalExecutions;
        uint128 totalAmountIn;
        uint32 flexibilityPpm;
        bool shortCircuit;
        SwapRoutes routes;
    }

    struct TrailingExecutionParams {
        uint32 trailPpm;
        address designatedKeeper;
        SwapRoutes routes;
    }

    struct TrailingInitParams {
        uint32 trailPpm;
        address designatedKeeper;
    }

    // ──────────────────── Constants / immutables ────────────────────

    bytes32 private constant ORDER_TYPEHASH = keccak256("Order(uint256 salt,address maker,address receiver,address tokenIn,address tokenOut,uint256 amountIn,uint256 triggerPrice,uint256 triggerAmountOut,uint256 makerTraits,address referrer,uint32 referralFeePpm)");
    uint256 private constant PPM_DENOMINATOR = 1_000_000;
    uint256 private constant MAX_EFFECTIVE_SLIPPAGE_PPM = 900_000;
    uint256 private constant TRAIL_PPM_OFFSET = 128;
    uint256 private constant TRAIL_PPM_MASK = 0xFFFFFF;
    uint256 private constant TRAIL_INITIALIZED_BIT = 152;
    bytes4 private constant ERC1271_MAGIC_VALUE = 0x1626ba7e;
    uint256 private constant MAX_TOKEN_DECIMALS = 36;

    IPermit2 public immutable PERMIT2;
    IWETH public immutable WETH;

    // ──────────────────── State variables ────────────────────
    // NOTE: declaration order below is the storage layout — do not reorder.

    mapping(address => InvalidationLib.Data) private _bitInvalidator;
    mapping(address => mapping(bytes32 => RemainingInvalidator)) private _remainingInvalidator;
    mapping(bytes32 => OrderData) public orderData;
    mapping(bytes32 => address) private _orderCreator;

    mapping(bytes32 => address) public designatedKeeper;

    address public feeCollector;

    uint32 public protocolFeePpm = 100_000;
    uint32 public maxKeeperFeePpm = 50_000;
    uint32 public maxReferralFeePpm = 10_000;
    uint32 public matchingFeePpm = 100_000;
    uint32 public triggerTolerancePpm = 3_000;
    uint32 public globalDefaultSlippagePpm = 30_000;
    address public priceVerifier;
    bool private _paused;
    bool public globalSurplusEnabled;
    uint32 internal surplusSplitPpm = 500_000;

    address public manager;
    address[] public fallbackOracles;
    uint256 public minExecutionValue = 1e15;

    address public aggregationFeeCollector;

    uint32 public maxTotalFeePpm = 20_000;

    mapping(address => bool) public allowedTargets;
    mapping(address => bool) public globalKeepers;
    mapping(address => bool) public trustedKeepers;
    mapping(address => bool) public authorizedMatchers;


    uint32 transient _currentKeeperFeePpm;
    address transient _currentKeeperRecipient;

    mapping(bytes32 => address) public orderPostHook;
    uint256 public postHookGasLimit = 500_000;
    mapping(bytes32 => uint32) internal pairDefaultSlippagePpm;
    /// @dev Stored as decimals+1; 0 = never observed.
    mapping(address => uint8) private _decimalsPlus1;
    mapping(address => uint256) public minExecutionAmount;

    // ───────────────────────── Events ─────────────────────────

    event OrderRegistered(bytes32 indexed orderHash, address indexed maker);
    event FallbackOraclesSet(uint256 count);
    event PostHookGasLimitSet(uint256 gasLimit);
    event TriggerToleranceSet(uint32 ppm);
    event PairDefaultSlippageSet(address indexed tokenA, address indexed tokenB, uint32 ppm);
    event GlobalDefaultSlippageSet(uint32 ppm);
    event OrderFilled(
        bytes32 indexed orderHash,
        address indexed maker,
        address indexed keeper,
        uint256 amountIn,
        uint256 amountOut,
        uint256 remainingAmount
    );
    event OrderCancelled(bytes32 indexed orderHash);
    event BitInvalidatorUpdated(address indexed maker, uint256 slot, uint256 invalidator);
    event TrailingStopUpdated(bytes32 indexed orderHash, uint256 newMark);
    event EmergencyWithdrawal(address indexed token, address indexed to, uint256 amount);
    event Paused(address account);
    event Unpaused(address account);
    event PriceVerifierSet(address indexed verifier);
    event DesignatedKeeperSet(bytes32 indexed orderHash, address indexed keeper);
    event Swapped(address indexed user, address indexed tokenIn, address indexed tokenOut, uint256 amountIn, uint256 amountOut, address referrer, uint256 referralFee, uint256 aggregationFee, address feeToken);
    event SurplusCaptured(bytes32 indexed orderHash, address indexed token, uint256 surplusAmount, uint256 protocolShare, uint256 userShare);
    event PostHookExecuted(bytes32 indexed orderHash, address indexed hookAddress, bool success);
    event PostHookSet(bytes32 indexed orderHash, address indexed hookAddress);
    event GlobalSurplusToggled(bool enabled);
    event MatcherAuthorized(address indexed matcher, bool allowed);
    event ManagerSet(address indexed manager);
    event AggregationFeeCollectorSet(address indexed collector);
    event MaxTotalFeePpmSet(uint32 ppm);
    event MinExecutionAmountSet(address indexed token, uint256 amount);

    // ───────────────────────── Errors ─────────────────────────

    error BadSignature();
    error OrderExpired();
    error OrderNotReady();
    error InvalidKeeper();
    error InvalidAmount();
    error InvalidParams();
    error NotInitialized();
    error LengthMismatch();
    error NotDcaOrder();
    error NotTrailingOrder();
    error InvalidTrailPercent();
    error DcaCompleted();
    error OrderCancelledOrFilled();
    error IntervalNotPassed();
    error NotTrailingStop();
    error PriceTooHigh();
    error TargetNotAllowed();
    error SwapFailed();
    error FeeTooHigh();
    error InvalidatedOrder();
    error ReferralFeeTooHigh();
    error ReentrancyDetected();
    error ZeroAddress();
    error ExecutionTooSmall();
    error DcaAmountMismatch();
    error SwapWithZeroAmount();
    error SameToken();
    error ContractPaused();
    error AlreadyRegistered();
    error NotDesignatedKeeper();
    error ETHTransferFailed();
    error OnlyWethReceiver();
    error InvalidMsgValue();
    error TrustedExecutionNotAllowed();
    error InsufficientOutput();
    error SurplusSplitTooHigh();
    error MatchAmountTooLarge();
    error StrictFloorUnmatchable();
    error NotAuthorizedMatcher();
    error NotOwnerOrManager();
    error EmptyRoutes();
    error RouteAmountMismatch();
    error TotalFeeTooHigh();
    error UnsupportedDecimals();
    error DecimalsNotObserved();

    modifier onlyOwnerOrManager() {
        if (msg.sender != owner() && msg.sender != manager) revert NotOwnerOrManager();
        _;
    }

    modifier whenNotPaused() {
        if (_paused) revert ContractPaused();
        _;
    }

    constructor(address _feeCollector, address _permit2, address _priceVerifier, address _weth) {
        _initializeOwner(msg.sender);
        feeCollector = _feeCollector;
        PERMIT2 = IPermit2(_permit2);
        priceVerifier = _priceVerifier;
        WETH = IWETH(_weth);
    }


    receive() external payable {
        if (msg.sender != address(WETH)) revert OnlyWethReceiver();
    }

    function _domainNameAndVersion() internal pure override returns (string memory name, string memory version) {
        name = "EpsilonRouter";
        version = "7";
    }

    function hashOrder(Order calldata order) public view returns (bytes32) {
        return _hashTypedData(keccak256(abi.encode(ORDER_TYPEHASH, order.salt, order.maker, order.receiver, order.tokenIn, order.tokenOut, order.amountIn, order.triggerPrice, order.triggerAmountOut, MakerTraits.unwrap(order.makerTraits), order.referrer, order.referralFeePpm)));
    }
    function _validateKeeper(bytes32 orderHash) internal view {
        address keeper = designatedKeeper[orderHash];

        if (keeper != address(0)) {
            if (msg.sender != keeper) revert NotDesignatedKeeper();
        } else {
            if (!globalKeepers[msg.sender]) revert InvalidKeeper();
        }
    }
    function _shouldSkipValidation(Order calldata order, bytes32 orderHash) internal view returns (bool) {
        if (!order.makerTraits.trustKeeper()) return false;

        address keeper = designatedKeeper[orderHash];
        return keeper != address(0) && msg.sender == keeper && trustedKeepers[msg.sender];
    }

    function registerOrder(Order calldata order, address _designatedKeeper) external returns (bytes32 orderHash) {
        orderHash = _registerBase(order, _designatedKeeper);
    }

    function setOrderPostHook(Order calldata order, address hook) external {
        bytes32 orderHash = hashOrder(order);
        if (msg.sender != order.maker) revert InvalidKeeper();
        if (!order.makerTraits.hasPostHook()) revert InvalidParams();
        orderPostHook[orderHash] = hook;
        emit PostHookSet(orderHash, hook);
    }

    function registerDcaOrder(
        Order calldata order,
        uint128 intervalSeconds,
        uint128 totalExecutions,
        uint128 totalAmountIn,
        uint32 flexibilityPpm,
        bool shortCircuit,
        address _designatedKeeper
    ) external returns (bytes32 orderHash) {
        _validateOrderParams(order);
        if (!order.makerTraits.allowMultipleFills()) revert NotDcaOrder();
        // bound protects packed slot1 union with trailing layout
        if (intervalSeconds == 0 || totalExecutions == 0 || totalExecutions >= (1 << 24)) revert InvalidParams();
        if (flexibilityPpm > 200_000) revert InvalidParams();

        uint256 baseAmount;
        unchecked {
            baseAmount = totalAmountIn / totalExecutions;
        }
        if (baseAmount != order.amountIn) revert DcaAmountMismatch();

        orderHash = _registerBase(order, _designatedKeeper);
        OrderData storage data = orderData[orderHash];
        unchecked { data.slot1 = (uint256(totalExecutions) << 128) | uint256(intervalSeconds); }
        data.totalAmountIn = totalAmountIn;
        data.flexibilityPpm = flexibilityPpm;
        data.shortCircuit = shortCircuit;
    }

    function registerTrailingStopOrder(Order calldata order, uint32 trailPpm, address _designatedKeeper) external returns (bytes32 orderHash) {
        if (!order.makerTraits.isTrailing()) revert NotTrailingOrder();
        if (trailPpm == 0 || trailPpm > PPM_DENOMINATOR) revert InvalidTrailPercent();
        if (_designatedKeeper == address(0)) revert ZeroAddress();
        orderHash = _registerBase(order, _designatedKeeper);
        unchecked { orderData[orderHash].slot1 = uint256(trailPpm) << TRAIL_PPM_OFFSET; }
    }
    function setOrderDesignatedKeeper(Order calldata order, address newKeeper) external {
        bytes32 orderHash = hashOrder(order);
        if (!orderData[orderHash].exists) revert InvalidatedOrder();
        if (msg.sender != order.maker) revert Unauthorized();

        designatedKeeper[orderHash] = newKeeper;
        emit DesignatedKeeperSet(orderHash, newKeeper);
    }

    function fillOrder(
        Order calldata order,
        bytes calldata signature,
        SwapRoutes calldata routes,
        uint32 keeperFeePpm
    ) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (keeperFeePpm > maxKeeperFeePpm) revert FeeTooHigh();
        if (order.referralFeePpm > maxReferralFeePpm) revert ReferralFeeTooHigh();
        _currentKeeperFeePpm = keeperFeePpm;
        _currentKeeperRecipient = address(0); // reset before the msg.sender-fallback read (multi-leg txs)
        bytes32 orderHash = hashOrder(order);
        address maker = order.maker;

        _validateMatchSig(maker, orderHash, signature);
        _checkReentrancy(order, orderHash, maker);

        _validateKeeper(orderHash);
        if (order.makerTraits.allowMultipleFills()) revert NotDcaOrder();
        if (order.makerTraits.isTrailing()) revert NotTrailingOrder();
        if (order.makerTraits.isExpired()) revert OrderExpired();
        _checkExecutionSize(order.tokenIn, order.amountIn);

        uint256 currentPrice = _oraclePrice(order);
        if (currentPrice > 0) {
            if (!_isOrderReady(order, currentPrice)) revert OrderNotReady();
        }

        uint256 makingAmount = order.makerTraits.useBitInvalidator()
            ? order.amountIn
            : _checkRemainingMakingAmount(order, orderHash);
        if (makingAmount == 0) revert SwapWithZeroAmount();
        _invalidateOrder(order, orderHash, makingAmount, makingAmount, maker);
        uint256 validationInput = _feeAdjustedAmount(order, makingAmount);
        amountOut = _executeSwapRoutes(order, routes, makingAmount, validationInput);

        bool skipValidation = currentPrice == 0 || _shouldSkipValidation(order, orderHash);
        uint256 maxSlippage = _effectiveSlippage(order);
        (uint8 decIn, uint8 decOut) = _orderPairDecimals(order);
        OracleLib.validateSwapOutput(priceVerifier, order.tokenIn, order.tokenOut, validationInput, amountOut, skipValidation ? 0 : maxSlippage, order.makerTraits.isStopLoss(), skipValidation, decIn, decOut);
        _enforceQuoteBoundedTrigger(order, currentPrice, makingAmount, amountOut, maxSlippage);

        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, currentPrice, validationInput);
        emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, 0);
    }

    function executeDcaOrder(Order calldata order, bytes calldata signature, DcaExecutionParams calldata params, uint32 keeperFeePpm) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (keeperFeePpm > maxKeeperFeePpm) revert FeeTooHigh();
        if (order.referralFeePpm > maxReferralFeePpm) revert ReferralFeeTooHigh();
        _currentKeeperFeePpm = keeperFeePpm;
        _currentKeeperRecipient = address(0); // reset before the msg.sender-fallback read (multi-leg txs)
        bytes32 orderHash = hashOrder(order);
        address maker = order.maker;
        OrderData storage data = orderData[orderHash];

        if (data.slot2 == 0 && !data.exists) {
            if (order.makerTraits.useBitInvalidator()) {
                if (_bitInvalidator[maker].checkSlot(order.makerTraits.nonce() >> 8) & (1 << (order.makerTraits.nonce() & 0xff)) != 0) revert OrderCancelledOrFilled();
            } else {
                if (!_remainingInvalidator[maker][orderHash].isNewOrder()) revert OrderCancelledOrFilled();
            }
            _validateOrderParams(order);
            _verifySignature(maker, orderHash, signature);
            if (!order.makerTraits.allowMultipleFills()) revert NotDcaOrder();
            if (params.intervalSeconds == 0 || params.totalExecutions == 0 || params.totalExecutions >= (1 << 24)) revert InvalidParams();
            if (params.flexibilityPpm > 200_000) revert InvalidParams();

            uint256 baseAmount;
            unchecked {
                baseAmount = params.totalAmountIn / params.totalExecutions;
            }
            if (baseAmount != order.amountIn) revert DcaAmountMismatch();

            unchecked {
                data.slot1 = (uint256(params.totalExecutions) << 128) | uint256(params.intervalSeconds);
            }
            data.exists = true;
            _orderCreator[orderHash] = maker;
            data.totalAmountIn = params.totalAmountIn;
            data.flexibilityPpm = params.flexibilityPpm;
            data.shortCircuit = params.shortCircuit;
        }

        uint256 slot1 = data.slot1;
        uint256 slot2 = data.slot2;
        uint128 storedIntervalSeconds = uint128(slot1);
        uint128 storedTotalExecutions;
        uint128 executionsCompleted;
        uint128 lastExecutionTime;

        unchecked {
            storedTotalExecutions = uint128(slot1 >> 128);
            executionsCompleted = uint128(slot2);
            lastExecutionTime = uint128(slot2 >> 128);
        }

        if (storedIntervalSeconds == 0 || storedTotalExecutions == 0) revert InvalidParams();
        if (executionsCompleted >= storedTotalExecutions) revert DcaCompleted();

        _validateKeeper(orderHash);
        if (order.makerTraits.isExpired()) revert OrderExpired();

        unchecked {
            if (lastExecutionTime > 0 && block.timestamp < lastExecutionTime + storedIntervalSeconds) revert IntervalNotPassed();
        }

        uint256 currentPrice = _oraclePrice(order);
        bool triggerLatched = data.triggerReached;
        if (order.triggerPrice > 0 && !triggerLatched && currentPrice > 0) {
            if (!_isOrderReady(order, currentPrice)) revert OrderNotReady();
            if (data.shortCircuit) data.triggerReached = true;
        }

        uint256 makingAmount = _calculateDcaAmount(data, executionsCompleted, storedTotalExecutions);
        if (makingAmount == 0) revert SwapWithZeroAmount();
        uint256 validationInput = _feeAdjustedAmount(order, makingAmount);
        amountOut = _executeSwapRoutes(order, params.routes, makingAmount, validationInput);

        bool skipValidation = currentPrice == 0 || _shouldSkipValidation(order, orderHash);
        uint256 maxSlippage = _effectiveSlippage(order);
        (uint8 decIn, uint8 decOut) = _orderPairDecimals(order);
        OracleLib.validateSwapOutput(priceVerifier, order.tokenIn, order.tokenOut, validationInput, amountOut, skipValidation ? 0 : maxSlippage, order.makerTraits.isStopLoss(), skipValidation, decIn, decOut);

        _enforceQuoteBoundedTrigger(order, currentPrice, makingAmount, amountOut, maxSlippage);
        if (!triggerLatched) {
            if (currentPrice == 0 && order.triggerPrice > 0 && order.triggerAmountOut > 0 && data.shortCircuit) {
                data.triggerReached = true;
            }
        }

        unchecked {
            data.slot2 = (uint256(block.timestamp) << 128) | uint256(executionsCompleted + 1);
        }
        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, currentPrice, validationInput);

        unchecked {
            uint256 remaining = storedTotalExecutions - (executionsCompleted + 1);
            emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, remaining);
            if (remaining == 0) {
                _invalidateOrder(order, orderHash, 0, order.amountIn, maker);
                delete orderData[orderHash];
                delete _orderCreator[orderHash];
            }
        }
    }


    function executeTrailingStop(Order calldata order, bytes calldata signature, TrailingExecutionParams calldata params, uint32 keeperFeePpm) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (keeperFeePpm > maxKeeperFeePpm) revert FeeTooHigh();
        if (order.referralFeePpm > maxReferralFeePpm) revert ReferralFeeTooHigh();
        _currentKeeperFeePpm = keeperFeePpm;
        _currentKeeperRecipient = address(0);
        bytes32 orderHash = hashOrder(order);
        address maker = order.maker;
        OrderData storage data = orderData[orderHash];

        if (!data.exists) revert NotInitialized();

        if (!order.makerTraits.isTrailing()) revert NotTrailingOrder();
        address keeper = designatedKeeper[orderHash];

        uint256 slot1 = data.slot1;

        unchecked {
            if ((slot1 & (uint256(1) << TRAIL_INITIALIZED_BIT)) == 0) revert NotInitialized();
        }
        _checkReentrancy(order, orderHash, maker);
        if (order.makerTraits.trustKeeper()) {
            if (msg.sender != keeper) revert NotDesignatedKeeper();
            if (!trustedKeepers[msg.sender]) revert InvalidKeeper();
        } else {
            if (!globalKeepers[msg.sender]) revert InvalidKeeper();
        }

        if (order.makerTraits.isExpired()) revert OrderExpired();

        uint256 currentPrice = _oraclePrice(order);

        uint128 highWaterMark = uint128(slot1);
        uint32 storedTrailPpm;
        uint256 triggerPrice;

        unchecked {
            storedTrailPpm = uint32((slot1 >> TRAIL_PPM_OFFSET) & TRAIL_PPM_MASK);
            triggerPrice = (uint256(highWaterMark) * (PPM_DENOMINATOR - storedTrailPpm)) / PPM_DENOMINATOR;
        }
            uint256 trailBand = (triggerPrice * triggerTolerancePpm) / PPM_DENOMINATOR;
        if (currentPrice > 0) {
            if (currentPrice > triggerPrice + trailBand) revert OrderNotReady();
        }

        uint256 makingAmount = order.amountIn;
        if (makingAmount == 0) revert SwapWithZeroAmount();
        _invalidateOrder(order, orderHash, order.amountIn, makingAmount, maker);
        uint256 validationInput = _feeAdjustedAmount(order, makingAmount);
        amountOut = _executeSwapRoutes(order, params.routes, makingAmount, validationInput);

        bool skipValidation = _shouldSkipValidation(order, orderHash);
        (uint8 decIn, uint8 decOut) = _orderPairDecimals(order);
        OracleLib.validateSwapOutput(priceVerifier, order.tokenIn, order.tokenOut, validationInput, amountOut, skipValidation ? 0 : _effectiveSlippage(order), true, skipValidation, decIn, decOut);

        _enforceQuoteBoundedTrigger(order, currentPrice, makingAmount, amountOut, _effectiveSlippage(order));
        if (currentPrice == 0) {
            uint256 expectedOut = (validationInput * triggerPrice) / (10 ** _decimalsCommitted(order.tokenIn));
            uint256 minOutput = (expectedOut * (PPM_DENOMINATOR - _effectiveSlippage(order))) / PPM_DENOMINATOR;
            if (amountOut < minOutput) revert InsufficientOutput();
        }

        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, currentPrice, validationInput);
        delete orderData[orderHash];
        delete designatedKeeper[orderHash];
        delete orderPostHook[orderHash];
        delete _orderCreator[orderHash];
        emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, 0);
    }

    function updateTrailingStopHighWaterMark(
        Order calldata order, bytes calldata signature, TrailingInitParams calldata initParams, uint256 attestedPrice
    ) external whenNotPaused {
        bytes32 orderHash = hashOrder(order);
        OrderData storage data = orderData[orderHash];
        if (!data.exists) {
            _verifySignature(order.maker, orderHash, signature);
            _validateOrderParams(order);
            if (!order.makerTraits.isTrailing()) revert NotTrailingOrder();
            if (initParams.trailPpm == 0 || initParams.trailPpm > PPM_DENOMINATOR) revert InvalidTrailPercent();
            if (initParams.designatedKeeper == address(0)) revert ZeroAddress();
            unchecked { data.slot1 = uint256(initParams.trailPpm) << TRAIL_PPM_OFFSET; }
            data.exists = true;
            _orderCreator[orderHash] = order.maker;
            designatedKeeper[orderHash] = initParams.designatedKeeper;
            emit OrderRegistered(orderHash, order.maker);
            emit DesignatedKeeperSet(orderHash, initParams.designatedKeeper);
        }
        address keeper = designatedKeeper[orderHash];
        if (order.makerTraits.trustKeeper()) {
            if (msg.sender != keeper && msg.sender != order.maker) revert Unauthorized();
            if (msg.sender == keeper && !trustedKeepers[msg.sender]) revert InvalidKeeper();
        } else {
            if (!globalKeepers[msg.sender] && msg.sender != order.maker) revert Unauthorized();
        }

        if (!order.makerTraits.isTrailing()) revert NotTrailingOrder();
        uint32 tp; bool init; uint128 hwm;
        unchecked { tp = uint32((data.slot1 >> TRAIL_PPM_OFFSET) & TRAIL_PPM_MASK); init = (data.slot1 & (uint256(1) << TRAIL_INITIALIZED_BIT)) != 0; hwm = uint128(data.slot1); }
        if (tp == 0) revert NotTrailingStop();
        uint256 currentPrice = _oraclePrice(order);
        if (currentPrice == 0) {
            if (msg.sender != keeper && !trustedKeepers[msg.sender] && msg.sender != order.maker) revert Unauthorized();
            currentPrice = attestedPrice;
        }
        if (currentPrice == 0) revert OracleLib.NoOracleAvailable();

        if (currentPrice > type(uint128).max) revert PriceTooHigh();
        if (!init || currentPrice > hwm) {
            unchecked { data.slot1 = currentPrice | (uint256(tp) << TRAIL_PPM_OFFSET) | (uint256(1) << TRAIL_INITIALIZED_BIT); }
            emit TrailingStopUpdated(orderHash, currentPrice);
        }
    }

    function executeTrusted(Order calldata order, bytes calldata signature, address[] calldata targets, bytes[] calldata callDatas, uint32 keeperFeePpm) external nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (keeperFeePpm > maxKeeperFeePpm) revert FeeTooHigh();
        _currentKeeperFeePpm = keeperFeePpm;
        _currentKeeperRecipient = address(0);
        if (!trustedKeepers[msg.sender]) revert InvalidKeeper();
        if (!order.makerTraits.trustKeeper()) revert TrustedExecutionNotAllowed();
        if (order.makerTraits.allowMultipleFills()) revert NotDcaOrder();
        if (order.makerTraits.isTrailing()) revert NotTrailingOrder();
        if (targets.length != callDatas.length) revert LengthMismatch();

        bytes32 orderHash = hashOrder(order);
        address maker = order.maker;

        _validateOrderParams(order);
        _validateMatchSig(maker, orderHash, signature);
        _checkReentrancy(order, orderHash, maker);
        if (order.makerTraits.isExpired()) revert OrderExpired();

        uint256 makingAmount = order.makerTraits.useBitInvalidator()
            ? order.amountIn
            : _checkRemainingMakingAmount(order, orderHash);
        if (makingAmount == 0) revert SwapWithZeroAmount();

        uint256 amountToSwap = _feeAdjustedAmount(order, makingAmount);

        _invalidateOrder(order, orderHash, makingAmount, makingAmount, maker);
        order.tokenIn.safeTransferFrom(maker, address(this), makingAmount);
        uint256 balanceBefore = order.tokenOut.balanceOf(address(this));
        _executeTrustedSwaps(order.tokenIn, targets, callDatas, amountToSwap);
        unchecked {
            amountOut = order.tokenOut.balanceOf(address(this)) - balanceBefore;
        }
        if (amountOut == 0) revert InvalidAmount();
        uint256 maxSlippage = _effectiveSlippage(order);
        _enforceQuoteBoundedTrigger(order, 0, makingAmount, amountOut, maxSlippage);
        (uint8 decIn, uint8 decOut) = _orderPairDecimals(order);
        OracleLib.validateSwapOutput(priceVerifier, order.tokenIn, order.tokenOut, amountToSwap, amountOut, maxSlippage, order.makerTraits.isStopLoss(), true, decIn, decOut);

        _finalizeFill(order, orderHash, maker, makingAmount, amountOut, 0, amountToSwap);
        emit OrderFilled(orderHash, maker, msg.sender, makingAmount, amountOut, 0);
    }

    function swap(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 expectedAmountOut,
        uint256 minAmountOut,
        bool unwrapOut,
        address referrer,
        uint32 referralFeePpm,
        uint32 aggregationFeePpm,
        bool takeFeesInTokenIn,
        SwapRoutes calldata routes,
        IPermit2.PermitTransferFrom calldata permit,
        bytes calldata signature
    ) external payable nonReentrant whenNotPaused returns (uint256 amountOut) {
        if (amountIn == 0) revert SwapWithZeroAmount();
        if (tokenIn == tokenOut) revert SameToken();
        if (referralFeePpm > maxReferralFeePpm) revert ReferralFeeTooHigh();
        if (uint256(referralFeePpm) + aggregationFeePpm > maxTotalFeePpm) revert TotalFeeTooHigh();
        uint256 n = routes.targets.length;
        if (n == 0) revert EmptyRoutes();
        if (n != routes.callDatas.length || n != routes.amounts.length) revert LengthMismatch();

        uint32 rPpm = referrer == address(0) ? 0 : referralFeePpm;
        uint32 aPpm = aggregationFeeCollector == address(0) ? 0 : aggregationFeePpm;
        uint256 referralFee; uint256 protocolFee; uint256 aggregationFee; uint256 amountToSwap;
        if (takeFeesInTokenIn) {
            (referralFee, protocolFee, aggregationFee) = _directSwapFees(amountIn, rPpm, aPpm);
            unchecked { amountToSwap = amountIn - referralFee - protocolFee - aggregationFee; }
        } else {
            amountToSwap = amountIn;
        }
        uint256 sum;
        for (uint256 i; i < n; ++i) {
            if (!allowedTargets[routes.targets[i]]) revert TargetNotAllowed();
            sum += routes.amounts[i];
        }
        if (sum != amountToSwap) revert RouteAmountMismatch();
        if (msg.value > 0) {
            if (tokenIn != address(WETH)) revert InvalidMsgValue();
            if (msg.value < amountIn) revert InvalidMsgValue();
            if (msg.value > amountIn) {
                unchecked { _sendETH(msg.sender, msg.value - amountIn); }
            }
            WETH.deposit{value: amountIn}();
        } else if (signature.length > 0) {
            if (permit.permitted.token != tokenIn || permit.permitted.amount != amountIn) revert InvalidParams();
            PERMIT2.permitTransferFrom(
                permit,
                IPermit2.SignatureTransferDetails({to: address(this), requestedAmount: amountIn}),
                msg.sender,
                signature
            );
        } else {
            tokenIn.safeTransferFrom(msg.sender, address(this), amountIn);
        }
        if (takeFeesInTokenIn) {
            if (protocolFee > 0) tokenIn.safeTransfer(feeCollector, protocolFee);
            if (referralFee > 0) tokenIn.safeTransfer(referrer, referralFee);
            if (aggregationFee > 0) tokenIn.safeTransfer(aggregationFeeCollector, aggregationFee);
        }

        uint256 balBefore = tokenOut.balanceOf(address(this));
        for (uint256 i; i < n; ++i) {
            address target = routes.targets[i];
            tokenIn.safeApprove(target, routes.amounts[i]);
            (bool ok,) = target.call(routes.callDatas[i]);
            if (!ok) revert SwapFailed();
            tokenIn.safeApprove(target, 0);
        }
        uint256 grossOut;
        unchecked { grossOut = tokenOut.balanceOf(address(this)) - balBefore; }
        if (grossOut == 0) revert InvalidAmount();
        if (takeFeesInTokenIn) {
            amountOut = grossOut;
        } else {
            (referralFee, protocolFee, aggregationFee) = _directSwapFees(grossOut, rPpm, aPpm);
            if (protocolFee > 0) tokenOut.safeTransfer(feeCollector, protocolFee);
            if (referralFee > 0) tokenOut.safeTransfer(referrer, referralFee);
            if (aggregationFee > 0) tokenOut.safeTransfer(aggregationFeeCollector, aggregationFee);
            unchecked { amountOut = grossOut - referralFee - protocolFee - aggregationFee; }
        }
        if (amountOut < minAmountOut) revert InsufficientOutput();
        if (unwrapOut && tokenOut == address(WETH)) {
            _unwrapAndSendETH(msg.sender, amountOut);
        } else {
            tokenOut.safeTransfer(msg.sender, amountOut);
        }
        emit Swapped(msg.sender, tokenIn, tokenOut, amountIn, amountOut, referrer, referralFee, aggregationFee, takeFeesInTokenIn ? tokenIn : tokenOut);
    }

    modifier onlyAuthorizedMatcher() {
        if (!authorizedMatchers[msg.sender]) revert NotAuthorizedMatcher();
        _;
    }

    function _checkMatcherStrictFloor(Order calldata order) private pure {
        if (!order.makerTraits.strictTriggerFloor()) return;
        if (
            order.triggerAmountOut == 0
                || order.makerTraits.isStopLoss()
                || order.makerTraits.isTrailing()
        ) revert StrictFloorUnmatchable();
    }

    function matcherPullLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 fillAmount,
        address recipient,
        address keeperRecipient,
        uint32 keeperFeePpm
    ) external nonReentrant whenNotPaused onlyAuthorizedMatcher returns (uint256 netToRecipient, uint256 oraclePrice) {
        if (keeperFeePpm > maxKeeperFeePpm) revert FeeTooHigh();
        _currentKeeperFeePpm = keeperFeePpm;
        _currentKeeperRecipient = address(0);
        if (fillAmount == 0) revert SwapWithZeroAmount();
        _validateOrderParams(order);
        _checkMatcherStrictFloor(order); // bit-233 stop orders fail CLOSED — the leg cannot enforce their floor
        bytes32 orderHash = hashOrder(order);
        _validateMatchSig(order.maker, orderHash, signature);
        if (order.makerTraits.isExpired()) revert OrderExpired();

        uint256 remaining = _checkRemainingMakingAmount(order, orderHash);
        if (fillAmount > remaining) revert MatchAmountTooLarge();
        _checkMatcherFillSize(order.tokenIn, fillAmount, remaining);
        oraclePrice = _oraclePrice(order);
        if (order.triggerPrice != 0) {
            if (oraclePrice == 0) revert OrderNotReady();
            if (!_isOrderReady(order, oraclePrice)) revert OrderNotReady();
        }

        _invalidateOrder(order, orderHash, remaining, fillAmount, order.maker);
        netToRecipient = _matcherDistribute(order.tokenIn, order.maker, recipient, fillAmount, order.referrer, order.referralFeePpm, keeperRecipient);
    }

    function matcherExecuteHybridLeg(
        Order calldata order,
        bytes calldata signature,
        uint256 ringAmount,
        uint256 overflowAmount,
        address recipient,
        address keeperRecipient,
        SwapRoutes calldata overflowRoutes,
        uint32 keeperFeePpm
    ) external nonReentrant whenNotPaused onlyAuthorizedMatcher returns (uint256 ringNet, uint256 overflowOut, uint256 oraclePrice) {
        if (keeperFeePpm > maxKeeperFeePpm) revert FeeTooHigh();
        _currentKeeperFeePpm = keeperFeePpm;
        _currentKeeperRecipient = address(0);
        if (ringAmount == 0) revert SwapWithZeroAmount();
        _validateOrderParams(order);
        _checkMatcherStrictFloor(order);
        bytes32 orderHash = hashOrder(order);
        _validateMatchSig(order.maker, orderHash, signature);
        if (order.makerTraits.isExpired()) revert OrderExpired();
        uint256 totalFill = ringAmount + overflowAmount;
        uint256 remaining = _checkRemainingMakingAmount(order, orderHash);
        if (totalFill > remaining) revert MatchAmountTooLarge();
        _checkMatcherFillSize(order.tokenIn, totalFill, remaining);
        oraclePrice = _oraclePrice(order);
        if (order.triggerPrice != 0) {
            if (oraclePrice == 0) revert OrderNotReady();
            if (!_isOrderReady(order, oraclePrice)) revert OrderNotReady();
        }
        _invalidateOrder(order, orderHash, remaining, totalFill, order.maker);
        ringNet = _matcherDistribute(order.tokenIn, order.maker, recipient, ringAmount, order.referrer, order.referralFeePpm, keeperRecipient);
        _currentKeeperRecipient = keeperRecipient;
        if (overflowAmount > 0) {
            uint256 overflowValidation = _feeAdjustedAmount(order, overflowAmount);
            overflowOut = _executeSwapRoutes(order, overflowRoutes, overflowAmount, overflowValidation);
            bool skipValidation = _shouldSkipValidation(order, orderHash);
            (uint8 decIn, uint8 decOut) = _orderPairDecimals(order);
            OracleLib.validateSwapOutput(priceVerifier, order.tokenIn, order.tokenOut, overflowValidation, overflowOut, skipValidation ? 0 : _effectiveSlippage(order), order.makerTraits.isStopLoss(), skipValidation, decIn, decOut);
            _finalizeFill(order, orderHash, order.maker, overflowAmount, overflowOut, oraclePrice, overflowValidation);
            emit OrderFilled(orderHash, order.maker, keeperRecipient, overflowAmount, overflowOut, 0);
        }
    }

    function _matcherDistribute(
        address token,
        address from,
        address to,
        uint256 amount,
        address referrer,
        uint32 referralFeePpm,
        address keeperRecipient
    ) private returns (uint256 netAmount) {
        if (referralFeePpm > maxReferralFeePpm) revert ReferralFeeTooHigh();
        token.safeTransferFrom(from, address(this), amount);
        uint256 pFee; uint256 kFee; uint256 rFee;
        uint32 kFeePpm = _currentKeeperFeePpm;
        uint32 rPpm = referrer == address(0) ? 0 : referralFeePpm;
        unchecked {
            kFee = (amount * kFeePpm) / PPM_DENOMINATOR;
            rFee = (amount * rPpm) / PPM_DENOMINATOR;
            pFee = ((kFee + rFee) * matchingFeePpm) / PPM_DENOMINATOR;
        }
        if (pFee > 0) token.safeTransfer(feeCollector, pFee);
        if (kFee > 0) token.safeTransfer(keeperRecipient, kFee);
        if (rFee > 0 && referrer != address(0)) token.safeTransfer(referrer, rFee);
        unchecked { netAmount = amount - pFee - kFee - rFee; }
        token.safeTransfer(to, netAmount);
    }

    function cancelOrder(MakerTraits makerTraits, bytes32 orderHash) public {
        if (makerTraits.useBitInvalidator()) {
            uint256 inv;
            unchecked {
                inv = _bitInvalidator[msg.sender].massInvalidate(makerTraits.nonce(), 0);
            }
            emit BitInvalidatorUpdated(msg.sender, makerTraits.nonce() >> 8, inv);
        }
        else {
            _remainingInvalidator[msg.sender][orderHash] = RemainingInvalidatorLib.fullyFilled();
        }
        if (_orderCreator[orderHash] == msg.sender) {
            emit OrderCancelled(orderHash);
            delete orderData[orderHash];
            delete designatedKeeper[orderHash];
            delete orderPostHook[orderHash];
            delete _orderCreator[orderHash];
        }
    }

    function cancelOrders(MakerTraits[] calldata mt, bytes32[] calldata oh) external {
        if (mt.length != oh.length) revert LengthMismatch();
        for (uint256 i; i < mt.length; ++i) { cancelOrder(mt[i], oh[i]); }
    }

    function _verifySignature(address maker, bytes32 orderHash, bytes calldata signature) internal view {
        if (signature.length == 65) {
            bytes32 r; bytes32 s; uint8 v;
            assembly { r := calldataload(signature.offset) s := calldataload(add(signature.offset, 0x20)) v := byte(0, calldataload(add(signature.offset, 0x40))) }
            address signer = ECDSA.recover(orderHash, v, r, s);
            if (signer == maker && signer != address(0)) return;
        }
        try IERC1271(maker).isValidSignature(orderHash, signature) returns (bytes4 magicValue) { if (magicValue == ERC1271_MAGIC_VALUE) return; } catch {}
        revert BadSignature();
    }

    function _registerBase(Order calldata order, address _keeper) internal returns (bytes32 orderHash) {
        if (msg.sender != order.maker) revert Unauthorized();
        _validateOrderParams(order);
        orderHash = hashOrder(order);
        if (orderData[orderHash].exists) revert AlreadyRegistered();
        orderData[orderHash].exists = true;
        _orderCreator[orderHash] = order.maker;
        if (_keeper != address(0)) { designatedKeeper[orderHash] = _keeper; emit DesignatedKeeperSet(orderHash, _keeper); }
        emit OrderRegistered(orderHash, order.maker);
    }

    function _decimalsOf(address token) internal view returns (uint256) {
        return IERC20Metadata(token).decimals();
    }

    /// @dev Prior-tx commit only; live decimals() could move between sign and fill.
    function _decimalsCommitted(address token) internal view returns (uint256) {
        uint8 d = _decimalsPlus1[token];
        if (d == 0) revert DecimalsNotObserved();
        return uint256(d) - 1;
    }

    function _decimalsCached(address token) internal returns (uint256) {
        uint8 d = _decimalsPlus1[token];
        if (d != 0) return uint256(d) - 1;
        uint256 live = _decimalsOf(token);
        if (live > MAX_TOKEN_DECIMALS) revert UnsupportedDecimals();
        _decimalsPlus1[token] = uint8(live + 1);
        return live;
    }

    function _decimalsView(address token) internal view returns (uint256) {
        uint8 d = _decimalsPlus1[token];
        return d != 0 ? uint256(d) - 1 : _decimalsOf(token);
    }

    /// @notice Committed decimals; (0,false) if unobserved. Never calls the token.
    function committedDecimals(address token) external view returns (uint8 dec, bool observed) {
        uint8 d = _decimalsPlus1[token];
        if (d == 0) return (0, false);
        unchecked { return (d - 1, true); }
    }

    function setMinExecutionAmount(address token, uint256 amount) external onlyOwnerOrManager {
        if (token == address(0)) revert ZeroAddress();
        minExecutionAmount[token] = amount;
        emit MinExecutionAmountSet(token, amount);
    }

    function setMinExecutionAmounts(address[] calldata tokens, uint256[] calldata amounts) external onlyOwnerOrManager {
        if (tokens.length != amounts.length) revert LengthMismatch();
        for (uint256 i; i < tokens.length; ++i) {
            if (tokens[i] == address(0)) revert ZeroAddress();
            minExecutionAmount[tokens[i]] = amounts[i];
            emit MinExecutionAmountSet(tokens[i], amounts[i]);
        }
    }


    function effectiveMinExecutionAmount(address token) external view returns (uint256) {
        uint256 floor = minExecutionAmount[token];
        if (floor != 0) return floor;
        uint256 dec = _decimalsView(token);
        // Invert the normalization: amountIn >= minExecutionValue / 10^(18-dec)
        if (dec <= 18) return _ceilDiv(minExecutionValue, 10 ** (18 - dec));

        uint256 up = dec - 18;
        if (up > 77) return type(uint256).max;
        uint256 scale = 10 ** up;
        if (minExecutionValue > type(uint256).max / scale) return type(uint256).max;
        return minExecutionValue * scale;
    }

    function _ceilDiv(uint256 a, uint256 b) private pure returns (uint256) {
        return a == 0 ? 0 : (a - 1) / b + 1;
    }

    /// @dev Always seeds decimals first; reverting decimals() blocks here by design.
    function _checkExecutionSize(address token, uint256 amountIn) private {
        uint256 dec = _decimalsCached(token);
        if (!_meetsExecutionFloor(token, amountIn, dec)) revert ExecutionTooSmall();
    }

    /// @dev Per-token floor first: exact, immune to hostile decimals.
    function _meetsExecutionFloor(address token, uint256 amount, uint256 dec) private view returns (bool) {
        uint256 floor = minExecutionAmount[token];
        if (floor != 0) return amount >= floor;

        uint256 normalizedAmount;
        if (dec <= 18) {
            normalizedAmount = amount * (10 ** (18 - dec));
        } else if (dec - 18 <= 77) {
            normalizedAmount = amount / (10 ** (dec - 18));
        }
        return normalizedAmount >= minExecutionValue;
    }

    /// @dev Sub-floor fills: only completion, or when the remainder is itself sub-floor.
    function _checkMatcherFillSize(address token, uint256 fillAmount, uint256 remaining) private view {
        uint256 dec = _decimalsCommitted(token);
        if (_meetsExecutionFloor(token, fillAmount, dec)) return;
        if (fillAmount == remaining) return; // completion fill
        if (!_meetsExecutionFloor(token, remaining, dec)) return; // dust remainder
        revert ExecutionTooSmall();
    }

    function _validateOrderParams(Order calldata order) private {
        _checkExecutionSize(order.tokenIn, order.amountIn);
        if (order.referralFeePpm > maxReferralFeePpm) revert ReferralFeeTooHigh();
        if (order.referralFeePpm > 0 && order.referrer == address(0)) revert ZeroAddress();
        if (order.maker == address(0) || order.tokenIn == address(0) || order.tokenOut == address(0)) revert ZeroAddress();
        if (order.tokenIn == order.tokenOut) revert SameToken();

        _decimalsCached(order.tokenOut);
        order.makerTraits.validate();
    }

    function _checkRemainingMakingAmount(Order calldata order, bytes32 orderHash) private view returns (uint256) {
        return order.makerTraits.useBitInvalidator() ? order.amountIn : _remainingInvalidator[order.maker][orderHash].remaining(order.amountIn);
    }

    function _invalidateOrder(Order calldata order, bytes32 orderHash, uint256 remainingMakingAmount, uint256 makingAmount, address maker) private {
        if (order.makerTraits.useBitInvalidator()) _bitInvalidator[maker].checkAndInvalidate(order.makerTraits.nonce());
        else _remainingInvalidator[maker][orderHash] = RemainingInvalidatorLib.remains(remainingMakingAmount, makingAmount);
    }

    function _pairKey(address tokenA, address tokenB) internal pure returns (bytes32) {
        (address lo, address hi) = tokenA < tokenB ? (tokenA, tokenB) : (tokenB, tokenA);
        return keccak256(abi.encodePacked(lo, hi));
    }

    function _effectiveSlippage(Order calldata order) internal view returns (uint256) {
        uint256 ppm = _rawSlippage(order);
        return ppm > PPM_DENOMINATOR ? PPM_DENOMINATOR : ppm;
    }

    function _rawSlippage(Order calldata order) private view returns (uint256) {
        uint256 makerPpm = order.makerTraits.maxSlippagePpm();
        if (makerPpm != 0) return makerPpm;
        uint32 pairPpm = pairDefaultSlippagePpm[_pairKey(order.tokenIn, order.tokenOut)];
        if (pairPpm != 0) return pairPpm;
        return globalDefaultSlippagePpm;
    }

    function _isOrderReady(Order calldata order, uint256 currentPrice) internal view returns (bool) {
        if (order.triggerPrice == 0) return true;
        uint256 band = (order.triggerPrice * triggerTolerancePpm) / PPM_DENOMINATOR;
        if (order.makerTraits.isStopLoss()) {
            return currentPrice <= order.triggerPrice + band;
        } else {
            return currentPrice + band >= order.triggerPrice;
        }
    }

    function _orderPairDecimals(Order calldata order) internal returns (uint8 decIn, uint8 decOut) {
        decIn = uint8(_decimalsCached(order.tokenIn));
        decOut = uint8(_decimalsCached(order.tokenOut));
    }

    /// @dev Verifier sees committed decimals, never a live decimals() read.
    function _oraclePrice(Order calldata order) internal returns (uint256 price) {
        (uint8 decIn, uint8 decOut) = _orderPairDecimals(order);
        bool degraded;
        (price, degraded) = OracleLib.getPriceWithFallback(priceVerifier, fallbackOracles, order.tokenIn, order.tokenOut, decIn, decOut);
        if (degraded) revert OracleLib.NoOracleAvailable();
    }

    /// @dev Raw-ratio signed floor; grossIn is pre-fee so keeper fees cannot dilute it.
    function _enforceQuoteBoundedTrigger(Order calldata order, uint256 currentPrice, uint256 grossIn, uint256 amountOut, uint256 maxSlippage) internal pure {
        if (order.amountIn == 0) return;
        if (order.triggerAmountOut == 0) {
            // no signed floor: fail closed on strict flag or oracle-less trigger
            if (order.makerTraits.strictTriggerFloor()) revert InsufficientOutput();
            if (currentPrice == 0 && order.triggerPrice != 0) revert InsufficientOutput();
            return; // oracle validation / route minOut govern
        }
        if (order.makerTraits.isStopLoss() || order.makerTraits.isTrailing()) {
            // priced stops are stop-MARKET unless bit 233 opts into stop-LIMIT
            if (currentPrice != 0 && !order.makerTraits.strictTriggerFloor()) return;
            if (order.makerTraits.isStopLoss()) maxSlippage = maxSlippage * 2;
        }
        // cap below 100% or the required floor collapses to 0
        if (maxSlippage > MAX_EFFECTIVE_SLIPPAGE_PPM) maxSlippage = MAX_EFFECTIVE_SLIPPAGE_PPM;

        // required = ceil(ceil(grossIn × triggerAmountOut / amountIn) × (PPM−slip) / PPM)
        uint256 perSlice = FullMath.mulDivRoundingUp(grossIn, order.triggerAmountOut, order.amountIn);
        uint256 required = FullMath.mulDivRoundingUp(perSlice, PPM_DENOMINATOR - maxSlippage, PPM_DENOMINATOR);
        if (amountOut < required) revert InsufficientOutput();
    }

    /// @dev No chunk floor: flex chunks are >=80% of the floor-checked base; only the final sweep can be smaller.
    function _calculateDcaAmount(OrderData storage data, uint128 executionsCompleted, uint128 totalExecutions) internal view returns (uint256) {
        uint256 totalAmountIn = data.totalAmountIn;
        uint256 baseAmount;

        unchecked {
            baseAmount = totalAmountIn / totalExecutions;
        }

        uint32 flexibilityPpm = data.flexibilityPpm;
        uint256 variation;
        if (flexibilityPpm > 0) {
            unchecked {
                variation = (baseAmount * flexibilityPpm) / PPM_DENOMINATOR;
            }
        }

        unchecked {
            if (executionsCompleted + 1 == totalExecutions) {
                uint256 n = executionsCompleted;
                uint256 alreadyFilled = n * baseAmount + ((n + 1) >> 1) * variation;
                if (baseAmount > variation) {
                    alreadyFilled -= (n >> 1) * variation;
                }
                return totalAmountIn > alreadyFilled ? totalAmountIn - alreadyFilled : 0;
            }
        }

        if (flexibilityPpm > 0) {
            unchecked {
                return executionsCompleted % 2 == 0
                    ? baseAmount + variation
                    : (baseAmount > variation ? baseAmount - variation : baseAmount);
            }
        }
        return baseAmount;
    }

    /// @dev Zero when unreferred so the fee is never reserved or stranded.
    function _orderReferralPpm(Order calldata order) internal pure returns (uint32) {
        return order.referrer == address(0) ? 0 : order.referralFeePpm;
    }

    function _feeAdjustedAmount(Order calldata order, uint256 makingAmount) internal view returns (uint256 amountToSwap) {
        if (!order.makerTraits.takeFeesInTokenIn()) return makingAmount;
        // must mirror _distributeFees exactly or residue strands in the router
        (uint256 kf, uint256 rf, uint256 pf) =
            _feeComponents(makingAmount, _currentKeeperFeePpm, _orderReferralPpm(order));
        unchecked { amountToSwap = makingAmount - kf - rf - pf; }
    }

    function _executeSwapRoutes(
        Order calldata order,
        SwapRoutes calldata r,
        uint256 makingAmount,
        uint256 amountToSwap
    ) internal returns (uint256 amountOut) {
        uint256 n = r.targets.length;
        if (n == 0) revert EmptyRoutes();
        if (n != r.callDatas.length || n != r.amounts.length) revert LengthMismatch();

        uint256 sum;
        for (uint256 i; i < n; ++i) {
            if (!allowedTargets[r.targets[i]]) revert TargetNotAllowed();
            sum += r.amounts[i];
        }
        if (sum != amountToSwap) revert RouteAmountMismatch();
        order.tokenIn.safeTransferFrom(order.maker, address(this), makingAmount);

        uint256 balanceBefore = order.tokenOut.balanceOf(address(this));
        for (uint256 i; i < n; ++i) {
            address target = r.targets[i];
            uint256 amt = r.amounts[i];
            order.tokenIn.safeApprove(target, amt);
            (bool success,) = target.call(r.callDatas[i]);
            if (!success) revert SwapFailed();
            order.tokenIn.safeApprove(target, 0);
        }

        unchecked { amountOut = order.tokenOut.balanceOf(address(this)) - balanceBefore; }
        if (amountOut == 0) revert InvalidAmount();
    }

    function _finalizeFill(Order calldata order, bytes32 orderHash, address maker, uint256 makingAmount, uint256 amountOut, uint256 oraclePrice, uint256 swapAmt) internal {
        uint256 afterFees = _distributeFees(order, makingAmount, amountOut);
        (uint256 adjustedAmountOut, uint256 surplusCaptured) = _captureSurplus(order, swapAmt, afterFees, orderHash, oraclePrice);
        _sendToUser(order, adjustedAmountOut);
        _tryPostHook(order.makerTraits.hasPostHook(), orderHash, maker, order.tokenIn, order.tokenOut, makingAmount, amountOut, adjustedAmountOut, surplusCaptured);
    }

    function _feeComponents(uint256 amount, uint32 kFeePpm, uint32 rPpm)
        internal
        view
        returns (uint256 keeperFee, uint256 referralFee, uint256 protocolFee)
    {
        unchecked {
            keeperFee = (amount * kFeePpm) / PPM_DENOMINATOR;
            referralFee = (amount * rPpm) / PPM_DENOMINATOR;
            protocolFee = ((keeperFee + referralFee) * protocolFeePpm) / PPM_DENOMINATOR;
        }
    }


    function _directSwapFees(uint256 amount, uint32 rPpm, uint32 aPpm)
        internal
        view
        returns (uint256 referralFee, uint256 protocolFee, uint256 aggregationFee)
    {
        unchecked {
            referralFee = (amount * rPpm) / PPM_DENOMINATOR;
            aggregationFee = (amount * aPpm) / PPM_DENOMINATOR;
            protocolFee = (aggregationFee * protocolFeePpm) / PPM_DENOMINATOR;
        }
    }

    function _distributeFees(Order calldata order, uint256 makingAmount, uint256 amountOut) internal returns (uint256 afterFees) {
        bool feesInTokenIn = order.makerTraits.takeFeesInTokenIn();
        uint256 amount = feesInTokenIn ? makingAmount : amountOut;

        (uint256 keeperFee, uint256 referralFee, uint256 protocolFee) =
            _feeComponents(amount, _currentKeeperFeePpm, _orderReferralPpm(order));

        address feeToken = feesInTokenIn ? order.tokenIn : order.tokenOut;

        address keeperAddr = _currentKeeperRecipient != address(0) ? _currentKeeperRecipient : msg.sender;
        if (protocolFee > 0) feeToken.safeTransfer(feeCollector, protocolFee);
        if (keeperFee > 0) feeToken.safeTransfer(keeperAddr, keeperFee);
        if (referralFee > 0 && order.referrer != address(0)) feeToken.safeTransfer(order.referrer, referralFee);

        if (feesInTokenIn) {
            afterFees = amountOut;
        } else {
            unchecked { afterFees = amountOut - protocolFee - keeperFee - referralFee; }
        }
    }


    function _sendETH(address to, uint256 amount) private {
        (bool ok, ) = to.call{value: amount}("");
        if (!ok) revert ETHTransferFailed();
    }


    function _unwrapAndSendETH(address to, uint256 amount) private {
        WETH.withdraw(amount);
        _sendETH(to, amount);
    }


    function _sendToUser(Order calldata order, uint256 amount) internal {
        address receiver = order.receiver != address(0) ? order.receiver : order.maker;
        if (order.tokenOut == address(WETH) && order.makerTraits.unwrapWeth()) {
            _unwrapAndSendETH(receiver, amount);
        } else {
            order.tokenOut.safeTransfer(receiver, amount);
        }
    }

    function _captureSurplus(Order calldata order, uint256 amountToSwap, uint256 amountOut, bytes32 orderHash, uint256 oraclePrice) internal returns (uint256 adjustedAmountOut, uint256 surplusProtocolShare) {
        if ((!order.makerTraits.surplusEnabled() && !globalSurplusEnabled) || oraclePrice == 0) {
            return (amountOut, 0);
        }
        // skip, never revert: capture is optional and bad decimals would fake surplus
        if (_decimalsPlus1[order.tokenIn] == 0) {
            return (amountOut, 0);
        }
        uint256 expectedOut = (amountToSwap * oraclePrice) / (10 ** _decimalsCommitted(order.tokenIn));
        if (amountOut <= expectedOut) {
            return (amountOut, 0);
        }
        uint256 surplus;
        unchecked {
            surplus = amountOut - expectedOut;
            surplusProtocolShare = (surplus * surplusSplitPpm) / PPM_DENOMINATOR;
            adjustedAmountOut = amountOut - surplusProtocolShare;
        }
        if (surplusProtocolShare > 0) {
            order.tokenOut.safeTransfer(feeCollector, surplusProtocolShare);
        }
        emit SurplusCaptured(orderHash, order.tokenOut, surplus, surplusProtocolShare, surplus - surplusProtocolShare);
    }

    function _checkReentrancy(Order calldata order, bytes32 orderHash, address maker) private view {
        uint256 rem = _checkRemainingMakingAmount(order, orderHash);
        if (rem == order.amountIn && !order.makerTraits.useBitInvalidator() && !_remainingInvalidator[maker][orderHash].isNewOrder()) revert ReentrancyDetected();
    }

    function _validateMatchSig(address maker, bytes32 hash, bytes calldata sig) private view {
        if (!orderData[hash].exists && sig.length > 0) _verifySignature(maker, hash, sig);
        else if (!orderData[hash].exists) revert BadSignature();
    }

    function _tryPostHook(bool hasHook, bytes32 orderHash, address maker, address tokenIn, address tokenOut, uint256 amountIn, uint256 grossAmountOut, uint256 netAmountOut, uint256 surplusCaptured) internal {
        if (!hasHook) return;
        address hook = orderPostHook[orderHash];
        if (hook == address(0)) return;
        try IPostExecutionHook(hook).postExecutionHook{gas: postHookGasLimit}(orderHash, maker, tokenIn, tokenOut, amountIn, grossAmountOut, netAmountOut, surplusCaptured) {
            emit PostHookExecuted(orderHash, hook, true);
        } catch {
            emit PostHookExecuted(orderHash, hook, false);
        }
    }

    function _executeTrustedSwaps(address tokenIn, address[] calldata targets, bytes[] calldata callDatas, uint256 amountIn) internal {
        if (!allowedTargets[targets[0]]) revert TargetNotAllowed();
        tokenIn.safeApprove(targets[0], amountIn);
        (bool success,) = targets[0].call(callDatas[0]);
        if (!success) revert SwapFailed();
        tokenIn.safeApprove(targets[0], 0);

        uint256 len = targets.length;
        for (uint256 i = 1; i < len; ++i) {
            if (!allowedTargets[targets[i]]) revert TargetNotAllowed();
            (bool s,) = targets[i].call(callDatas[i]);
            if (!s) revert SwapFailed();
        }
    }

    function pause() external onlyOwnerOrManager { _paused = true; emit Paused(msg.sender); }
    function unpause() external onlyOwnerOrManager { _paused = false; emit Unpaused(msg.sender); }
    function setPriceVerifier(address _priceVerifier) external onlyOwnerOrManager { if (_priceVerifier == address(0)) revert ZeroAddress(); priceVerifier = _priceVerifier; emit PriceVerifierSet(_priceVerifier); }

    function setManager(address _manager) external onlyOwner {
        manager = _manager;
        emit ManagerSet(_manager);
    }

    function setFallbackOracles(address[] calldata adapters) external onlyOwnerOrManager {
        delete fallbackOracles;
        uint256 n = adapters.length;
        for (uint256 i; i < n; ++i) {
            if (adapters[i] == address(0)) revert ZeroAddress();
            fallbackOracles.push(adapters[i]);
        }
        emit FallbackOraclesSet(n);
    }

    function setPostHookGasLimit(uint256 gasLimit) external onlyOwnerOrManager {
        if (gasLimit < 50_000 || gasLimit > 5_000_000) revert InvalidParams();
        postHookGasLimit = gasLimit;
        emit PostHookGasLimitSet(gasLimit);
    }

    function setTriggerTolerancePpm(uint32 ppm) external onlyOwnerOrManager {
        if (ppm > 100_000) revert InvalidParams();
        triggerTolerancePpm = ppm;
        emit TriggerToleranceSet(ppm);
    }

    /// same value covers both (tokenA,tokenB) and (tokenB,tokenA).
    function setPairDefaultSlippagePpm(address tokenA, address tokenB, uint32 ppm) external onlyOwnerOrManager {
        if (tokenA == address(0) || tokenB == address(0)) revert ZeroAddress();
        if (ppm > 100_000) revert InvalidParams();
        pairDefaultSlippagePpm[_pairKey(tokenA, tokenB)] = ppm;
        emit PairDefaultSlippageSet(tokenA, tokenB, ppm);
    }

    function setGlobalDefaultSlippagePpm(uint32 ppm) external onlyOwnerOrManager {
        if (ppm > 100_000) revert InvalidParams();
        globalDefaultSlippagePpm = ppm;
        emit GlobalDefaultSlippageSet(ppm);
    }
    function setAllowedTarget(address target, bool allowed) external onlyOwnerOrManager { allowedTargets[target] = allowed; }
    function setGlobalKeeper(address keeper, bool status) external onlyOwnerOrManager { globalKeepers[keeper] = status; }
    function setTrustedKeeper(address keeper, bool status) external onlyOwnerOrManager { trustedKeepers[keeper] = status; }
    function setAuthorizedMatcher(address matcher, bool allowed) external onlyOwnerOrManager { authorizedMatchers[matcher] = allowed; emit MatcherAuthorized(matcher, allowed); }
    function setProtocolFee(uint32 feePpm, address collector) external onlyOwnerOrManager {
        if (feePpm > PPM_DENOMINATOR) revert FeeTooHigh();
        protocolFeePpm = feePpm;
        feeCollector = collector;
    }
    function setMaxKeeperFee(uint32 maxPpm) external onlyOwnerOrManager {
        if (maxPpm > 100_000) revert FeeTooHigh();
        maxKeeperFeePpm = maxPpm;
    }
    function setMaxReferralFee(uint32 feePpm) external onlyOwnerOrManager { if (feePpm > 100_000) revert FeeTooHigh(); maxReferralFeePpm = feePpm; }
    function setAggregationFeeCollector(address collector) external onlyOwnerOrManager { aggregationFeeCollector = collector; emit AggregationFeeCollectorSet(collector); }
    function setMaxTotalFeePpm(uint32 ppm) external onlyOwnerOrManager { if (ppm > 100_000) revert FeeTooHigh(); maxTotalFeePpm = ppm; emit MaxTotalFeePpmSet(ppm); }
    function setMinExecutionValue(uint256 value) external onlyOwnerOrManager { minExecutionValue = value; }
    function setSurplusSplit(uint32 _orderSplitPpm, uint32 _directSwapSplitPpm) external onlyOwnerOrManager { if (_orderSplitPpm > PPM_DENOMINATOR || _directSwapSplitPpm > PPM_DENOMINATOR) revert SurplusSplitTooHigh(); surplusSplitPpm = _orderSplitPpm; }
    function setGlobalSurplusEnabled(bool _enabled) external onlyOwnerOrManager { globalSurplusEnabled = _enabled; emit GlobalSurplusToggled(_enabled); }
    function setMatchingFee(uint32 _matchingFeePpm) external onlyOwnerOrManager { if (_matchingFeePpm > PPM_DENOMINATOR) revert FeeTooHigh(); matchingFeePpm = _matchingFeePpm; }
    function emergencyWithdraw(address token, address to, uint256 amount) external onlyOwnerOrManager { if (to == address(0)) revert ZeroAddress(); token.safeTransfer(to, amount); emit EmergencyWithdrawal(token, to, amount); }

    function DOMAIN_SEPARATOR() external view returns(bytes32) { return _domainSeparator(); }
    function bitInvalidatorForOrder(address maker, uint256 slot) external view returns (uint256) { return _bitInvalidator[maker].checkSlot(slot); }
    function remainingInvalidatorForOrder(address maker, bytes32 orderHash) external view returns (uint256) { return _remainingInvalidator[maker][orderHash].remainingSafe(0); }
    function rawRemainingInvalidatorForOrder(address maker, bytes32 orderHash) external view returns (uint256) { return RemainingInvalidator.unwrap(_remainingInvalidator[maker][orderHash]); }
    function isPaused() external view returns (bool) { return _paused; }
}
