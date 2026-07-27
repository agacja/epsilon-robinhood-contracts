// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {EIP712} from "solady/utils/EIP712.sol";
import {ECDSA} from "solady/utils/ECDSA.sol";
import {Ownable} from "solady/auth/Ownable.sol";
import {SafeTransferLib} from "solady/utils/SafeTransferLib.sol";
import {ReentrancyGuardTransient as ReentrancyGuard} from "solady/utils/ReentrancyGuardTransient.sol";

/// @dev Minimal WETH9 interface (native-fee wrapping).
interface IWNative {
    function deposit() external payable;
}

/// @dev RewardsDistributor funding hook: `fund` pulls the USDG and attributes
/// it to the epoch, which is what makes the distributor's expiry recovery
/// unable to touch other epochs' money.
interface IRewardsDistributor {
    function fund(uint256 epochId, uint256 usdgAmount) external;
}

/// @notice Referral-program fee custody. The universal `referrer` for every
/// Epsilon fill: a token box with three controlled exits and no per-fill logic.
///
/// 1. `convert` — anyone may relay a platform-signed ConversionBatch of
///    Epsilon `swap()` calls turning inventory into USDG (the keeper is a
///    pure gas relayer; the platform signature fixes routes, floor and
///    deadline). Approvals are granted inside convert for exactly the signed
///    tokens and reset to 0 afterwards. Native balance is auto-wrapped.
/// 2. `allocate` — allocator moves settled USDG to the RewardsDistributor.
/// 3. `remit` / `remitUsdg` — allocator sweeps residue to treasury. USDG only
///    moves by explicit amount (it backs pending claim rounds); other tokens
///    and native sweep by balance. Exits 2-3 work while paused: pause stops
///    `convert`, never the way out.
///
/// EIP-712 payload (must match platform-go/cmd/platform/conversion.go):
///   ConversionBatch(Call[] calls, address[] approveTokens,
///                   uint256 minUsdgOut, uint64 deadline, uint256 nonce)
///   Call(address target, bytes data)
contract FeeVault is EIP712, Ownable, ReentrancyGuard {
    using SafeTransferLib for address;

    error BadSignature();
    error BatchExpired();
    error NonceUsed();
    error TargetNotRouter();
    error CallFailed();
    error InsufficientUsdgOut();
    error NotAllocator();
    error ZeroAddress();
    error ContractPaused();
    error UsdgNeedsExplicitAmount();
    error RenounceDisabled();

    struct Call {
        address target;
        bytes data;
    }

    struct ConversionBatch {
        Call[] calls;
        address[] approveTokens;
        uint256 minUsdgOut;
        uint64 deadline;
        uint256 nonce;
    }

    bytes32 private constant CALL_TYPEHASH = keccak256("Call(address target,bytes data)");
    bytes32 private constant CONVERSION_BATCH_TYPEHASH = keccak256(
        "ConversionBatch(Call[] calls,address[] approveTokens,uint256 minUsdgOut,uint64 deadline,uint256 nonce)Call(address target,bytes data)"
    );

    /// @notice The Epsilon router — the only allowed conversion call target.
    address public immutable ROUTER;
    /// @notice The chain-canonical stable everything converts into.
    address public immutable USDG;
    /// @notice Wrapped native token (native fee balances are wrapped before conversion).
    address public immutable WNATIVE;

    /// @notice Platform ops key whose signature authorizes conversion batches.
    address public conversionSigner;
    /// @notice RewardsDistributor receiving weekly USDG allocations.
    address public distributor;
    /// @notice Treasury receiving remitted residue.
    address public treasury;
    /// @notice Ops keys allowed to allocate/remit.
    mapping(address => bool) public allocators;
    /// @notice Replay guard for conversion batches (unordered — per-token
    /// batches may land in any order).
    mapping(uint256 => bool) public usedNonces;
    bool private _paused;

    event Converted(uint256 indexed nonce, uint256 usdgOut);
    event Allocated(uint256 indexed epochId, uint256 usdgAmount);
    event Remitted(address indexed token, uint256 amount);
    event ConversionSignerSet(address indexed signer);
    event DistributorSet(address indexed distributor);
    event TreasurySet(address indexed treasury);
    event AllocatorSet(address indexed allocator, bool allowed);
    event Paused(address account);
    event Unpaused(address account);

    modifier whenNotPaused() {
        if (_paused) revert ContractPaused();
        _;
    }

    modifier onlyAllocator() {
        if (!allocators[msg.sender]) revert NotAllocator();
        _;
    }

    constructor(address router, address usdg, address wnative, address _conversionSigner, address _treasury) {
        if (
            router == address(0) || usdg == address(0) || wnative == address(0) || _conversionSigner == address(0)
                || _treasury == address(0)
        ) revert ZeroAddress();
        _initializeOwner(msg.sender);
        ROUTER = router;
        USDG = usdg;
        WNATIVE = wnative;
        conversionSigner = _conversionSigner;
        treasury = _treasury;
    }

    /// @notice Native-token referral fees (and WNATIVE unwraps) land here.
    receive() external payable {}

    function _domainNameAndVersion() internal pure override returns (string memory name, string memory version) {
        name = "EpsilonFeeVault";
        version = "1";
    }

    function DOMAIN_SEPARATOR() external view returns (bytes32) {
        return _domainSeparator();
    }

    function hashConversionBatch(ConversionBatch calldata batch) public view returns (bytes32) {
        uint256 n = batch.calls.length;
        bytes32[] memory callHashes = new bytes32[](n);
        for (uint256 i; i < n;) {
            callHashes[i] = keccak256(abi.encode(CALL_TYPEHASH, batch.calls[i].target, keccak256(batch.calls[i].data)));
            unchecked { ++i; }
        }
        return _hashTypedData(
            keccak256(
                abi.encode(
                    CONVERSION_BATCH_TYPEHASH,
                    keccak256(abi.encodePacked(callHashes)),
                    keccak256(abi.encodePacked(batch.approveTokens)),
                    batch.minUsdgOut,
                    batch.deadline,
                    batch.nonce
                )
            )
        );
    }

    // ============================================================
    // CONVERSION (permissionless-with-signature)
    // ============================================================

    /// @notice Execute a platform-signed conversion batch: approve the router
    /// for exactly the signed tokens, run the calls (targets restricted to
    /// the router), reset approvals, and enforce the USDG floor.
    function convert(ConversionBatch calldata batch, bytes calldata signature)
        external
        nonReentrant
        whenNotPaused
    {
        if (block.timestamp > batch.deadline) revert BatchExpired();
        if (usedNonces[batch.nonce]) revert NonceUsed();
        usedNonces[batch.nonce] = true;

        if (ECDSA.recoverCalldata(hashConversionBatch(batch), signature) != conversionSigner) {
            revert BadSignature();
        }

        // Native fees must be convertible: wrap the full native balance so the
        // batch can route it as WNATIVE (no struct field needed).
        uint256 nativeBal = address(this).balance;
        if (nativeBal > 0) IWNative(WNATIVE).deposit{value: nativeBal}();

        uint256 usdgBefore = USDG.balanceOf(address(this));

        uint256 nTokens = batch.approveTokens.length;
        for (uint256 i; i < nTokens;) {
            batch.approveTokens[i].safeApprove(ROUTER, type(uint256).max);
            unchecked { ++i; }
        }

        uint256 nCalls = batch.calls.length;
        for (uint256 i; i < nCalls;) {
            if (batch.calls[i].target != ROUTER) revert TargetNotRouter();
            (bool ok,) = ROUTER.call(batch.calls[i].data);
            if (!ok) revert CallFailed();
            unchecked { ++i; }
        }

        for (uint256 i; i < nTokens;) {
            batch.approveTokens[i].safeApprove(ROUTER, 0);
            unchecked { ++i; }
        }

        uint256 usdgOut = USDG.balanceOf(address(this)) - usdgBefore;
        if (usdgOut < batch.minUsdgOut) revert InsufficientUsdgOut();
        emit Converted(batch.nonce, usdgOut);
    }

    // ============================================================
    // ALLOCATION / REMITTANCE
    // ============================================================

    /// @notice Fund an epoch on the distributor with settled USDG. Routed
    /// through `fund` (not a bare transfer) so the money is ATTRIBUTED to the
    /// epoch on-chain — the distributor's expiry recovery returns only an
    /// epoch's own unclaimed funding, which is what makes a recovery unable to
    /// take other epochs' USDG.
    /// @dev Deliberately NOT `whenNotPaused`: allocate/remit are the vault's
    /// only exits, and both destinations are owner-configured org addresses.
    /// Pause halts `convert` (the external-call surface); it must never be able
    /// to trap funds — a paused vault with a lost owner key would otherwise be
    /// bricked forever (unpause is onlyOwner).
    function allocate(uint256 epochId, uint256 usdgAmount) external onlyAllocator nonReentrant {
        if (distributor == address(0)) revert ZeroAddress();
        USDG.safeApprove(distributor, usdgAmount);
        IRewardsDistributor(distributor).fund(epochId, usdgAmount);
        emit Allocated(epochId, usdgAmount);
    }

    /// @notice Sweep listed token balances (and any native balance) to treasury.
    /// @dev USDG is refused here: it is the claim-backing asset, and between a
    /// conversion landing and the manual `allocate` the vault's USDG balance IS
    /// a posted round's funding. A full-balance sweep would necessarily take it
    /// (there is no amount parameter), so the documented "remit residue" op
    /// would collide with any round in that window. USDG residue moves through
    /// `remitUsdg` with an explicit amount instead. Callable while paused (see
    /// `allocate`).
    function remit(address[] calldata tokens) external onlyAllocator nonReentrant {
        if (treasury == address(0)) revert ZeroAddress();
        uint256 n = tokens.length;
        for (uint256 i; i < n;) {
            address token = tokens[i];
            if (token == USDG) revert UsdgNeedsExplicitAmount();
            uint256 bal = token.balanceOf(address(this));
            if (bal > 0) {
                token.safeTransfer(treasury, bal);
                emit Remitted(token, bal);
            }
            unchecked { ++i; }
        }
        uint256 nativeBal = address(this).balance;
        if (nativeBal > 0) {
            treasury.safeTransferETH(nativeBal);
            emit Remitted(address(0), nativeBal);
        }
    }

    /// @notice Remit an EXPLICIT amount of USDG residue (expired recoveries,
    /// rounding remainders) to treasury. No full-balance form exists for USDG
    /// by design — the operator must state how much is residue, so a sweep can
    /// never silently take a round's un-allocated funding. Callable while
    /// paused (see `allocate`).
    function remitUsdg(uint256 amount) external onlyAllocator nonReentrant {
        if (treasury == address(0)) revert ZeroAddress();
        USDG.safeTransfer(treasury, amount);
        emit Remitted(USDG, amount);
    }

    // ============================================================
    // ADMIN
    // ============================================================

    function setConversionSigner(address signer) external onlyOwner {
        if (signer == address(0)) revert ZeroAddress();
        conversionSigner = signer;
        emit ConversionSignerSet(signer);
    }

    function setDistributor(address _distributor) external onlyOwner {
        if (_distributor == address(0)) revert ZeroAddress();
        distributor = _distributor;
        emit DistributorSet(_distributor);
    }

    function setTreasury(address _treasury) external onlyOwner {
        if (_treasury == address(0)) revert ZeroAddress();
        treasury = _treasury;
        emit TreasurySet(_treasury);
    }

    function setAllocator(address allocator, bool allowed) external onlyOwner {
        if (allocator == address(0)) revert ZeroAddress();
        allocators[allocator] = allowed;
        emit AllocatorSet(allocator, allowed);
    }

    function pause() external onlyOwner {
        _paused = true;
        emit Paused(msg.sender);
    }

    function unpause() external onlyOwner {
        _paused = false;
        emit Unpaused(msg.sender);
    }

    function isPaused() external view returns (bool) {
        return _paused;
    }

    /// @notice Disabled: an ownerless vault could never unpause, rotate the
    /// conversion signer, or update treasury/distributor. Ownership moves only
    /// via solady's two-step handover (request/complete) or transferOwnership.
    function renounceOwnership() public payable override {
        revert RenounceDisabled();
    }
}
